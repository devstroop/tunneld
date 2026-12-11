//! OriginAgent (v1 monolithic connector) preserved for WS/TCP proxy tests.

use quinn::crypto::rustls::QuicClientConfig;
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tunneld_core::tls::dev_client_config;
use tunneld_proto::{
    decode, encode, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
    TcpAck, TcpOpen,
};

#[derive(Clone)]
pub struct OriginAgent {
    pub edge_addr: SocketAddr,
    pub tunnel_id: [u8; 16],
    pub account_tag: String,
    pub tunnel_secret: Vec<u8>,
    pub http_upstream: Option<SocketAddr>,
}

impl OriginAgent {
    pub async fn connect(&self) -> anyhow::Result<quinn::Connection> {
        let client_config = dev_client_config();
        let quic_client_config = QuicClientConfig::try_from(client_config.as_ref().clone())
            .map_err(|e| anyhow::anyhow!(e))?;
        let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
        let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(client_config);
        let conn = endpoint.connect(self.edge_addr, "localhost")?.await?;
        // register
        use tunneld_proto::{ConnectionOptions, RegisterConnection, TunnelAuth};
        let reg = RegisterConnection {
            auth: TunnelAuth {
                account_tag: self.account_tag.clone(),
                tunnel_secret: self.tunnel_secret.clone(),
            },
            tunnel_id: self.tunnel_id,
            conn_index: 0,
            config_hash: 0,
            options: ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: "x86_64".into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
            capabilities: 0,
            min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
        };
        let (mut send, mut recv) = conn.open_bi().await?;
        let env = Envelope::new(
            MessageKind::RegisterConnection,
            encode(&reg).map_err(|e| anyhow::anyhow!(e))?,
        );
        write_frame(&mut send, &env).await?;
        // read and validate response
        let resp_env = read_frame(&mut recv).await?;
        if resp_env.kind == MessageKind::Error {
            let msg = match tunneld_proto::decode::<tunneld_proto::ProtoErrorPayload>(
                &resp_env.payload,
            ) {
                Ok(p) => p.message,
                Err(_) => String::from_utf8_lossy(&resp_env.payload).into_owned(),
            };
            return Err(anyhow::anyhow!("edge registration failed: {}", msg));
        }
        if resp_env.kind != MessageKind::RegisterConnectionResponse {
            return Err(anyhow::anyhow!(
                "unexpected registration response: {:?}",
                resp_env.kind
            ));
        }
        if resp_env.version < tunneld_proto::PROTOCOL_VERSION {
            return Err(anyhow::anyhow!(
                "edge protocol version below origin minimum"
            ));
        }
        let resp: tunneld_proto::RegisterConnectionResponse =
            tunneld_proto::decode(&resp_env.payload)?;
        if tunneld_proto::PROTOCOL_VERSION < resp.min_protocol_version {
            return Err(anyhow::anyhow!(
                "edge requires newer protocol than origin supports"
            ));
        }
        if tunneld_proto::validation::Validate::validate(&resp).is_err() {
            return Err(anyhow::anyhow!("invalid registration response"));
        }
        // keep control stream open by leaking? We close send? Keep in background task sleeping.
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            let _ = (send, recv);
        });
        Ok(conn)
    }

    pub async fn run(&self, conn: quinn::Connection) -> anyhow::Result<()> {
        loop {
            match conn.accept_bi().await {
                Ok((send, recv)) => {
                    let agent = self.clone();
                    tokio::spawn(async move {
                        if let Err(e) = agent.handle_stream(send, recv).await {
                            tracing::debug!(%e, "stream ended");
                        }
                    });
                }
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn handle_stream(
        &self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) -> anyhow::Result<()> {
        let env = read_frame(&mut recv).await?;
        match env.kind {
            MessageKind::TcpOpen => {
                let open: TcpOpen = decode(&env.payload).map_err(|e| anyhow::anyhow!(e))?;
                match TcpStream::connect((open.target_host.as_str(), open.target_port)).await {
                    Ok(mut tcp) => {
                        let ack = TcpAck {
                            ok: true,
                            error: None,
                        };
                        write_frame(
                            &mut send,
                            &Envelope::new(
                                MessageKind::TcpAck,
                                encode(&ack).map_err(|e| anyhow::anyhow!(e))?,
                            ),
                        )
                        .await?;
                        // bidirectional copy
                        let (mut tr, mut tw) = tcp.split();
                        let c1 = tokio::io::copy(&mut recv, &mut tw);
                        let c2 = tokio::io::copy(&mut tr, &mut send);
                        let _ = tokio::join!(c1, c2);
                        let _ = send.finish();
                    }
                    Err(e) => {
                        let ack = TcpAck {
                            ok: false,
                            error: Some(e.to_string()),
                        };
                        write_frame(
                            &mut send,
                            &Envelope::new(
                                MessageKind::TcpAck,
                                encode(&ack).map_err(|e| anyhow::anyhow!(e))?,
                            ),
                        )
                        .await?;
                        let _ = send.finish();
                    }
                }
            }
            MessageKind::HttpRequestHead => {
                let head: HttpRequestHead = decode(&env.payload).map_err(|e| anyhow::anyhow!(e))?;
                self.handle_http(send, recv, head).await?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_http(
        &self,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
        head: HttpRequestHead,
    ) -> anyhow::Result<()> {
        let upstream = match self.http_upstream {
            Some(a) => a,
            None => {
                let resp = HttpResponseHead {
                    status: 502,
                    headers: vec![],
                    has_body: false,
                };
                let resp_bytes = encode(&resp).map_err(|e| anyhow::anyhow!(e))?;
                write_frame(
                    &mut send,
                    &Envelope::new(MessageKind::HttpResponseHead, resp_bytes),
                )
                .await?;
                let end = BodyEnd { trailers: vec![] };
                let end_bytes = encode(&end).map_err(|e| anyhow::anyhow!(e))?;
                let _ =
                    write_frame(&mut send, &Envelope::new(MessageKind::BodyEnd, end_bytes)).await;
                let _ = send.finish();
                return Ok(());
            }
        };
        let mut tcp = match TcpStream::connect(upstream).await {
            Ok(t) => t,
            Err(_) => {
                let resp = HttpResponseHead {
                    status: 502,
                    headers: vec![],
                    has_body: false,
                };
                let resp_bytes = encode(&resp).map_err(|e| anyhow::anyhow!(e))?;
                write_frame(
                    &mut send,
                    &Envelope::new(MessageKind::HttpResponseHead, resp_bytes),
                )
                .await?;
                let end = BodyEnd { trailers: vec![] };
                let end_bytes = encode(&end).map_err(|e| anyhow::anyhow!(e))?;
                let _ =
                    write_frame(&mut send, &Envelope::new(MessageKind::BodyEnd, end_bytes)).await;
                let _ = send.finish();
                return Ok(());
            }
        };
        // build request
        let mut req = format!("{} {} HTTP/1.1\r\n", head.method, head.uri);
        for (k, v) in &head.headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(&String::from_utf8_lossy(v));
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        tcp.write_all(req.as_bytes()).await?;
        let (tr, tw) = tcp.into_split();
        let mut tr = BufReader::new(tr);
        let mut tw = Some(tw);
        let mut recv = Some(recv);

        let is_upgrade_request = head.headers.iter().any(|(k, v)| {
            (k.eq_ignore_ascii_case("connection")
                && String::from_utf8_lossy(v)
                    .to_ascii_lowercase()
                    .contains("upgrade"))
                || k.eq_ignore_ascii_case("upgrade")
        });

        // request body forwarding
        if head.has_body && !is_upgrade_request {
            let mut recv = recv.take().unwrap();
            let mut tw = tw.take().unwrap();
            tokio::spawn(async move {
                loop {
                    match read_frame(&mut recv).await {
                        Ok(env) => match env.kind {
                            MessageKind::BodyChunk => {
                                if let Ok(chunk) = decode::<BodyChunk>(&env.payload) {
                                    if tw.write_all(&chunk.bytes).await.is_err() {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                            MessageKind::BodyEnd => break,
                            _ => break,
                        },
                        Err(_) => break,
                    }
                }
                let _ = tw.flush().await;
                let _ = tw.shutdown().await;
            });
        } else if head.has_body {
            let recv = recv.as_mut().unwrap();
            let tw = tw.as_mut().unwrap();
            loop {
                match read_frame(recv).await {
                    Ok(env) => match env.kind {
                        MessageKind::BodyChunk => {
                            if let Ok(chunk) = decode::<BodyChunk>(&env.payload) {
                                if tw.write_all(&chunk.bytes).await.is_err() {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        MessageKind::BodyEnd => break,
                        _ => break,
                    },
                    Err(_) => break,
                }
            }
            let _ = tw.flush().await;
        }
        if !head.has_body && !is_upgrade_request {
            if let Some(tw) = tw.as_mut() {
                let _ = tw.shutdown().await;
            }
        }

        // read response headers
        let mut header_bytes = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = tr.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            header_bytes.extend_from_slice(line.as_bytes());
            if line == "\r\n" || line == "\n" {
                break;
            }
            if header_bytes.len() > 65536 {
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&header_bytes);
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut status = 502u16;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if parts.len() >= 2 {
            status = parts[1].parse().unwrap_or(502);
        }
        let mut headers: Vec<(String, Vec<u8>)> = Vec::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().as_bytes().to_vec()));
            }
        }
        let is_101 = status == 101;
        let resp = HttpResponseHead {
            status,
            headers: headers.clone(),
            has_body: !is_101,
        };
        let resp_bytes = encode(&resp).map_err(|e| anyhow::anyhow!(e))?;
        write_frame(
            &mut send,
            &Envelope::new(MessageKind::HttpResponseHead, resp_bytes),
        )
        .await?;
        if is_101 {
            let c1 = tokio::io::copy(&mut tr, &mut send);
            if let (Some(recv), Some(tw)) = (recv.as_mut(), tw.as_mut()) {
                let c2 = tokio::io::copy(recv, tw);
                let _ = tokio::join!(c1, c2);
            } else {
                let _ = c1.await;
            }
            let _ = send.finish();
        } else {
            if let Some(tw) = tw.as_mut() {
                let _ = tw.shutdown().await;
            }
            let mut content_length: Option<usize> = None;
            let mut chunked = false;
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("content-length") {
                    content_length = String::from_utf8_lossy(v).trim().parse().ok();
                }
                if k.eq_ignore_ascii_case("transfer-encoding")
                    && String::from_utf8_lossy(v)
                        .to_ascii_lowercase()
                        .contains("chunked")
                {
                    chunked = true;
                }
            }
            let mut buf = [0u8; 8192];
            if chunked {
                loop {
                    let mut line = Vec::new();
                    let mut tmp = [0u8; 1];
                    loop {
                        let n = tr.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        line.push(tmp[0]);
                        if line.ends_with(b"\r\n") {
                            break;
                        }
                    }
                    if line.is_empty() {
                        break;
                    }
                    let line_str = String::from_utf8_lossy(&line);
                    let size_hex = line_str.split(';').next().unwrap_or("").trim();
                    let size: usize = match usize::from_str_radix(size_hex, 16) {
                        Ok(s) => s,
                        Err(_) => break,
                    };
                    let c = BodyChunk {
                        bytes: line.clone(),
                    };
                    let cb = encode(&c).map_err(|e| anyhow::anyhow!(e))?;
                    if write_frame(&mut send, &Envelope::new(MessageKind::BodyChunk, cb))
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if size == 0 {
                        loop {
                            let mut tline = Vec::new();
                            let mut tmp = [0u8; 1];
                            loop {
                                let n = tr.read(&mut tmp).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                tline.push(tmp[0]);
                                if tline.ends_with(b"\r\n") {
                                    break;
                                }
                            }
                            if tline.is_empty() {
                                break;
                            }
                            let c = BodyChunk {
                                bytes: tline.clone(),
                            };
                            let cb = encode(&c).map_err(|e| anyhow::anyhow!(e))?;
                            if write_frame(&mut send, &Envelope::new(MessageKind::BodyChunk, cb))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            if tline == b"\r\n" {
                                break;
                            }
                        }
                        break;
                    }
                    let mut remaining = size;
                    while remaining > 0 {
                        let to_read = remaining.min(buf.len());
                        let n = tr.read(&mut buf[..to_read]).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        let c = BodyChunk {
                            bytes: buf[..n].to_vec(),
                        };
                        let cb = encode(&c).map_err(|e| anyhow::anyhow!(e))?;
                        if write_frame(&mut send, &Envelope::new(MessageKind::BodyChunk, cb))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        remaining -= n;
                    }
                    let mut crlf = [0u8; 2];
                    let _ = tr.read_exact(&mut crlf).await;
                    let c = BodyChunk {
                        bytes: crlf.to_vec(),
                    };
                    let cb = encode(&c).map_err(|e| anyhow::anyhow!(e))?;
                    let _ =
                        write_frame(&mut send, &Envelope::new(MessageKind::BodyChunk, cb)).await;
                }
            } else if let Some(cl) = content_length {
                let mut remaining = cl;
                while remaining > 0 {
                    let to_read = remaining.min(buf.len());
                    let n = tr.read(&mut buf[..to_read]).await?;
                    if n == 0 {
                        break;
                    }
                    let chunk = BodyChunk {
                        bytes: buf[..n].to_vec(),
                    };
                    let chunk_bytes = encode(&chunk).map_err(|e| anyhow::anyhow!(e))?;
                    write_frame(
                        &mut send,
                        &Envelope::new(MessageKind::BodyChunk, chunk_bytes),
                    )
                    .await?;
                    remaining -= n;
                }
            } else {
                loop {
                    let n = tr.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    let chunk = BodyChunk {
                        bytes: buf[..n].to_vec(),
                    };
                    let chunk_bytes = encode(&chunk).map_err(|e| anyhow::anyhow!(e))?;
                    write_frame(
                        &mut send,
                        &Envelope::new(MessageKind::BodyChunk, chunk_bytes),
                    )
                    .await?;
                }
            }
            let end = BodyEnd { trailers: vec![] };
            let end_bytes = encode(&end).map_err(|e| anyhow::anyhow!(e))?;
            write_frame(&mut send, &Envelope::new(MessageKind::BodyEnd, end_bytes)).await?;
            let _ = send.finish();
        }
        Ok(())
    }
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<Envelope> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > tunneld_proto::MAX_FRAME_SIZE {
        return Err(anyhow::anyhow!(tunneld_proto::ProtoError::FrameTooLarge(
            len,
            tunneld_proto::MAX_FRAME_SIZE
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    let env: Envelope = decode(&buf).map_err(|e| anyhow::anyhow!(e))?;
    Ok(env)
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, env: &Envelope) -> anyhow::Result<()> {
    let bytes = encode(env).map_err(|e| anyhow::anyhow!(e))?;
    w.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}
