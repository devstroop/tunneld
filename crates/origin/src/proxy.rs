use crate::ingress::SharedIngress;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use http_body_util::Full;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use std::sync::Arc;
use std::sync::OnceLock;
use tokio_util::codec::Framed;
use tunneld_core::transport::TunnelTransport;
use tunneld_proto::framing::FrameCodec;
use tunneld_proto::{
    self, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
};

pub async fn handle_data_stream(
    stream: Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
) {
    let mut framed = Framed::new(stream, FrameCodec::new());
    // read request head
    let head: HttpRequestHead = match framed.next().await {
        Some(Ok(b)) => {
            let env: Envelope = match tunneld_proto::decode(&b) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(%e, "decode request envelope");
                    send_simple_error(&mut framed, 400, b"bad request").await;
                    return;
                }
            };
            if env.kind != MessageKind::HttpRequestHead {
                tracing::warn!(?env.kind, "unexpected first message kind");
                send_simple_error(&mut framed, 400, b"bad request").await;
                return;
            }
            match tunneld_proto::decode(&env.payload) {
                Ok(h) => h,
                Err(e) => {
                    tracing::warn!(%e, "decode request head");
                    send_simple_error(&mut framed, 400, b"bad request").await;
                    return;
                }
            }
        }
        _ => return,
    };

    // collect request body until BodyEnd
    let mut req_body: Vec<u8> = Vec::new();
    if head.has_body {
        let mut body_timed_out = false;
        let mut body_complete = false;
        let mut body_failed = false;
        loop {
            let frame =
                match tokio::time::timeout(std::time::Duration::from_secs(30), framed.next()).await
                {
                    Ok(v) => v,
                    Err(_) => {
                        body_timed_out = true;
                        break;
                    }
                };
            match frame {
                Some(Ok(b)) => {
                    let env: Envelope = match tunneld_proto::decode(&b) {
                        Ok(e) => e,
                        Err(_) => {
                            body_failed = true;
                            break;
                        }
                    };
                    match env.kind {
                        MessageKind::BodyChunk => {
                            let c: BodyChunk = match tunneld_proto::decode(&env.payload) {
                                Ok(x) => x,
                                Err(_) => {
                                    body_failed = true;
                                    break;
                                }
                            };
                            req_body.extend(c.bytes);
                        }
                        MessageKind::BodyEnd => {
                            body_complete = true;
                            break;
                        }
                        _ => {}
                    }
                }
                Some(Err(_)) | None => {
                    body_failed = true;
                    break;
                }
            }
        }
        if body_timed_out {
            tracing::warn!("request body read timeout");
            send_simple_error(&mut framed, 408, b"request body timeout").await;
            return;
        }
        if body_failed || !body_complete {
            tracing::warn!("truncated or malformed request body");
            send_simple_error(&mut framed, 400, b"truncated request body").await;
            return;
        }
    } else {
        // The edge always sends a trailing BodyEnd; consume it (with a timeout)
        // so no pending frame is left on the stream.
        let drained = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match framed.next().await {
                    Some(Ok(b)) => {
                        if let Ok(env) = tunneld_proto::decode::<Envelope>(&b) {
                            if env.kind == MessageKind::BodyEnd {
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
        })
        .await;
        if drained.is_err() {
            tracing::warn!("timed out waiting for trailing BodyEnd");
        }
    }

    // determine host
    let mut host = String::new();
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("host") && host.is_empty() {
            host = String::from_utf8_lossy(v).to_string();
        }
    }
    // Keep the raw Host value; ingress matching strips any port.

    // Extract path + query from the (possibly absolute) request URI and recombine,
    // so upstream URLs are never built from a scheme/host or malformed input.
    let full_path = if head.uri == "*" {
        "*".to_string()
    } else if let Ok(u) = head.uri.parse::<hyper::Uri>() {
        let p = u.path();
        let path = if p.is_empty() { "/" } else { p };
        match u.query() {
            Some(q) if !q.is_empty() => format!("{}?{}", path, q),
            _ => path.to_string(),
        }
    } else if head.uri.starts_with('/') {
        head.uri.clone()
    } else {
        "/".to_string()
    };
    let full_path = if full_path.starts_with('/') {
        full_path
    } else {
        format!("/{}", full_path)
    };

    let table = ingress.load();
    let rule = match table.match_rule_with_method(&host, &full_path, Some(head.method.as_str())) {
        Some(r) => r,
        None => {
            // send 404
            let resp_head = HttpResponseHead {
                status: 404,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            let chunk = BodyChunk {
                bytes: b"no ingress rule".to_vec(),
            };
            if send_chunk(&mut framed, chunk).await.is_err() {
                return;
            }
            let _ = send_end(&mut framed).await;
            return;
        }
    };

    // Only plain HTTP upstreams are supported by the shared client.
    if rule.service_url.starts_with("https://") {
        tracing::warn!("https upstreams are not supported by the shared HTTP client");
        let resp_head = HttpResponseHead {
            status: 502,
            headers: vec![],
            has_body: true,
        };
        if send_head(&mut framed, resp_head).await.is_err() {
            return;
        }
        let chunk = BodyChunk {
            bytes: b"https upstream not supported".to_vec(),
        };
        if send_chunk(&mut framed, chunk).await.is_err() {
            return;
        }
        let _ = send_end(&mut framed).await;
        return;
    }
    // forward to local service (shared client for connection pooling)
    let client = shared_http_client();
    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.clone()
    };
    let url = format!("{}{}", rule.service_url.trim_end_matches('/'), fwd_path);
    let mut builder = hyper::Request::builder()
        .method(head.method.as_str())
        .uri(&url);
    for (k, v) in &head.headers {
        if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
            if let Ok(val) = hyper::header::HeaderValue::from_bytes(v) {
                builder = builder.header(name, val);
            }
        }
    }
    let req = match builder.body(Full::new(Bytes::from(req_body))) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(%e, "build upstream request");
            let resp_head = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            if send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: e.to_string().into_bytes(),
                },
            )
            .await
            .is_err()
            {
                return;
            }
            let _ = send_end(&mut framed).await;
            return;
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(30), client.request(req)).await {
        Ok(Ok(resp)) => {
            let status = resp.status().as_u16();
            let resp_headers: Vec<(String, Vec<u8>)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                .collect();
            let (_parts, body) = resp.into_parts();
            let collected = match tokio::time::timeout(
                std::time::Duration::from_secs(30),
                body.collect(),
            )
            .await
            {
                Ok(Ok(c)) => c.to_bytes(),
                Ok(Err(e)) => {
                    tracing::error!(%e, "collect upstream response body");
                    let resp_head = HttpResponseHead {
                        status: 502,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    if send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: e.to_string().into_bytes(),
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let _ = send_end(&mut framed).await;
                    return;
                }
                Err(_) => {
                    tracing::warn!("upstream response body collection timeout");
                    let resp_head = HttpResponseHead {
                        status: 504,
                        headers: vec![],
                        has_body: true,
                    };
                    if send_head(&mut framed, resp_head).await.is_err() {
                        return;
                    }
                    let _ = send_chunk(
                        &mut framed,
                        BodyChunk {
                            bytes: b"upstream timeout".to_vec(),
                        },
                    )
                    .await;
                    let _ = send_end(&mut framed).await;
                    return;
                }
            };
            let has_body = !(status == 204 || status == 304 || (100..=199).contains(&status));
            let resp_head = HttpResponseHead {
                status,
                headers: resp_headers,
                has_body,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            if has_body
                && send_chunk(
                    &mut framed,
                    BodyChunk {
                        bytes: collected.to_vec(),
                    },
                )
                .await
                .is_err()
            {
                return;
            }
            let _ = send_end(&mut framed).await;
        }
        Ok(Err(e)) => {
            let resp_head = HttpResponseHead {
                status: 502,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            if send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: e.to_string().into_bytes(),
                },
            )
            .await
            .is_err()
            {
                return;
            }
            let _ = send_end(&mut framed).await;
        }
        Err(_) => {
            tracing::warn!("upstream request timeout");
            let resp_head = HttpResponseHead {
                status: 504,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            let _ = send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: b"upstream timeout".to_vec(),
                },
            )
            .await;
            let _ = send_end(&mut framed).await;
        }
    }
}

async fn send_head(
    framed: &mut Framed<
        Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    head: HttpResponseHead,
) -> Result<(), tunneld_proto::ProtoError> {
    let payload = tunneld_proto::encode(&head)?;
    let env = Envelope::new(MessageKind::HttpResponseHead, payload);
    let frame = tunneld_proto::encode(&env)?;
    framed.send(Bytes::from(frame)).await?;
    Ok(())
}
async fn send_chunk(
    framed: &mut Framed<
        Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    chunk: BodyChunk,
) -> Result<(), tunneld_proto::ProtoError> {
    let payload = tunneld_proto::encode(&chunk)?;
    let env = Envelope::new(MessageKind::BodyChunk, payload);
    let frame = tunneld_proto::encode(&env)?;
    framed.send(Bytes::from(frame)).await?;
    Ok(())
}
async fn send_end(
    framed: &mut Framed<
        Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
) -> Result<(), tunneld_proto::ProtoError> {
    let payload = tunneld_proto::encode(&BodyEnd { trailers: vec![] })?;
    let env = Envelope::new(MessageKind::BodyEnd, payload);
    let frame = tunneld_proto::encode(&env)?;
    framed.send(Bytes::from(frame)).await?;
    let _ = framed.flush().await;
    Ok(())
}

// run_origin helper
pub async fn run_origin(
    edge_addr: std::net::SocketAddr,
    tunnel_id: [u8; 16],
    ingress: SharedIngress,
    account_tag: String,
) {
    // Retain a strong reference for the lifetime of this origin so the
    // weakly-held health-check task is not silently terminated while the
    // origin is still running.
    let _ingress_keepalive = ingress.clone();
    // Spawn background health checks once per live ingress instance. The guard
    // is keyed by the Arc pointer but pruned of dropped instances, so a later
    // allocation reusing an address is not mistaken for an already-started one.
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex, Weak};
    static STARTED: LazyLock<
        Mutex<HashMap<usize, Weak<arc_swap::ArcSwap<crate::ingress::IngressTable>>>>,
    > = LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = Arc::as_ptr(&ingress) as usize;
    let newly_started = {
        let mut guard = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        // Prune entries whose instance has been dropped.
        guard.retain(|_, w| w.strong_count() > 0);
        use std::collections::hash_map::Entry;
        match guard.entry(key) {
            Entry::Occupied(_) => false,
            Entry::Vacant(v) => {
                v.insert(Arc::downgrade(&ingress));
                true
            }
        }
    };
    if newly_started {
        // Pass a weak reference so the spawned task does not keep the ingress
        // instance alive (which would prevent pruning / leak tasks).
        let weak = std::sync::Arc::downgrade(&ingress);
        tokio::spawn(async move {
            crate::ingress::run_health_checks(weak).await;
        });
    }
    use quinn::crypto::rustls::QuicClientConfig;
    use std::time::Duration;
    use tunneld_core::tls::dev_client_config;

    let mut backoff = Duration::from_secs(1);
    loop {
        let client_config = dev_client_config();
        let quic_client_config = match QuicClientConfig::try_from(client_config.as_ref().clone()) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(%e, "build quic client config");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let client_config = quinn::ClientConfig::new(std::sync::Arc::new(quic_client_config));
        let mut endpoint = match quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(%e, "create quic client endpoint");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        endpoint.set_default_client_config(client_config);

        let conn = match endpoint.connect(edge_addr, "localhost") {
            Ok(c) => match c.await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::error!(%e, "connect to edge");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            },
            Err(e) => {
                tracing::error!(%e, "start connect to edge");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let transport: Arc<dyn TunnelTransport + Send + Sync> =
            Arc::new(tunneld_core::transport::quic::QuinnTransport { conn: conn.clone() });

        // register
        let stream = match transport.open_bi().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::error!(%e, "open registration stream");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut framed = Framed::new(stream, FrameCodec::new());
        let tunnel_secret = std::env::var("TUNNELD_TUNNEL_SECRET")
            .map(|s| s.into_bytes())
            .unwrap_or_else(|_| {
                let mut buf = vec![0u8; 32];
                if let Err(e) = getrandom::getrandom(&mut buf) {
                    tracing::error!(%e, "getrandom failed; set TUNNELD_TUNNEL_SECRET");
                    return vec![];
                }
                buf
            });
        if tunnel_secret.is_empty() {
            tracing::error!("no tunnel secret available; set TUNNELD_TUNNEL_SECRET");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        }
        let reg = tunneld_proto::RegisterConnection {
            auth: tunneld_proto::TunnelAuth {
                account_tag: account_tag.clone(),
                tunnel_secret,
            },
            tunnel_id,
            conn_index: 0,
            config_hash: 0,
            options: tunneld_proto::ConnectionOptions {
                client_version: "0.1.0".into(),
                os_arch: "x86_64".into(),
                replace_existing: false,
                compression_quality: 0,
                num_previous_attempts: 0,
            },
        };
        let reg_payload = match tunneld_proto::encode(&reg) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(%e, "encode register connection");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let env = Envelope::new(MessageKind::RegisterConnection, reg_payload);
        let env_bytes = match tunneld_proto::encode(&env) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(%e, "encode register envelope");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        if framed.send(bytes::Bytes::from(env_bytes)).await.is_err() {
            tracing::error!("send register envelope");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
            continue;
        }
        let _ = framed.flush().await;
        // read response
        let _ = framed.next().await;

        // spawn accept loop
        let transport_clone = transport.clone();
        let ingress_clone = ingress.clone();
        let accept_handle = tokio::spawn(async move {
            loop {
                match transport_clone.accept_bi().await {
                    Ok((stream, _)) => {
                        let ing = ingress_clone.clone();
                        tokio::spawn(handle_data_stream(stream, ing));
                    }
                    Err(_) => break,
                }
            }
        });

        // keep alive until connection closes
        conn.closed().await;
        accept_handle.abort();
        tracing::warn!("edge connection closed; reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

static HTTP_CLIENT: OnceLock<
    Arc<Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>>,
> = OnceLock::new();

fn shared_http_client(
) -> Arc<Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>> {
    HTTP_CLIENT
        .get_or_init(|| Arc::new(Client::builder(TokioExecutor::new()).build_http()))
        .clone()
}

async fn send_simple_error(
    framed: &mut Framed<
        Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    status: u16,
    msg: &'static [u8],
) {
    let resp_head = HttpResponseHead {
        status,
        headers: vec![],
        has_body: !msg.is_empty(),
    };
    if send_head(framed, resp_head).await.is_err() {
        return;
    }
    if !msg.is_empty() {
        let _ = send_chunk(
            framed,
            BodyChunk {
                bytes: msg.to_vec(),
            },
        )
        .await;
    }
    let _ = send_end(framed).await;
}
