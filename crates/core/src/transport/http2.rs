//! HTTP/2 transport (CONNECT-tunnel based) for restricted networks.

use crate::transport::{AsyncReadWrite, TransportError, TunnelTransport};
use async_trait::async_trait;
use bytes::Bytes;
use http::{Method, Request, Response, Version};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// A bidirectional byte stream carried by a single HTTP/2 stream.
pub struct Http2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: Option<Bytes>,
}

impl AsyncRead for Http2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(pending) = self.read_buf.take() {
            if !pending.is_empty() {
                let n = pending.len().min(buf.remaining());
                buf.put_slice(&pending[..n]);
                if n < pending.len() {
                    self.read_buf = Some(pending.slice(n..));
                }
                let _ = self.recv.flow_control().release_capacity(n);
                return Poll::Ready(Ok(()));
            }
        }

        match self.recv.poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                if data.is_empty() {
                    if self.recv.is_end_stream() {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf = Some(data.slice(n..));
                }
                let _ = self.recv.flow_control().release_capacity(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for Http2Stream {
    fn drop(&mut self) {
        // Best-effort graceful close of the HTTP/2 stream so peers observe
        // END_STREAM instead of a reset when the stream is dropped.
        //
        // `send_data` is synchronous and never panics on a dropped/closed or
        // already-ended sender: it surfaces those conditions as an `Err` from
        // the underlying h2 stream. We only trace the failure at debug level
        // because this runs during destruction, where propagating an error is
        // impossible and a reset fallback is acceptable.
        if let Err(e) = self.send.send_data(Bytes::new(), true) {
            tracing::debug!(error = %e, "http2 send_data failed during stream drop");
        }
    }
}

impl AsyncWrite for Http2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                if cap == 0 {
                    self.send.reserve_capacity(buf.len());
                    return Poll::Pending;
                }
                let to_send = buf.len().min(cap);
                let data = Bytes::copy_from_slice(&buf[..to_send]);
                match self.send.send_data(data, false) {
                    Ok(()) => Poll::Ready(Ok(to_send)),
                    Err(e) => Poll::Ready(Err(io::Error::other(e))),
                }
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream closed",
            ))),
            Poll::Pending => {
                self.send.reserve_capacity(buf.len());
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        // Wait for flow-control capacity before emitting the terminating
        // (empty) DATA frame. `reserve_capacity` only records intent; it does
        // not synchronously grant capacity.
        // Best-effort close: never wait indefinitely for a flow-control
        // grant. A peer that withholds window capacity must not be able to
        // hang shutdown of this stream/task.
        self.send.reserve_capacity(1);
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Err(e))) => {
                tracing::debug!(error = %e, "http2 capacity wait failed during shutdown");
            }
            Poll::Ready(None) => {
                tracing::debug!("http2 stream already closed during shutdown");
            }
            Poll::Pending | Poll::Ready(Some(Ok(_))) => {}
        }
        // Attempt the terminal frame even when capacity was not explicitly
        // granted; h2 may buffer it. Ignore failures for an already-reset or
        // closed stream.
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

struct AcceptQueue {
    queue: std::sync::Mutex<std::collections::VecDeque<Http2Stream>>,
    notify: tokio::sync::Notify,
    closed: watch::Sender<bool>,
}

pub struct Http2Transport {
    client_sender: Option<tokio::sync::Mutex<h2::client::SendRequest<Bytes>>>,
    accept_queue: Arc<AcceptQueue>,
    driver: tokio::task::JoinHandle<()>,
}

impl Http2Transport {
    pub async fn client_handshake<T>(io: T) -> Result<Self, TransportError>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (sender, conn) = h2::client::handshake(io)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let (closed_tx, _) = watch::channel(false);
        let accept_queue = Arc::new(AcceptQueue {
            queue: std::sync::Mutex::new(std::collections::VecDeque::new()),
            notify: tokio::sync::Notify::new(),
            closed: closed_tx,
        });
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(Self {
            client_sender: Some(tokio::sync::Mutex::new(sender)),
            accept_queue,
            driver,
        })
    }

    pub async fn server_handshake<T>(io: T) -> Result<Self, TransportError>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let mut conn = h2::server::handshake(io)
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let (closed_tx, _) = watch::channel(false);
        let accept_queue = Arc::new(AcceptQueue {
            queue: std::sync::Mutex::new(std::collections::VecDeque::new()),
            notify: tokio::sync::Notify::new(),
            closed: closed_tx.clone(),
        });
        let queue_for_driver = accept_queue.clone();
        let driver = tokio::spawn(async move {
            loop {
                match conn.accept().await {
                    Some(Ok((request, mut respond))) => {
                        if *request.method() == Method::CONNECT {
                            let recv = request.into_body();
                            match respond.send_response(Response::new(()), false) {
                                Ok(send) => {
                                    let stream = Http2Stream {
                                        send,
                                        recv,
                                        read_buf: None,
                                    };
                                    {
                                        let mut q = queue_for_driver
                                            .queue
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        q.push_back(stream);
                                    }
                                    queue_for_driver.notify.notify_one();
                                }
                                Err(_) => {}
                            }
                        } else {
                            let _ = respond.send_response(
                                Response::builder().status(405).body(()).unwrap(),
                                true,
                            );
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            let _ = queue_for_driver.closed.send(true);
            queue_for_driver.notify.notify_waiters();
        });

        Ok(Self {
            client_sender: None,
            accept_queue,
            driver,
        })
    }

    pub async fn connect_tls(
        tcp: TcpStream,
        client_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let connector = TlsConnector::from(client_config);
        let sni = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| TransportError::Io(io::Error::other(e)))?;
        Self::client_handshake(tls).await
    }

    pub async fn accept_tls(
        tcp: TcpStream,
        server_config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, TransportError> {
        let acceptor = TlsAcceptor::from(server_config);
        let tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| TransportError::Io(io::Error::other(e)))?;
        Self::server_handshake(tls).await
    }

    pub async fn connect_tcp(
        addr: std::net::SocketAddr,
        client_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(addr).await.map_err(TransportError::Io)?;
        Self::connect_tls(tcp, client_config, server_name).await
    }

    pub async fn connect_str(
        addr: &str,
        client_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let addr: std::net::SocketAddr = addr
            .parse()
            .map_err(|e: std::net::AddrParseError| TransportError::Other(e.to_string()))?;
        Self::connect_tcp(addr, client_config, server_name).await
    }

    pub async fn connect<A>(
        addr: A,
        client_config: Arc<rustls::ClientConfig>,
    ) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        Self::connect_with_server_name(addr, client_config, "localhost").await
    }

    pub async fn connect_with_server_name<A>(
        addr: A,
        client_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        let addr = addr
            .to_socket_addrs()
            .map_err(|e| TransportError::Other(e.to_string()))?
            .next()
            .ok_or_else(|| TransportError::Other("no socket address".into()))?;
        Self::connect_tcp(addr, client_config, server_name).await
    }

    pub async fn dial<A>(
        addr: A,
        client_config: Arc<rustls::ClientConfig>,
    ) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        Self::connect(addr, client_config).await
    }

    pub async fn accept(
        tcp: TcpStream,
        server_config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, TransportError> {
        Self::accept_tls(tcp, server_config).await
    }

    pub fn from_client_io<T>(
        io: T,
    ) -> impl std::future::Future<Output = Result<Self, TransportError>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::client_handshake(io)
    }

    pub fn from_server_io<T>(
        io: T,
    ) -> impl std::future::Future<Output = Result<Self, TransportError>>
    where
        T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::server_handshake(io)
    }
}

#[async_trait]
impl TunnelTransport for Http2Transport {
    async fn open_bi(
        &self,
    ) -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError> {
        let sender_mutex = self.client_sender.as_ref().ok_or(TransportError::Closed)?;
        let sender = {
            let guard = sender_mutex.lock().await;
            guard.clone()
        };
        let mut ready = sender
            .clone()
            .ready()
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_2)
            .body(())
            .map_err(|e| TransportError::Other(e.to_string()))?;
        *request.uri_mut() = http::Uri::builder()
            .authority("localhost")
            .build()
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let (response, send) = ready
            .send_request(request, false)
            .map_err(|e| TransportError::Other(e.to_string()))?;
        drop(sender);
        let response = response
            .await
            .map_err(|e| TransportError::Other(e.to_string()))?;
        if !response.status().is_success() {
            return Err(TransportError::Other(format!(
                "http2 connect failed: {}",
                response.status()
            )));
        }
        let recv = response.into_body();
        Ok((
            Box::new(Http2Stream {
                send,
                recv,
                read_buf: None,
            }),
            (),
        ))
    }

    async fn accept_bi(
        &self,
    ) -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError> {
        let mut closed_rx = self.accept_queue.closed.subscribe();
        loop {
            let notified = self.accept_queue.notify.notified();
            {
                let mut q = self
                    .accept_queue
                    .queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(stream) = q.pop_front() {
                    return Ok((Box::new(stream), ()));
                }
                if *closed_rx.borrow() {
                    return Err(TransportError::Closed);
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = closed_rx.changed() => {}
            }
        }
    }

    async fn send_datagram(&self, _data: Bytes) -> Result<(), TransportError> {
        Err(TransportError::Other(
            "datagrams not supported by http2 transport".into(),
        ))
    }

    async fn recv_datagram(&self) -> Result<Bytes, TransportError> {
        Err(TransportError::Other(
            "datagrams not supported by http2 transport".into(),
        ))
    }

    async fn close(&self, _reason: &str) {
        self.driver.abort();
        let _ = self.accept_queue.closed.send(true);
        self.accept_queue.notify.notify_waiters();
    }
}

// Aliases matching YamuxTransport-style naming.
impl Http2Transport {
    pub async fn connect_tls_with_server_name(
        tcp: TcpStream,
        client_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        Self::connect_tls(tcp, client_config, server_name).await
    }

    pub async fn accept_tls_with_server_name(
        tcp: TcpStream,
        server_config: Arc<rustls::ServerConfig>,
    ) -> Result<Self, TransportError> {
        Self::accept_tls(tcp, server_config).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{timeout, Duration};

    #[tokio::test]
    async fn http2_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let transport = Http2Transport::server_handshake(tcp).await.unwrap();
            let (mut stream, _) = transport.accept_bi().await.unwrap();
            let mut buf = [0u8; 5];
            timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let transport = Http2Transport::client_handshake(tcp).await.unwrap();
        let (mut stream, _) = transport.open_bi().await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 5];
        timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"world");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn http2_multistream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let transport = Http2Transport::server_handshake(tcp).await.unwrap();
            for i in 0..3u8 {
                let (mut stream, _) = transport.accept_bi().await.unwrap();
                let mut buf = [0u8; 1];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf[0], i + 1);
                stream.write_all(&[i + 10]).await.unwrap();
                stream.flush().await.unwrap();
            }
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let transport = Http2Transport::client_handshake(tcp).await.unwrap();
        for i in 0..3u8 {
            let (mut stream, _) = transport.open_bi().await.unwrap();
            stream.write_all(&[i + 1]).await.unwrap();
            stream.flush().await.unwrap();
            let mut buf = [0u8; 1];
            timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf[0], i + 10);
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn http2_concurrent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let transport =
                std::sync::Arc::new(Http2Transport::server_handshake(tcp).await.unwrap());
            let mut handles = Vec::new();
            for _ in 0..5 {
                let t = transport.clone();
                handles.push(tokio::spawn(async move {
                    let (mut stream, _) = t.accept_bi().await.unwrap();
                    let mut buf = [0u8; 2];
                    stream.read_exact(&mut buf).await.unwrap();
                    stream.write_all(&buf).await.unwrap();
                    stream.flush().await.unwrap();
                }));
            }
            for h in handles {
                h.await.unwrap();
            }
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let transport = std::sync::Arc::new(Http2Transport::client_handshake(tcp).await.unwrap());
        let mut handles = Vec::new();
        for i in 0..5u8 {
            let t = transport.clone();
            handles.push(tokio::spawn(async move {
                let (mut stream, _) = t.open_bi().await.unwrap();
                stream.write_all(&[i, i + 1]).await.unwrap();
                stream.flush().await.unwrap();
                let mut buf = [0u8; 2];
                timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(buf, [i, i + 1]);
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        server.await.unwrap();
    }
}
