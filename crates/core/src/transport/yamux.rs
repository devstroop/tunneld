use crate::transport::{AsyncReadWrite, TransportError, TunnelTransport};
use async_trait::async_trait;
use bytes::Bytes;
use futures::io::{AsyncRead as FAsyncRead, AsyncWrite as FAsyncWrite};
use rustls::{ClientConfig, ServerConfig};
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode, Stream as YamuxStream};

pub trait AsyncReadWriteFutures: FAsyncRead + FAsyncWrite {}
impl<T> AsyncReadWriteFutures for T where T: FAsyncRead + FAsyncWrite {}
type BoxedIo = Pin<Box<dyn AsyncReadWriteFutures + Send + Unpin>>;

struct OpenReq(oneshot::Sender<Result<YamuxStream, TransportError>>);

struct AcceptQueue {
    queue: std::sync::Mutex<VecDeque<YamuxStream>>,
    notify: tokio::sync::Notify,
    closed: tokio::sync::watch::Sender<bool>,
}

pub struct YamuxTransport {
    accept_queue: Arc<AcceptQueue>,
    open_tx: mpsc::UnboundedSender<OpenReq>,
    close_tx: mpsc::UnboundedSender<()>,
    driver: tokio::task::JoinHandle<()>,
}

impl YamuxTransport {
    pub fn from_boxed_io(io: BoxedIo, mode: Mode) -> Self {
        let conn = Connection::new(io, Config::default(), mode);
        Self::spawn(conn)
    }

    pub fn from_futures_io<T>(io: T, mode: Mode) -> Self
    where
        T: FAsyncRead + FAsyncWrite + Send + Unpin + 'static,
    {
        Self::from_boxed_io(Box::pin(io), mode)
    }

    pub async fn connect_tls(
        tcp: TcpStream,
        client_config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let connector = TlsConnector::from(client_config);
        let sni = rustls::pki_types::ServerName::try_from(server_name.to_string())
            .map_err(|e| TransportError::Other(e.to_string()))?;
        let tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| TransportError::Io(io::Error::other(e)))?;
        let compat = tls.compat();
        Ok(Self::from_boxed_io(Box::pin(compat), Mode::Client))
    }

    pub async fn accept_tls(
        tcp: TcpStream,
        server_config: Arc<ServerConfig>,
    ) -> Result<Self, TransportError> {
        let acceptor = TlsAcceptor::from(server_config);
        let tls = acceptor
            .accept(tcp)
            .await
            .map_err(|e| TransportError::Io(io::Error::other(e)))?;
        let compat = tls.compat();
        Ok(Self::from_boxed_io(Box::pin(compat), Mode::Server))
    }

    pub async fn connect_tcp(
        addr: std::net::SocketAddr,
        client_config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let tcp = TcpStream::connect(addr).await.map_err(TransportError::Io)?;
        Self::connect_tls(tcp, client_config, server_name).await
    }

    pub async fn connect_str(
        addr: &str,
        client_config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError> {
        let addr: std::net::SocketAddr = addr
            .parse()
            .map_err(|e: std::net::AddrParseError| TransportError::Other(e.to_string()))?;
        Self::connect_tcp(addr, client_config, server_name).await
    }

    pub async fn connect<A>(
        addr: A,
        client_config: Arc<ClientConfig>,
    ) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        Self::connect_with_server_name(addr, client_config, "localhost").await
    }

    pub async fn connect_with_server_name<A>(
        addr: A,
        client_config: Arc<ClientConfig>,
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

    pub async fn dial<A>(addr: A, client_config: Arc<ClientConfig>) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        Self::connect(addr, client_config).await
    }

    pub async fn dial_with_server_name<A>(
        addr: A,
        client_config: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<Self, TransportError>
    where
        A: std::net::ToSocketAddrs,
    {
        Self::connect_with_server_name(addr, client_config, server_name).await
    }

    pub async fn accept(
        tcp: TcpStream,
        server_config: Arc<ServerConfig>,
    ) -> Result<Self, TransportError> {
        Self::accept_tls(tcp, server_config).await
    }

    pub fn new_client_io<T>(io: T) -> Self
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let compat = io.compat();
        Self::from_boxed_io(Box::pin(compat), Mode::Client)
    }

    pub fn new_server_io<T>(io: T) -> Self
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let compat = io.compat();
        Self::from_boxed_io(Box::pin(compat), Mode::Server)
    }

    pub fn new<T>(io: T, mode: Mode) -> Self
    where
        T: FAsyncRead + FAsyncWrite + Send + Unpin + 'static,
    {
        Self::from_futures_io(io, mode)
    }

    pub fn client<T>(io: T) -> Self
    where
        T: FAsyncRead + FAsyncWrite + Send + Unpin + 'static,
    {
        Self::from_futures_io(io, Mode::Client)
    }

    pub fn server<T>(io: T) -> Self
    where
        T: FAsyncRead + FAsyncWrite + Send + Unpin + 'static,
    {
        Self::from_futures_io(io, Mode::Server)
    }

    pub async fn connect_to<A>(
        addr: A,
        client_config: Arc<ClientConfig>,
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

    fn spawn(conn: Connection<BoxedIo>) -> Self {
        let (closed_tx, _closed_rx) = tokio::sync::watch::channel(false);
        let accept_queue = Arc::new(AcceptQueue {
            queue: std::sync::Mutex::new(VecDeque::new()),
            notify: tokio::sync::Notify::new(),
            closed: closed_tx,
        });
        let accept_queue_driver = accept_queue.clone();

        let (open_tx, mut open_rx) = mpsc::unbounded_channel();
        let (close_tx, mut close_rx) = mpsc::unbounded_channel::<()>();

        let driver = tokio::spawn(async move {
            let mut conn = conn;
            loop {
                tokio::select! {
                    maybe_req = open_rx.recv() => {
                        match maybe_req {
                            Some(OpenReq(tx)) => {
                                let res = std::future::poll_fn(|cx| conn.poll_new_outbound(cx)).await;
                                let mapped = res.map_err(|e| TransportError::Other(e.to_string()));
                                let _ = tx.send(mapped);
                            }
                            None => break,
                        }
                    }
                    maybe_close = close_rx.recv() => {
                        if maybe_close.is_some() {
                            let _ = tokio::time::timeout(
                                std::time::Duration::from_millis(200),
                                std::future::poll_fn(|cx| conn.poll_close(cx)),
                            ).await;
                        }
                        break;
                    }
                    maybe_inbound = std::future::poll_fn(|cx| conn.poll_next_inbound(cx)) => {
                        match maybe_inbound {
                            Some(Ok(stream)) => {
                                {
                                    let mut q = accept_queue_driver.queue.lock().unwrap_or_else(|e| e.into_inner());
                                    q.push_back(stream);
                                }
                                accept_queue_driver.notify.notify_one();
                            }
                            Some(Err(e)) => {
                                tracing::debug!(%e, "yamux inbound error");
                                let _ = accept_queue_driver.closed.send(true);
                                accept_queue_driver.notify.notify_waiters();
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }
            tracing::debug!("yamux driver task exiting");
            let _ = accept_queue_driver.closed.send(true);
            accept_queue_driver.notify.notify_waiters();
        });

        Self {
            accept_queue,
            open_tx,
            close_tx,
            driver: driver,
        }
    }
}

#[async_trait]
impl TunnelTransport for YamuxTransport {
    async fn open_bi(
        &self,
    ) -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError> {
        let (tx, rx) = oneshot::channel();
        self.open_tx
            .send(OpenReq(tx))
            .map_err(|_| TransportError::Closed)?;
        let stream = rx.await.map_err(|_| TransportError::Closed)??;
        let compat = stream.compat();
        Ok((Box::new(compat), ()))
    }

    async fn accept_bi(
        &self,
    ) -> Result<(Box<dyn AsyncReadWrite + Send + Unpin>, ()), TransportError> {
        let mut closed_rx = self.accept_queue.closed.subscribe();
        loop {
            // Register interest in notifications BEFORE checking the queue,
            // so a push+notify in the interim is not missed (tokio Notify is
            // edge-triggered).
            let notified = self.accept_queue.notify.notified();
            {
                let mut q = self
                    .accept_queue
                    .queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(stream) = q.pop_front() {
                    let compat = stream.compat();
                    return Ok((Box::new(compat), ()));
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
            "datagrams not supported by yamux fallback".into(),
        ))
    }

    async fn recv_datagram(&self) -> Result<Bytes, TransportError> {
        Err(TransportError::Other(
            "datagrams not supported by yamux fallback".into(),
        ))
    }

    async fn close(&self, _reason: &str) {
        let _ = self.close_tx.send(());
        // Best-effort: yield so the driver can run poll_close on the
        // underlying connection before we drop.
        tokio::task::yield_now().await;
    }
}

impl Drop for YamuxTransport {
    fn drop(&mut self) {
        // Signal closed state before aborting so any in-flight accept_bi
        // wakes and returns TransportError::Closed instead of hanging.
        let _ = self.accept_queue.closed.send(true);
        self.accept_queue.notify.notify_waiters();
        self.driver.abort();
    }
}
