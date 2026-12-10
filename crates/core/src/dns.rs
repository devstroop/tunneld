//! Minimal UDP DNS proxy/forwarder for private-network mode.

use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

/// Run a UDP DNS proxy that forwards queries from `listen` to `resolver`.
pub async fn run_dns_proxy(listen: SocketAddr, resolver: SocketAddr) -> anyhow::Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    // Bound concurrent in-flight queries to avoid resource exhaustion under
    // load or a slow resolver.
    let sem = Arc::new(Semaphore::new(256));
    loop {
        let mut buf = vec![0u8; 4096];
        let (n, src) = sock.recv_from(&mut buf).await?;
        let query = buf[..n].to_vec();
        let client_sock = sock.clone();
        let permit = match sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!("dns proxy at capacity; dropping query");
                continue;
            }
        };
        tokio::spawn(async move {
            let _permit = permit;
            let upstream_sock = match UdpSocket::bind("0.0.0.0:0").await {
                Ok(s) => s,
                Err(_) => return,
            };
            if upstream_sock.connect(resolver).await.is_err() {
                return;
            }
            if upstream_sock.send(&query).await.is_ok() {
                let mut ubuf = vec![0u8; 4096];
                // Bound the wait for an upstream response so a slow or silent
                // resolver cannot leak this task/socket indefinitely.
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    upstream_sock.recv_from(&mut ubuf),
                )
                .await
                {
                    Ok(Ok((m, _))) => {
                        let _ = client_sock.send_to(&ubuf[..m], src).await;
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(%e, "dns upstream recv failed");
                    }
                    Err(_) => {
                        tracing::debug!("dns upstream response timed out");
                    }
                }
            }
        });
    }
}
