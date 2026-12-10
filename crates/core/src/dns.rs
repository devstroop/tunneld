//! Minimal UDP DNS proxy/forwarder for private-network mode.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

/// Run a UDP DNS proxy that forwards queries from `listen` to `resolver`.
pub async fn run_dns_proxy(listen: SocketAddr, resolver: SocketAddr) -> anyhow::Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen).await?);
    // Bound concurrent in-flight queries to avoid resource exhaustion under
    // load or a slow resolver.
    let sem = Arc::new(Semaphore::new(256));
    // Reuse a single receive buffer across iterations to avoid per-query
    // allocations under load.
    let mut buf = vec![0u8; 65535];
    let mut backoff = Duration::from_millis(10);
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(r) => {
                backoff = Duration::from_millis(10);
                r
            }
            Err(e) => {
                tracing::warn!(%e, "dns listen recv failed; backing off");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
                continue;
            }
        };
        // Copy the received bytes out before reusing `buf` for the next
        // receive. `buf` must not be referenced after this point: it is
        // reused by the outer loop and would alias in-flight queries.
        let query = buf[..n].to_vec();
        debug_assert_eq!(query.len(), n);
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
                // Correlate the response's transaction ID with the query's so a
                // mismatched (reordered/spoofed) datagram is not forwarded.
                let query_id = if query.len() >= 2 {
                    u16::from_be_bytes([query[0], query[1]])
                } else {
                    0
                };
                let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                // Bound the number of ignored (mismatched/short) datagrams so an
                // attacker cannot keep this task busy for the whole window by
                // streaming spoofed responses. A legitimate but delayed response
                // that arrives after this cap is reached is dropped; this is an
                // intentional DoS tradeoff favoring bounded resource use.
                const MAX_IGNORED: u32 = 10;
                let mut ignored = 0u32;
                let mut ubuf = vec![0u8; 65535];
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        tracing::debug!("dns upstream response timed out");
                        break;
                    }
                    match tokio::time::timeout(remaining, upstream_sock.recv_from(&mut ubuf)).await
                    {
                        Ok(Ok((m, _))) => {
                            // A response matches only if it carries at least the
                            // 2-byte transaction id and that id equals query_id.
                            // Any other datagram (including short/malformed
                            // ones) counts toward the ignored cap so it cannot
                            // be streamed to exhaust the deadline.
                            let matches =
                                m >= 2 && u16::from_be_bytes([ubuf[0], ubuf[1]]) == query_id;
                            if matches {
                                let _ = client_sock.send_to(&ubuf[..m], src).await;
                                break;
                            }
                            ignored += 1;
                            if ignored >= MAX_IGNORED {
                                tracing::debug!(
                                    query_id,
                                    m,
                                    "too many non-matching dns responses; giving up"
                                );
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::debug!(%e, "dns upstream recv failed");
                            break;
                        }
                        Err(_) => {
                            tracing::debug!("dns upstream response timed out");
                            break;
                        }
                    }
                }
            }
        });
    }
}
