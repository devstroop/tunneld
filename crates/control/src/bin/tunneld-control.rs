use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tunneld_control::admin::{self as admin, AdminConfig, Registry};
use tunneld_control::ControlState;

#[derive(Parser, Debug)]
struct Args {
    // Admin plane
    #[arg(long, default_value = "127.0.0.1:20242", aliases = ["admin-address", "admin-addr", "admin", "metrics", "admin-listen-address", "admin_listen_address"])]
    admin_listen: String,
    #[arg(long, default_value = "", aliases = ["admin-token", "token", "admin_password", "password"])]
    admin_token: String,

    // mTLS control-sync listen (edges dial outbound to this)
    #[arg(long, aliases = ["sync-listen", "sync-listen-address", "sync-addr", "sync-address", "sync_listen_address", "mtls-listen", "mtls-listen-address", "control-sync-listen", "control_sync_listen", "mtls-sync-listen", "sync-mtls-listen", "control-sync-listen-address"])]
    sync_listen: Option<String>,
    #[arg(long, aliases = ["sync-cert", "sync-cert-path", "mtls-cert", "mtls-cert-path", "tls-cert", "cert", "certificate"])]
    sync_cert: Option<String>,
    #[arg(long, aliases = ["sync-key", "sync-key-path", "mtls-key", "mtls-key-path", "tls-key", "key", "private-key"])]
    sync_key: Option<String>,
    #[arg(long, aliases = ["sync-ca", "sync-ca-path", "mtls-ca", "mtls-ca-path", "ca", "ca-cert", "ca-cert-path", "ca-bundle"])]
    sync_ca: Option<String>,

    // Audit store
    #[arg(long, aliases = ["audit-store", "audit-store-path", "audit-log", "audit-log-path", "audit_path", "audit-path", "audit_store", "audit_log_path"])]
    audit_store_path: Option<String>,

    // Optional in-process Kubernetes controller
    #[arg(long, aliases = ["k8s", "enable-k8s", "kubernetes", "run-k8s", "k8s-enabled", "k8s-controller", "enable-k8s-controller", "k8s-controller-enabled", "run-k8s-controller", "kubernetes-controller"])]
    k8s: bool,
    #[arg(long, aliases = ["kubeconfig", "kube-config", "kube-config-path"])]
    kubeconfig: Option<PathBuf>,
    #[arg(long, aliases = ["namespace", "k8s-namespace", "ns"])]
    namespace: Option<String>,
    #[arg(long, default_value = "30", aliases = ["poll-seconds", "poll-interval", "sync-interval"])]
    poll_seconds: u64,
    #[arg(long, aliases = ["ingress-class", "ingress_class"])]
    ingress_class: Option<String>,
    #[arg(long, default_value = "tunneld.io/tunnel-id", aliases = ["annotation", "tunnel-id-annotation"])]
    annotation: String,
    #[arg(long, aliases = ["edge-admin-url", "edge-url", "edge-admin-endpoint", "admin-url", "control-admin-url"])]
    edge_admin_url: Option<String>,
    #[arg(long, aliases = ["edge-admin-token", "edge-token", "admin-token-edge", "edge-admin-password"])]
    edge_admin_token: Option<String>,

    // Observability
    #[arg(long, default_value = "", aliases = ["log-format"])]
    log_format: String,
    #[arg(long, default_value_t = false, aliases = ["json-logs", "json-log"])]
    log_json: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let json_logs = args.log_json || args.log_format.eq_ignore_ascii_case("json");
    tunneld_core::tracing_init::init_with_otlp(json_logs, None, None, None);
    tunneld_core::tls::install_crypto();

    // metrics
    let _ = tunneld_core::metrics::install_prometheus().await;

    let admin_addr: SocketAddr = args.admin_listen.parse()?;

    let registry = Registry::new();
    let edge_state = Arc::new(ControlState::new());

    let audit_log = if let Some(path) = &args.audit_store_path {
        if !path.trim().is_empty() {
            Arc::new(tunneld_core::audit::AuditLog::from_path(path.trim()))
        } else {
            Arc::new(tunneld_core::audit::AuditLog::default())
        }
    } else {
        Arc::new(tunneld_core::audit::AuditLog::default())
    };

    let admin_cfg = AdminConfig {
        listen: admin_addr,
        admin_token: if args.admin_token.is_empty() {
            None
        } else {
            Some(args.admin_token.clone())
        },
    };

    let admin_state = Arc::new(admin::AdminState {
        admin_token: admin_cfg.admin_token.clone().filter(|t| !t.is_empty()),
        registry: registry.clone(),
        metrics_handle: tunneld_core::metrics::get_prometheus(),
        loopback: admin_addr.ip().is_loopback(),
        rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
            1000,
            std::time::Duration::from_secs(60),
        )),
        audit_log: audit_log.clone(),
        edge_state: Some(edge_state.clone()),
    });

    let router = admin::build_admin_router(admin_state.clone());

    let shutdown = tunneld_core::shutdown::signal_token();

    // Admin server task
    let listener = TcpListener::bind(admin_addr).await?;
    tracing::info!(addr = %admin_addr, "control admin server listening");
    let shutdown_admin = shutdown.clone();
    let admin_task = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move { shutdown_admin.cancelled().await })
        .await
        .map_err(|e| anyhow::anyhow!(e))
    });

    // Sync listen (mTLS) task
    let mut sync_task = None;
    if let Some(addr) = &args.sync_listen {
        if !addr.trim().is_empty() {
            let sync_addr: SocketAddr = addr.trim().parse()?;
            let ca = args.sync_ca.clone().unwrap_or_default();
            let cert = args.sync_cert.clone().unwrap_or_default();
            let key = args.sync_key.clone().unwrap_or_default();
            let shutdown_sync = shutdown.clone();
            let handle = tokio::spawn(async move {
                run_sync_listener(sync_addr, &ca, &cert, &key, shutdown_sync).await
            });
            sync_task = Some(handle);
        }
    }

    // Optional K8s controller
    let mut k8s_task = None;
    let run_k8s = args.k8s
        || args.kubeconfig.is_some()
        || args.namespace.is_some()
        || args.edge_admin_url.is_some();
    if run_k8s {
        let config = tunneld_control::k8s::K8sConfig {
            kubeconfig: args.kubeconfig.clone(),
            namespace: args.namespace.clone(),
            poll_interval: std::time::Duration::from_secs(args.poll_seconds.max(1)),
            annotation: args.annotation.clone(),
            ingress_class: args.ingress_class.clone(),
            edge_admin_url: args.edge_admin_url.clone(),
            edge_admin_token: args.edge_admin_token.clone(),
            ..Default::default()
        };
        let controller = tunneld_control::k8s::K8sController::new(config, edge_state.clone());
        let shutdown_k8s = shutdown.clone();
        let handle = tokio::spawn(async move {
            tokio::select! {
                _ = shutdown_k8s.cancelled() => Ok(()),
                res = controller.run() => res,
            }
        });
        k8s_task = Some(handle);
    }

    // Wait for shutdown
    let mut admin_task = Some(admin_task);
    let mut sync_task = sync_task;
    let mut k8s_task = k8s_task;
    let mut fatal_error: Option<anyhow::Error> = None;
    tokio::select! {
        res = async {
            if let Some(t) = admin_task.as_mut() { t.await } else { Ok(Ok(())) }
        }, if admin_task.is_some() => {
            admin_task = None;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "admin server failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "admin task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        r = async {
            if let Some(t) = sync_task.as_mut() { t.await } else { std::future::pending::<()>().await; Ok(Ok(())) }
        }, if sync_task.is_some() => {
            sync_task = None;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "sync listener failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "sync task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        r = async {
            if let Some(t) = k8s_task.as_mut() { t.await } else { std::future::pending::<()>().await; Ok(Ok(())) }
        }, if k8s_task.is_some() => {
            k8s_task = None;
            match r {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(%e, "k8s controller failed");
                    fatal_error = fatal_error.or(Some(e));
                }
                Err(e) => {
                    tracing::error!(%e, "k8s task panicked");
                    fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
                }
            }
        }
        _ = shutdown.cancelled() => {}
    }

    shutdown.cancel();
    if let Some(h) = admin_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "admin server failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "admin task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(h) = sync_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "sync listener failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "sync task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(h) = k8s_task {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::error!(%e, "k8s controller failed");
                fatal_error = fatal_error.or(Some(e));
            }
            Err(e) => {
                tracing::error!(%e, "k8s task panicked");
                fatal_error = fatal_error.or(Some(anyhow::anyhow!(e)));
            }
        }
    }
    if let Some(e) = fatal_error {
        return Err(e);
    }
    Ok(())
}

async fn run_sync_listener(
    addr: SocketAddr,
    ca: &str,
    cert: &str,
    key: &str,
    shutdown: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    use tokio_rustls::TlsAcceptor;
    if ca.trim().is_empty() || cert.trim().is_empty() || key.trim().is_empty() {
        anyhow::bail!("sync listen requires --sync-ca/--sync-cert/--sync-key");
    }
    let tls_cfg = tunneld_core::tls::control_sync_mtls_server_config(ca, cert, key)?;
    let acceptor = TlsAcceptor::from(tls_cfg);
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "control sync (mTLS) listener listening");
    let mut conn_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let acceptor = acceptor.clone();
                        let shutdown_conn = shutdown.clone();
                        conn_tasks.spawn(async move {
                            let accepted = tokio::select! {
                                _ = shutdown_conn.cancelled() => {
                                    tracing::debug!(%peer, "sync connection shutting down during handshake");
                                    return;
                                }
                                res = acceptor.accept(stream) => res,
                            };
                            match accepted {
                                Ok(mut tls) => {
                                    tracing::info!(%peer, "control sync client connected");
                                    // Keep connection open; independent operation handled by client.
                                    // Read until close or shutdown.
                                    let mut buf = [0u8; 1024];
                                    loop {
                                        tokio::select! {
                                            _ = shutdown_conn.cancelled() => break,
                                            r = tokio::io::AsyncReadExt::read(&mut tls, &mut buf) => {
                                                match r {
                                                    Ok(0) | Err(_) => break,
                                                    Ok(_) => {}
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(e) => tracing::warn!(%peer, %e, "sync tls accept failed"),
                            }
                        });
                        // Reap completed connection tasks so handles do not accumulate.
                        while let Some(res) = conn_tasks.try_join_next() {
                            if let Err(e) = res {
                                tracing::warn!(%e, "sync connection task failed");
                            }
                        }
                    }
                    Err(e) => tracing::warn!(%e, "sync accept error"),
                }
            }
        }
    }
    // Cancel and await in-flight connection tasks so they do not outlive shutdown.
    conn_tasks.shutdown().await;
    Ok(())
}
