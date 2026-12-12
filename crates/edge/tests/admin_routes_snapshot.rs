#![cfg(feature = "compat")]
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::time::{sleep, Duration};

use tunneld_control::admin::{build_admin_router, AdminState, Registry};

fn make_state() -> Arc<AdminState> {
    Arc::new(AdminState {
        admin_token: None,
        registry: Registry::new(),
        metrics_handle: None,
        loopback: true,
        rate_limiter: Arc::new(tunneld_core::auth::RateLimiter::new(
            1000,
            Duration::from_secs(60),
        )),
        audit_log: Arc::new(tunneld_control::admin::AuditLog::default()),
        edge_state: None,
    })
}

async fn spawn_server() -> (String, tokio::task::AbortHandle) {
    let state = make_state();
    let router = build_admin_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://{}", addr), handle.abort_handle())
}

#[tokio::test]
async fn admin_rest_routes_smoke() {
    let (base, abort) = spawn_server().await;
    let client = reqwest::Client::new();

    // Basic health/version endpoints.
    for path in ["/ping", "/health", "/healthz", "/ready", "/version"] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
    }

    // Registry/status endpoints return JSON.
    for path in [
        "/admin/tunnels",
        "/tunnels",
        "/admin/registry",
        "/status",
        "/admin/tenants",
        "/admin/usage",
    ] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
        let _ = resp.json::<serde_json::Value>().await.unwrap();
    }

    // Cordon GET/POST.
    let resp = client
        .get(format!("{}/admin/cordon", base))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let resp = client
        .post(format!("{}/admin/cordon", base))
        .json(&serde_json::json!({"cordoned": false}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Audit endpoint.
    let resp = client
        .get(format!("{}/admin/audit", base))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // Diagnostic bundle endpoints.
    for path in ["/diagnostic/bundle", "/diagnostics/bundle", "/bundle"] {
        let resp = client
            .get(format!("{}{}", base, path))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{} -> {}", path, resp.status());
        let _ = resp.json::<serde_json::Value>().await.unwrap();
    }

    // Hostname mappings endpoint accepts empty update.
    let resp = client
        .post(format!("{}/admin/hostname-mappings", base))
        .json(&serde_json::json!({"mappings": [], "remove": []}))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "hostname-mappings -> {}",
        resp.status()
    );

    abort.abort();
    let _ = sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn admin_ws_echo() {
    use tokio_tungstenite::connect_async;
    let (base, abort) = spawn_server().await;
    let ws_url = base.replace("http://", "ws://") + "/admin/ws";
    let (mut ws, _) = connect_async(&ws_url).await.unwrap();
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    // First message is the connected notification.
    if let Some(Ok(Message::Text(t))) = ws.next().await {
        let v: serde_json::Value = serde_json::from_str(&t).unwrap();
        assert_eq!(v["type"], "admin");
        assert_eq!(v["message"], "connected");
    } else {
        panic!("expected connected message");
    }

    ws.send(Message::Text("hello".into())).await.unwrap();
    if let Some(Ok(Message::Text(t))) = ws.next().await {
        assert_eq!(t, "echo: hello");
    } else {
        panic!("expected echo");
    }

    let _ = ws.close(None).await;
    abort.abort();
    let _ = sleep(Duration::from_millis(50)).await;
}
