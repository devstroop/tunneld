//! Minimal local HTTP surface for thin edges: /healthz, /readyz, /metrics.

use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::registry::EdgeState;

pub fn router(state: Option<Arc<EdgeState>>) -> Router {
    let st = state.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let st = st.clone();
                async move {
                    let ready = st.as_ref().map(|s| !s.is_cordoned()).unwrap_or(true);
                    if ready {
                        (axum::http::StatusCode::OK, "ready")
                    } else {
                        (axum::http::StatusCode::SERVICE_UNAVAILABLE, "not ready")
                    }
                }
            }),
        )
        .route("/metrics", get(|| async { "# metrics\n" }))
        .route(
            "/status",
            get(move || {
                let st = state.clone();
                async move {
                    Json(json!({
                        "cordoned": st.as_ref().map(|s| s.is_cordoned()).unwrap_or(false),
                        "draining": st.as_ref().map(|s| s.draining_tunnels()).unwrap_or_default(),
                    }))
                }
            }),
        )
}

pub async fn serve(listen: SocketAddr, state: Option<Arc<EdgeState>>) -> anyhow::Result<()> {
    let app = router(state);
    let listener = tokio::net::TcpListener::bind(listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

// Aliases
pub type HealthRouter = Router;
pub async fn serve_health(listen: SocketAddr, state: Option<Arc<EdgeState>>) -> anyhow::Result<()> {
    serve(listen, state).await
}
pub async fn run_health_server(
    listen: SocketAddr,
    state: Option<Arc<EdgeState>>,
) -> anyhow::Result<()> {
    serve(listen, state).await
}
