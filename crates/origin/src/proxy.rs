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
    let start = std::time::Instant::now();
    let _guard = tunneld_core::metrics::data_streams_active_guard();
    handle_data_stream_inner(stream, ingress).await;
    tunneld_core::metrics::stream_duration_seconds(start.elapsed().as_secs_f64());
}

pub async fn handle_data_stream_inner(
    stream: Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
    ingress: SharedIngress,
) {
    let mut framed = Framed::new(stream, FrameCodec::new());
    let _bp_guard =
        tunneld_core::backpressure::BackpressureGuard::new(ingress.load().stream_limiter.clone());
    if !_bp_guard.acquired() {
        let resp_head = HttpResponseHead {
            status: 503,
            headers: vec![],
            has_body: true,
        };
        if send_head(&mut framed, resp_head).await.is_ok() {
            let _ = send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: b"stream limit exceeded".to_vec(),
                },
            )
            .await;
            let _ = send_end(&mut framed).await;
        }
        return;
    }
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

    // ---- L7 middleware pipeline ----
    // Collect effective configs from direct fields and middleware chain.
    let mut rate_limits = Vec::new();
    if let Some(c) = &rule.rate_limit {
        rate_limits.push(c.clone());
    }
    if let Some(c) = &rule.rate_limiting {
        rate_limits.push(c.clone());
    }
    if let Some(c) = &rule.rate_limiter {
        rate_limits.push(c.clone());
    }
    if let Some(c) = &rule.ratelimit {
        rate_limits.push(c.clone());
    }
    let mut headers_cfgs = Vec::new();
    if let Some(c) = &rule.headers {
        headers_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.header_rewrite {
        headers_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.headers_rewrite {
        headers_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.header_manipulation {
        headers_cfgs.push(c.clone());
    }
    let mut cors_cfgs = Vec::new();
    if let Some(c) = &rule.cors {
        cors_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.cors_policy {
        cors_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.cors_config {
        cors_cfgs.push(c.clone());
    }
    let mut jwt_cfgs = Vec::new();
    if let Some(c) = &rule.jwt {
        jwt_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.jwt_verification {
        jwt_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.jwt_auth {
        jwt_cfgs.push(c.clone());
    }
    if let Some(c) = &rule.jwt_config {
        jwt_cfgs.push(c.clone());
    }
    for mw in &rule.middleware {
        match mw {
            tunneld_core::config::OriginMiddleware::RateLimit(c)
            | tunneld_core::config::OriginMiddleware::RateLimiting(c) => {
                rate_limits.push(c.clone())
            }
            tunneld_core::config::OriginMiddleware::Headers(c)
            | tunneld_core::config::OriginMiddleware::HeaderRewrite(c) => {
                headers_cfgs.push(c.clone())
            }
            tunneld_core::config::OriginMiddleware::Cors(c) => cors_cfgs.push(c.clone()),
            tunneld_core::config::OriginMiddleware::Jwt(c)
            | tunneld_core::config::OriginMiddleware::JwtVerification(c) => {
                jwt_cfgs.push(c.clone())
            }
            tunneld_core::config::OriginMiddleware::None => {}
        }
    }
    for v in [
        &rule.middlewares,
        &rule.middleware_chain,
        &rule.middleware_pipeline,
        &rule.chain,
    ] {
        for mw in v {
            match mw {
                tunneld_core::config::OriginMiddleware::RateLimit(c)
                | tunneld_core::config::OriginMiddleware::RateLimiting(c) => {
                    rate_limits.push(c.clone())
                }
                tunneld_core::config::OriginMiddleware::Headers(c)
                | tunneld_core::config::OriginMiddleware::HeaderRewrite(c) => {
                    headers_cfgs.push(c.clone())
                }
                tunneld_core::config::OriginMiddleware::Cors(c) => cors_cfgs.push(c.clone()),
                tunneld_core::config::OriginMiddleware::Jwt(c)
                | tunneld_core::config::OriginMiddleware::JwtVerification(c) => {
                    jwt_cfgs.push(c.clone())
                }
                tunneld_core::config::OriginMiddleware::None => {}
            }
        }
    }

    // JWT verification: every configured (required) policy must pass; a single
    // failure rejects the request.
    for cfg in &jwt_cfgs {
        let required = cfg.required;
        // Non-required policies are skipped entirely (no verification performed).
        if !required {
            continue;
        }
        let secret = cfg.secret.clone().unwrap_or_default();
        let auth_header = head
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
            .unwrap_or_default();
        let token = auth_header
            .strip_prefix("Bearer ")
            .unwrap_or("")
            .trim()
            .to_string();
        let mut ok = false;
        if !secret.is_empty() && !token.is_empty() {
            ok = verify_jwt(cfg, &secret, &token);
        }
        if !ok {
            let resp_head = HttpResponseHead {
                status: 401,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            let _ = send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: b"unauthorized".to_vec(),
                },
            )
            .await;
            let _ = send_end(&mut framed).await;
            return;
        }
    }

    // Rate limiting
    for cfg in &rate_limits {
        let (max, window, burst) = effective_rate_limit(cfg);
        if max == 0 {
            continue;
        }
        let limiter = get_rate_limiter(&rule, max, window, burst, cfg.key.as_deref()).await;
        // Determine the client identity used as the rate-limit key. Prefer the
        // header named by `cfg.key` when configured, falling back to common
        // forwarding headers, so limits apply per client instead of a single
        // global bucket for the whole route.
        let client_id = if let Some(name) = &cfg.key {
            head.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
                .unwrap_or_else(|| "anonymous".to_string())
        } else {
            // Do not trust client-supplied forwarding headers by default; they
            // can be spoofed to obtain a fresh rate-limit bucket. Per-client
            // limiting requires an explicit cfg.key (or a trusted proxy setup).
            "anonymous".to_string()
        };
        let rate_key = format!("{}:{}", rule.service_url, client_id);
        if !limiter.check(&rate_key) {
            let resp_head = HttpResponseHead {
                status: 429,
                headers: vec![],
                has_body: true,
            };
            if send_head(&mut framed, resp_head).await.is_err() {
                return;
            }
            let _ = send_chunk(
                &mut framed,
                BodyChunk {
                    bytes: b"rate limit exceeded".to_vec(),
                },
            )
            .await;
            let _ = send_end(&mut framed).await;
            return;
        }
    }

    // CORS preflight handling
    let is_preflight = head.method.eq_ignore_ascii_case("OPTIONS")
        && !cors_cfgs.is_empty()
        && head
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("origin"))
        && head
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("access-control-request-method"));
    if is_preflight {
        let mut resp_headers = Vec::new();
        for cfg in &cors_cfgs {
            for (k, v) in cors_headers_for(&head.headers, cfg, true) {
                resp_headers.push((k, v));
            }
        }
        let resp_head = HttpResponseHead {
            status: 204,
            headers: resp_headers,
            has_body: false,
        };
        if send_head(&mut framed, resp_head).await.is_err() {
            return;
        }
        let _ = send_end(&mut framed).await;
        return;
    }

    // Request header rewrites
    let mut upstream_headers = head.headers.clone();
    for cfg in &headers_cfgs {
        apply_request_headers(&mut upstream_headers, cfg);
    }

    // forward to local/upstream service (shared client for connection pooling).
    // The shared client uses a hyper-rustls connector, so both http:// and
    // https:// service_urls are supported; per-rule TLS overrides (custom CA,
    // SNI, no_tls_verify) are handled by upstream_client_for_rule().
    let client = match upstream_client_for_rule(&rule) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(%e, "failed to build upstream TLS client for rule");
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
    let fwd_path = if full_path == "*" {
        "/".to_string()
    } else {
        full_path.clone()
    };
    let url = format!("{}{}", rule.service_url.trim_end_matches('/'), fwd_path);
    let mut builder = hyper::Request::builder()
        .method(head.method.as_str())
        .uri(&url);
    for (k, v) in &upstream_headers {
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
            let mut resp_headers: Vec<(String, Vec<u8>)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
                .collect();
            // Response header rewrites
            for cfg in &headers_cfgs {
                apply_response_headers(&mut resp_headers, cfg);
            }
            // CORS headers on actual response
            for cfg in &cors_cfgs {
                for (k, v) in cors_headers_for(&head.headers, cfg, false) {
                    // replace existing
                    resp_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&k));
                    resp_headers.push((k, v));
                }
            }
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
    // Spawn background health checks once per live ingress instance.
    crate::ingress::spawn_health_checks(ingress.clone());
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
            capabilities: 0,
            min_protocol_version: tunneld_proto::PROTOCOL_VERSION,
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

type UpstreamClient = Arc<
    Client<
        hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
        Full<Bytes>,
    >,
>;

static HTTP_CLIENT: OnceLock<UpstreamClient> = OnceLock::new();

fn default_upstream_tls_config() -> rustls::ClientConfig {
    tunneld_core::tls::install_crypto();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn shared_http_client() -> UpstreamClient {
    HTTP_CLIENT
        .get_or_init(|| {
            let tls_config = default_upstream_tls_config();
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls_config)
                .https_or_http()
                .enable_http1()
                .build();
            Arc::new(Client::builder(TokioExecutor::new()).build(https))
        })
        .clone()
}

// ---- per-rule TLS upstream clients (custom CA / SNI / no_tls_verify) ----

#[derive(Debug)]
struct NoVerifier;
impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_else(|| {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            })
    }
}

fn load_ca_certs_into_store(ca: &str, roots: &mut rustls::RootCertStore) -> anyhow::Result<()> {
    let data = if ca.contains("-----BEGIN CERTIFICATE-----") {
        ca.as_bytes().to_vec()
    } else {
        std::fs::read(ca).map_err(|e| {
            tracing::error!(%e, ca, "failed to read ca_pool file");
            anyhow::anyhow!("failed to read ca_pool file '{}': {}", ca, e)
        })?
    };
    let mut reader = std::io::BufReader::new(data.as_slice());
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            tracing::error!(%e, ca, "failed to parse ca_pool certificates");
            anyhow::anyhow!("failed to parse ca_pool certificates: {}", e)
        })?;
    if certs.is_empty() {
        // Try treating the whole blob as a DER certificate.
        roots
            .add(rustls::pki_types::CertificateDer::from(data.clone()))
            .map_err(|e| {
                tracing::error!(%e, ca, "ca_pool contained no parseable certificates");
                anyhow::anyhow!("ca_pool contained no parseable certificates: {}", e)
            })?;
        return Ok(());
    }
    let mut added = 0usize;
    for c in certs {
        match roots.add(c) {
            Ok(()) => added += 1,
            Err(e) => tracing::warn!(%e, ca, "failed to add a ca_pool certificate"),
        }
    }
    if added == 0 {
        tracing::error!(ca, "no ca_pool certificates could be added to root store");
        return Err(anyhow::anyhow!(
            "no ca_pool certificates could be added to root store"
        ));
    }
    Ok(())
}

fn build_tls_config_for_rule(
    rule: &crate::ingress::IngressRule,
) -> anyhow::Result<rustls::ClientConfig> {
    tunneld_core::tls::install_crypto();
    if rule.no_tls_verify {
        // Insecure mode disables all certificate and hostname verification.
        // origin_server_name, if set, is still applied as the TLS SNI at the
        // connector level but does not re-enable any verification.
        if rule.origin_server_name.is_some() {
            tracing::warn!(
                "no_tls_verify is set together with origin_server_name; \
                 origin_server_name only affects SNI and does not enable verification"
            );
        }
        return Ok(rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerifier))
            .with_no_client_auth());
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(ca) = &rule.ca_pool {
        load_ca_certs_into_store(ca, &mut roots)?;
    }
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth())
}

static TLS_CLIENT_CACHE: OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>>,
> = OnceLock::new();

fn tls_client_cache(
) -> &'static std::sync::Mutex<std::collections::BTreeMap<String, UpstreamClient>> {
    TLS_CLIENT_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

fn upstream_client_for_rule(rule: &crate::ingress::IngressRule) -> anyhow::Result<UpstreamClient> {
    // Fast path: no per-rule TLS overrides => use the shared (pooled) client.
    if rule.ca_pool.is_none() && rule.origin_server_name.is_none() && !rule.no_tls_verify {
        return Ok(shared_http_client());
    }
    let key = format!(
        "ca={}|sni={}|noverify={}",
        rule.ca_pool.as_deref().unwrap_or(""),
        rule.origin_server_name.as_deref().unwrap_or(""),
        rule.no_tls_verify
    );
    {
        let guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = guard.get(&key) {
            return Ok(c.clone());
        }
    }
    let tls_config = build_tls_config_for_rule(rule)?;
    let mut builder = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http();
    if let Some(name) = &rule.origin_server_name {
        match rustls::pki_types::ServerName::try_from(name.clone()) {
            Ok(sn) => {
                builder = builder
                    .with_server_name_resolver(hyper_rustls::FixedServerNameResolver::new(sn));
            }
            Err(e) => {
                tracing::error!(%e, sni = %name, "invalid origin_server_name (SNI)");
                return Err(anyhow::anyhow!(
                    "invalid origin_server_name '{}': {}",
                    name,
                    e
                ));
            }
        }
    }
    let https = builder.enable_http1().build();
    let client = Arc::new(Client::builder(TokioExecutor::new()).build(https));
    let mut guard = tls_client_cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&key) {
        return Ok(existing.clone());
    }
    if guard.len() >= 256 {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(key, client.clone());
    Ok(client)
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

// ---- L7 middleware helpers ----

fn effective_rate_limit(cfg: &tunneld_core::config::OriginRateLimitConfig) -> (u32, u64, u32) {
    let max = cfg.max_requests;
    let max = if max > 0 {
        max
    } else if cfg.burst > 0 {
        cfg.burst
    } else {
        0
    };
    let window = if cfg.window_seconds > 0 {
        cfg.window_seconds
    } else {
        60
    };
    let burst = if cfg.burst > 0 { cfg.burst } else { max };
    (max, window, burst)
}

static RATE_LIMITERS: std::sync::OnceLock<
    tokio::sync::Mutex<
        std::collections::BTreeMap<String, std::sync::Arc<tunneld_core::auth::RateLimiter>>,
    >,
> = std::sync::OnceLock::new();

fn rate_limiter_map() -> &'static tokio::sync::Mutex<
    std::collections::BTreeMap<String, std::sync::Arc<tunneld_core::auth::RateLimiter>>,
> {
    RATE_LIMITERS.get_or_init(|| tokio::sync::Mutex::new(std::collections::BTreeMap::new()))
}

async fn get_rate_limiter(
    rule: &crate::ingress::IngressRule,
    max: u32,
    window: u64,
    burst: u32,
    identity_header: Option<&str>,
) -> std::sync::Arc<tunneld_core::auth::RateLimiter> {
    let key = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        rule.hostname,
        rule.path,
        rule.service_url,
        max,
        window,
        burst,
        identity_header.unwrap_or("")
    );
    // Fast path: reuse an existing limiter without holding the lock during
    // construction.
    {
        let guard = rate_limiter_map().lock().await;
        if let Some(existing) = guard.get(&key) {
            return existing.clone();
        }
    }
    let limiter = std::sync::Arc::new(tunneld_core::auth::RateLimiter::new(
        burst.max(max).max(1),
        std::time::Duration::from_secs(window.max(1)),
    ));
    let mut guard = rate_limiter_map().lock().await;
    if let Some(existing) = guard.get(&key) {
        return existing.clone();
    }
    // Bound the cache to avoid unbounded growth across config reloads. Evict a
    // single entry rather than clearing the whole map so existing buckets are
    // not reset under load.
    if guard.len() >= 1024 {
        if let Some(evict) = guard.keys().next().cloned() {
            guard.remove(&evict);
        }
    }
    guard.insert(key, limiter.clone());
    limiter
}

fn verify_jwt(cfg: &tunneld_core::config::OriginJwtConfig, secret: &str, token: &str) -> bool {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
    // JWKS-based verification is not implemented; reject explicitly rather
    // than silently ignoring a configured jwks_url.
    if cfg.jwks_url.is_some() {
        return false;
    }
    let alg_str = cfg.algorithm.clone().unwrap_or_else(|| "HS256".to_string());
    let alg = match alg_str.to_uppercase().as_str() {
        "HS256" => Algorithm::HS256,
        "HS384" => Algorithm::HS384,
        "HS512" => Algorithm::HS512,
        _ => return false,
    };
    let mut validation = Validation::new(alg);
    if let Some(iss) = &cfg.issuer {
        validation.set_issuer(&[iss.as_str()]);
    }
    if let Some(aud) = &cfg.audience {
        validation.set_audience(&[aud.as_str()]);
    }
    let key = match DecodingKey::from_secret(secret.as_bytes()) {
        Ok(k) => k,
        Err(_) => return false,
    };
    decode::<serde_json::Value>(token, &key, &validation).is_ok()
}

fn cors_headers_for(
    req_headers: &[(String, Vec<u8>)],
    cfg: &tunneld_core::config::OriginCorsConfig,
    preflight: bool,
) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    // origin
    let origin = req_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
        .unwrap_or_default();
    let allow_origins = cfg.allow_origins.clone();
    let allow_origin = if allow_origins.iter().any(|o| o == "*") {
        // A wildcard origin must not be combined with credentials: reflecting
        // an arbitrary request origin while emitting
        // access-control-allow-credentials would allow credentialed cross-origin
        // requests from any site. In that case do not reflect the origin.
        if cfg.allow_credentials {
            String::new()
        } else if origin.is_empty() {
            "*".to_string()
        } else {
            origin.clone()
        }
    } else if !allow_origins.is_empty() {
        if allow_origins.iter().any(|o| o == &origin) {
            origin.clone()
        } else {
            String::new()
        }
    } else if cfg.allow_credentials {
        // Do not reflect an arbitrary origin when credentials are enabled and
        // no explicit allow-list is configured.
        String::new()
    } else if origin.is_empty() {
        "*".to_string()
    } else {
        origin.clone()
    };
    let has_origin = !allow_origin.is_empty();
    if has_origin {
        out.push((
            "access-control-allow-origin".to_string(),
            allow_origin.into_bytes(),
        ));
    }
    if cfg.allow_credentials && has_origin {
        out.push((
            "access-control-allow-credentials".to_string(),
            b"true".to_vec(),
        ));
    }
    if preflight {
        let allow_methods = cfg.allow_methods.clone();
        let methods = if allow_methods.is_empty() {
            "GET,POST,PUT,DELETE,PATCH,OPTIONS".to_string()
        } else {
            allow_methods.join(",")
        };
        out.push((
            "access-control-allow-methods".to_string(),
            methods.into_bytes(),
        ));
        let allow_headers = cfg.allow_headers.clone();
        let headers = if allow_headers.is_empty() {
            "Content-Type,Authorization".to_string()
        } else {
            allow_headers.join(",")
        };
        out.push((
            "access-control-allow-headers".to_string(),
            headers.into_bytes(),
        ));
        if let Some(max) = cfg.max_age {
            out.push((
                "access-control-max-age".to_string(),
                max.to_string().into_bytes(),
            ));
        }
    } else {
        let expose_headers = cfg.expose_headers.clone();
        if !expose_headers.is_empty() {
            out.push((
                "access-control-expose-headers".to_string(),
                expose_headers.join(",").into_bytes(),
            ));
        }
    }
    out
}

fn apply_request_headers(
    headers: &mut Vec<(String, Vec<u8>)>,
    cfg: &tunneld_core::config::OriginHeaderRewriteConfig,
) {
    for name in &cfg.request_remove {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    for (name, value) in &cfg.request_set {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
    for (name, value) in &cfg.request_add {
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
}

fn apply_response_headers(
    headers: &mut Vec<(String, Vec<u8>)>,
    cfg: &tunneld_core::config::OriginHeaderRewriteConfig,
) {
    for name in &cfg.response_remove {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    for (name, value) in &cfg.response_set {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
    for (name, value) in &cfg.response_add {
        headers.push((name.clone(), value.as_bytes().to_vec()));
    }
}
