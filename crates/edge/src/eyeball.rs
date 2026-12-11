use crate::registry::EdgeState;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
#[cfg(feature = "dev-tls")]
use tunneld_core::tls::dev_server_config;
use tunneld_proto::framing::FrameCodec;
use tunneld_proto::{
    self, BodyChunk, BodyEnd, Envelope, HttpRequestHead, HttpResponseHead, MessageKind,
};

#[cfg(feature = "dev-tls")]
#[allow(unreachable_code)]
pub async fn run_eyeball_listener(listen: SocketAddr, state: Arc<EdgeState>) -> anyhow::Result<()> {
    let listener = match TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(%e, "bind eyeball listener");
            return Err(e.into());
        }
    };
    let acceptor = TlsAcceptor::from(dev_server_config());
    loop {
        let (tcp, _) = match listener.accept().await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let acceptor = acceptor.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(t) => t,
                Err(_) => return,
            };
            let io = TokioIo::new(tls);
            let svc = service_fn(move |req| {
                let state = state.clone();
                async move { handle_request(state, req).await }
            });
            let _ = AutoBuilder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection_with_upgrades(io, svc)
                .await;
        });
    }
    Ok(())
}

#[cfg(not(feature = "dev-tls"))]
pub async fn run_eyeball_listener(listen: SocketAddr, state: Arc<EdgeState>) -> anyhow::Result<()> {
    let _ = (listen, state);
    Err(anyhow::anyhow!(
        "dev-tls feature is required for run_eyeball_listener without configured certificates"
    ))
}

async fn handle_request(
    state: Arc<EdgeState>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let start = std::time::Instant::now();
    let _guard = tunneld_core::metrics::http_requests_active_guard();
    let res = handle_request_inner(state, req).await;
    tunneld_core::metrics::request_duration_seconds(start.elapsed().as_secs_f64());
    res
}

async fn handle_request_inner(
    state: Arc<EdgeState>,
    mut req: Request<hyper::body::Incoming>,
) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>>, hyper::Error> {
    let _bp_guard =
        tunneld_core::backpressure::BackpressureGuard::new(state.stream_limiter.clone());
    if !_bp_guard.acquired() {
        return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let host_header = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let host = tunneld_core::strip_port(&host_header).to_string();
    if tunneld_proto::validation::validate_hostname(&host).is_err() {
        return Ok(error_response(StatusCode::BAD_REQUEST));
    }
    // Reject new work when the edge is cordoned.
    if state.is_cordoned() {
        return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
    }

    // OIDC interactive login routes (Badger-style).
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    if path == "/auth/login" || path == "/oauth2/login" || path == "/oidc/login" {
        return Ok(handle_oidc_login(&state, &host, &query).await);
    }
    if path == "/auth/callback" || path == "/oauth2/callback" || path == "/oidc/callback" {
        return Ok(handle_oidc_callback(&state, &host, &query).await);
    }
    if path == "/auth/logout" || path == "/oauth2/logout" || path == "/oidc/logout" {
        return Ok(handle_oidc_logout(&state));
    }

    // Zero Trust access token enforcement.
    // Fail closed: a poisoned mutex is treated as "enforcement active but no
    // usable hash", denying all traffic rather than silently bypassing.
    let expected_access = match state.access_token_hash_str.lock() {
        Ok(g) => g.clone(),
        Err(_) => {
            return Ok(error_response(StatusCode::UNAUTHORIZED));
        }
    };
    if let Some(expected) = expected_access {
        let provided = req
            .headers()
            .get(hyper::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        let ok = provided
            .map(|t| tunneld_core::auth::verify_secret_auto(t.as_bytes(), &expected))
            .unwrap_or(false);
        if !ok {
            return Ok(error_response(StatusCode::UNAUTHORIZED));
        }
    }

    // Zero-Trust IdP/JWT policy engine (edge eyeball).
    // Extract bearer token (if any) for JWT validation.
    let bearer_token = req
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string());

    // IdP JWT policy (if configured).
    let mut jwt_claims: Option<tunneld_core::jwt::JwtClaims> = None;
    let mut state_policy_present = false;
    match state.jwt_policy.lock() {
        Ok(guard) => {
            if let Some(jp) = guard.as_ref() {
                state_policy_present = true;
                match &bearer_token {
                    Some(t) => match jp.validate(t) {
                        Ok(c) => {
                            jwt_claims = Some(c);
                        }
                        Err(_) => {
                            state.audit_log.record(
                                "jwt-policy",
                                "deny",
                                &host,
                                Some("invalid jwt".into()),
                            );
                            return Ok(error_response(StatusCode::UNAUTHORIZED));
                        }
                    },
                    None => {
                        state.audit_log.record(
                            "jwt-policy",
                            "deny",
                            &host,
                            Some("missing bearer token".into()),
                        );
                        return Ok(error_response(StatusCode::UNAUTHORIZED));
                    }
                }
            }
        }
        Err(_) => {
            // Fail closed: a poisoned mutex must not bypass JWT enforcement.
            state.audit_log.record(
                "jwt-policy",
                "deny",
                &host,
                Some("jwt policy lock poisoned".into()),
            );
            return Ok(error_response(StatusCode::UNAUTHORIZED));
        }
    }

    // Fallback: if no state.jwt_policy is configured, enforce via
    // policy_engine.jwt (if set) so a single JWT policy feeds both paths.
    if !state_policy_present {
        if let Some(jp) = &state.policy_engine.jwt {
            match &bearer_token {
                Some(t) => match jp.validate(t) {
                    Ok(c) => jwt_claims = Some(c),
                    Err(_) => {
                        state.audit_log.record(
                            "jwt-policy",
                            "deny",
                            &host,
                            Some("invalid jwt".into()),
                        );
                        return Ok(error_response(StatusCode::UNAUTHORIZED));
                    }
                },
                None => {
                    state.audit_log.record(
                        "jwt-policy",
                        "deny",
                        &host,
                        Some("missing bearer token".into()),
                    );
                    return Ok(error_response(StatusCode::UNAUTHORIZED));
                }
            }
        }
    }

    // Session cookie extraction (signed).
    if jwt_claims.is_none() {
        let secret = read_secret(&state);
        if let Some(sec) = secret {
            let cookie_name = read_cookie_name(&state);
            let hdrs = headers_from_req(&req);
            if let Some(tok) = crate::policy::parse_session_cookie(&hdrs, &cookie_name)
                .or_else(|| crate::policy::extract_session_cookie(&hdrs))
            {
                if let Ok(c) = crate::policy::verify_session_cookie(&tok, &sec) {
                    jwt_claims = Some(c);
                }
            }
        }
    }

    // RBAC rules from EdgeState (per-hostname/resource).
    {
        let mut rules = Vec::new();
        if let Ok(g) = state.rbac_rules.lock() {
            rules.extend(g.clone());
        }
        if let Ok(g) = state.resource_policies.lock() {
            rules.extend(g.clone());
        }
        for r in rules {
            if r.matches(&host, req.uri().path()) {
                let d = r.evaluate(jwt_claims.as_ref());
                if !d.allow {
                    state
                        .audit_log
                        .record("rbac", "deny", &host, d.reason.clone());
                    return Ok(error_response(StatusCode::FORBIDDEN));
                }
            }
        }
    }

    // Redirect unauthenticated browser requests to OIDC login when configured.
    if jwt_claims.is_none()
        && req.method() == hyper::Method::GET
        && (state
            .oidc_config
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some()
            || state.oidc.lock().ok().and_then(|g| g.clone()).is_some())
    {
        let redir = format!("/auth/login?redirect={}", percent_encode(req.uri().path()));
        let mut resp = Response::new(
            http_body_util::Full::new(bytes::Bytes::from(""))
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = StatusCode::FOUND;
        if let Ok(v) = hyper::header::HeaderValue::from_str(&redir) {
            resp.headers_mut().insert(hyper::header::LOCATION, v);
        }
        return Ok(resp);
    }

    // Policy hooks.
    {
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let ctx = crate::policy::PolicyContext {
            method: req.method().to_string(),
            host: host.clone(),
            path: req.uri().path().to_string(),
            headers,
            claims: jwt_claims.clone(),
            client_cert_subject: None,
            token: bearer_token.clone(),
        };
        let decision = state.policy_engine.evaluate(&ctx);
        if !decision.allow {
            state
                .audit_log
                .record("policy-engine", "deny", &host, decision.reason.clone());
            return Ok(error_response(StatusCode::FORBIDDEN));
        }
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    let (parts, body) = req.into_parts();
    let collected =
        match tokio::time::timeout(std::time::Duration::from_secs(30), body.collect()).await {
            Ok(Ok(c)) => c.to_bytes(),
            Ok(Err(e)) => {
                tracing::error!(%e, "collect request body");
                return Ok(error_response(StatusCode::BAD_GATEWAY));
            }
            Err(_) => {
                tracing::warn!("request body collection timeout");
                return Ok(error_response(StatusCode::REQUEST_TIMEOUT));
            }
        };
    let has_body = parts
        .headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim() != "0")
        .unwrap_or(false)
        || parts.headers.contains_key(hyper::header::TRANSFER_ENCODING)
        || !collected.is_empty();

    let (tunnel_id, conn_opt) = match crate::router::resolve_transport_for_host(&state, &host) {
        Some((t, c)) => (t, c),
        None => return Ok(error_response(StatusCode::NOT_FOUND)),
    };
    if state.is_tunnel_draining_bytes(tunnel_id) {
        return Ok(error_response(StatusCode::SERVICE_UNAVAILABLE));
    }
    let conn = match conn_opt {
        Some(c) => c,
        None => return Ok(error_response(StatusCode::BAD_GATEWAY)),
    };

    let zero_copy = state
        .conn_capabilities
        .get(&tunnel_id)
        .map(|c| *c.value() & tunneld_proto::ZERO_COPY != 0)
        .unwrap_or(false);

    let (stream, _) = match conn.open_bi().await {
        Ok(s) => s,
        Err(_) => return Ok(error_response(StatusCode::BAD_GATEWAY)),
    };
    let mut framed = Framed::new(stream, FrameCodec::new());

    // Sanitize and inject downstream identity headers.
    let mut headers: Vec<(String, Vec<u8>)> = parts
        .headers
        .iter()
        .filter(|(k, _)| {
            let name = k.as_str().to_ascii_lowercase();
            !name.starts_with("x-tunneld-")
        })
        .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
        .collect();
    if let Some(c) = &jwt_claims {
        if let Some(sub) = &c.sub {
            headers.push(("X-Tunneld-User".into(), sub.as_bytes().to_vec()));
        }
        let email = crate::policy::RbacRule::claim_strings(c, "email");
        if let Some(e) = email.first() {
            headers.push(("X-Tunneld-Email".into(), e.as_bytes().to_vec()));
        }
        let roles = crate::policy::RbacRule::claim_strings(c, "roles");
        if !roles.is_empty() {
            headers.push((
                "X-Tunneld-Roles".into(),
                roles.join(",").as_bytes().to_vec(),
            ));
        }
        let groups = crate::policy::RbacRule::claim_strings(c, "groups");
        if !groups.is_empty() {
            headers.push((
                "X-Tunneld-Groups".into(),
                groups.join(",").as_bytes().to_vec(),
            ));
        }
    }
    let is_upgrade_request = headers.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("connection")
            && String::from_utf8_lossy(v)
                .to_ascii_lowercase()
                .contains("upgrade"))
            || k.eq_ignore_ascii_case("upgrade")
    });
    let http_head = HttpRequestHead {
        method: parts.method.to_string(),
        uri: parts.uri.to_string(),
        headers,
        has_body,
    };
    if send_proto(&mut framed, MessageKind::HttpRequestHead, &http_head)
        .await
        .is_err()
    {
        return Ok(error_response(StatusCode::BAD_GATEWAY));
    }
    if zero_copy {
        if has_body {
            use tokio::io::AsyncWriteExt;
            let stream = framed.get_mut();
            if stream.write_all(&collected).await.is_err() {
                return Ok(error_response(StatusCode::BAD_GATEWAY));
            }
            let _ = stream.flush().await;
        }
        if !is_upgrade_request {
            use tokio::io::AsyncWriteExt;
            let _ = framed.get_mut().shutdown().await;
        }
    } else {
        if has_body {
            let chunk = BodyChunk {
                bytes: collected.to_vec(),
            };
            if send_proto(&mut framed, MessageKind::BodyChunk, &chunk)
                .await
                .is_err()
            {
                return Ok(error_response(StatusCode::BAD_GATEWAY));
            }
        }
        let end = BodyEnd { trailers: vec![] };
        if send_proto(&mut framed, MessageKind::BodyEnd, &end)
            .await
            .is_err()
        {
            return Ok(error_response(StatusCode::BAD_GATEWAY));
        }
        let _ = framed.flush().await;
    }

    // read response
    let mut status = 502u16;
    let mut resp_headers = HeaderMap::new();
    let mut resp_body: Vec<u8> = Vec::new();
    let mut is_upgrade = false;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    if zero_copy {
        // read single header frame
        if let Ok(Some(Ok(b))) =
            tokio::time::timeout(std::time::Duration::from_secs(30), framed.next()).await
        {
            if let Ok(env) = tunneld_proto::decode::<Envelope>(&b) {
                if env.kind == MessageKind::HttpResponseHead {
                    if let Ok(h) = tunneld_proto::decode::<HttpResponseHead>(&env.payload) {
                        status = h.status;
                        if status == 101 {
                            is_upgrade = true;
                        }
                        for (k, v) in h.headers {
                            if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                                if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                    resp_headers.append(name, val);
                                }
                            }
                        }
                    }
                }
            }
        }
        if is_upgrade {
            let mut resp = Response::new(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            );
            *resp.status_mut() =
                StatusCode::from_u16(101).unwrap_or(StatusCode::SWITCHING_PROTOCOLS);
            *resp.headers_mut() = resp_headers;
            let framed = framed;
            tokio::spawn(async move {
                let upgraded = match on_upgrade.await {
                    Ok(u) => u,
                    Err(_) => return,
                };
                bridge_ws_edge(upgraded, framed).await;
            });
            return Ok(resp);
        }
        {
            use tokio::io::AsyncReadExt;
            let buf = framed.read_buffer_mut();
            let mut body = buf.split().freeze().to_vec();
            let stream = framed.get_mut();
            let mut tmp = vec![0u8; 8192];
            let mut timed_out = false;
            loop {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    stream.read(&mut tmp),
                )
                .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => body.extend_from_slice(&tmp[..n]),
                    Ok(Err(_)) => break,
                    Err(_) => {
                        timed_out = true;
                        break;
                    }
                }
            }
            if timed_out {
                return Ok(error_response(StatusCode::GATEWAY_TIMEOUT));
            }
            resp_body = body;
        }
    } else {
        loop {
            if tokio::time::Instant::now() > deadline {
                tracing::warn!("edge response exchange deadline exceeded");
                break;
            }
            let bytes =
                match tokio::time::timeout(std::time::Duration::from_secs(30), framed.next()).await
                {
                    Ok(Some(Ok(b))) => b,
                    Ok(Some(Err(e))) => {
                        tracing::warn!(%e, "edge frame read error");
                        break;
                    }
                    Ok(None) => break,
                    Err(_) => {
                        tracing::warn!("edge response read timeout");
                        break;
                    }
                };
            let env: Envelope = match tunneld_proto::decode(&bytes) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(%e, "decode edge response envelope");
                    break;
                }
            };
            match env.kind {
                MessageKind::HttpResponseHead => {
                    let h: HttpResponseHead = match tunneld_proto::decode(&env.payload) {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!(%e, "decode response head");
                            break;
                        }
                    };
                    status = h.status;
                    if status == 101 {
                        is_upgrade = true;
                    }
                    for (k, v) in h.headers {
                        if let Ok(name) = hyper::header::HeaderName::from_bytes(k.as_bytes()) {
                            if let Ok(val) = hyper::header::HeaderValue::from_bytes(&v) {
                                resp_headers.append(name, val);
                            }
                        }
                    }
                }
                MessageKind::BodyChunk => {
                    let c: BodyChunk = match tunneld_proto::decode(&env.payload) {
                        Ok(x) => x,
                        Err(e) => {
                            tracing::warn!(%e, "decode body chunk");
                            break;
                        }
                    };
                    resp_body.extend(c.bytes);
                }
                MessageKind::BodyEnd => break,
                _ => {}
            }
            if is_upgrade {
                break;
            }
        }
    }

    if is_upgrade {
        // Build 101 response.
        let mut resp = Response::new(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = StatusCode::from_u16(101).unwrap_or(StatusCode::SWITCHING_PROTOCOLS);
        *resp.headers_mut() = resp_headers;
        // Spawn bridge between upgraded eyeball socket and tunnel framed stream.
        let framed = framed;
        tokio::spawn(async move {
            let upgraded = match on_upgrade.await {
                Ok(u) => u,
                Err(_) => return,
            };
            bridge_ws_edge(upgraded, framed).await;
        });
        return Ok(resp);
    }

    let body = Full::new(Bytes::from(resp_body))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or_else(|_| {
        tracing::warn!(status, "invalid upstream status code; falling back to 502");
        StatusCode::BAD_GATEWAY
    });
    *resp.headers_mut() = resp_headers;
    Ok(resp)
}

fn headers_from_req(req: &Request<hyper::body::Incoming>) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string())))
        .collect()
}

fn read_secret(state: &Arc<EdgeState>) -> Option<String> {
    for field in [
        &state.session_secret,
        &state.session_signing_secret,
        &state.cookie_secret,
    ] {
        if let Ok(g) = field.lock() {
            if let Some(s) = g.clone() {
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    state.policy_engine.effective_session_secret()
}

fn read_cookie_name(state: &Arc<EdgeState>) -> String {
    if let Ok(g) = state.oidc_config.lock() {
        if let Some(c) = g.as_ref() {
            if let Some(n) = &c.cookie_name {
                return n.clone();
            }
        }
    }
    if let Ok(g) = state.oidc.lock() {
        if let Some(c) = g.as_ref() {
            if let Some(n) = &c.cookie_name {
                return n.clone();
            }
        }
    }
    "tunneld_session".to_string()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

async fn handle_oidc_login(
    state: &Arc<EdgeState>,
    _host: &str,
    query: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    // Parse redirect
    let mut redirect = "/".to_string();
    for part in query.split('&') {
        if let Some(v) = part.strip_prefix("redirect=") {
            redirect = safe_redirect(&url_decode(v));
        }
    }

    let cfg = state
        .oidc_config
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| state.oidc.lock().ok().and_then(|g| g.clone()));
    let Some(cfg) = cfg else {
        return error_response(StatusCode::NOT_IMPLEMENTED);
    };

    // Discovery
    let disc = if let Some(d) = state.policy_engine.discovery.clone() {
        d
    } else if let Some(url) = cfg.discovery_endpoint() {
        match crate::policy::OidcDiscovery::discover_url(&url).await {
            Ok(d) => d,
            Err(_) => {
                // try issuer
                if let Some(iss) = &cfg.issuer {
                    match crate::policy::OidcDiscovery::discover(iss).await {
                        Ok(d) => d,
                        Err(_) => return error_response(StatusCode::BAD_GATEWAY),
                    }
                } else {
                    return error_response(StatusCode::BAD_GATEWAY);
                }
            }
        }
    } else {
        return error_response(StatusCode::BAD_GATEWAY);
    };

    // PKCE
    let state_val = uuid::Uuid::new_v4().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let code_verifier = uuid::Uuid::new_v4().to_string() + &uuid::Uuid::new_v4().to_string();
    let code_challenge = base64_url_sha256(&code_verifier);

    // store (evict expired entries to avoid unbounded growth / stale replay)
    const OIDC_STATE_TTL_SECS: u64 = 600;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut g) = state.oidc_auth_states.lock() {
        g.retain(|_, v| {
            v.created_at
                .map(|t| now.saturating_sub(t) < OIDC_STATE_TTL_SECS)
                .unwrap_or(true)
        });
        g.insert(
            state_val.clone(),
            crate::policy::OidcAuthRequest {
                state: state_val.clone(),
                nonce: nonce.clone(),
                code_verifier: code_verifier.clone(),
                redirect: Some(redirect.clone()),
                created_at: Some(now),
            },
        );
    }

    let client_id = cfg.client_id.clone().unwrap_or_default();
    let redirect_uri = cfg.redirect_uri.clone().unwrap_or_default();
    let scope = cfg.scopes_list().join(" ");
    let url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        disc.authorization_endpoint,
        percent_encode(&client_id),
        percent_encode(&redirect_uri),
        percent_encode(&scope),
        percent_encode(&state_val),
        percent_encode(&nonce),
        percent_encode(&code_challenge),
    );
    if let Some(r) = &cfg.redirect_uri {
        let _ = r;
    }

    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str(&url) {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    resp
}

async fn handle_oidc_callback(
    state: &Arc<EdgeState>,
    _host: &str,
    query: &str,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    // parse code/state
    let mut code = String::new();
    let mut st = String::new();
    for part in query.split('&') {
        if let Some(v) = part.strip_prefix("code=") {
            code = url_decode(v);
        } else if let Some(v) = part.strip_prefix("state=") {
            st = url_decode(v);
        }
    }

    let auth_req = state
        .oidc_auth_states
        .lock()
        .ok()
        .and_then(|mut g| g.remove(&st));
    let Some(auth_req) = auth_req else {
        return error_response(StatusCode::BAD_REQUEST);
    };
    // Reject expired state to prevent stale replay.
    const OIDC_STATE_TTL_SECS: u64 = 600;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Some(created) = auth_req.created_at {
        if now.saturating_sub(created) >= OIDC_STATE_TTL_SECS {
            return error_response(StatusCode::BAD_REQUEST);
        }
    }

    let cfg = state
        .oidc_config
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .or_else(|| state.oidc.lock().ok().and_then(|g| g.clone()));
    let Some(cfg) = cfg else {
        return error_response(StatusCode::NOT_IMPLEMENTED);
    };

    // discovery
    let disc = if let Some(url) = cfg.discovery_endpoint() {
        match crate::policy::OidcDiscovery::discover_url(&url).await {
            Ok(d) => d,
            Err(_) => {
                if let Some(iss) = &cfg.issuer {
                    match crate::policy::OidcDiscovery::discover(iss).await {
                        Ok(d) => d,
                        Err(_) => return error_response(StatusCode::BAD_GATEWAY),
                    }
                } else {
                    return error_response(StatusCode::BAD_GATEWAY);
                }
            }
        }
    } else {
        return error_response(StatusCode::BAD_GATEWAY);
    };

    // token exchange
    let client = reqwest::Client::new();
    let mut params = HashMap::new();
    params.insert("grant_type", "authorization_code");
    params.insert("code", &code);
    if let Some(ru) = &cfg.redirect_uri {
        params.insert("redirect_uri", ru);
    }
    params.insert("code_verifier", &auth_req.code_verifier);
    if let Some(cid) = &cfg.client_id {
        params.insert("client_id", cid);
    }
    if let Some(sec) = &cfg.client_secret {
        params.insert("client_secret", sec);
    }

    let token_resp = match client.post(&disc.token_endpoint).form(&params).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(%e, "oidc token exchange request failed");
            return error_response(StatusCode::BAD_GATEWAY);
        }
    };
    let token_json: serde_json::Value = match token_resp.json().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(%e, "oidc token response json parse failed");
            return error_response(StatusCode::BAD_REQUEST);
        }
    };

    let nonce = auth_req.nonce.clone();

    // Verify ID token against provider JWKS / configured policy before issuing session.
    let mut claims = tunneld_core::jwt::JwtClaims::default();
    let mut verified = false;

    if let Some(idt) = token_json.get("id_token").and_then(|v| v.as_str()) {
        // Try JWKS from discovery first.
        let jwks_uri = disc.jwks_uri.clone();
        let issuer = cfg.issuer.clone().or_else(|| Some(disc.issuer.clone()));
        let audience = cfg.client_id.clone().or_else(|| cfg.audience.clone());

        if let Some(url) = jwks_uri {
            match reqwest::get(&url).await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(text) = resp.text().await {
                        if let Ok(c) = tunneld_core::jwt::verify_oidc_id_token(
                            idt,
                            &text,
                            issuer.as_deref(),
                            audience.as_deref(),
                            Some(&nonce),
                        ) {
                            claims = c;
                            verified = true;
                        }
                    }
                }
                Ok(resp) => {
                    tracing::warn!(status = %resp.status(), "jwks fetch failed");
                }
                Err(e) => {
                    tracing::warn!(%e, "jwks fetch error");
                }
            }
        }

        // Fallback to configured JWT policy (state or policy engine) if JWKS unavailable.
        if !verified {
            let jp = state
                .jwt_policy
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .or_else(|| state.policy_engine.jwt.clone());
            if let Some(jp) = jp {
                if let Ok(c) =
                    tunneld_core::jwt::verify_oidc_token_with_policy(idt, &jp, Some(&nonce))
                {
                    claims = c;
                    verified = true;
                }
            }
        }
        // No HMAC fallback for provider tokens: fail closed.
    }

    // If no verified ID token, try access token (must still be verified).
    if !verified {
        if let Some(at) = token_json.get("access_token").and_then(|v| v.as_str()) {
            let jwks_uri = disc.jwks_uri.clone();
            let issuer = cfg.issuer.clone().or_else(|| Some(disc.issuer.clone()));
            let audience = cfg.client_id.clone().or_else(|| cfg.audience.clone());
            if let Some(url) = jwks_uri {
                match reqwest::get(&url).await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(text) = resp.text().await {
                            if let Ok(c) = tunneld_core::jwt::verify_oidc_id_token(
                                at,
                                &text,
                                issuer.as_deref(),
                                audience.as_deref(),
                                None,
                            ) {
                                claims = c;
                                verified = true;
                            }
                        }
                    }
                    Ok(resp) => {
                        tracing::warn!(status = %resp.status(), "jwks fetch failed");
                    }
                    Err(e) => {
                        tracing::warn!(%e, "jwks fetch error");
                    }
                }
            }
            if !verified {
                let jp = state
                    .jwt_policy
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .or_else(|| state.policy_engine.jwt.clone());
                if let Some(jp) = jp {
                    if let Ok(c) = tunneld_core::jwt::verify_oidc_token_with_policy(at, &jp, None) {
                        claims = c;
                        verified = true;
                    }
                }
            }
            // No HMAC fallback for provider tokens: fail closed.
        }
    }

    if !verified {
        tracing::warn!("oidc id/access token verification failed");
        return error_response(StatusCode::BAD_REQUEST);
    }

    let secret = read_secret(state).unwrap_or_default();
    let cookie_val = crate::policy::sign_session_cookie(&claims, &secret);
    if cookie_val.is_empty() {
        tracing::error!("session token encoding failed");
        return error_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let cookie_name = read_cookie_name(state);
    let max_age = cfg.session_max_age.unwrap_or(3600);
    let cookie = format!(
        "{}={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        cookie_name, cookie_val, max_age
    );

    let redirect = safe_redirect(&auth_req.redirect.unwrap_or_else(|| "/".into()));
    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str(&redirect) {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    if let Ok(v) = hyper::header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(hyper::header::SET_COOKIE, v);
    }
    resp
}

fn handle_oidc_logout(
    state: &Arc<EdgeState>,
) -> Response<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>> {
    let cookie_name = read_cookie_name(state);
    let cookie = format!(
        "{}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        cookie_name
    );
    let mut resp = Response::new(
        http_body_util::Full::new(bytes::Bytes::from(""))
            .map_err(|never| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = hyper::header::HeaderValue::from_str("/") {
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    if let Ok(v) = hyper::header::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(hyper::header::SET_COOKIE, v);
    }
    resp
}

fn base64_url_sha256(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(input.as_bytes());
    base64_url_encode(&hash)
}

fn base64_url_encode(bytes: &[u8]) -> String {
    // simple base64url without padding
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn safe_redirect(input: &str) -> String {
    let r = input.trim();
    if r.starts_with('/')
        && !r.starts_with("//")
        && !r.contains('\\')
        && !r.to_ascii_lowercase().starts_with("/\\")
        && !r.contains("://")
    {
        return r.to_string();
    }
    "/".to_string()
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // handle % and +
        if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte as char);
                i += 3;
                continue;
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

async fn send_proto<T: serde::Serialize>(
    framed: &mut Framed<
        Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>,
        FrameCodec,
    >,
    kind: MessageKind,
    value: &T,
) -> Result<(), ()> {
    let payload = match tunneld_proto::encode(value) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(%e, "encode protocol message");
            return Err(());
        }
    };
    let env = Envelope::new(kind, payload);
    let frame = match tunneld_proto::encode(&env) {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(%e, "encode envelope");
            return Err(());
        }
    };
    if framed.send(Bytes::from(frame)).await.is_err() {
        return Err(());
    }
    Ok(())
}
fn error_response(
    status: StatusCode,
) -> Response<http_body_util::combinators::BoxBody<Bytes, hyper::Error>> {
    let body = Full::new(Bytes::from(status.to_string()))
        .map_err(|never| match never {})
        .boxed();
    let mut r = Response::new(body);
    *r.status_mut() = status;
    r
}

// Re-exports for convenience.
pub use crate::policy::*;
pub use tunneld_core::jwt::*;

async fn read_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut read_buf = hyper::rt::ReadBuf::new(buf);
    std::future::poll_fn(|cx| {
        match hyper::rt::Read::poll_read(
            std::pin::Pin::new(&mut *upgraded),
            cx,
            read_buf.unfilled(),
        ) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(read_buf.filled().len())),
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn write_all_upgraded(
    upgraded: &mut hyper::upgrade::Upgraded,
    data: &[u8],
) -> std::io::Result<()> {
    let mut pos = 0;
    while pos < data.len() {
        let n = std::future::poll_fn(|cx| {
            hyper::rt::Write::poll_write(std::pin::Pin::new(&mut *upgraded), cx, &data[pos..])
        })
        .await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write zero",
            ));
        }
        pos += n;
    }
    Ok(())
}

async fn flush_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| hyper::rt::Write::poll_flush(std::pin::Pin::new(&mut *upgraded), cx))
        .await
}

async fn shutdown_upgraded(upgraded: &mut hyper::upgrade::Upgraded) -> std::io::Result<()> {
    std::future::poll_fn(|cx| {
        hyper::rt::Write::poll_shutdown(std::pin::Pin::new(&mut *upgraded), cx)
    })
    .await
}

async fn bridge_ws_edge(
    mut upgraded: hyper::upgrade::Upgraded,
    framed: Framed<Box<dyn tunneld_core::transport::AsyncReadWrite + Send + Unpin>, FrameCodec>,
) {
    use futures::StreamExt;
    use tunneld_proto::{BodyChunk, BodyEnd, Envelope, MessageKind};
    let (mut sink, mut stream) = framed.split();
    let mut buf = [0u8; 8192];
    loop {
        tokio::select! {
            r = read_upgraded(&mut upgraded, &mut buf) => {
                match r {
                    Ok(0) => {
                        let payload = match tunneld_proto::encode(&BodyEnd { trailers: vec![] }) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyEnd, payload);
                        if let Ok(frame) = tunneld_proto::encode(&env) {
                            let _ = sink.send(Bytes::from(frame)).await;
                        }
                        break;
                    }
                    Ok(n) => {
                        let chunk = BodyChunk { bytes: buf[..n].to_vec() };
                        let payload = match tunneld_proto::encode(&chunk) {
                            Ok(p) => p,
                            Err(_) => break,
                        };
                        let env = Envelope::new(MessageKind::BodyChunk, payload);
                        if let Ok(frame) = tunneld_proto::encode(&env) {
                            if sink.send(Bytes::from(frame)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(b)) => {
                        if let Ok(env) = tunneld_proto::decode::<Envelope>(&b) {
                            if env.kind == MessageKind::BodyChunk {
                                if let Ok(c) = tunneld_proto::decode::<BodyChunk>(&env.payload) {
                                    if write_all_upgraded(&mut upgraded, &c.bytes).await.is_err() {
                                        break;
                                    }
                                    let _ = flush_upgraded(&mut upgraded).await;
                                }
                            } else if env.kind == MessageKind::BodyEnd {
                                let _ = shutdown_upgraded(&mut upgraded).await;
                                break;
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
        }
    }
    let _ = shutdown_upgraded(&mut upgraded).await;
    let _ = sink.flush().await;
}
