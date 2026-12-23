//! REST handlers. See docs/API.md for the contract.

use crate::audit::AuditEntry;
use crate::auth::{LoginError, Role};
use crate::state::{now_rfc3339, AppState, Job, Marks};
use axum::extract::{Multipart, Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ch_engine::{shortest_path, tier0_analysis, EdgeFilter};
use ch_model::{flags, NodeKind};
use ch_store::Graph;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

pub type St = State<Arc<AppState>>;

// ------------------------------------------------------------- errors

pub struct ApiError(StatusCode, Value);

impl ApiError {
    pub fn new(code: StatusCode, msg: impl Into<String>) -> Self {
        ApiError(code, json!({ "error": msg.into() }))
    }
    pub fn raw(code: StatusCode, body: Value) -> Self {
        ApiError(code, body)
    }
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    pub fn no_graph() -> Self {
        Self::new(StatusCode::CONFLICT, "no graph loaded yet — upload collector data and run an ingest")
    }
    /// The `error` text (or the whole body).
    pub fn message(&self) -> String {
        self.1.get("error").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| self.1.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(self.1)).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("{e:#}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

pub(crate) type ApiResult<T = Json<Value>> = Result<T, ApiError>;

/// Run CPU-heavy work off the async runtime with read access to the graph
/// `who` may see (the loaded graph, or its environment view).
async fn with_graph<T: Send + 'static>(
    st: Arc<AppState>,
    who: crate::auth::Principal,
    f: impl FnOnce(&Graph) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    with_loaded(st, who, move |l| f(&l.graph)).await
}

/// Like [`with_graph`], also passing the graph generation.
pub(crate) async fn with_graph_gen<T: Send + 'static>(
    st: Arc<AppState>,
    who: crate::auth::Principal,
    f: impl FnOnce(&Graph, u64) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    with_loaded(st, who, move |l| f(&l.graph, l.generation)).await
}

/// Like [`with_graph`], passing the whole [`Loaded`] (for cache keys).
pub(crate) async fn with_loaded<T: Send + 'static>(
    st: Arc<AppState>,
    who: crate::auth::Principal,
    f: impl FnOnce(&crate::state::Loaded) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st, &who)?;
        f(&l)
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

// ------------------------------------------------------------ helpers

pub fn node_json(g: &Graph, id: u32) -> Value {
    json!({
        "id": id,
        "objectid": g.oid(id),
        "name": g.name(id),
        "kind": g.kind_name(id),
        "tier0": g.has_flag(id, flags::TIER0),
        "owned": g.has_flag(id, flags::OWNED),
        "enabled": g.has_flag(id, flags::ENABLED),
    })
}

/// `1988978` → `1,988,978`.
pub(crate) fn thousands(v: u64) -> String {
    let s = v.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn edge_json(g: &Graph, (s, d, k): (u32, u32, u16)) -> Value {
    json!({ "src": s, "dst": d, "kind": g.edge_kind_name(k) })
}

fn graph_result(g: &Graph, nodes: &[u32], edges: &[(u32, u32, u16)], paths: &[Vec<u32>], truncated: bool, t: Instant) -> Value {
    json!({
        "nodes": nodes.iter().map(|&n| node_json(g, n)).collect::<Vec<_>>(),
        "edges": edges.iter().map(|&e| edge_json(g, e)).collect::<Vec<_>>(),
        "paths": paths,
        "truncated": truncated,
        "elapsed_ms": t.elapsed().as_secs_f64() * 1e3,
    })
}

#[derive(Deserialize)]
#[serde(untagged)]
pub enum IdOrName {
    Id(u32),
    Name(String),
}

fn resolve(g: &Graph, x: &IdOrName) -> Result<u32, ApiError> {
    match x {
        IdOrName::Id(id) if (*id as usize) < g.node_count() => Ok(*id),
        IdOrName::Id(id) => Err(ApiError::not_found(format!("no node with id {id}"))),
        IdOrName::Name(s) => {
            if let Ok(id) = s.parse::<u32>() {
                if (id as usize) < g.node_count() {
                    return Ok(id);
                }
            }
            g.lookup(s).ok_or_else(|| ApiError::not_found(format!("no object named or identified by '{s}'")))
        }
    }
}

fn check_id(g: &Graph, id: u32) -> Result<(), ApiError> {
    if (id as usize) < g.node_count() {
        Ok(())
    } else {
        Err(ApiError::not_found(format!("no node with id {id}")))
    }
}

pub(crate) fn edge_filter(g: &Graph, all_edges: bool, exclude: &[String]) -> Result<EdgeFilter, ApiError> {
    let mut f = if all_edges { EdgeFilter::all(g) } else { EdgeFilter::traversable(g) };
    for k in exclude {
        f.set(g, k, false).map_err(|e| ApiError::bad(e.to_string()))?;
    }
    Ok(f)
}

// --------------------------------------------------------------- auth

fn bearer(req: &Request) -> Option<&str> {
    req.headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
}

/// The client's address: the peer's, or behind a trusted proxy the one it
/// forwarded (see [`crate::proxy`]).
pub(crate) fn client_ip(req: &Request) -> Option<String> {
    req.extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| crate::proxy::trusted().client(c.0.ip(), req.headers()).to_string())
}

/// Routes the upload-only role may use (besides its own account under `/me`
/// and `/logout`): uploads, ingest and job status.
pub fn uploader_may(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    // BloodHound-compatible upload API (/api/v2/file-upload…).
    if path.trim_start_matches("/api/v2").starts_with("/file-upload") {
        return true;
    }
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    if p.starts_with("/me") || p == "/logout" {
        return true;
    }
    matches!(
        (method, p),
        (&Method::POST, "/upload")
            | (&Method::POST, "/ingest")
            | (&Method::GET, "/uploads")
            | (&Method::GET, "/jobs")
            | (&Method::GET, "/jobs/{id}")
            | (&Method::GET, "/agent/targets")
            | (&Method::POST, "/agent/upload")
    )
}

/// Minimum role for a route (`path` is the matched route template).
pub fn required_role(method: &axum::http::Method, path: &str) -> Role {
    use axum::http::Method;
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    if p.starts_with("/users") || p.starts_with("/audit") || p.starts_with("/settings") || p.starts_with("/database") || p.starts_with("/collectors") || p.starts_with("/collect/") || p.starts_with("/retention") || p.starts_with("/scim") || p.starts_with("/siem") || p == "/backup" || p == "/restore" {
        return Role::Admin;
    }
    // Notification channels, report schedules and alert rules hold webhook
    // targets and secrets: admin only. Alert history: analysts and up.
    // Checking for updates makes an outbound request: admin only (reading the result is for everyone).
    if p == "/updates/check" {
        return Role::Admin;
    }
    if p.starts_with("/notify") || p.starts_with("/schedules") || p.starts_with("/alerts/rules") {
        return Role::Admin;
    }
    if p == "/alerts" {
        return Role::Analyst;
    }
    // Ticket targets hold credentials: admin only to change or test.
    if p.starts_with("/tickets/targets") && method != Method::GET {
        return Role::Admin;
    }
    if (p == "/kind-styles" || p.ends_with("/custom-nodes") || p.starts_with("/extensions") || p.ends_with("/extensions")) && method != Method::GET {
        return Role::Admin;
    }
    if p == "/network" && method != Method::GET {
        return Role::Admin;
    }
    if p == "/path-costs" && method != Method::GET {
        return Role::Admin;
    }
    if method == Method::DELETE && p.starts_with("/posture/") {
        return Role::Admin;
    }
    if method == Method::GET || p.starts_with("/me") || p == "/logout" {
        return Role::Viewer;
    }
    // Read-only analysis that happens to take a request body.
    const ANALYSIS: &[&str] = &[
        "/query", "/query/{id}", "/query/compare", "/path", "/subgraph", "/nodes/resolve", "/nodes/filter", "/simulate", "/remediation-plan",
        "/zones/membership", "/report", "/remediation/commands", "/mcp",
    ];
    if ANALYSIS.contains(&p) {
        return Role::Viewer;
    }
    Role::Analyst
}

/// Non-GET routes that only read (queries, paths, simulations, generated
/// commands) or save a user's own scratch state (the fix list): not written
/// to the audit log, which records changes.
fn is_read_only_post(route: &str) -> bool {
    matches!(
        route,
        "/me/fixlist"
            | "/nodes/resolve"
            | "/nodes/filter"
            | "/subgraph"
            | "/path"
            | "/query"
            | "/query/compare"
            | "/zones/membership"
            | "/simulate"
            | "/remediation-plan"
            | "/remediation/commands"
    )
}

pub async fn require_auth(State(st): St, req: Request, next: Next) -> Response {
    let auth_header = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let signed = auth_header.starts_with(crate::hmac_auth::SCHEME);
    // A tool call of the MCP endpoint, made in-process for an account already
    // authenticated there (clients cannot set request extensions).
    let internal = req.extensions().get::<crate::mcp::InternalCall>().map(|c| c.0.clone());
    let (who, mut req) = if let Some(who) = internal {
        (who, req)
    } else if auth_header.to_ascii_lowercase().starts_with(crate::compat::BH_SCHEME) {
        match crate::compat::verify_bh_signature(&st, req).await {
            Ok(x) => x,
            Err(e) => return e.into_response(),
        }
    } else if signed {
        match crate::hmac_auth::authenticate(&st, req).await {
            Ok(x) => x,
            Err(e) => return e.into_response(),
        }
    } else {
        let Some(who) = bearer(&req).and_then(|t| st.auth.check(t)) else {
            return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        };
        (who, req)
    };
    let method = req.method().clone();
    let template = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| req.uri().path().to_string());
    // Nested routers see the path without the /api/v1 prefix; log the full one.
    let path = match req.uri().path() {
        p if p.starts_with("/api/v1") => p.to_string(),
        p => format!("/api/v1{p}"),
    };
    let ip = client_ip(&req);
    let need = required_role(&method, &template);
    let allowed = if who.role == Role::Uploader { uploader_may(&method, &template) } else { who.role >= need };
    let scope_ok = !who.scoped() || crate::view::scoped_may(&method, &template);
    if allowed && !scope_ok {
        st.audit.record(AuditEntry {
            ts: now_rfc3339(),
            user: who.username.clone(),
            role: who.role.as_str().into(),
            action: "denied".into(),
            method: method.to_string(),
            path,
            status: 403,
            ip,
            detail: Some("limited to environments".into()),
        });
        return ApiError::new(StatusCode::FORBIDDEN, "not available to accounts limited to some environments").into_response();
    }
    if !allowed {
        st.audit.record(AuditEntry {
            ts: now_rfc3339(),
            user: who.username.clone(),
            role: who.role.as_str().into(),
            action: "denied".into(),
            method: method.to_string(),
            path,
            status: 403,
            ip,
            detail: Some(format!("requires {}", need.as_str())),
        });
        let msg = if who.role == Role::Uploader {
            "upload-only accounts may only upload files and start an ingest".to_string()
        } else {
            format!("this action requires the {} role", need.as_str())
        };
        return ApiError::new(StatusCode::FORBIDDEN, msg).into_response();
    }
    req.extensions_mut().insert(who.clone());
    let resp = next.run(req).await;
    // Changes, plus reads that export credentials or the audit trail itself.
    let route = template.strip_prefix("/api/v1").unwrap_or(&template);
    let sensitive_read = matches!(route, "/backup" | "/audit");
    if (method != axum::http::Method::GET && !is_read_only_post(route)) || sensitive_read {
        let action = route.to_string();
        let handler_detail = resp.extensions().get::<crate::audit::AuditDetail>().map(|d| d.0.clone());
        st.audit.record(AuditEntry {
            ts: now_rfc3339(),
            user: who.username,
            role: who.role.as_str().into(),
            action: format!("{method} {action}"),
            method: method.to_string(),
            path,
            status: resp.status().as_u16(),
            ip,
            detail: match (handler_detail, who.via_token) {
                (Some(d), true) => Some(format!("{d}; api token")),
                (Some(d), false) => Some(d),
                (None, true) => Some("api token".into()),
                (None, false) => None,
            },
        });
    }
    resp
}

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
    /// Two-factor code or recovery code, for accounts with TOTP on.
    #[serde(default)]
    otp: Option<String>,
}

pub async fn login(State(st): St, req: Request) -> ApiResult {
    let ip = client_ip(&req);
    let body = axum::body::to_bytes(req.into_body(), 64 << 10).await.map_err(|_| ApiError::bad("body too large"))?;
    let r: LoginReq = serde_json::from_slice(&body).map_err(|e| ApiError::bad(format!("invalid login request: {e}")))?;
    let slot = crate::auth::login_slot()?;
    let st2 = st.clone();
    let ip2 = ip.clone();
    let (user, pass, otp) = (r.username.clone(), r.password, r.otp);
    // Argon2 is deliberately slow; keep it off the async workers.
    // Single sign-on policy may refuse password sign-in (see sso.rs).
    let res = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        st2.auth.login_with(&user, &pass, otp.as_deref(), ip2.as_deref(), |u| st2.sso.password_login_allowed(&st2.auth, u))
    })
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("login task: {e}")))?;
    let entry = |action: &str, status: u16, role: &str, detail: Option<String>| AuditEntry {
        ts: now_rfc3339(),
        user: crate::auth::audit_name(&r.username),
        role: role.into(),
        action: action.into(),
        method: "POST".into(),
        path: "/api/v1/login".into(),
        status,
        ip: ip.clone(),
        detail,
    };
    match res {
        Ok((token, who)) => {
            st.audit.record(entry("login", 200, who.role.as_str(), None));
            Ok(Json(json!({ "token": token, "username": who.username, "role": who.role })))
        }
        Err(LoginError::Locked(secs)) => {
            st.audit.record(entry("login-locked", 429, "", None));
            Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!("too many failed attempts; try again in {secs} s"),
            ))
        }
        Err(LoginError::PasswordDisabled) => {
            st.audit.record(entry("login-failed", 403, "", Some("password sign-in disabled by SSO policy".into())));
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "password sign-in is disabled for this account; use single sign-on",
            ))
        }
        Err(LoginError::MfaRequired) => Err(ApiError(StatusCode::UNAUTHORIZED, json!({"error": "two-factor code required", "mfa_required": true}))),
        Err(LoginError::MfaInvalid) => {
            st.audit.record(entry("login-failed", 401, "", Some("wrong two-factor code".into())));
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            Err(ApiError(StatusCode::UNAUTHORIZED, json!({"error": "invalid two-factor code", "mfa_required": true})))
        }
        Err(LoginError::Invalid) => {
            st.audit.record(entry("login-failed", 401, "", None));
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid username or password"))
        }
    }
}

pub async fn logout(State(st): St, req: Request) -> Json<Value> {
    if let Some(t) = bearer(&req) {
        st.auth.logout(t);
    }
    Json(json!({}))
}

// ------------------------------------------------------------- simple

pub const DEFAULT_QUERY_TIMEOUT_MS: u64 = 30_000;
pub const MAX_QUERY_TIMEOUT_MS: u64 = 300_000;

/// Readiness: this instance is the active one and serves requests (a
/// standby answers 503; see `crate::ha`). Loading data is not required.
pub async fn ready() -> Json<Value> {
    Json(json!({"status": "ready"}))
}

pub async fn health(State(st): St) -> Json<Value> {
    let (generation, snapshot_id) = st
        .graph
        .read()
        .as_ref()
        .map(|l| (l.generation, l.snapshot_id()))
        .unwrap_or((0, String::new()));
    Json(json!({
        "status": "ok",
        "graph_loaded": generation > 0,
        "generation": generation,
        "snapshot_id": snapshot_id,
        "version": env!("CARGO_PKG_VERSION"),
        "limits": {
            "max_query_limit": ch_query::MAX_LIMIT,
            "default_query_timeout_ms": DEFAULT_QUERY_TIMEOUT_MS,
            "max_query_timeout_ms": MAX_QUERY_TIMEOUT_MS,
            "upload_extensions": UPLOAD_EXTENSIONS,
            "max_upload_bytes": null,
        },
    }))
}

pub async fn stats(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> Json<Value> {
    let Ok(l) = crate::view::loaded(&st, &who) else {
        return Json(json!({"nodes":0,"edges":0,"tier0":0,"owned":0,"node_kinds":{},"edge_kinds":{},"loaded_at":null,"generation":0}));
    };
    let g = &l.graph;
    let (tier0, owned) = g
        .flags_column()
        .iter()
        .fold((0u64, 0u64), |(t, o), f| (t + (f & flags::TIER0 != 0) as u64, o + (f & flags::OWNED != 0) as u64));
    let map = |v: &[(String, u64)]| v.iter().map(|(k, c)| (k.clone(), json!(c))).collect::<serde_json::Map<_, _>>();
    Json(json!({
        "nodes": g.node_count(),
        "edges": g.edge_count(),
        "tier0": tier0,
        "owned": owned,
        "node_kinds": map(&l.node_kinds),
        "edge_kinds": map(&l.edge_kinds),
        "loaded_at": crate::rfc3339::format_rfc3339_seconds(l.loaded_at).to_string(),
        "generation": l.generation,
        "snapshot_id": l.snapshot_id(),
        "rebuild_recommended": l.scope == 0 && st.legacy_tier0.load(std::sync::atomic::Ordering::SeqCst),
    }))
}

pub async fn edge_kinds(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> Json<Value> {
    let (names, trav, counts): (Vec<String>, Vec<bool>, Vec<(String, u64)>) = match crate::view::loaded(&st, &who) {
        Ok(l) => (l.graph.meta().edge_kinds.clone(), l.graph.meta().traversable.clone(), l.edge_kinds.clone()),
        Err(_) => {
            let (n, t) = ch_model::builtin_kind_tables();
            (n, t, Vec::new())
        }
    };
    let count = |n: &str| counts.iter().find(|(k, _)| k == n).map(|c| c.1).unwrap_or(0);
    let described = crate::extensions::descriptions(&crate::extensions::load(&st));
    Json(Value::Array(
        names
            .into_iter()
            .zip(trav)
            .map(|(n, t)| {
                let help = ch_model::edge_help(&n)
                    .map(|h| json!({"description": h.description, "abuse": h.abuse, "remediation": h.remediation}))
                    .or_else(|| described.get(&n).map(|d| json!({"description": d, "abuse": "", "remediation": ""})));
                let composite = ch_ingest::postprocess::explain::is_composite(&n);
                json!({"name": n, "traversable": t, "category": ch_model::edge_category(&n), "count": count(&n), "help": help, "composite": composite})
            })
            .collect(),
    ))
}

pub async fn node_kinds(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> Json<Value> {
    let l = crate::view::loaded(&st, &who).ok();
    let counts = l.as_ref().map(|l| l.node_kinds.clone()).unwrap_or_default();
    let custom: Vec<String> = l.as_ref().map(|l| l.graph.custom_node_kinds().to_vec()).unwrap_or_default();
    drop(l);
    let count = |name: &str| counts.iter().find(|(n, _)| n == name).map(|c| c.1).unwrap_or(0);
    let mut out: Vec<Value> = NodeKind::ALL
        .iter()
        .map(|k| json!({"name": k.as_str(), "category": ch_model::node_category(*k), "count": count(k.as_str())}))
        .collect();
    out.extend(custom.iter().map(|k| json!({"name": k, "category": ch_model::custom_node_category(k), "count": count(k), "custom": true})));
    Json(Value::Array(out))
}

pub async fn queries() -> Json<Value> {
    Json(serde_json::to_value(ch_query::PREBUILT).unwrap_or(Value::Null))
}

// ------------------------------------------------------------- search

#[derive(Deserialize)]
pub struct SearchQ {
    q: String,
    kind: Option<String>,
    limit: Option<usize>,
}

pub async fn search(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Query(q): Query<SearchQ>) -> ApiResult {
    with_graph(st, who, move |g| {
        let limit = q.limit.unwrap_or(20).min(200);
        let kind = q.kind.as_deref().and_then(|k| g.raw_kind_of(k)).filter(|&k| k != NodeKind::Unknown as u8);
        // Exact name / objectid, then prefix matches, then substring matches
        // (each by name length, then name); case-insensitive. Substring
        // matches need the property columns, which load in the background
        // after a graph is installed; until then this is prefix-only.
        let ids = g.search_raw(&q.q, kind, limit);
        Ok(Json(Value::Array(ids.iter().map(|&i| node_json(g, i)).collect())))
    })
    .await
}

// ------------------------------------------------------- node filtering

#[derive(Deserialize)]
pub struct FilterReq {
    filter: ch_store::Filter,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Maximum nodes returned by one `/nodes/filter` page.
pub const MAX_FILTER_PAGE: usize = 10_000;

/// Nodes matching a property filter, in id order, paged.
pub async fn filter_nodes(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Json(r): Json<FilterReq>) -> ApiResult {
    with_graph(st, who, move |g| {
        let t = Instant::now();
        let hits = g.filter(&r.filter);
        let filter_ms = t.elapsed().as_secs_f64() * 1e3;
        let limit = r.limit.unwrap_or(100).min(MAX_FILTER_PAGE);
        let offset = r.offset.unwrap_or(0);
        let nodes: Vec<Value> = hits.iter().skip(offset).take(limit).map(|i| node_json(g, i)).collect();
        Ok(Json(json!({
            "total": hits.len(),
            "offset": offset,
            "nodes": nodes,
            "filter_ms": filter_ms,
            "elapsed_ms": t.elapsed().as_secs_f64() * 1e3,
        })))
    })
    .await
}

/// Property columns of the loaded graph (`null` while they are being built).
pub async fn columns(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> ApiResult {
    with_graph(st, who, move |g| {
        Ok(Json(match g.columns_ready() {
            None => json!({ "ready": false }),
            Some(c) => json!({ "ready": true, "origin": c.origin, "complete": c.complete(), "columns": c.info() }),
        }))
    })
    .await
}

// -------------------------------------------------------------- nodes

pub async fn node(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Path(id): Path<u32>) -> ApiResult {
    let marks = st.marks.lock().clone();
    with_graph(st, who, move |g| {
        check_id(g, id)?;
        let mut v = node_json(g, id);
        let oid = g.oid(id);
        let tier0_reason = if marks.tier0_add.iter().any(|o| o == oid) && g.has_flag(id, flags::TIER0) {
            Some("Marked Tier Zero by an operator.".to_string())
        } else {
            ch_ingest::postprocess::tier0_reason(g, id)
        };
        if let Some(o) = v.as_object_mut() {
            o.insert("tier0_reason".into(), json!(tier0_reason));
            o.insert("tier0_unmarked".into(), json!(marks.tier0_remove.iter().any(|o| o == oid)));
            o.insert("tier0_builtin".into(), json!(ch_model::is_well_known_tier0(oid)));
        }
        let props: Value = serde_json::from_str(g.props(id)).unwrap_or_else(|_| json!({}));
        let f = g.flags(id);
        let flag_names: Vec<&str> = [
            (flags::ENABLED, "enabled"),
            (flags::TIER0, "tier0"),
            (flags::OWNED, "owned"),
            (flags::ADMINCOUNT, "admincount"),
            (flags::HIGHVALUE, "highvalue"),
            (flags::UNCONSTRAINED_DELEGATION, "unconstraineddelegation"),
            (flags::DONT_REQ_PREAUTH, "dontreqpreauth"),
            (flags::HAS_SPN, "hasspn"),
            (flags::TIER1, "tier1"),
            (flags::TIER2, "tier2"),
            (flags::WEAK_PASSWORD, "weakpassword"),
            (flags::EMPTY_PASSWORD, "emptypassword"),
            (flags::LM_HASH, "lmhash"),
            (flags::REVERSIBLE_PASSWORD, "reversiblepassword"),
            (flags::GPP_PASSWORD, "gpppassword"),
            (flags::TIER0_DERIVED, "tier0_derived"),
            (flags::DISABLED, "disabled"),
        ]
        .into_iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| n)
        .collect();
        let count = |kinds: &[u16]| {
            let mut m = serde_json::Map::new();
            let mut c = vec![0u64; g.edge_kind_count()];
            for &k in kinds {
                c[k as usize] += 1;
            }
            for (k, n) in c.into_iter().enumerate().filter(|(_, n)| *n > 0) {
                m.insert(g.edge_kind_name(k as u16).to_string(), json!(n));
            }
            Value::Object(m)
        };
        let o = v.as_object_mut().expect("object");
        o.insert("properties".into(), props);
        o.insert("flags".into(), json!(flag_names));
        o.insert("in_degree".into(), json!(g.in_degree(id)));
        o.insert("out_degree".into(), json!(g.out_degree(id)));
        o.insert("edge_counts".into(), json!({ "out": count(g.out_edges(id).1), "in": count(g.in_edges(id).1) }));
        Ok(Json(v))
    })
    .await
}

#[derive(Deserialize)]
pub struct EdgesQ {
    dir: Option<String>,
    kind: Option<String>,
    limit: Option<usize>,
}

pub async fn node_edges(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Path(id): Path<u32>, Query(q): Query<EdgesQ>) -> ApiResult {
    with_graph(st, who, move |g| {
        let t = Instant::now();
        check_id(g, id)?;
        let limit = q.limit.unwrap_or(500).min(20_000);
        let out = match q.dir.as_deref().unwrap_or("out") {
            "out" => true,
            "in" => false,
            d => return Err(ApiError::bad(format!("dir must be 'in' or 'out', got '{d}'"))),
        };
        let kind = match &q.kind {
            Some(k) => Some(g.edge_kind_id(k).ok_or_else(|| ApiError::bad(format!("unknown edge kind '{k}'")))?),
            None => None,
        };
        let (ns, ks) = if out { g.out_edges(id) } else { g.in_edges(id) };
        let mut nodes = vec![id];
        let mut edges = Vec::new();
        let mut truncated = false;
        for (&n, &k) in ns.iter().zip(ks) {
            if kind.is_some_and(|x| x != k) {
                continue;
            }
            if edges.len() >= limit {
                truncated = true;
                break;
            }
            nodes.push(n);
            edges.push(if out { (id, n, k) } else { (n, id, k) });
        }
        nodes.sort_unstable();
        nodes.dedup();
        Ok(Json(graph_result(g, &nodes, &edges, &[], truncated, t)))
    })
    .await
}

#[derive(Deserialize)]
pub struct MarksReq {
    owned: Option<bool>,
    tier0: Option<bool>,
    /// The graph generation the node id was read from. Node ids are renumbered
    /// by every ingest: when given and no longer current, the mark is refused
    /// instead of landing on another object.
    generation: Option<u64>,
    /// Why the operator changed the mark; kept in the audit log. Required to
    /// remove a Tier Zero mark.
    reason: Option<String>,
    /// Confirms unmarking a built-in Tier Zero object (Domain Admins,
    /// Enterprise Admins, domain controllers, ...), which is refused otherwise.
    #[serde(default)]
    confirm_builtin: bool,
}

pub async fn mark(State(st): St, Path(id): Path<u32>, Json(r): Json<MarksReq>) -> Result<Response, ApiError> {
    let tier0_changed = r.tier0.is_some();
    let st2 = st.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(Json<Value>, String), ApiError> {
        let mut guard = st2.graph.write();
        let loaded = guard.as_mut().ok_or_else(ApiError::no_graph)?;
        if r.generation.is_some_and(|gen| gen != loaded.generation) {
            return Err(ApiError::new(StatusCode::CONFLICT, "the data was rebuilt since this object was loaded; reload and try again"));
        }
        let g = &mut loaded.graph;
        check_id(g, id)?;
        let oid = g.oid(id).to_string();
        let name = g.name(id).to_string();
        let reason = r.reason.as_deref().map(str::trim).filter(|w| !w.is_empty());
        if r.tier0 == Some(false) && g.has_flag(id, flags::TIER0) {
            if reason.is_none() {
                return Err(ApiError::bad("a reason is required to remove a Tier Zero mark"));
            }
            if ch_model::is_well_known_tier0(&oid) && !r.confirm_builtin {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("{name} is built-in Tier Zero: whoever controls it controls the domain whatever the mark says. Set confirm_builtin to unmark it anyway."),
                ));
            }
        }
        let ingest_root = st2.ingest_tier0_roots.read().get(id as usize / 64).is_some_and(|w| w >> (id % 64) & 1 == 1);
        let mut detail = Vec::new();
        let mut marks = st2.marks.lock();
        if let Some(o) = r.owned {
            let was = g.has_flag(id, flags::OWNED);
            g.set_flag(id, flags::OWNED, o);
            Marks::set(&mut marks.owned, &oid, o);
            detail.push(format!("owned {was} -> {o}"));
        }
        if let Some(t) = r.tier0 {
            let was = g.has_flag(id, flags::TIER0);
            let listed = |l: &[String]| l.iter().any(|x| x == &oid);
            // Group members, containers and linked GPOs follow every mark.
            // Before deriving again from the marks, the node goes back to its
            // own ingest state: a mark taken away must not leave its flag behind.
            let rederive = |g: &mut ch_store::Graph, marks: &Marks| {
                g.set_flag(id, flags::TIER0, ingest_root);
                reapply_tier0_marks(g, marks)
            };
            let mut changed;
            if t {
                // Marking an object you unmarked undoes the unmark: it is back
                // to the rules. Otherwise the mark is stored, unless ingest made
                // the object Tier Zero by a rule of its own (Domain Admins).
                let undo = listed(&marks.tier0_remove);
                Marks::set(&mut marks.tier0_remove, &oid, false);
                Marks::set(&mut marks.tier0_add, &oid, !undo && !ingest_root);
                changed = rederive(g, &marks);
                if !g.has_flag(id, flags::TIER0) {
                    // The rules no longer reach it (its group was unmarked).
                    Marks::set(&mut marks.tier0_add, &oid, true);
                    changed = rederive(g, &marks);
                }
            } else {
                // Unmarking an object you marked undoes the mark; if it is
                // still Tier Zero (through a group or a container), or was Tier
                // Zero without a mark of its own, the unmark is stored.
                let undo = listed(&marks.tier0_add);
                Marks::set(&mut marks.tier0_add, &oid, false);
                Marks::set(&mut marks.tier0_remove, &oid, !undo && was);
                changed = rederive(g, &marks);
                if g.has_flag(id, flags::TIER0) {
                    Marks::set(&mut marks.tier0_remove, &oid, true);
                    changed = rederive(g, &marks);
                }
            }
            let now = g.has_flag(id, flags::TIER0);
            loaded.tier0_cache = None;
            loaded.tier0_epoch += 1;
            detail.push(format!("tier0 {was} -> {now} ({changed} derived)"));
        }
        marks.save(&st2.marks_path())?;
        crate::view::invalidate(&st2);
        // Zone selectors can test `owned` and `tier0`.
        st2.zone_cache.lock().clear();
        let mut detail = format!("{name} ({oid}): {}", detail.join(", "));
        if let Some(why) = reason {
            detail.push_str(&format!("; reason: {}", why.chars().take(500).collect::<String>()));
        }
        Ok((Json(node_json(&loaded.graph, id)), detail))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if tier0_changed && res.is_ok() {
        // Findings depend on Tier Zero membership; recompute (no new posture snapshot).
        crate::analysis::start_analysis(&st, false);
    }
    let (body, detail) = res?;
    // The reason is free text: control characters dropped like every audit detail.
    Ok(crate::audit::json_with_detail(body.0, &detail))
}

/// Redo derived Tier Zero (role holders, group members, containers, linked
/// GPOs) from the current flags with the operator's marks: nodes marked Tier
/// Zero stay so, nodes unmarked are neither Tier Zero nor propagated through.
/// Returns how many nodes the derivation made Tier Zero.
pub(crate) fn reapply_tier0_marks(g: &mut ch_store::Graph, marks: &crate::state::Marks) -> u64 {
    let ids = |l: &[String]| -> ahash::AHashSet<u32> { l.iter().filter_map(|o| g.lookup(o)).collect() };
    let (keep, block) = (ids(&marks.tier0_add), ids(&marks.tier0_remove));
    for &b in &block {
        g.set_flag(b, flags::TIER0, false);
    }
    for &k in &keep {
        g.set_flag(k, flags::TIER0, true);
    }
    ch_ingest::postprocess::repropagate_tier0(g, &|i| keep.contains(&i), &|i| block.contains(&i))
}

/// Hints for a query that ran but probably did not ask what was meant:
/// habits from BloodHound that CHQL reads differently.
fn query_notices(query: &str, empty: bool) -> Vec<&'static str> {
    let q = query.to_ascii_lowercase();
    let mut out = Vec::new();
    if empty && q.contains("highvalue") {
        out.push("`highvalue` is BloodHound Legacy's flag, which current collectors rarely set. Tier Zero is `tier0` (n.tier0 = true), or system_tags CONTAINS 'admin_tier_0'.");
    }
    out
}

// --------------------------------------------------------------- path

#[derive(Deserialize)]
pub struct PathReq {
    from: IdOrName,
    to: Option<IdOrName>,
    #[serde(default)]
    to_tier0: bool,
    /// Target the nearest member of this zone (overrides `to` / `to_tier0`).
    to_zone: Option<String>,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    all_edges: bool,
    /// Return every shortest path (as one subgraph) instead of one.
    #[serde(default)]
    all: bool,
    /// Only paths the network conduits allow (docs/OT.md); returns one path.
    #[serde(default)]
    network: bool,
    /// `effort` / `stealth`: the cheapest path by edge cost instead of the
    /// fewest hops (`ch_engine::cost`); returns one path.
    #[serde(default)]
    cost: Option<String>,
    /// Ignore `HasSession` edges last seen more than this many days before the
    /// newest session time (0 / absent: every session).
    #[serde(default)]
    session_max_age_days: Option<u64>,
}

/// Applies a per-request session age limit (0 / `None`: none).
pub(crate) fn with_session_age(f: EdgeFilter, g: &Graph, days: Option<u64>) -> EdgeFilter {
    match days {
        Some(d) if d > 0 => f.session_max_age(g, d),
        _ => f,
    }
}

/// Edges drawn at most for `all: true`.
const ALL_PATHS_MAX_EDGES: usize = 2000;

pub async fn path(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Json(r): Json<PathReq>) -> ApiResult {
    let st2 = st.clone();
    with_loaded(st, who, move |l| {
        let (g, generation) = (&l.graph, l.generation);
        let t = Instant::now();
        let unified = st2.settings.lock().analysis.unified_tier0;
        let f = with_session_age(edge_filter(g, r.all_edges, &r.exclude)?.unified_tier0(unified), g, r.session_max_age_days);
        let src = resolve(g, &r.from)?;
        let targets = if let Some(zone) = &r.to_zone {
            crate::analysis::zone_members(&st2, l, zone)?.iter().copied().filter(|&x| x != src).collect()
        } else if r.to_tier0 {
            g.nodes_with_flag(flags::TIER0).into_iter().filter(|&x| x != src).collect()
        } else {
            let to = r.to.as_ref().ok_or_else(|| ApiError::bad("'to' is required unless to_tier0 is set"))?;
            vec![resolve(g, to)?]
        };
        if let Some(c) = &r.cost {
            let profile = ch_engine::cost::Profile::parse(c).ok_or_else(|| ApiError::bad("cost must be effort or stealth"))?;
            if r.all || r.network {
                return Err(ApiError::bad("cost cannot be combined with all or network"));
            }
            let model = ch_engine::cost::CostModel::new(g, profile, &crate::costs::overrides(&st2));
            let mut v = match ch_engine::cost::cheapest_path(g, &[src], &targets, &f, &model) {
                Some(p) => {
                    let edges: Vec<_> = p.nodes.windows(2).zip(&p.kinds).map(|(w, &k)| (w[0], w[1], k)).collect();
                    let mut v = graph_result(g, &p.nodes, &edges, std::slice::from_ref(&p.nodes), false, t);
                    v["hops"] = Value::Array(edges.iter().map(|&e| edge_json(g, e)).collect());
                    v["cost"] = json!({"profile": profile.as_str(), "total": p.total, "hop_costs": p.costs});
                    v
                }
                None => {
                    let mut v = graph_result(g, &[], &[], &[], false, t);
                    v["hops"] = json!([]);
                    v
                }
            };
            v["generation"] = json!(generation);
            return Ok(Json(v));
        }
        if r.network {
            let m = crate::network::model(&st2, g)?;
            let mut v = match ch_engine::net::net_shortest_path(g, &[src], &targets, &f, &m) {
                Some(p) => {
                    let edges: Vec<_> = p.nodes.windows(2).zip(&p.kinds).map(|(w, &k)| (w[0], w[1], k)).collect();
                    let mut v = graph_result(g, &p.nodes, &edges, std::slice::from_ref(&p.nodes), false, t);
                    v["hops"] = Value::Array(edges.iter().map(|&e| edge_json(g, e)).collect());
                    v["zones"] = Value::Array(
                        p.nodes
                            .iter()
                            .map(|&n| match m.zone_of[n as usize] {
                                ch_engine::net::NO_ZONE => Value::Null,
                                z => json!(m.zones[z as usize]),
                            })
                            .collect(),
                    );
                    v
                }
                None => {
                    let mut v = graph_result(g, &[], &[], &[], false, t);
                    v["hops"] = json!([]);
                    v
                }
            };
            v["network"] = json!(true);
            v["generation"] = json!(generation);
            return Ok(Json(v));
        }
        if r.all {
            let mut v = match ch_engine::all_shortest_paths(g, &[src], &targets, &f, ALL_PATHS_MAX_EDGES) {
                Some(a) => {
                    let one_edges: Vec<_> = a.one.nodes.windows(2).zip(&a.one.kinds).map(|(w, &k)| (w[0], w[1], k)).collect();
                    let mut v = graph_result(g, &a.nodes, &a.edges, std::slice::from_ref(&a.one.nodes), a.truncated, t);
                    v["hops"] = Value::Array(one_edges.iter().map(|&e| edge_json(g, e)).collect());
                    v["all_paths"] = json!({"length": a.length, "edges": a.edges.len(), "nodes": a.nodes.len(), "truncated": a.truncated});
                    v
                }
                None => {
                    let mut v = graph_result(g, &[], &[], &[], false, t);
                    v["hops"] = json!([]);
                    v
                }
            };
            v["generation"] = json!(generation);
            return Ok(Json(v));
        }
        let mut v = match shortest_path(g, &[src], &targets, &f) {
            Some(p) => {
                let edges: Vec<_> = p.nodes.windows(2).zip(&p.kinds).map(|(w, &k)| (w[0], w[1], k)).collect();
                let mut v = graph_result(g, &p.nodes, &edges, std::slice::from_ref(&p.nodes), false, t);
                v["hops"] = Value::Array(edges.iter().map(|&e| edge_json(g, e)).collect());
                v
            }
            None => {
                let mut v = graph_result(g, &[], &[], &[], false, t);
                v["hops"] = json!([]);
                v
            }
        };
        v["generation"] = json!(generation);
        Ok(Json(v))
    })
    .await
}

// -------------------------------------------------------------- tier0

#[derive(Deserialize)]
pub struct Tier0Q {
    top: Option<usize>,
    /// Ignore sessions older than this many days (not cached).
    session_max_age_days: Option<u64>,
}

/// Choke points whose `cut` is measured (one exposure analysis each).
pub const CHOKE_CUT_MAX: usize = 25;

/// A Tier Zero report as cached: choke points kept, report, compute time (ms)
/// and the `cut` of the first choke points.
pub type Tier0Cached = (usize, ch_engine::Tier0Report, f64, Vec<u64>);

/// For the first `n` choke points: the principals that lose every path to
/// `targets` when only that edge goes, under the same `allow` rule the report
/// was computed with (so `cut` and `exposed_principals` agree).
pub fn choke_cuts(g: &ch_store::Graph, targets: &[u32], rep: &ch_engine::Tier0Report, n: usize, allow: impl Fn(u32, u32, u16) -> bool + Sync) -> Vec<u64> {
    use rayon::prelude::*;
    rep.choke_points
        .par_iter()
        .take(n)
        .map(|c| {
            let without = ch_engine::exposure_analysis(g, targets, |s, d, k| !(s == c.src && d == c.dst && k == c.kind) && allow(s, d, k), 0, |_, _, _| true);
            rep.exposed_principals.saturating_sub(without.exposed_principals)
        })
        .collect()
}

/// Puts each choke point's `cut` into a `tier0_json` object.
pub fn add_cuts(out: &mut Value, cuts: &[u64]) {
    if let Some(cps) = out["choke_points"].as_array_mut() {
        for (cp, cut) in cps.iter_mut().zip(cuts) {
            cp["cut"] = json!(cut);
        }
    }
}

/// `/tier0` with its cuts, for one edge filter.
fn tier0_with_cuts(g: &ch_store::Graph, f: &EdgeFilter, top: usize) -> (ch_engine::Tier0Report, Vec<u64>) {
    let rep = tier0_analysis(g, f, top.max(25));
    let targets = g.nodes_with_flag(ch_model::flags::TIER0);
    let cuts = choke_cuts(g, &targets, &rep, CHOKE_CUT_MAX, |s, d, k| f.permits(g, s, d, k));
    (rep, cuts)
}

fn tier0_cached_json(g: &ch_store::Graph, c: &Tier0Cached, top: usize) -> Value {
    let mut out = tier0_json(g, &c.1, top, c.2);
    add_cuts(&mut out, &c.3);
    out
}

pub async fn tier0(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Query(q): Query<Tier0Q>) -> ApiResult {
    let top = q.top.unwrap_or(25).min(1000);
    let st2 = st.clone();
    if let Some(days) = q.session_max_age_days.filter(|&d| d > 0) {
        // A one-off analysis with a session age limit; the cache keeps the default report.
        return tokio::task::spawn_blocking(move || -> ApiResult {
            let t = Instant::now();
            let l = crate::view::loaded(&st2, &who)?;
            let g = &l.graph;
            let f = EdgeFilter::traversable(g).unified_tier0(st2.settings.lock().analysis.unified_tier0).session_max_age(g, days);
            let (rep, cuts) = tier0_with_cuts(g, &f, top);
            let mut out = tier0_json(g, &rep, top, t.elapsed().as_secs_f64() * 1e3);
            add_cuts(&mut out, &cuts);
            out["session_max_age_days"] = json!(days);
            Ok(Json(out))
        })
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    tokio::task::spawn_blocking(move || -> ApiResult {
        if who.scoped() {
            // An environment view keeps its own cache.
            let l = crate::view::loaded(&st2, &who)?;
            let v = l.view().expect("scoped principals get a view").clone();
            drop(l);
            if let Some(c) = &*v.tier0.lock() {
                if c.0 >= top {
                    return Ok(Json(tier0_cached_json(&v.loaded.graph, c, top)));
                }
            }
            let t = Instant::now();
            let g = &v.loaded.graph;
            let f = EdgeFilter::traversable(g).unified_tier0(st2.settings.lock().analysis.unified_tier0);
            let (rep, cuts) = tier0_with_cuts(g, &f, top);
            let c: Tier0Cached = (top.max(25), rep, t.elapsed().as_secs_f64() * 1e3, cuts);
            let out = tier0_cached_json(g, &c, top);
            *v.tier0.lock() = Some(c);
            return Ok(Json(out));
        }
        // Fast path: cached report with enough choke points.
        {
            let guard = st2.graph.read_recursive();
            let l = guard.as_ref().ok_or_else(ApiError::no_graph)?;
            if let Some(c) = &l.tier0_cache {
                if c.0 >= top {
                    return Ok(Json(tier0_cached_json(&l.graph, c, top)));
                }
            }
        }
        let t = Instant::now();
        let (c, out, generation, epoch) = {
            let guard = st2.graph.read_recursive();
            let l = guard.as_ref().ok_or_else(ApiError::no_graph)?;
            let g = &l.graph;
            let f = EdgeFilter::traversable(g).unified_tier0(st2.settings.lock().analysis.unified_tier0);
            let (rep, cuts) = tier0_with_cuts(g, &f, top);
            let c: Tier0Cached = (top.max(25), rep, t.elapsed().as_secs_f64() * 1e3, cuts);
            let out = tier0_cached_json(g, &c, top);
            (c, out, l.generation, l.tier0_epoch)
        };
        // The answer is for the graph it was computed on. It is kept only if
        // no ingest or mark came in meanwhile: node ids and Tier Zero differ after one.
        let mut guard = st2.graph.write();
        if let Some(l) = guard.as_mut().filter(|l| l.generation == generation && l.tier0_epoch == epoch) {
            l.tier0_cache = Some(c);
        }
        Ok(Json(out))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

pub fn tier0_json(g: &Graph, r: &ch_engine::Tier0Report, top: usize, ms: f64) -> Value {
    json!({
        "tier0_nodes": r.tier0_nodes,
        "max_depth": r.max_depth,
        "exposed_principals": r.exposed_principals,
        "total_principals": r.total_principals,
        "exposure": r.exposure,
        "choke_points": r.choke_points.iter().take(top).map(|c| json!({
            "src": node_json(g, c.src), "dst": node_json(g, c.dst),
            "kind": g.edge_kind_name(c.kind), "flow": c.flow,
        })).collect::<Vec<_>>(),
        "elapsed_ms": ms,
    })
}

// -------------------------------------------------------------- query

#[derive(Deserialize)]
pub struct QueryReq {
    query: String,
    limit: Option<usize>,
    timeout_ms: Option<u64>,
    query_id: Option<String>,
    /// Run against a kept past graph (a snapshot id) instead of the current one.
    #[serde(default)]
    snapshot: Option<String>,
}

/// A CHQL error as an API error (408 timeout, 409 cancelled, else 400).
pub(crate) fn query_error(e: ch_query::QueryError) -> ApiError {
    let status = match e.code {
        "timeout" => StatusCode::REQUEST_TIMEOUT,
        "cancelled" => StatusCode::CONFLICT,
        _ => StatusCode::BAD_REQUEST,
    };
    ApiError(status, json!({ "error": e.message, "position": e.position, "code": e.code }))
}

/// Ordered hops for each path, picking the result edge for each consecutive pair.
fn path_hops(g: &Graph, paths: &[Vec<u32>], edges: &[(u32, u32, u16)]) -> Value {
    let mut by_pair: ahash::AHashMap<(u32, u32), u16> = ahash::AHashMap::new();
    for &(s, d, k) in edges {
        by_pair.entry((s, d)).or_insert(k);
    }
    Value::Array(
        paths
            .iter()
            .map(|p| {
                Value::Array(
                    p.windows(2)
                        .map(|w| {
                            // Paths follow pattern direction; an `<-` hop is stored reversed.
                            match (by_pair.get(&(w[0], w[1])), by_pair.get(&(w[1], w[0]))) {
                                (Some(&k), _) => edge_json(g, (w[0], w[1], k)),
                                (None, Some(&k)) => edge_json(g, (w[1], w[0], k)),
                                _ => json!({"src": w[0], "dst": w[1], "kind": null}),
                            }
                        })
                        .collect(),
                )
            })
            .collect(),
    )
}

/// Running queries by `(user, client-chosen id)`, numbered: a user can send
/// the same id again before the first query ends.
pub type Running = ahash::AHashMap<(String, String), Vec<(u64, ch_query::Cancel)>>;

/// Removes a query from the running registry when the request ends.
struct RunningGuard(Arc<AppState>, Option<((String, String), u64)>);

impl RunningGuard {
    fn new(st: &Arc<AppState>, user: &str, id: Option<&str>, cancel: &ch_query::Cancel) -> RunningGuard {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let entry = id.map(|id| {
            let (key, n) = ((user.to_string(), id.to_string()), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            st.running.lock().entry(key.clone()).or_default().push((n, cancel.clone()));
            (key, n)
        });
        RunningGuard(st.clone(), entry)
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if let Some((key, n)) = &self.1 {
            let mut m = self.0.running.lock();
            if let Some(v) = m.get_mut(key) {
                v.retain(|(x, _)| x != n);
                if v.is_empty() {
                    m.remove(key);
                }
            }
        }
    }
}

/// Stop `user`'s queries with this id, or for an admin without one anybody's.
fn cancel_running(m: &Running, user: &str, admin: bool, id: &str) -> bool {
    let mut found: Vec<_> = m.get(&(user.to_string(), id.to_string())).into_iter().flatten().collect();
    if found.is_empty() && admin {
        found = m.iter().filter(|((_, i), _)| i == id).flat_map(|(_, v)| v).collect();
    }
    found.iter().for_each(|(_, c)| c.cancel());
    !found.is_empty()
}

pub async fn query(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Json(r): Json<QueryReq>) -> ApiResult {
    if r.query_id.as_ref().is_some_and(|id| id.is_empty() || id.len() > 64) {
        return Err(ApiError::bad("query_id must be 1-64 characters"));
    }
    let timeout = r.timeout_ms.unwrap_or(DEFAULT_QUERY_TIMEOUT_MS).clamp(1, MAX_QUERY_TIMEOUT_MS);
    let cancel = ch_query::Cancel::new(Some(std::time::Duration::from_millis(timeout)));
    let guard = RunningGuard::new(&st, &who.username, r.query_id.as_deref(), &cancel);
    // cheapestPath / stealthiestPath / cost() use the admin's path-cost overrides.
    let opts = ch_query::ExecOptions { costs: Some(std::sync::Arc::new(crate::costs::overrides(&st))), ..Default::default() };
    let active = st.graph.read_recursive().as_ref().map(|l| l.snapshot_id());
    let past = r.snapshot.clone().filter(|s| Some(s) != active.as_ref());
    let run = move |g: &Graph, generation: Option<u64>| -> ApiResult {
        let t = Instant::now();
        let res = ch_query::run_opts(g, &r.query, r.limit.unwrap_or(1000), ch_query::MAX_LIMIT, &cancel, &opts).map_err(query_error)?;
        let mut v = graph_result(g, &res.nodes, &res.edges, &res.paths, res.truncated, Instant::now());
        let o = v.as_object_mut().expect("object");
        // The query's own LIMIT, so a result cut by it is not shown as truncated.
        o.insert("query_limit".into(), json!(ch_query::parse_syntax(&r.query).ok().and_then(|q| q.limit())));
        if !res.columns.is_empty() {
            o.insert("columns".into(), json!(res.columns));
            o.insert("rows".into(), json!(res.rows));
        }
        if !res.paths.is_empty() {
            o.insert("path_hops".into(), path_hops(g, &res.paths, &res.edges));
        }
        o.insert("elapsed_ms".into(), json!(t.elapsed().as_secs_f64() * 1e3));
        let notices = query_notices(&r.query, res.nodes.is_empty() && res.rows.is_empty());
        if !notices.is_empty() {
            o.insert("notices".into(), json!(notices));
        }
        match generation {
            Some(gen) => o.insert("generation".into(), json!(gen)),
            None => o.insert("snapshot".into(), json!(r.snapshot)),
        };
        Ok(Json(v))
    };
    let res = match past {
        None => with_graph_gen(st, who, move |g, generation| run(g, Some(generation))).await,
        Some(id) => tokio::task::spawn_blocking(move || {
            let l = crate::history::loaded(&st, &id, &who)?;
            run(&l.graph, None)
        })
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    };
    drop(guard);
    res
}

#[derive(Deserialize)]
pub struct ResolveReq {
    objectids: Vec<String>,
}

/// Bulk objectid → Node (unknown ids omitted; more than 5000 are refused, so
/// that a caller cannot take the ones left out for objects that are gone).
pub async fn resolve_nodes(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Json(r): Json<ResolveReq>) -> ApiResult {
    if r.objectids.len() > 5000 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "at most 5000 objectids per request"));
    }
    with_graph(st, who, move |g| {
        Ok(Json(Value::Array(
            r.objectids.iter().filter_map(|o| g.lookup(o)).map(|id| node_json(g, id)).collect(),
        )))
    })
    .await
}

#[derive(Deserialize)]
pub struct CompositionQ {
    src: u32,
    dst: u32,
    kind: String,
}

/// Why a derived edge exists: the collected edges and facts it was built from
/// (`ch_ingest::postprocess::explain`). GraphResult plus `edge`, `notes` and
/// `complete`.
pub async fn edge_composition(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Query(q): Query<CompositionQ>) -> ApiResult {
    with_graph_gen(st, who, move |g, generation| {
        let t = Instant::now();
        if !ch_ingest::postprocess::explain::is_composite(&q.kind) {
            return Err(ApiError::bad(format!("{} is not a derived edge kind", q.kind)));
        }
        let k = g.edge_kind_id(&q.kind).ok_or_else(|| ApiError::not_found("edge not found"))?;
        let c = ch_ingest::postprocess::explain::compose(g, q.src, q.dst, k).ok_or_else(|| ApiError::not_found("edge not found"))?;
        let mut v = graph_result(g, &c.nodes, &c.edges, &[], false, t);
        v["edge"] = edge_json(g, (q.src, q.dst, k));
        v["notes"] = json!(c.notes);
        v["complete"] = json!(c.complete);
        v["generation"] = json!(generation);
        Ok(Json(v))
    })
    .await
}

#[derive(Deserialize)]
pub struct SessionQ {
    src: u32,
    dst: u32,
}

/// When and how the `src -HasSession-> dst` session was seen (`sessions.bin`).
/// 404 when the graph holds no record of it (older graphs, or no such edge).
pub async fn edge_session(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Query(q): Query<SessionQ>) -> ApiResult {
    with_graph_gen(st, who, move |g, generation| {
        let m = g.session(q.src, q.dst).ok_or_else(|| ApiError::not_found("no session record for this edge"))?;
        let time = |t: i64| if t > 0 { json!(ch_ingest::merge::rfc3339(t)) } else { Value::Null };
        Ok(Json(json!({
            "src": m.computer,
            "dst": m.user,
            "first_seen": time(m.first_seen),
            "last_seen": time(m.last_seen),
            "sources": ch_store::session_source::names(m.sources),
            "logon_types": (0..16u16).filter(|t| m.logon_types & (1 << t) != 0).collect::<Vec<_>>(),
            "generation": generation,
        })))
    })
    .await
}

#[derive(Deserialize)]
pub struct SubgraphReq {
    ids: Vec<u32>,
}

/// The given nodes plus every edge (any kind) among them. Max 5000 ids.
pub async fn subgraph(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Json(r): Json<SubgraphReq>) -> ApiResult {
    with_graph_gen(st, who, move |g, generation| {
        let t = Instant::now();
        let mut ids: Vec<u32> = r.ids.into_iter().filter(|&i| (i as usize) < g.node_count()).take(5000).collect();
        ids.sort_unstable();
        ids.dedup();
        let set: ahash::AHashSet<u32> = ids.iter().copied().collect();
        let mut edges = Vec::new();
        for &u in &ids {
            let (ds, ks) = g.out_edges(u);
            for (&v, &k) in ds.iter().zip(ks) {
                if set.contains(&v) {
                    edges.push((u, v, k));
                }
            }
        }
        let mut v = graph_result(g, &ids, &edges, &[], false, t);
        v["generation"] = json!(generation);
        Ok(Json(v))
    })
    .await
}

pub async fn cancel_query(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Path(id): Path<String>) -> Json<Value> {
    let admin = who.role == crate::auth::Role::Admin;
    let found = cancel_running(&st.running.lock(), &who.username, admin, &id);
    Json(json!({ "cancelled": found }))
}

// ------------------------------------------------------------ batch nodes

#[derive(Deserialize)]
pub struct NodesQ {
    ids: String,
}

pub async fn nodes_batch(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, Query(q): Query<NodesQ>) -> ApiResult {
    with_graph(st, who, move |g| {
        let ids: Vec<u32> = q
            .ids
            .split(',')
            .filter_map(|s| s.trim().parse::<u32>().ok())
            .filter(|&id| (id as usize) < g.node_count())
            .take(5000)
            .collect();
        Ok(Json(Value::Array(ids.iter().map(|&i| node_json(g, i)).collect())))
    })
    .await
}

// ---------------------------------------------------------- saved queries

#[derive(Deserialize)]
pub struct SavedReq {
    name: String,
    category: Option<String>,
    description: Option<String>,
    query: String,
}

fn validate_saved(r: &SavedReq) -> Result<(), ApiError> {
    if r.name.trim().is_empty() || r.name.len() > 200 {
        return Err(ApiError::bad("name must be 1-200 characters"));
    }
    if r.query.len() > 20_000 {
        return Err(ApiError::bad("query is too long"));
    }
    ch_query::parse_syntax(&r.query).map_err(|e| {
        ApiError(StatusCode::BAD_REQUEST, json!({ "error": e.message, "position": e.position, "code": e.code }))
    })?;
    Ok(())
}

pub async fn list_saved(State(st): St) -> Json<Value> {
    Json(serde_json::to_value(&*st.saved.lock()).unwrap_or(Value::Null))
}

pub async fn create_saved(State(st): St, Json(r): Json<SavedReq>) -> ApiResult {
    validate_saved(&r)?;
    let now = now_rfc3339();
    let item = crate::state::SavedQuery {
        id: format!("q-{}", crate::auth::random_hex(8)),
        name: r.name.trim().to_string(),
        category: r.category.filter(|c| !c.trim().is_empty()).unwrap_or_else(|| "Custom".into()),
        description: r.description.unwrap_or_default(),
        query: r.query,
        created_at: now.clone(),
        updated_at: now,
    };
    let mut saved = st.saved.lock();
    saved.push(item.clone());
    crate::state::store_saved(&st.saved_path(), &saved)?;
    Ok(Json(serde_json::to_value(item).unwrap_or(Value::Null)))
}

pub async fn update_saved(State(st): St, Path(id): Path<String>, Json(r): Json<SavedReq>) -> ApiResult {
    validate_saved(&r)?;
    let mut saved = st.saved.lock();
    let item = saved.iter_mut().find(|s| s.id == id).ok_or_else(|| ApiError::not_found(format!("no saved query '{id}'")))?;
    item.name = r.name.trim().to_string();
    item.category = r.category.filter(|c| !c.trim().is_empty()).unwrap_or_else(|| "Custom".into());
    item.description = r.description.unwrap_or_default();
    item.query = r.query;
    item.updated_at = now_rfc3339();
    let out = serde_json::to_value(&*item).unwrap_or(Value::Null);
    crate::state::store_saved(&st.saved_path(), &saved)?;
    Ok(Json(out))
}

pub async fn delete_saved(State(st): St, Path(id): Path<String>) -> ApiResult {
    let mut saved = st.saved.lock();
    let before = saved.len();
    saved.retain(|s| s.id != id);
    if saved.len() == before {
        return Err(ApiError::not_found(format!("no saved query '{id}'")));
    }
    crate::state::store_saved(&st.saved_path(), &saved)?;
    Ok(Json(json!({})))
}

// ------------------------------------------------------------ uploads

/// Accepted upload extensions: collector JSON / zips, LDIF (ldapsearch,
/// ldifde, gzip), AD Explorer snapshots, Defender CSV and DSInternals password
/// quality reports (`.txt`, checked by [`upload_content_ok`]).
pub const UPLOAD_EXTENSIONS: &[&str] = &[".json", ".zip", ".ldif", ".ldf", ".ldif.gz", ".dat", ".csv", ".txt"];

/// A `.txt` upload must be a DSInternals password quality report; other
/// kinds are checked by ingest.
pub fn upload_content_ok(name: &str, path: &std::path::Path) -> bool {
    !name.to_ascii_lowercase().ends_with(".txt") || ch_ingest::passwords::sniff_file(path)
}

/// Keep only a safe base file name with an accepted extension. Names that
/// lose non-ASCII characters get a short hash of the original, so two of them
/// (two cities in Cyrillic, say) do not become the same file.
pub fn sanitize_upload_name(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next()?.trim();
    let clean: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect();
    let lower = clean.to_ascii_lowercase();
    let ok = UPLOAD_EXTENSIONS.iter().any(|x| lower.ends_with(x)) && !clean.starts_with('.') && clean.len() <= 200;
    if !ok {
        return None;
    }
    Some(if base.is_ascii() { clean } else { with_hash(&clean, base) })
}

/// `name` with a short hash of `of` before its extension.
fn with_hash(name: &str, of: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let ext = UPLOAD_EXTENSIONS.iter().filter(|x| lower.ends_with(*x)).map(|x| x.len()).max().unwrap_or(0);
    let (stem, ext) = name.split_at(name.len() - ext);
    format!("{}-{}{ext}", &stem[..stem.len().min(180)], &crate::auth::sha256_hex(of)[..8])
}

/// [`sanitize_upload_name`] for one file of an upload whose other files are
/// already stored as `taken`: a different file never replaces one of them.
pub(crate) fn free_upload_name(raw: &str, taken: &[String]) -> Option<String> {
    let name = sanitize_upload_name(raw)?;
    let is_taken = |n: &str| taken.iter().any(|t| t.eq_ignore_ascii_case(n));
    if !is_taken(&name) {
        return Some(name);
    }
    let hashed = with_hash(&name, raw);
    if !is_taken(&hashed) {
        return Some(hashed);
    }
    (2..).map(|i| with_hash(&name, &format!("{raw} {i}"))).find(|n| !is_taken(n))
}

pub async fn upload(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>, mut mp: Multipart) -> Result<Response, ApiError> {
    use tokio::io::AsyncWriteExt;
    let dir = st.uploads_dir();
    let mut saved = Vec::new();
    while let Some(mut field) = mp.next_field().await.map_err(|e| ApiError::bad(e.to_string()))? {
        let Some(raw) = field.file_name().map(str::to_string) else { continue };
        let name = free_upload_name(&raw, &saved)
            .ok_or_else(|| {
                ApiError::bad(format!("'{raw}': accepted files are {}", UPLOAD_EXTENSIONS.join(", ")))
            })?;
        let part = crate::state::Part::new(&dir);
        let tmp = &part.0;
        let mut f = tokio::fs::File::create(tmp).await.map_err(|e| anyhow::anyhow!(e))?;
        while let Some(chunk) = field.chunk().await.map_err(|e| ApiError::bad(e.to_string()))? {
            f.write_all(&chunk).await.map_err(|e| anyhow::anyhow!(e))?;
        }
        f.flush().await.map_err(|e| anyhow::anyhow!(e))?;
        drop(f);
        if !upload_content_ok(&name, tmp) {
            return Err(ApiError::bad(format!("'{raw}': a .txt upload must be a DSInternals Test-PasswordQuality report")));
        }
        tokio::fs::rename(tmp, dir.join(&name)).await.map_err(|e| anyhow::anyhow!(e))?;
        saved.push(name);
    }
    if saved.is_empty() {
        return Err(ApiError::bad("no files in upload (multipart field 'files')"));
    }
    crate::collectors::record_upload(&st, &who.username, &saved);
    let detail = format!("uploaded {}", saved.join(", "));
    Ok(crate::audit::json_with_detail(json!({ "uploaded": saved }), &detail))
}

/// The `ingest` provenance object of the loaded graph's `meta.json`.
fn ingest_meta(st: &AppState) -> Option<Value> {
    st.graph.read_recursive().as_ref().and_then(|l| l.graph.meta().ingest.clone())
}

/// `GET /sources`: merge policy, counters and the source manifest of the
/// loaded graph (`null` fields for graphs built before provenance existed).
pub async fn sources(State(st): St) -> Json<Value> {
    let m = ingest_meta(&st);
    let generation = st.graph.read_recursive().as_ref().map_or(0, |l| l.generation);
    let get = |k: &str| m.as_ref().and_then(|m| m.get(k)).cloned().unwrap_or(Value::Null);
    Json(json!({
        "generation": generation,
        "merge_policy": get("merge_policy"),
        "superseded_objects": get("superseded_objects"),
        "superseded_edges": get("superseded_edges"),
        "sources": m.as_ref().and_then(|m| m.get("sources")).cloned().unwrap_or_else(|| json!([])),
    }))
}

pub async fn list_uploads(State(st): St) -> ApiResult {
    // Sources of the loaded graph by top-level upload file.
    let mut by_file: std::collections::HashMap<String, Vec<Value>> = std::collections::HashMap::new();
    if let Some(Value::Array(srcs)) = ingest_meta(&st).and_then(|m| m.get("sources").cloned()) {
        for s in srcs {
            if let Some(f) = s.get("file").and_then(Value::as_str) {
                by_file.entry(f.to_string()).or_default().push(s);
            }
        }
    }
    let mut out = Vec::new();
    let mut rd = tokio::fs::read_dir(st.uploads_dir()).await.map_err(|e| anyhow::anyhow!(e))?;
    while let Some(e) = rd.next_entry().await.map_err(|e| anyhow::anyhow!(e))? {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let md = e.metadata().await.map_err(|e| anyhow::anyhow!(e))?;
        if !md.is_file() {
            continue;
        }
        let at = md.modified().map(|t| crate::rfc3339::format_rfc3339_seconds(t).to_string()).ok();
        let sources = by_file.remove(&name);
        out.push(json!({
            "name": name,
            "size": md.len(),
            "uploaded_at": at,
            "in_graph": sources.is_some(),
            "sources": sources.unwrap_or_default(),
        }));
    }
    out.sort_by(|a, b| b["uploaded_at"].as_str().cmp(&a["uploaded_at"].as_str()));
    Ok(Json(Value::Array(out)))
}

pub async fn delete_upload(State(st): St, Path(name): Path<String>) -> ApiResult {
    let clean = sanitize_upload_name(&name).filter(|c| *c == name).ok_or_else(|| ApiError::bad("invalid upload name"))?;
    let path = st.uploads_dir().join(clean);
    tokio::fs::remove_file(&path).await.map_err(|_| ApiError::not_found(format!("no upload named '{name}'")))?;
    Ok(Json(json!({})))
}

// --------------------------------------------------------------- jobs

pub async fn start_ingest(State(st): St) -> ApiResult {
    let id = queue_ingest(&st, "manual")?;
    Ok(Json(json!({ "job_id": id })))
}

/// Queue an ingest of everything in the uploads directory.
pub fn queue_ingest(st: &Arc<AppState>, trigger: &str) -> Result<String, ApiError> {
    enqueue(st, trigger, false)
}

/// Queue an ingest, or when one is running have another start after it
/// (`None`): it may already have read the uploads.
pub fn queue_ingest_or_later(st: &Arc<AppState>, trigger: &str) -> Option<String> {
    enqueue(st, trigger, true).ok()
}

fn busy(st: &AppState, jobs: &[Job]) -> Result<(), ApiError> {
    if jobs.iter().any(|j| j.state == "queued" || j.state == "running") {
        return Err(ApiError::new(StatusCode::CONFLICT, "an ingest job is already running"));
    }
    if st.ingest_hold.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(ApiError::new(StatusCode::CONFLICT, "the stored data is being changed; try again in a moment"));
    }
    Ok(())
}

/// Keeps ingests from starting until dropped; those asked for with
/// [`queue_ingest_or_later`] start then.
pub struct IngestHold(Arc<AppState>);

/// `409` while an ingest runs or somebody else holds them.
pub fn hold_ingest(st: &Arc<AppState>) -> Result<IngestHold, ApiError> {
    let jobs = st.jobs.lock();
    busy(st, &jobs)?;
    st.ingest_hold.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(IngestHold(st.clone()))
}

impl Drop for IngestHold {
    fn drop(&mut self) {
        let again = {
            let _jobs = self.0.jobs.lock();
            self.0.ingest_hold.store(false, std::sync::atomic::Ordering::SeqCst);
            self.0.ingest_rerun.swap(false, std::sync::atomic::Ordering::SeqCst)
        };
        if again {
            queue_ingest_or_later(&self.0, "agent");
        }
    }
}

fn enqueue(st: &Arc<AppState>, trigger: &str, later: bool) -> Result<String, ApiError> {
    let id = {
        let mut jobs = st.jobs.lock();
        if let Err(e) = busy(st, &jobs) {
            if later {
                // Under the lock the running job ends with: it cannot miss this.
                st.ingest_rerun.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            return Err(e);
        }
        let mut seq = st.job_seq.lock();
        *seq += 1;
        let id = format!("j-{}", *seq);
        jobs.insert(
            0,
            Job {
                id: id.clone(),
                state: "queued",
                phase: "queued",
                percent: 0,
                created_at: now_rfc3339(),
                started_at: None,
                finished_at: None,
                message: "queued".into(),
                report: None,
                trigger: trigger.to_string(),
            },
        );
        jobs.truncate(50);
        id
    };
    let st2 = st.clone();
    let job_id = id.clone();
    std::thread::spawn(move || run_ingest_job(st2, job_id));
    Ok(id)
}

fn update_job(st: &AppState, id: &str, f: impl FnOnce(&mut Job)) {
    if let Some(j) = st.jobs.lock().iter_mut().find(|j| j.id == id) {
        f(j);
    }
}

fn run_ingest_job(st: Arc<AppState>, id: String) {
    update_job(&st, &id, |j| {
        j.state = "running";
        j.started_at = Some(now_rfc3339());
        j.message = "parsing collector files".into();
    });
    let t = Instant::now();
    let progress = |phase: &'static str, percent: u8| {
        update_job(&st, &id, |j| {
            j.phase = phase;
            j.percent = percent.min(99);
            j.message = format!("{phase}…");
        })
    };
    let ingest = || -> anyhow::Result<Value> {
        let opts = st.settings.lock().ingest.options();
        crate::state::at(&st, "ingest");
        let built = ch_ingest::build_graph_with_progress(&[st.uploads_dir()], &opts, &progress)?;
        // Extension schemas among the uploads apply to this graph already.
        let schema_notes = crate::extensions::install_uploaded(&st, &built.ingest.extension_schemas);
        progress("writing", 88);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let dir: PathBuf = st.graphs_dir().join(format!("g-{stamp:015}"));
        let writing = st.graph_write.lock();
        let (nodes, edges) = (built.graph.node_count(), built.graph.edge_count());
        let written = built.graph.write(&dir);
        drop(built.graph);
        progress("loading", 96);
        let g = match written.and_then(|_| Graph::open(&dir)) {
            Ok(g) => g,
            Err(e) => {
                // Half a graph helps nobody and can fill the disk.
                let _ = std::fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        st.install(g, dir);
        drop(writing);
        crate::state::warm_columns(&st);
        crate::analysis::start_analysis(&st, true);
        Ok(json!({
            "files": built.ingest.files,
            "records": built.ingest.records,
            "nodes": nodes,
            "edges": edges,
            "parse_errors": built.ingest.parse_errors,
            "first_error": built.ingest.first_error,
            "derived": built.post.passes,
            "merge_policy": built.ingest.merge_policy,
            "superseded_objects": built.ingest.superseded_objects,
            "superseded_edges": built.ingest.superseded_edges,
            "sources": built.ingest.sources.len(),
            "extension_schemas": schema_notes,
            "passwords": built.post.passwords,
            "sysvol": built.post.sysvol,
            "seconds": t.elapsed().as_secs_f64(),
        }))
    };
    // A panic fails this job; left "running" it would block every later one.
    let result = crate::state::no_panic(ingest).unwrap_or_else(|e| Err(anyhow::anyhow!(e)));
    let mut jobs = st.jobs.lock();
    if let Some(j) = jobs.iter_mut().find(|j| j.id == id) {
        j.finished_at = Some(now_rfc3339());
        match result {
            Ok(rep) => {
                j.state = "done";
                j.phase = "done";
                j.percent = 100;
                let n = |k: &str| thousands(rep[k].as_u64().unwrap_or(0));
                j.message = format!("ingested {} nodes / {} edges in {:.1}s", n("nodes"), n("edges"), rep["seconds"].as_f64().unwrap_or(0.0));
                if let Some(pw) = rep["passwords"].as_object() {
                    let c = |k: &str| thousands(pw.get(k).and_then(Value::as_u64).unwrap_or(0));
                    j.message += &format!("; password audit: {} accounts matched, {} names not matched", c("accounts"), c("unmatched"));
                }
                if let Some(sv) = rep["sysvol"].as_object() {
                    let c = |k: &str| thousands(sv.get(k).and_then(Value::as_u64).unwrap_or(0));
                    j.message += &format!("; Group Policy: {} GPOs matched, {} local group edges", c("gpos_matched"), c("local_group_edges"));
                }
                j.report = Some(rep);
            }
            Err(e) => {
                j.state = "failed";
                j.phase = "failed";
                j.message = format!("{e:#}");
            }
        }
    }
    let again = st.ingest_rerun.swap(false, std::sync::atomic::Ordering::SeqCst);
    drop(jobs);
    if again {
        queue_ingest_or_later(&st, "agent");
    }
}

pub async fn jobs(State(st): St) -> Json<Value> {
    Json(serde_json::to_value(&*st.jobs.lock()).unwrap_or(Value::Null))
}

pub async fn job(State(st): St, Path(id): Path<String>) -> ApiResult {
    st.jobs
        .lock()
        .iter()
        .find(|j| j.id == id)
        .map(|j| Json(serde_json::to_value(j).unwrap_or(Value::Null)))
        .ok_or_else(|| ApiError::not_found(format!("no job '{id}'")))
}

#[cfg(test)]
mod format_tests {
    #[test]
    fn thousands_separators() {
        assert_eq!(super::thousands(0), "0");
        assert_eq!(super::thousands(999), "999");
        assert_eq!(super::thousands(1000), "1,000");
        assert_eq!(super::thousands(1_988_978), "1,988,978");
    }
}

#[cfg(test)]
mod upload_name_tests {
    use super::*;

    /// Two different files never become the same upload.
    #[test]
    fn upload_names_stay_apart() {
        let n = |s: &str| sanitize_upload_name(s).unwrap();
        assert_eq!(n("20260101000000_BloodHound.zip"), "20260101000000_BloodHound.zip");
        assert_eq!(n("C:\\x\\my dump (1).zip"), "my_dump__1_.zip");
        let (a, b) = (n("Москва.zip"), n("Казань.zip"));
        assert!(a != b && a == n("Москва.zip") && a.is_ascii() && a.ends_with(".zip"), "{a} {b}");
        assert!(n("Ærø.ldif.gz").ends_with(".ldif.gz"));
        assert!(sanitize_upload_name("Москва.exe").is_none());
        assert_eq!(sanitize_upload_name(&a).as_deref(), Some(a.as_str()), "a stored name is its own");
        // Within one upload.
        let mut taken = Vec::new();
        for raw in ["a b.zip", "a_b.zip", "A_B.zip", "a b.zip", "Москва.zip", "Москва.zip"] {
            let f = free_upload_name(raw, &taken).unwrap();
            assert!(f.ends_with(".zip") && !taken.iter().any(|t: &String| t.eq_ignore_ascii_case(&f)), "{f} {taken:?}");
            taken.push(f);
        }
        assert_eq!(taken[0], "a_b.zip");
    }
}

#[cfg(test)]
mod job_tests {
    use super::*;

    fn wait(st: &AppState, jobs: usize) {
        let t = Instant::now();
        while st.jobs.lock().len() < jobs || st.jobs.lock().iter().any(|j| j.finished_at.is_none()) {
            assert!(t.elapsed().as_secs() < 30, "{:?}", st.jobs.lock());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A panic fails the job and later ones run; an ingest asked for while one
    /// runs follows it.
    #[test]
    fn ingests_survive_a_panic_and_queue_up() {
        let data = std::env::temp_dir().join(format!("ch-jobs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        st.hooks.lock().insert("ingest", Box::new(|| panic!("a bug in ingest")));
        queue_ingest(&st, "manual").map_err(|_| "queue").unwrap();
        wait(&st, 1);
        {
            let jobs = st.jobs.lock();
            assert_eq!((jobs[0].state, jobs[0].message.as_str()), ("failed", "internal error: a bug in ingest"));
        }
        // Asked for while the next one runs.
        let st2 = st.clone();
        st.hooks.lock().insert("ingest", Box::new(move || assert!(queue_ingest_or_later(&st2, "retention").is_none())));
        assert!(queue_ingest_or_later(&st, "manual").is_some());
        wait(&st, 3);
        assert!(!st.ingest_rerun.load(std::sync::atomic::Ordering::SeqCst));
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Query ids are per user: the same id neither hides nor stops another's.
    #[test]
    fn query_ids_belong_to_their_user() {
        let data = std::env::temp_dir().join(format!("ch-qid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        let new = ch_query::Cancel::never;
        let (a, a2, b) = (new(), new(), new());
        let ga = RunningGuard::new(&st, "alice", Some("q"), &a);
        let ga2 = RunningGuard::new(&st, "alice", Some("q"), &a2);
        let gb = RunningGuard::new(&st, "bob", Some("q"), &b);
        assert!(!cancel_running(&st.running.lock(), "carol", false, "q"));
        // The first to end leaves the second of the same id cancellable.
        drop(ga);
        assert!(cancel_running(&st.running.lock(), "alice", false, "q"));
        assert_eq!((a.hit(), a2.hit(), b.hit()), (false, true, false));
        drop(ga2);
        // An admin may stop anybody's.
        assert!(cancel_running(&st.running.lock(), "root", true, "q") && b.hit());
        drop(gb);
        assert!(st.running.lock().is_empty());
        let _ = std::fs::remove_dir_all(&data);
    }
}
