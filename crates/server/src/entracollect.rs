//! Built-in Entra collector (admin): reads what AzureHound does not collect
//! from Microsoft Graph with an app registration (client credentials):
//!
//! * Conditional Access policies (`Policy.Read.All`);
//! * delegated permission grants (`Directory.Read.All`), named after their
//!   client and resource service principals.
//!
//! Each run writes `uploads/entra-<name>.json` (`copperhound-entra`, replaced
//! every run) and queues an ingest. Targets live in `<data>/entra_collect.json`
//! with the client secret, which is never returned by the API.

use crate::api::{ApiError, St};
use crate::auth::Principal;
use crate::state::{now_rfc3339, AppState};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use ch_ingest::entra::{Record, META_TYPE, VERSION};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

pub const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
pub const DEFAULT_GRAPH: &str = "https://graph.microsoft.com";

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct Target {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub tenant_id: String,
    pub client_id: String,
    /// Write-only; never returned.
    pub client_secret: String,
    /// Sign-in endpoint (`https://login.microsoftonline.us` for US Government).
    pub authority: String,
    /// Graph endpoint (`https://graph.microsoft.us`, `https://microsoftgraph.chinacloudapi.cn`, …).
    pub graph: String,
    pub interval_hours: u32,
    // ---- status
    pub last_run: Option<String>,
    pub last_ok: Option<String>,
    pub last_error: Option<String>,
    pub last_policies: u64,
    pub last_grants: u64,
    pub last_seconds: f64,
}

impl Target {
    fn authority(&self) -> &str {
        let a = self.authority.trim().trim_end_matches('/');
        if a.is_empty() { DEFAULT_AUTHORITY } else { a }
    }
    fn graph(&self) -> &str {
        let g = self.graph.trim().trim_end_matches('/');
        if g.is_empty() { DEFAULT_GRAPH } else { g }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Store {
    targets: Vec<Target>,
}

static LOCK: Mutex<()> = Mutex::new(());
static RUNNING: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("entra_collect.json")
}

fn load(st: &AppState) -> Store {
    crate::state::load_json(&path(st))
}

fn save(st: &AppState, s: &Store) -> anyhow::Result<()> {
    crate::state::store_json(&path(st), s)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path(st), std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn public(t: &Target) -> Value {
    let mut v = serde_json::to_value(t).unwrap_or_default();
    if let Some(o) = v.as_object_mut() {
        o.remove("client_secret");
        o.insert("secret_set".into(), json!(!t.client_secret.is_empty()));
        o.insert("running".into(), json!(RUNNING.lock().contains(&t.id)));
    }
    v
}

fn update_status(st: &AppState, id: &str, f: impl FnOnce(&mut Target)) {
    let _g = LOCK.lock();
    let mut s = load(st);
    if let Some(t) = s.targets.iter_mut().find(|t| t.id == id) {
        f(t);
        let _ = save(st, &s);
    }
}

fn slug(s: &str) -> String {
    let s: String = s.to_ascii_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    s.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-").chars().take(40).collect()
}

// ------------------------------------------------------------------ Graph

/// A Graph client for one run.
pub struct GraphClient {
    http: reqwest::Client,
    graph: String,
    token: String,
}

/// Wait before retrying a throttled call: `Retry-After` seconds, capped.
fn retry_after(r: &reqwest::Response, attempt: u32) -> Duration {
    let secs = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(1 << attempt.min(5));
    Duration::from_secs(secs.clamp(1, 60))
}

fn graph_error(status: reqwest::StatusCode, body: &str, what: &str) -> anyhow::Error {
    let msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.pointer("/error/message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| body.chars().take(300).collect());
    let hint = match (status.as_u16(), what) {
        (403, "policies") => " (grant the app Policy.Read.All and admin consent)",
        (403, _) => " (grant the app Directory.Read.All and admin consent)",
        (401, _) => " (check the tenant, client id and secret)",
        _ => "",
    };
    anyhow::anyhow!("Graph {what}: {status}: {msg}{hint}")
}

impl GraphClient {
    pub async fn sign_in(t: &Target) -> anyhow::Result<Self> {
        let http = crate::tls::http_client()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("CopperHound/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let url = format!("{}/{}/oauth2/v2.0/token", t.authority(), t.tenant_id.trim());
        let scope = format!("{}/.default", t.graph());
        let r = http
            .post(&url)
            .form(&[("client_id", t.client_id.trim()), ("client_secret", t.client_secret.as_str()), ("grant_type", "client_credentials"), ("scope", scope.as_str())])
            .send()
            .await?;
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("error_description").and_then(Value::as_str).map(|s| s.lines().next().unwrap_or(s).to_string()))
                .unwrap_or_else(|| body.chars().take(300).collect());
            anyhow::bail!("sign-in failed: {status}: {msg}");
        }
        let token = serde_json::from_str::<Value>(&body)?
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("sign-in answer has no access_token"))?
            .to_string();
        Ok(GraphClient { http, graph: t.graph().to_string(), token })
    }

    /// Every item of a collection, following `@odata.nextLink` on the Graph
    /// host only (the token never leaves it). At most `max` items.
    pub async fn all(&self, path: &str, what: &str, max: usize) -> anyhow::Result<Vec<Value>> {
        let mut url = format!("{}{path}", self.graph);
        let mut out = Vec::new();
        loop {
            if !crate::notify::same_origin(&url, &self.graph) {
                anyhow::bail!("Graph {what}: next page outside {}", self.graph);
            }
            let v = self.page(&url, what).await?;
            out.extend(v.get("value").and_then(Value::as_array).cloned().unwrap_or_default());
            if out.len() > max {
                anyhow::bail!("Graph {what}: more than {max} items");
            }
            match v.get("@odata.nextLink").and_then(Value::as_str) {
                Some(next) => url = next.to_string(),
                None => return Ok(out),
            }
        }
    }

    /// One page, retrying throttled or unavailable answers.
    async fn page(&self, url: &str, what: &str) -> anyhow::Result<Value> {
        let mut attempt = 0;
        let r = loop {
            let r = self.http.get(url).bearer_auth(&self.token).send().await?;
            if matches!(r.status().as_u16(), 429 | 503 | 504) && attempt < 6 {
                tokio::time::sleep(retry_after(&r, attempt)).await;
                attempt += 1;
                continue;
            }
            break r;
        };
        let status = r.status();
        let body = r.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(graph_error(status, &body, what));
        }
        Ok(serde_json::from_str(&body)?)
    }
}

/// Collect one tenant into a `copperhound-entra` file body.
pub async fn collect_file(t: &Target) -> anyhow::Result<(Value, u64, u64)> {
    let g = GraphClient::sign_in(t).await?;
    let policies = g.all("/v1.0/identity/conditionalAccess/policies", "policies", 10_000).await?;
    let grants = g.all("/v1.0/oauth2PermissionGrants?$top=999", "grants", 2_000_000).await?;
    // Names of the client and resource service principals.
    let wanted: BTreeSet<String> = grants
        .iter()
        .flat_map(|x| ["clientId", "resourceId"].map(|k| x.get(k).and_then(Value::as_str).unwrap_or("").to_ascii_lowercase()))
        .filter(|s| !s.is_empty())
        .collect();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    if !wanted.is_empty() {
        for sp in g.all("/v1.0/servicePrincipals?$select=id,displayName&$top=999", "service principals", 2_000_000).await? {
            if let (Some(id), Some(n)) = (sp.get("id").and_then(Value::as_str), sp.get("displayName").and_then(Value::as_str)) {
                if wanted.contains(&id.to_ascii_lowercase()) {
                    names.insert(id.to_ascii_lowercase(), n.to_string());
                }
            }
        }
    }
    let tenant = t.tenant_id.trim().to_string();
    let name_of = |x: &Value, k: &str| x.get(k).and_then(Value::as_str).and_then(|id| names.get(&id.to_ascii_lowercase())).cloned();
    let mut data: Vec<Record> = policies
        .into_iter()
        .map(|p| Record { kind: "ConditionalAccessPolicy".into(), tenant_id: Some(tenant.clone()), data: p, ..Default::default() })
        .collect();
    let (np, ng) = (data.len() as u64, grants.len() as u64);
    data.extend(grants.into_iter().map(|x| Record {
        kind: "OAuth2PermissionGrant".into(),
        tenant_id: Some(tenant.clone()),
        client_name: name_of(&x, "clientId"),
        resource_name: name_of(&x, "resourceId"),
        data: x,
    }));
    let body = json!({"meta": {"type": META_TYPE, "version": VERSION, "collected": now_rfc3339(), "tenant": tenant}, "data": data});
    Ok((body, np, ng))
}

pub async fn collect(st: &AppState, t: &Target) -> anyhow::Result<(u64, u64, String)> {
    let (body, np, ng) = collect_file(t).await?;
    let name = file_name(t);
    let dir = st.uploads_dir();
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".{name}.part"));
    std::fs::write(&tmp, serde_json::to_vec(&body)?)?;
    // Under the name the target has now: it may have been renamed meanwhile.
    let name = {
        let _g = LOCK.lock();
        let name = load(st).targets.iter().find(|x| x.id == t.id).map_or(name, file_name);
        std::fs::rename(&tmp, dir.join(&name))?;
        name
    };
    Ok((np, ng, name))
}

/// Run a target now (in the background); `Err` if it is already running.
pub fn start_run(st: &Arc<AppState>, id: &str) -> Result<(), ApiError> {
    let t = load(st).targets.into_iter().find(|t| t.id == id).ok_or_else(|| ApiError::not_found("no such Entra target"))?;
    {
        let mut r = RUNNING.lock();
        if r.contains(&t.id) {
            return Err(ApiError::new(axum::http::StatusCode::CONFLICT, "this tenant is already being collected"));
        }
        r.push(t.id.clone());
    }
    let st = st.clone();
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        update_status(&st, &t.id, |x| x.last_run = Some(now_rfc3339()));
        let res = collect(&st, &t).await;
        let secs = started.elapsed().as_secs_f64();
        match res {
            Ok((np, ng, file)) => {
                tracing::info!("Entra collection {}: {np} policies, {ng} grants in {secs:.1}s → {file}", t.name);
                update_status(&st, &t.id, |x| {
                    x.last_ok = Some(now_rfc3339());
                    x.last_error = None;
                    x.last_policies = np;
                    x.last_grants = ng;
                    x.last_seconds = (secs * 10.0).round() / 10.0;
                });
                crate::collectors::record_upload(&st, &format!("entra:{}", t.id), std::slice::from_ref(&file));
                if crate::api::queue_ingest(&st, "entra-collector").is_err() {
                    st.ingest_rerun.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            Err(e) => {
                tracing::warn!("Entra collection {} failed: {e:#}", t.name);
                update_status(&st, &t.id, |x| x.last_error = Some(format!("{e:#}")));
            }
        }
        RUNNING.lock().retain(|x| x != &t.id);
    });
    Ok(())
}

/// Scheduler: run enabled targets whose interval has elapsed.
pub fn spawn(st: &Arc<AppState>) {
    let st = st.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let now = std::time::SystemTime::now();
            for t in load(&st).targets.into_iter().filter(|t| t.enabled && t.interval_hours > 0) {
                let due = t
                    .last_run
                    .as_deref()
                    .and_then(|r| crate::rfc3339::parse_rfc3339_weak(r).ok())
                    .is_none_or(|r| now.duration_since(r).unwrap_or_default() >= Duration::from_secs(t.interval_hours as u64 * 3600));
                if due {
                    let _ = start_run(&st, &t.id);
                }
            }
        }
    });
}

// ------------------------------------------------------------------ API

pub async fn list(State(st): St) -> Json<Value> {
    Json(json!(load(&st).targets.iter().map(public).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
pub struct TargetIn {
    #[serde(default)]
    id: Option<String>,
    name: String,
    #[serde(default)]
    enabled: bool,
    tenant_id: String,
    client_id: String,
    /// `null` / absent keeps the stored secret.
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    authority: String,
    #[serde(default)]
    graph: String,
    #[serde(default = "day")]
    interval_hours: u32,
}

fn day() -> u32 {
    24
}

fn guid(s: &str) -> bool {
    let s = s.trim();
    s.len() == 36 && s.chars().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() })
}

/// HTTPS, or HTTP to a loopback address (tests and local proxies).
fn endpoint_ok(u: &str) -> bool {
    match url::Url::parse(u) {
        Ok(x) if x.scheme() == "https" => x.host_str().is_some(),
        Ok(x) if x.scheme() == "http" => matches!(x.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")),
        _ => false,
    }
}

/// The upload this target writes, replaced on each run.
fn file_name(t: &Target) -> String {
    let s = slug(&t.name);
    format!("entra-{}.json", if s.is_empty() { &t.id } else { &s })
}

fn validate(t: &Target) -> Result<(), ApiError> {
    if t.name.trim().is_empty() || t.name.len() > 64 {
        return Err(ApiError::bad("name must be 1-64 characters"));
    }
    if !guid(&t.tenant_id) || !guid(&t.client_id) {
        return Err(ApiError::bad("tenant_id and client_id must be GUIDs"));
    }
    if t.client_secret.is_empty() {
        return Err(ApiError::bad("client_secret is required"));
    }
    for (what, u) in [("authority", t.authority()), ("graph", t.graph())] {
        if !endpoint_ok(u) {
            return Err(ApiError::bad(format!("{what} must be an https:// URL")));
        }
    }
    if t.interval_hours > 24 * 31 {
        return Err(ApiError::bad("interval_hours must be 0-744 (0 = manual only)"));
    }
    Ok(())
}

pub async fn upsert(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<TargetIn>) -> Result<Json<Value>, ApiError> {
    let t = {
        let _g = LOCK.lock();
        let mut s = load(&st);
        let existing = r.id.as_ref().and_then(|id| s.targets.iter().position(|t| &t.id == id));
        let base = existing.map(|i| s.targets[i].clone()).unwrap_or_default();
        let mut t = Target {
            id: if base.id.is_empty() { crate::auth::random_hex(6) } else { base.id.clone() },
            name: r.name.trim().to_string(),
            enabled: r.enabled,
            tenant_id: r.tenant_id.trim().to_ascii_lowercase(),
            client_id: r.client_id.trim().to_ascii_lowercase(),
            client_secret: String::new(),
            authority: r.authority.trim().trim_end_matches('/').to_string(),
            graph: r.graph.trim().trim_end_matches('/').to_string(),
            interval_hours: r.interval_hours,
            ..base.clone()
        };
        // The stored secret is kept only for the same app, tenant and sign-in endpoint.
        t.client_secret = r.client_secret.filter(|p| !p.is_empty()).unwrap_or_else(|| {
            let same = base.tenant_id == t.tenant_id && base.client_id == t.client_id && base.authority() == t.authority() && base.graph() == t.graph();
            if same { base.client_secret.clone() } else { String::new() }
        });
        validate(&t)?;
        let others: Vec<String> = s.targets.iter().filter(|o| o.id != t.id).map(file_name).collect();
        crate::collectors::claim_file(&st, existing.map(|_| file_name(&base)), &file_name(&t), &others)?;
        match existing {
            Some(i) => s.targets[i] = t.clone(),
            None => s.targets.push(t.clone()),
        }
        save(&st, &s)?;
        t
    };
    st.audit.record(crate::audit::AuditEntry {
        ts: now_rfc3339(),
        user: who.username,
        role: who.role.as_str().into(),
        action: "entra-target-saved".into(),
        method: "PUT".into(),
        path: "/api/v1/collect/entra".into(),
        status: 200,
        ip: None,
        detail: Some(format!("{} (tenant {})", t.name, t.tenant_id)),
    });
    Ok(Json(public(&t)))
}

pub async fn remove(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let _g = LOCK.lock();
    let mut s = load(&st);
    let before = s.targets.len();
    s.targets.retain(|t| t.id != id);
    if s.targets.len() == before {
        return Err(ApiError::not_found("no such Entra target"));
    }
    save(&st, &s)?;
    Ok(Json(json!({"deleted": id})))
}

pub async fn run_now(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    start_run(&st, &id)?;
    Ok(Json(json!({"started": id})))
}

/// Sign in and read one item of each collection, without collecting.
pub async fn test(State(st): St, Path(id): Path<String>) -> Json<Value> {
    let Some(t) = load(&st).targets.into_iter().find(|t| t.id == id) else {
        return Json(json!({"ok": false, "error": "no such Entra target"}));
    };
    let res = async {
        let g = GraphClient::sign_in(&t).await?;
        let mut checks = serde_json::Map::new();
        for (key, path, what) in [
            ("policies", "/v1.0/identity/conditionalAccess/policies?$top=1", "policies"),
            ("grants", "/v1.0/oauth2PermissionGrants?$top=1", "grants"),
        ] {
            // One page only: `all` would follow nextLink.
            let res = g.page(&format!("{}{path}", g.graph), what).await;
            checks.insert(key.into(), match res {
                Ok(_) => json!({"ok": true}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            });
        }
        anyhow::Ok(checks)
    };
    match tokio::time::timeout(Duration::from_secs(60), res).await {
        Ok(Ok(c)) => {
            let ok = c.values().all(|v| v["ok"] == true);
            Json(json!({"ok": ok, "checks": c}))
        }
        Ok(Err(e)) => Json(json!({"ok": false, "error": format!("{e:#}")})),
        Err(_) => Json(json!({"ok": false, "error": "timed out"})),
    }
}
