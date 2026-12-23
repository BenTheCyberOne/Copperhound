//! SCIM 2.0 user provisioning (RFC 7643 / 7644) at `/scim/v2`, for identity
//! providers such as Microsoft Entra ID and Okta.
//!
//! SCIM manages account lifecycle: it creates single sign-on accounts ahead
//! of their first sign-in (so admins can set environment limits), renames
//! them, and disables (`active: false`) or deletes them, which ends their
//! sessions and stops their API tokens. A provisioned account has no
//! password; on first sign-in it is bound to the SSO identity with the same
//! username. Roles: `roles[].value` (`viewer`, `analyst`, `admin`) when sent,
//! else the configured default; SSO sign-in then applies its group mapping.
//! Admin is only granted when `allow_admin` is on.
//!
//! SCIM only sees accounts it created or adopted (an existing SSO account of
//! the same name); local accounts are never touched (`409`). Groups are not
//! provisioned: `/Groups` lists nothing and refuses changes.
//!
//! Authentication: a bearer token generated under Admin → SSO (stored as a
//! SHA-256 hash in `<data>/scim.json`).

use crate::api::{ApiError, St};
use crate::auth::{Principal, Role, User};
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const MAX_PAGE: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScimConfig {
    pub enabled: bool,
    /// SHA-256 of the bearer token (hex); empty until one is generated.
    pub token_hash: String,
    pub token_created: Option<String>,
    /// Role for accounts provisioned without a usable `roles` value.
    pub default_role: Role,
    /// Let `roles` grant admin (off: admin is lowered to analyst).
    pub allow_admin: bool,
}

impl Default for ScimConfig {
    fn default() -> Self {
        ScimConfig { enabled: false, token_hash: String::new(), token_created: None, default_role: Role::Viewer, allow_admin: false }
    }
}

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("scim.json")
}

pub fn load(st: &AppState) -> ScimConfig {
    load_json(&path(st))
}

fn sha256(s: &str) -> String {
    crate::auth::sha256_hex(s)
}

// ------------------------------------------------------------------ errors

pub struct ScimError(StatusCode, Option<&'static str>, String);

impl ScimError {
    fn new(s: StatusCode, detail: impl Into<String>) -> Self {
        ScimError(s, None, detail.into())
    }
    fn typed(s: StatusCode, t: &'static str, detail: impl Into<String>) -> Self {
        ScimError(s, Some(t), detail.into())
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let mut v = json!({"schemas": [ERROR_SCHEMA], "status": self.0.as_u16().to_string(), "detail": self.2});
        if let Some(t) = self.1 {
            v["scimType"] = json!(t);
        }
        scim_json(self.0, v)
    }
}

fn scim_json(status: StatusCode, v: Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/scim+json")], v.to_string()).into_response()
}

// ------------------------------------------------------------------ auth

/// Bearer-token check for every `/scim/v2` request.
pub async fn require_token(State(st): St, req: Request, next: Next) -> Response {
    let c = load(&st);
    let presented = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let ok = c.enabled && !c.token_hash.is_empty() && !presented.is_empty() && crate::auth::ct_eq(sha256(presented).as_bytes(), c.token_hash.as_bytes());
    if !ok {
        return ScimError::new(StatusCode::UNAUTHORIZED, "SCIM is disabled or the token is wrong").into_response();
    }
    next.run(req).await
}

fn audit(st: &AppState, action: &str, status: u16, detail: String) {
    st.audit.record(crate::audit::AuditEntry {
        ts: now_rfc3339(),
        user: "scim".into(),
        role: String::new(),
        action: action.into(),
        method: String::new(),
        path: String::new(),
        status,
        ip: None,
        detail: Some(detail),
    });
}

// ------------------------------------------------------------------ users

fn user_json(u: &User) -> Value {
    let id = u.scim_id.clone().unwrap_or_default();
    let mut v = json!({
        "schemas": [USER_SCHEMA],
        "id": id,
        "userName": u.username,
        "active": !u.disabled,
        "roles": [{"value": u.role.as_str(), "primary": true}],
        "meta": {"resourceType": "User", "created": u.created_at, "location": format!("/scim/v2/Users/{id}")},
    });
    if let Some(x) = &u.external_id {
        v["externalId"] = json!(x);
    }
    if let Some(x) = &u.display_name {
        v["displayName"] = json!(x);
    }
    v
}

/// `true`, `"True"`, `"false"`… (Entra sends booleans as strings in PATCH).
fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// The role a `roles` value asks for, capped by the configuration.
fn role_from(c: &ScimConfig, roles: &Value) -> Option<Role> {
    let list = roles.as_array().cloned().unwrap_or_else(|| vec![roles.clone()]);
    let mut best: Option<Role> = None;
    for r in list {
        let v = r.get("value").cloned().unwrap_or(r);
        if let Some(role) = v.as_str().and_then(Role::parse).filter(|r| *r != Role::Uploader) {
            let role = if role == Role::Admin && !c.allow_admin { Role::Analyst } else { role };
            best = Some(best.map_or(role, |b| b.max(role)));
        }
    }
    best
}

#[derive(Deserialize)]
pub struct ListQ {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<usize>,
    count: Option<usize>,
}

/// `attr eq "value"` for userName / externalId / id (all an IdP needs).
fn parse_filter(f: &str) -> Result<(String, String), ScimError> {
    let bad = || ScimError::typed(StatusCode::BAD_REQUEST, "invalidFilter", format!("unsupported filter: {f}"));
    let (attr, rest) = f.trim().split_once(char::is_whitespace).ok_or_else(bad)?;
    let (op, value) = rest.trim().split_once(char::is_whitespace).ok_or_else(bad)?;
    if !op.eq_ignore_ascii_case("eq") {
        return Err(bad());
    }
    let value = value.trim();
    let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or_else(bad)?.replace("\\\"", "\"");
    Ok((attr.to_ascii_lowercase(), value))
}

fn list_response(items: Vec<Value>, total: usize, start: usize) -> Response {
    scim_json(StatusCode::OK, json!({"schemas": [LIST_SCHEMA], "totalResults": total, "startIndex": start, "itemsPerPage": items.len(), "Resources": items}))
}

pub async fn list_users(State(st): St, Query(q): Query<ListQ>) -> Result<Response, ScimError> {
    let mut users = st.auth.scim_users();
    users.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.username.cmp(&b.username)));
    if let Some(f) = q.filter.as_deref().filter(|f| !f.trim().is_empty()) {
        let (attr, value) = parse_filter(f)?;
        users.retain(|u| match attr.as_str() {
            "username" => u.username.eq_ignore_ascii_case(&value),
            "externalid" => u.external_id.as_deref() == Some(value.as_str()),
            "id" => u.scim_id.as_deref() == Some(value.as_str()),
            _ => false,
        });
    }
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).min(MAX_PAGE);
    let total = users.len();
    let page = users.iter().skip(start - 1).take(count).map(user_json).collect();
    Ok(list_response(page, total, start))
}

pub async fn get_user(State(st): St, Path(id): Path<String>) -> Result<Response, ScimError> {
    let u = st.auth.scim_user(&id).ok_or_else(|| ScimError::new(StatusCode::NOT_FOUND, "no such user"))?;
    Ok(scim_json(StatusCode::OK, user_json(&u)))
}

fn str_field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.as_object()?.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).and_then(|(_, x)| x.as_str())
}

fn field<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.as_object()?.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, x)| x)
}

pub async fn create_user(State(st): St, Json(body): Json<Value>) -> Result<Response, ScimError> {
    let c = load(&st);
    let name = str_field(&body, "userName").map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| ScimError::typed(StatusCode::BAD_REQUEST, "invalidValue", "userName is required"))?;
    let active = field(&body, "active").and_then(as_bool).unwrap_or(true);
    let role = field(&body, "roles").and_then(|r| role_from(&c, r)).unwrap_or(c.default_role);
    let adopted = st.auth.exists(name);
    let u = st
        .auth
        .scim_create(name, str_field(&body, "externalId"), str_field(&body, "displayName"), active, role)
        .map_err(|e| match e {
            None => ScimError::typed(StatusCode::CONFLICT, "uniqueness", format!("userName {name} already exists")),
            Some(m) => ScimError::typed(StatusCode::BAD_REQUEST, "invalidValue", m),
        })?;
    if !adopted {
        crate::fixlist::remove(&st, &u.username);
    }
    audit(&st, "scim-user-created", 201, format!("{} ({}, {})", u.username, u.role.as_str(), if u.disabled { "inactive" } else { "active" }));
    Ok(scim_json(StatusCode::CREATED, user_json(&u)))
}

/// Apply SCIM attribute `path` = `value` to `u`.
fn apply(c: &ScimConfig, u: &mut User, path: &str, value: &Value) -> Result<(), ScimError> {
    let p = path.to_ascii_lowercase();
    match p.as_str() {
        "active" => u.disabled = !as_bool(value).ok_or_else(|| ScimError::typed(StatusCode::BAD_REQUEST, "invalidValue", "active must be a boolean"))?,
        "username" => u.username = value.as_str().map(str::trim).unwrap_or_default().to_string(),
        "externalid" => u.external_id = value.as_str().map(str::to_string),
        "displayname" => u.display_name = value.as_str().map(str::to_string),
        "roles" => {
            if let Some(r) = role_from(c, value) {
                u.role = r;
            }
        }
        // Attributes CopperHound does not keep (name, emails, title…) are accepted and ignored.
        _ => {}
    }
    Ok(())
}

fn update_err(e: String) -> ScimError {
    if e == "no such user" {
        ScimError::new(StatusCode::NOT_FOUND, e)
    } else if e.contains("taken") {
        ScimError::typed(StatusCode::CONFLICT, "uniqueness", e)
    } else {
        ScimError::typed(StatusCode::BAD_REQUEST, "invalidValue", e)
    }
}

pub async fn replace_user(State(st): St, Path(id): Path<String>, Json(body): Json<Value>) -> Result<Response, ScimError> {
    let c = load(&st);
    let mut err = None;
    let before = st.auth.scim_user(&id).map(|u| u.username);
    let u = st
        .auth
        .scim_update(&id, |u| {
            for k in ["userName", "externalId", "displayName", "active", "roles"] {
                if let Some(v) = field(&body, k) {
                    if let Err(e) = apply(&c, u, k, v) {
                        err = Some(e);
                    }
                }
            }
        })
        .map_err(update_err)?;
    if let Some(old) = before {
        crate::fixlist::rename(&st, &old, &u.username);
    }
    if let Some(e) = err {
        return Err(e);
    }
    audit(&st, "scim-user-replaced", 200, u.username.clone());
    Ok(scim_json(StatusCode::OK, user_json(&u)))
}

pub async fn patch_user(State(st): St, Path(id): Path<String>, Json(body): Json<Value>) -> Result<Response, ScimError> {
    let c = load(&st);
    let ops = field(&body, "Operations").and_then(Value::as_array).cloned().ok_or_else(|| ScimError::typed(StatusCode::BAD_REQUEST, "invalidSyntax", "Operations is required"))?;
    if !field(&body, "schemas").and_then(Value::as_array).is_some_and(|s| s.iter().any(|x| x == PATCH_SCHEMA)) {
        return Err(ScimError::typed(StatusCode::BAD_REQUEST, "invalidSyntax", "not a PatchOp"));
    }
    let mut err = None;
    let before = st.auth.scim_user(&id).map(|u| u.username);
    let u = st
        .auth
        .scim_update(&id, |u| {
            for op in &ops {
                let kind = str_field(op, "op").unwrap_or("").to_ascii_lowercase();
                if kind != "replace" && kind != "add" {
                    // `remove` of optional attributes we do not keep is a no-op.
                    continue;
                }
                let value = field(op, "value").cloned().unwrap_or(Value::Null);
                let res = match str_field(op, "path") {
                    Some(p) => apply(&c, u, p, &value),
                    // No path: the value is an object of attributes.
                    None => value.as_object().map_or(Ok(()), |m| m.iter().try_for_each(|(k, v)| apply(&c, u, k, v))),
                };
                if let Err(e) = res {
                    err = Some(e);
                }
            }
        })
        .map_err(update_err)?;
    if let Some(old) = before {
        crate::fixlist::rename(&st, &old, &u.username);
    }
    if let Some(e) = err {
        return Err(e);
    }
    audit(&st, "scim-user-updated", 200, format!("{} ({}, {})", u.username, u.role.as_str(), if u.disabled { "inactive" } else { "active" }));
    Ok(scim_json(StatusCode::OK, user_json(&u)))
}

pub async fn delete_user(State(st): St, Path(id): Path<String>) -> Result<Response, ScimError> {
    let name = st.auth.scim_user(&id).map(|u| u.username).ok_or_else(|| ScimError::new(StatusCode::NOT_FOUND, "no such user"))?;
    st.auth.scim_delete(&id).map_err(update_err)?;
    crate::fixlist::remove(&st, &name);
    audit(&st, "scim-user-deleted", 204, name);
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ------------------------------------------------------------------ discovery and groups

pub async fn list_groups(Query(q): Query<ListQ>) -> Response {
    list_response(Vec::new(), 0, q.start_index.unwrap_or(1).max(1))
}

pub async fn groups_unsupported() -> ScimError {
    ScimError::new(StatusCode::NOT_IMPLEMENTED, "groups are not provisioned; roles come from the single sign-on group mapping")
}

pub async fn service_provider_config() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": true},
            "bulk": {"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": true, "maxResults": MAX_PAGE},
            "changePassword": {"supported": false},
            "sort": {"supported": false},
            "etag": {"supported": false},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "Token from CopperHound Admin → SSO → SCIM"}],
        }),
    )
}

pub async fn resource_types() -> Response {
    list_response(
        vec![json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA})],
        1,
        1,
    )
}

pub fn routes(st: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/Users", get(list_users).post(create_user))
        .route("/Users/{id}", get(get_user).put(replace_user).patch(patch_user).delete(delete_user))
        .route("/Groups", get(list_groups).post(groups_unsupported))
        .route("/Groups/{id}", get(groups_unsupported).put(groups_unsupported).patch(groups_unsupported).delete(groups_unsupported))
        .route("/ServiceProviderConfig", get(service_provider_config))
        .route("/ResourceTypes", get(resource_types))
        .route_layer(axum::middleware::from_fn_with_state(st, require_token))
        .fallback(|| async { ScimError::new(StatusCode::NOT_FOUND, "no such endpoint") })
}

// ------------------------------------------------------------------ admin API

fn admin_json(st: &AppState, c: &ScimConfig) -> Value {
    json!({
        "enabled": c.enabled,
        "token_set": !c.token_hash.is_empty(),
        "token_created": c.token_created,
        "default_role": c.default_role,
        "allow_admin": c.allow_admin,
        "users": st.auth.scim_users().len(),
        "endpoint": "/scim/v2",
    })
}

/// `GET /api/v1/scim`
pub async fn get_config(State(st): St) -> Json<Value> {
    Json(admin_json(&st, &load(&st)))
}

#[derive(Deserialize)]
pub struct ConfigIn {
    enabled: bool,
    #[serde(default)]
    default_role: Option<Role>,
    #[serde(default)]
    allow_admin: bool,
}

/// `PUT /api/v1/scim`
pub async fn put_config(State(st): St, Json(r): Json<ConfigIn>) -> Result<Json<Value>, ApiError> {
    let mut c = load(&st);
    let role = r.default_role.unwrap_or(c.default_role);
    if !matches!(role, Role::Viewer | Role::Analyst) {
        return Err(ApiError::bad("default_role must be viewer or analyst"));
    }
    c.enabled = r.enabled;
    c.default_role = role;
    c.allow_admin = r.allow_admin;
    store_json(&path(&st), &c)?;
    Ok(Json(admin_json(&st, &c)))
}

/// `POST /api/v1/scim/token`: a new token (shown once); the old one stops working.
pub async fn new_token(State(st): St, Extension(who): Extension<Principal>) -> Result<Json<Value>, ApiError> {
    let mut c = load(&st);
    let token = format!("chscim_{}", crate::auth::random_hex(32));
    c.token_hash = sha256(&token);
    c.token_created = Some(now_rfc3339());
    store_json(&path(&st), &c)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path(&st), std::fs::Permissions::from_mode(0o600));
    }
    audit(&st, "scim-token-created", 200, format!("by {}", who.username));
    let mut v = admin_json(&st, &c);
    v["token"] = json!(token);
    Ok(Json(v))
}
