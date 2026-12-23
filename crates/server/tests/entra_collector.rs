//! Built-in Entra collector against a mock Microsoft Graph: sign-in, paging,
//! throttling, permission errors, the nextLink origin check, target
//! validation and secret handling, then a run that ingests and feeds findings.

use axum::body::Body;
use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

const T: &str = "11111111-2222-3333-4444-555555555555";
const APP: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const GA: &str = "62e90394-69f5-4237-9190-012177145e10";

/// Mock behaviour switches.
#[derive(Default)]
struct Mock {
    base: std::sync::Mutex<String>,
    grant_calls: AtomicU32,
    forbid_policies: std::sync::atomic::AtomicBool,
    foreign_next: std::sync::atomic::AtomicBool,
}

fn authorized(h: &HeaderMap) -> bool {
    h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) == Some("Bearer tok-123")
}

async fn token(axum::extract::Path(tenant): axum::extract::Path<String>, Form(f): Form<HashMap<String, String>>) -> Response {
    let ok = tenant == T
        && f.get("client_id").map(String::as_str) == Some(APP)
        && f.get("client_secret").map(String::as_str) == Some("s3cret")
        && f.get("grant_type").map(String::as_str) == Some("client_credentials")
        && f.get("scope").is_some_and(|s| s.ends_with("/.default"));
    if ok {
        Json(json!({"access_token": "tok-123", "token_type": "Bearer", "expires_in": 3599})).into_response()
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided.\r\nTrace ID: x"}))).into_response()
    }
}

fn policy(id: &str, users: Value) -> Value {
    json!({"id": id, "displayName": id, "state": "enabled",
           "conditions": {"applications": {"includeApplications": ["All"], "excludeApplications": []}, "clientAppTypes": ["all"], "users": users},
           "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}})
}

async fn policies(State(m): State<Arc<Mock>>, h: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    if !authorized(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if m.forbid_policies.load(Ordering::SeqCst) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges to complete the operation."}}))).into_response();
    }
    if q.contains_key("$top") {
        return Json(json!({"value": [policy("p-admins", json!({"includeRoles": [GA]}))]})).into_response();
    }
    if q.get("page").map(String::as_str) == Some("2") {
        return Json(json!({"value": [policy("p-all", json!({"includeUsers": ["All"], "excludeUsers": ["u-break"]}))]})).into_response();
    }
    let base = if m.foreign_next.load(Ordering::SeqCst) { "https://evil.example".to_string() } else { m.base.lock().unwrap().clone() };
    Json(json!({"value": [policy("p-admins", json!({"includeRoles": [GA]}))], "@odata.nextLink": format!("{base}/v1.0/identity/conditionalAccess/policies?page=2")})).into_response()
}

async fn grants(State(m): State<Arc<Mock>>, h: HeaderMap) -> Response {
    if !authorized(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    // First call of each run is throttled.
    if m.grant_calls.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
        return (StatusCode::TOO_MANY_REQUESTS, [("Retry-After", "1")], "slow down").into_response();
    }
    Json(json!({"value": [
        {"id": "grant-1", "clientId": "sp-app", "consentType": "AllPrincipals", "principalId": null, "resourceId": "sp-graph", "scope": "User.Read Directory.ReadWrite.All"}
    ]}))
    .into_response()
}

async fn sps(h: HeaderMap) -> Response {
    if !authorized(&h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    Json(json!({"value": [{"id": "sp-app", "displayName": "Expense tool"}, {"id": "sp-graph", "displayName": "Microsoft Graph"}, {"id": "sp-other", "displayName": "Other"}]})).into_response()
}

async fn mock() -> (Arc<Mock>, String) {
    let m = Arc::new(Mock::default());
    let app = Router::new()
        .route("/{tenant}/oauth2/v2.0/token", post(token))
        .route("/v1.0/identity/conditionalAccess/policies", get(policies))
        .route("/v1.0/oauth2PermissionGrants", get(grants))
        .route("/v1.0/servicePrincipals", get(sps))
        .with_state(m.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    *m.base.lock().unwrap() = base.clone();
    tokio::spawn(async move { axum::serve(l, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (m, base)
}

async fn call(app: &Router, method: &str, uri: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(if body.is_null() { String::new() } else { body.to_string() }))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn azurehound(up: &std::path::Path) {
    let user = |id: &str| json!({"kind": "AZUser", "data": {"id": id, "userPrincipalName": format!("{id}@x.com"), "accountEnabled": true, "userType": "Member", "tenantId": T}});
    let items = json!([
        {"kind": "AZTenant", "data": {"tenantId": T, "displayName": "CONTOSO"}},
        user("u-admin"),
        user("u-break"),
        user("u-plain"),
        {"kind": "AZRole", "data": {"id": GA, "templateId": GA, "displayName": "Global Administrator", "tenantId": T}},
        {"kind": "AZRoleAssignment", "data": {"roleDefinitionId": GA, "tenantId": T, "roleAssignments": [
            {"principalId": "u-admin", "roleDefinitionId": GA, "directoryScopeId": "/"},
            {"principalId": "u-break", "roleDefinitionId": GA, "directoryScopeId": "/"}]}},
        {"kind": "AZServicePrincipal", "data": {"id": "sp-app", "appId": "app-1", "displayName": "Expense tool", "tenantId": T}},
        {"kind": "AZServicePrincipal", "data": {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "tenantId": T}}
    ]);
    std::fs::write(up.join("azurehound.json"), json!({"data": items, "meta": {"type": "azure"}}).to_string()).unwrap();
}

async fn wait_run(app: &Router, t: &str) -> Value {
    for _ in 0..300 {
        let (_, v) = call(app, "GET", "/api/v1/collect/entra", t, Value::Null).await;
        if v[0]["running"] == false && v[0]["last_run"].is_string() {
            return v[0].clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("run did not finish");
}

async fn wait_ingest(app: &Router, t: &str) {
    for _ in 0..400 {
        let (_, v) = call(app, "GET", "/api/v1/jobs", t, Value::Null).await;
        let jobs = v.as_array().cloned().unwrap_or_default();
        if !jobs.is_empty() && !jobs.iter().any(|j| j["state"] == "queued" || j["state"] == "running") {
            assert_eq!(jobs[0]["state"], "done", "{}", jobs[0]);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ingest did not finish");
}

#[tokio::test(flavor = "multi_thread")]
async fn entra_collector_end_to_end() {
    let (m, base) = mock().await;
    let data = std::env::temp_dir().join(format!("ch-server-entra-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    azurehound(&up);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username":"admin","password":"test-password"})).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();

    // Validation.
    let target = |secret: Option<&str>, graph: &str| {
        let mut v = json!({"name": "Contoso", "enabled": false, "tenant_id": T, "client_id": APP, "authority": base, "graph": graph, "interval_hours": 0});
        if let Some(s) = secret {
            v["client_secret"] = json!(s);
        }
        v
    };
    for (body, why) in [
        (json!({"name": "x", "tenant_id": "contoso", "client_id": APP, "client_secret": "s"}), "tenant not a GUID"),
        (target(None, &base), "no secret"),
        (target(Some("s3cret"), "http://graph.example.com"), "plain http off loopback"),
        (json!({"name": "", "tenant_id": T, "client_id": APP, "client_secret": "s"}), "empty name"),
    ] {
        let (s, v) = call(&app, "PUT", "/api/v1/collect/entra", t, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {v}");
    }
    let (s, v) = call(&app, "PUT", "/api/v1/collect/entra", t, target(Some("wrong"), &base)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("client_secret").is_none() && v["secret_set"] == true, "secret never returned: {v}");
    let id = v["id"].as_str().unwrap().to_string();

    // Wrong secret: the test says so.
    let (_, v) = call(&app, "POST", &format!("/api/v1/collect/entra/{id}/test"), t, Value::Null).await;
    assert_eq!(v["ok"], false);
    assert!(v["error"].as_str().unwrap().contains("Invalid client secret provided."), "{v}");
    assert!(!v["error"].as_str().unwrap().contains("Trace ID"), "first line only: {v}");

    // Right secret; an update without a secret keeps it; changing the app drops it.
    let (_, v) = call(&app, "PUT", "/api/v1/collect/entra", t, json!({"id": id, "name": "Contoso", "tenant_id": T, "client_id": APP, "client_secret": "s3cret", "authority": base, "graph": base})).await;
    assert_eq!(v["secret_set"], true);
    let (s, v) = call(&app, "PUT", "/api/v1/collect/entra", t, json!({"id": id, "name": "Contoso prod", "tenant_id": T, "client_id": APP, "authority": base, "graph": base})).await;
    assert_eq!((s, v["secret_set"].clone()), (StatusCode::OK, json!(true)), "{v}");
    let other_app = "ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee";
    let (s, _) = call(&app, "PUT", "/api/v1/collect/entra", t, json!({"id": id, "name": "Contoso", "tenant_id": T, "client_id": other_app, "authority": base, "graph": base})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a different app needs its own secret");

    let (_, v) = call(&app, "POST", &format!("/api/v1/collect/entra/{id}/test"), t, Value::Null).await;
    assert_eq!(v["ok"], true, "{v}");

    // Missing permission: a clear error on the run.
    m.forbid_policies.store(true, Ordering::SeqCst);
    let (s, _) = call(&app, "POST", &format!("/api/v1/collect/entra/{id}/run"), t, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let r = wait_run(&app, t).await;
    assert!(r["last_error"].as_str().unwrap().contains("Policy.Read.All"), "{r}");
    m.forbid_policies.store(false, Ordering::SeqCst);

    // A next page on another host: refused, the token stays home.
    m.foreign_next.store(true, Ordering::SeqCst);
    call(&app, "POST", &format!("/api/v1/collect/entra/{id}/run"), t, Value::Null).await;
    let r = wait_run(&app, t).await;
    assert!(r["last_error"].as_str().unwrap().contains("outside"), "{r}");
    m.foreign_next.store(false, Ordering::SeqCst);

    // A full run: two pages of policies, a throttled grants call, names.
    let (s, v) = call(&app, "POST", &format!("/api/v1/collect/entra/{id}/run"), t, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = wait_run(&app, t).await;
    assert!(r["last_error"].is_null(), "{r}");
    assert_eq!((r["last_policies"].as_u64(), r["last_grants"].as_u64()), (Some(2), Some(1)));
    let file: Value = serde_json::from_slice(&std::fs::read(up.join("entra-contoso-prod.json")).unwrap()).unwrap();
    assert_eq!(file["meta"]["type"], "copperhound-entra");
    let grant = file["data"].as_array().unwrap().iter().find(|r| r["kind"] == "OAuth2PermissionGrant").unwrap();
    assert_eq!((grant["clientName"].as_str(), grant["resourceName"].as_str()), (Some("Expense tool"), Some("Microsoft Graph")));
    wait_ingest(&app, t).await;

    // The ingested graph: coverage and findings.
    let (s, v) = call(&app, "POST", "/api/v1/query", t, json!({"query": "MATCH (p)-[:AZMFAEnforced]->(u) RETURN p.name, u.name ORDER BY p.name, u.name"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let rows: Vec<String> = v["rows"].as_array().unwrap().iter().map(|r| format!("{}>{}", r[0].as_str().unwrap(), r[1].as_str().unwrap())).collect();
    assert_eq!(rows.len(), 4, "p-admins: u-admin, u-break; p-all: u-admin, u-plain: {rows:?}");
    assert!(rows.iter().any(|r| r.starts_with("P-ADMINS") && r.contains("U-ADMIN")));
    assert!(!rows.iter().any(|r| r.starts_with("P-ALL") && r.contains("U-BREAK")));
    for _ in 0..400 {
        let (s, v) = call(&app, "GET", "/api/v1/findings", t, Value::Null).await;
        if s == StatusCode::OK {
            let ids: Vec<&str> = v["findings"].as_array().unwrap().iter().filter_map(|f| f["id"].as_str()).collect();
            assert!(ids.contains(&"entra-privileged-consent"), "{ids:?}");
            assert!(!ids.contains(&"entra-privileged-no-mfa"), "u-break is covered by p-admins: {ids:?}");
            let _ = std::fs::remove_dir_all(&data);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("findings never ready");
}

/// A target renamed while it runs writes under its new name.
#[tokio::test(flavor = "multi_thread")]
async fn a_rename_during_a_run_leaves_no_old_file() {
    let (_, base) = mock().await;
    let data = std::env::temp_dir().join(format!("ch-server-entra-rename-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let target = |name: &str| json!({"id": "t-1", "name": name, "enabled": false, "tenant_id": T, "client_id": APP, "client_secret": "s3cret", "authority": base, "graph": base, "interval_hours": 0});
    let started: ch_server::entracollect::Target = serde_json::from_value(target("Corp")).unwrap();
    // Saved under another name since the run started.
    std::fs::write(data.join("entra_collect.json"), json!({"targets": [target("Head office")]}).to_string()).unwrap();
    let (_, _, name) = ch_server::entracollect::collect(&st, &started).await.unwrap();
    assert_eq!(name, "entra-head-office.json");
    assert!(data.join("uploads").join(&name).exists() && !data.join("uploads/entra-corp.json").exists());
    let _ = std::fs::remove_dir_all(&data);
}
