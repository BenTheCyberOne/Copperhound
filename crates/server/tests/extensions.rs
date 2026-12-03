//! OpenGraph extension schemas: installing through the API (and BloodHound's
//! endpoint) or with uploaded data, the traversability they may and may not
//! change, kind colours, descriptions, removal and permissions. Made-up data.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

async fn call(app: &axum::Router, method: &str, uri: &str, t: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {t}"))
        .body(Body::from(if body.is_null() { String::new() } else { body.to_string() }))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let s = resp.status();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

async fn server(name: &str) -> (Arc<AppState>, axum::Router, String, std::path::PathBuf) {
    let data = std::env::temp_dir().join(format!("ch-ext-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st.clone());
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await;
    (st, app, v["token"].as_str().unwrap().to_string(), data)
}

/// Graph data from a made-up "Acme" system, plus one SCCM edge.
fn acme_graph() -> Value {
    let n = |id: &str, k: &str| json!({"id": id, "kinds": [k], "properties": {"name": id}});
    let e = |k: &str, s: &str, t: &str| json!({"kind": k, "start": {"value": s}, "end": {"value": t}});
    json!({"metadata": {"source_kind": "Acme"}, "graph": {
        "nodes": [n("alice", "AcmeUser"), n("ops", "AcmeTeam"), n("prod", "AcmeProject"), n("adm", "SCCM_AdminUser"), n("dev", "SCCM_ClientDevice")],
        "edges": [e("AcmeMemberOf", "alice", "ops"), e("AcmeCanAdmin", "ops", "prod"), e("AcmeCanView", "alice", "prod"),
                  e("SCCM_ApplicationAuthor", "adm", "dev")]}})
}

fn acme_schema(version: &str, view_traversable: bool) -> Value {
    json!({
        "schema": {"name": "Acme", "display_name": "Acme Cloud", "version": version, "namespace": "Acme"},
        "node_kinds": [
            {"name": "AcmeUser", "display_name": "User", "description": "An Acme account.", "is_display_kind": true, "icon": "user", "color": "#AA3300"},
            {"name": "AcmeProject", "description": "", "icon": "folder", "color": "#00aa33"},
            {"name": "AcmeTeam", "color": "not-a-colour"}
        ],
        "relationship_kinds": [
            {"name": "AcmeMemberOf", "description": "Team membership.", "is_traversable": true},
            {"name": "AcmeCanAdmin", "description": "Administers the project.", "is_traversable": true},
            {"name": "AcmeCanView", "description": "Read-only access.", "is_traversable": view_traversable},
            // Allowed: an SCCM kind. Ignored: a core AD kind.
            {"name": "SCCM_ApplicationAuthor", "is_traversable": true},
            {"name": "MemberOf", "is_traversable": false}
        ],
        "environments": [{"environment_kind": "AcmeProject", "source_kind": "Acme", "principal_kinds": ["AcmeUser"]}],
        "relationship_findings": []
    })
}

async fn edge_kinds(app: &axum::Router, a: &str) -> Vec<Value> {
    call(app, "GET", "/api/v1/edge-kinds", a, Value::Null).await.1.as_array().unwrap().clone()
}

fn kind<'a>(ks: &'a [Value], name: &str) -> &'a Value {
    ks.iter().find(|k| k["name"] == name).unwrap_or_else(|| panic!("{name} listed"))
}

/// Wait until the background reload makes `name` (not) traversable.
async fn traversable_becomes(app: &axum::Router, a: &str, name: &str, want: bool) {
    for _ in 0..200 {
        if kind(&edge_kinds(app, a).await, name)["traversable"] == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{name} never became traversable={want}");
}

async fn ingest(app: &axum::Router, a: &str) -> Value {
    let (s, v) = call(app, "POST", "/api/v1/ingest", a, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let (_, j) = call(app, "GET", &format!("/api/v1/jobs/{job}"), a, Value::Null).await;
        if j["state"] == "done" || j["state"] == "failed" {
            assert_eq!(j["state"], "done", "{j}");
            return j;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ingest did not finish");
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_from_the_api() {
    let (_st, app, a, data) = server("api").await;
    let a = a.as_str();
    std::fs::write(data.join("uploads").join("acme.json"), acme_graph().to_string()).unwrap();
    ingest(&app, a).await;
    // Defaults: custom kinds are traversable, SCCM_ApplicationAuthor is not.
    let ks = edge_kinds(&app, a).await;
    assert_eq!(kind(&ks, "AcmeCanView")["traversable"], true);
    assert_eq!(kind(&ks, "SCCM_ApplicationAuthor")["traversable"], false);
    assert_eq!(kind(&ks, "AcmeCanView")["help"], Value::Null);

    // An admin colour that the schema must not replace.
    let (s, _) = call(&app, "PUT", "/api/v1/kind-styles", a, json!({"AcmeProject": {"color": "#123456"}})).await;
    assert_eq!(s, StatusCode::OK);

    let (s, v) = call(&app, "PUT", "/api/v1/extensions", a, acme_schema("1.0", false)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let x = &v["extension"];
    assert_eq!((x["name"].as_str(), x["version"].as_str(), x["node_kinds"].as_u64(), x["relationship_kinds"].as_u64()), (Some("Acme"), Some("1.0"), Some(3), Some(5)));
    assert_eq!((x["traversable"].as_u64(), x["not_traversable"].as_u64()), (Some(3), Some(1)));
    assert_eq!(x["ignored"], json!(["MemberOf"]));
    assert_eq!(v["reanalysing"], true);

    traversable_becomes(&app, a, "AcmeCanView", false).await;
    let ks = edge_kinds(&app, a).await;
    assert_eq!(kind(&ks, "SCCM_ApplicationAuthor")["traversable"], true);
    assert_eq!(kind(&ks, "MemberOf")["traversable"], true, "core kinds keep their traversability");
    assert_eq!(kind(&ks, "AcmeMemberOf")["help"]["description"], "Team membership.");
    // Built-in help is not replaced.
    assert!(kind(&ks, "SCCM_ApplicationAuthor")["help"]["description"].as_str().unwrap().contains("Application Author"));

    let (_, styles) = call(&app, "GET", "/api/v1/kind-styles", a, Value::Null).await;
    assert_eq!(styles["AcmeUser"]["color"], "#aa3300");
    assert_eq!(styles["AcmeUser"]["icon_name"], "user");
    assert_eq!(styles["AcmeProject"]["color"], "#123456", "admin colour kept");
    assert!(styles.get("AcmeTeam").is_none(), "invalid colour skipped");

    let (_, l) = call(&app, "GET", "/api/v1/extensions", a, Value::Null).await;
    assert_eq!(l["extensions"].as_array().unwrap().len(), 1);
    let (s, one) = call(&app, "GET", "/api/v1/extensions/Acme", a, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(one["relationship_kinds"][2]["name"], "AcmeCanView");
    assert_eq!(one["source"], "api");

    // Same name replaces; only a change in traversability reloads.
    let (_, v) = call(&app, "PUT", "/api/v1/extensions", a, acme_schema("1.1", false)).await;
    assert_eq!((v["extension"]["version"].as_str(), v["reanalysing"].as_bool()), (Some("1.1"), Some(false)));

    // Removal restores the defaults.
    let (s, v) = call(&app, "DELETE", "/api/v1/extensions/Acme", a, Value::Null).await;
    assert_eq!((s, v["reanalysing"].as_bool()), (StatusCode::OK, Some(true)));
    traversable_becomes(&app, a, "AcmeCanView", true).await;
    traversable_becomes(&app, a, "SCCM_ApplicationAuthor", false).await;
    let (s, _) = call(&app, "DELETE", "/api/v1/extensions/Acme", a, Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_uploaded_with_the_data() {
    let (_st, app, a, data) = server("upload").await;
    let a = a.as_str();
    let up = data.join("uploads");
    std::fs::write(up.join("acme.json"), acme_graph().to_string()).unwrap();
    std::fs::write(up.join("schema_Acme.json"), acme_schema("2.0", false).to_string()).unwrap();
    let j = ingest(&app, a).await;
    let rep = &j["report"];
    assert_eq!(rep["extension_schemas"], json!(["installed extension schema Acme"]), "{j}");
    assert_eq!(rep["parse_errors"], 0, "{j}");
    // Applied to this very graph: no reload needed.
    let ks = edge_kinds(&app, a).await;
    assert_eq!(kind(&ks, "AcmeCanView")["traversable"], false);
    assert_eq!(kind(&ks, "AcmeCanAdmin")["traversable"], true);
    let (_, one) = call(&app, "GET", "/api/v1/extensions/Acme", a, Value::Null).await;
    assert_eq!((one["source"].as_str(), one["schema"]["version"].as_str()), (Some("upload"), Some("2.0")));
    // The schema file is not graph data.
    let (_, nk) = call(&app, "GET", "/api/v1/node-kinds", a, Value::Null).await;
    let names: Vec<&str> = nk.as_array().unwrap().iter().filter(|k| k["count"].as_u64() > Some(0)).map(|k| k["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"AcmeUser") && !names.iter().any(|n| n.contains("schema")), "{names:?}");
    // SCCM kinds get their own category.
    let sccm = nk.as_array().unwrap().iter().find(|k| k["name"] == "SCCM_AdminUser").unwrap();
    assert_eq!(sccm["category"], "SCCM");

    // A broken schema file is reported, and the data still ingests.
    std::fs::write(up.join("schema_Bad.json"), json!({"schema": {"name": ""}, "node_kinds": []}).to_string()).unwrap();
    let j = ingest(&app, a).await;
    let notes = j["report"]["extension_schemas"].as_array().unwrap();
    assert!(notes.iter().any(|n| n.as_str().unwrap().contains("not installed: schema.name is required")), "{j}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn validation_permissions_and_bloodhound_endpoint() {
    let (_st, app, a, data) = server("perm").await;
    let a = a.as_str();
    for (body, msg) in [
        (json!({"schema": {"name": ""}}), "schema.name"),
        (json!({"schema": {"name": "x/y"}}), "schema.name"),
        (json!({"schema": {"name": "X"}, "node_kinds": [{"name": "bad kind"}]}), "invalid kind name"),
        (json!({"schema": {"name": "X"}, "relationship_kinds": [{"name": "R", "description": "d".repeat(5000)}]}), "4000"),
    ] {
        let (s, v) = call(&app, "PUT", "/api/v1/extensions", a, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        assert!(v["error"].as_str().unwrap().contains(msg), "{v}");
    }

    let (s, _) = call(&app, "POST", "/api/v1/users", a, json!({"username": "vic", "password": "viewer-password-1", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username": "vic", "password": "viewer-password-1"})).await;
    let viewer = v["token"].as_str().unwrap().to_string();
    let (s, _) = call(&app, "PUT", "/api/v1/extensions", &viewer, acme_schema("1", true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "PUT", "/api/v2/extensions", &viewer, acme_schema("1", true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, "GET", "/api/v1/extensions", &viewer, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "everyone may read");
    // Analysts may change most things, not extensions.
    let (s, _) = call(&app, "POST", "/api/v1/users", a, json!({"username": "ana", "password": "analyst-password-1", "role": "analyst"})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username": "ana", "password": "analyst-password-1"})).await;
    let analyst = v["token"].as_str().unwrap().to_string();
    for (m, u) in [("PUT", "/api/v1/extensions"), ("PUT", "/api/v2/extensions")] {
        let (s, _) = call(&app, m, u, &analyst, acme_schema("1", true)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{m} {u}");
    }

    // BloodHound's endpoint, as collectors' upload instructions use it.
    let (s, v) = call(&app, "PUT", "/api/v2/extensions", a, acme_schema("3", true)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["name"], "Acme");
    let (s, _) = call(&app, "DELETE", "/api/v1/extensions/Acme", &viewer, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(ch_server::backup::allowed("extensions.json") && ch_server::backup::allowed("siem.json"));
    let _ = std::fs::remove_dir_all(&data);
}
