//! Real responses match the OpenAPI document (`GET /api/v1/openapi.json`).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn send(app: &axum::Router, method: &str, uri: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b.header("content-type", "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// Validate `value` against the 200 (or `status`) response schema of
/// `method template` in the spec.
fn check(spec: &Value, method: &str, template: &str, status: &str, value: &Value) {
    let errors = mismatches(spec, method, template, status, value);
    assert!(errors.is_empty(), "{method} {template} response doesn't match the spec:\n{}\n{value}", errors.join("\n"));
}

fn mismatches(spec: &Value, method: &str, template: &str, status: &str, value: &Value) -> Vec<String> {
    let op = &spec["paths"][template][method.to_ascii_lowercase()];
    assert!(op.is_object(), "{method} {template} is not in the spec");
    let schema = &op["responses"][status]["content"]["application/json"]["schema"];
    assert!(schema.is_object(), "{method} {template} has no JSON schema for {status}");
    let mut root = schema.clone();
    root["components"] = spec["components"].clone();
    let v = jsonschema::validator_for(&root).unwrap_or_else(|e| panic!("{method} {template}: bad schema: {e}"));
    v.iter_errors(value).map(|e| format!("{} at {}", e.to_string().chars().take(160).collect::<String>(), e.instance_path())).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn responses_match_the_spec() {
    let data = std::env::temp_dir().join(format!("ch-server-openapi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    // Rich properties: operating systems (tiers), logon times, SPNs.
    ch_synth::generate_with(
        &ch_synth::SynthConfig { users: 300, computers: 60, groups: 30, seed: 9 },
        &ch_synth::SynthOptions { domains: 1, rich_props: true },
        &data.join("uploads"),
    )
    .unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);

    // The document itself is public and is what the server describes.
    let (s, spec) = send(&app, "GET", "/api/v1/openapi.json", None, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(spec, ch_server::openapi::spec());
    assert_eq!(spec["openapi"], "3.1.0");

    let (s, v) = send(&app, "GET", "/api/v1/health", None, None).await;
    assert_eq!(s, StatusCode::OK);
    check(&spec, "GET", "/api/v1/health", "200", &v);

    let (s, login) = send(&app, "POST", "/api/v1/login", None, Some(json!({"username": "admin", "password": "test-password"}))).await;
    assert_eq!(s, StatusCode::OK);
    check(&spec, "POST", "/api/v1/login", "200", &login);
    let t = login["token"].as_str().unwrap().to_string();
    let t = Some(t.as_str());

    // Errors use the shared Error schema.
    let (s, v) = send(&app, "POST", "/api/v1/login", None, Some(json!({"username": "admin", "password": "wrong"}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    check(&spec, "POST", "/api/v1/login", "4XX", &v);

    let (s, v) = send(&app, "GET", "/api/v1/stats", t, None).await;
    assert_eq!(s, StatusCode::OK);
    check(&spec, "GET", "/api/v1/stats", "200", &v);

    let (s, job) = send(&app, "POST", "/api/v1/ingest", t, None).await;
    assert_eq!(s, StatusCode::OK, "{job}");
    check(&spec, "POST", "/api/v1/ingest", "200", &job);
    let id = job["job_id"].as_str().unwrap().to_string();
    let mut last = Value::Null;
    for _ in 0..600 {
        let (_, j) = send(&app, "GET", &format!("/api/v1/jobs/{id}"), t, None).await;
        check(&spec, "GET", "/api/v1/jobs/{id}", "200", &j);
        last = j;
        if last["state"] == "done" || last["state"] == "failed" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(last["state"], "done", "{last}");
    let (_, v) = send(&app, "GET", "/api/v1/jobs", t, None).await;
    check(&spec, "GET", "/api/v1/jobs", "200", &v);
    let (_, v) = send(&app, "GET", "/api/v1/stats", t, None).await;
    check(&spec, "GET", "/api/v1/stats", "200", &v);
    let (_, v) = send(&app, "GET", "/api/v1/health", None, None).await;
    check(&spec, "GET", "/api/v1/health", "200", &v);

    let (s, found) = send(&app, "GET", "/api/v1/search?q=USER1&limit=5", t, None).await;
    assert_eq!(s, StatusCode::OK);
    check(&spec, "GET", "/api/v1/search", "200", &found);
    let user = found[0]["id"].as_u64().unwrap();
    let (_, v) = send(&app, "GET", &format!("/api/v1/nodes?ids={user}"), t, None).await;
    check(&spec, "GET", "/api/v1/nodes", "200", &v);
    let oid = found[0]["objectid"].clone();
    let (_, v) = send(&app, "POST", "/api/v1/nodes/resolve", t, Some(json!({"objectids": [oid]}))).await;
    check(&spec, "POST", "/api/v1/nodes/resolve", "200", &v);
    let (_, v) = send(&app, "POST", "/api/v1/nodes/{id}/marks".replace("{id}", &user.to_string()).as_str(), t, Some(json!({"owned": true}))).await;
    check(&spec, "POST", "/api/v1/nodes/{id}/marks", "200", &v);
    let (_, v) = send(&app, "GET", &format!("/api/v1/nodes/{user}/edges?dir=out"), t, None).await;
    check(&spec, "GET", "/api/v1/nodes/{id}/edges", "200", &v);
    let (_, v) = send(&app, "POST", "/api/v1/subgraph", t, Some(json!({"ids": [user]}))).await;
    check(&spec, "POST", "/api/v1/subgraph", "200", &v);

    // Tabular and graph query results, and a path.
    for q in ["MATCH (n:User) RETURN n.name, n.enabled LIMIT 3", "MATCH p=(u:User)-[:MemberOf]->(g:Group) RETURN p LIMIT 3"] {
        let (s, v) = send(&app, "POST", "/api/v1/query", t, Some(json!({"query": q}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        check(&spec, "POST", "/api/v1/query", "200", &v);
    }
    let (s, v) = send(&app, "POST", "/api/v1/query", t, Some(json!({"query": "MATCH (n RETURN n"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    check(&spec, "POST", "/api/v1/query", "4XX", &v);
    let (s, v) = send(&app, "POST", "/api/v1/path", t, Some(json!({"from": user, "to_tier0": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    check(&spec, "POST", "/api/v1/path", "200", &v);

    // Findings once analysis is ready.
    let mut findings = Value::Null;
    for _ in 0..600 {
        let (s, v) = send(&app, "GET", "/api/v1/findings", t, None).await;
        if s == StatusCode::OK {
            findings = v;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(findings.is_object(), "findings never ready");
    check(&spec, "GET", "/api/v1/findings", "200", &findings);
    assert!(!findings["findings"].as_array().unwrap().is_empty());

    let (_, tiers) = send(&app, "GET", "/api/v1/tiers", t, None).await;
    let c = &tiers["computers"];
    assert!(tiers["tiered"] == true && c["tier1"].as_u64() > Some(0) && c["tier2"].as_u64() > Some(0), "{tiers}");

    let (_, v) = send(&app, "GET", "/api/v1/quality", t, None).await;
    check(&spec, "GET", "/api/v1/quality", "200", &v);

    let (_, v) = send(&app, "POST", "/api/v1/saved-queries", t, Some(json!({"name": "Users", "query": "MATCH (n:User) RETURN n"}))).await;
    check(&spec, "POST", "/api/v1/saved-queries", "200", &v);
    let (_, v) = send(&app, "GET", "/api/v1/saved-queries", t, None).await;
    check(&spec, "GET", "/api/v1/saved-queries", "200", &v);

    let (_, v) = send(&app, "POST", "/api/v1/zones", t, Some(json!({"name": "Servers", "selector": "MATCH (n:Computer) RETURN n"}))).await;
    check(&spec, "POST", "/api/v1/zones", "200", &v);
    let (_, v) = send(&app, "GET", "/api/v1/zones", t, None).await;
    check(&spec, "GET", "/api/v1/zones", "200", &v);

    let (_, v) = send(&app, "POST", "/api/v1/me/tokens", t, Some(json!({"name": "ci"}))).await;
    assert!(v["token"].is_string(), "{v}");
    let (_, v) = send(&app, "GET", "/api/v1/me/tokens", t, None).await;
    check(&spec, "GET", "/api/v1/me/tokens", "200", &v);

    // Every other GET without path parameters: whatever answers 200 has the
    // documented shape (object or array).
    let mut swept = 0;
    let mut wrong = Vec::new();
    for (path, item) in spec["paths"].as_object().unwrap() {
        let Some(op) = item.get("get") else { continue };
        if path.contains('{') || path.starts_with("/scim/") {
            continue;
        }
        if op["responses"]["200"]["content"]["application/json"].is_null() {
            continue;
        }
        let (s, v) = send(&app, "GET", path, t, None).await;
        if s == StatusCode::OK {
            wrong.extend(mismatches(&spec, "GET", path, "200", &v).into_iter().map(|e| format!("GET {path}: {e}")));
            swept += 1;
        }
    }
    assert!(wrong.is_empty(), "responses that don't match the spec:\n{}", wrong.join("\n"));
    assert!(swept >= 40, "only {swept} GET operations answered");

    let _ = std::fs::remove_dir_all(&data);
}
