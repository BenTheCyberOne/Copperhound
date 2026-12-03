//! `GET /pqc` and the weak-crypto findings on LDAP-collected data.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

#[path = "../../ingest/tests/support/crypto_ldif.rs"]
mod crypto_ldif;
use crypto_ldif::{ldif, Certs};

const CERTS: Certs = Certs {
    rsa1024_sha1: include_bytes!("../../ingest/tests/fixtures/certs/rsa1024-sha1.der"),
    rsa2048_2051: include_bytes!("../../ingest/tests/fixtures/certs/rsa2048-sha256-2051.der"),
    sub_sha1: include_bytes!("../../ingest/tests/fixtures/certs/sub-rsa2048-sha1.der"),
};

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn req(method: &str, uri: &str, token: Option<&str>, body: Value) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn pqc_inventory_and_findings() {
    let data = std::env::temp_dir().join(format!("ch-server-pqc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::fs::write(data.join("uploads").join("corp6.ldif"), ldif(&CERTS)).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    let (s, _) = call(&app, req("GET", "/api/v1/pqc", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "no graph yet");

    let (_, v) = call(&app, req("POST", "/api/v1/ingest", Some(t), json!({}))).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    for i in 0..400 {
        let (_, v) = call(&app, req("GET", &format!("/api/v1/jobs/{job}"), Some(t), json!({}))).await;
        if v["state"] == "done" {
            break;
        }
        assert!(v["state"] != "failed" && i < 399, "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (s, v) = call(&app, req("GET", "/api/v1/pqc", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["key_data"], true);
    assert_eq!((v["deprecated_after"].as_str(), v["disallowed_after"].as_str()), (Some("2030-12-31"), Some("2035-12-31")));
    let cas = v["cas"].as_array().unwrap();
    let rows: Vec<(&str, &str, &str, Option<&str>)> = cas
        .iter()
        .map(|c| (c["name"].as_str().unwrap(), c["status"].as_str().unwrap(), c["status_label"].as_str().unwrap(), c["expires"].as_str()))
        .collect();
    assert_eq!(
        rows,
        [
            ("OLD-CA@CORP6.LOCAL", "too_weak", "Too weak now", Some("2036-11-30")),
            ("LONG-ROOT@CORP6.LOCAL", "past_disallowed", "Valid after 2035", Some("2052-02-10")),
            ("SUB-CA@CORP6.LOCAL", "past_deprecated", "Valid after 2030", Some("2031-12-02")),
        ]
    );
    assert!(cas.iter().all(|c| c.get("node").is_none() && c["objectid"].as_str().is_some_and(|o| !o.is_empty())), "{cas:?}");
    assert_eq!(cas[0]["key_size"], 1024);
    assert_eq!(cas[0]["security_bits"], 80);

    // The findings, once analysis is done.
    let mut ids = Vec::new();
    for _ in 0..400 {
        let (s, v) = call(&app, req("GET", "/api/v1/findings", Some(t), json!({}))).await;
        if s == StatusCode::OK {
            ids = v["findings"].as_array().unwrap().iter().map(|f| (f["id"].as_str().unwrap().to_string(), f["count"].as_u64().unwrap())).collect();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for (id, n) in [("adcs-weak-ca-key", 1), ("adcs-sha1-ca-cert", 1), ("adcs-weak-template-key", 1), ("kerberos-rc4-des-only", 3)] {
        assert!(ids.iter().any(|(i, c)| i == id && *c == n), "{id} with {n} items missing from {ids:?}");
    }
    let _ = std::fs::remove_dir_all(&data);
}
