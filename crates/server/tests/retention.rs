//! Data retention: preview and run remove exactly the expired posture
//! snapshots, archives, uploads, audit and alert entries; the newest snapshot
//! survives; removing uploads re-ingests; limits are validated and admin-only.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::{Duration, SystemTime};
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

fn ago(days: u64) -> SystemTime {
    SystemTime::now() - Duration::from_secs(days * 86_400 + 3600)
}

fn ts(days: u64) -> String {
    ch_server::rfc3339::format_rfc3339_seconds(ago(days)).to_string()
}

fn snapshot(id: &str, days: u64) -> Value {
    json!({"snapshot_id": id, "created_at": ts(days), "nodes": 1, "edges": 0, "tier0": 0, "exposed_principals": 0, "total_principals": 0,
           "exposure_percent": 0.0, "findings": {}, "finding_counts": {}})
}

fn names(v: &Value) -> Vec<String> {
    let mut x: Vec<String> = v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
    x.sort();
    x
}

#[tokio::test(flavor = "multi_thread")]
// Holds the ingest's graph lock across a request on purpose; retention only
// try-locks it.
#[allow(clippy::await_holding_lock)]
async fn retention_preview_and_run() {
    let data = std::env::temp_dir().join(format!("ch-server-retention-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::fs::create_dir_all(data.join("snapshots")).unwrap();
    // Posture: two old snapshots (one is the newest), one recent.
    let history = json!([snapshot("g-old", 400), snapshot("g-mid", 100), snapshot("g-new", 2)]);
    std::fs::write(data.join("posture.json"), history.to_string()).unwrap();
    for id in ["g-old", "g-mid", "g-new"] {
        std::fs::write(data.join("snapshots").join(format!("{id}.json")), r#"{"findings":{}}"#).unwrap();
    }
    // Past graphs (named by write time in ms): five kept graphs, the oldest
    // two beyond keep_graphs (3), the oldest also beyond history_days.
    let gid = |days: u64| format!("g-{:015}", ago(days).duration_since(std::time::UNIX_EPOCH).unwrap().as_millis());
    let graph_ids: Vec<String> = [400, 200, 10, 5, 3].iter().map(|&d| gid(d)).collect();
    for id in &graph_ids {
        std::fs::create_dir_all(data.join("graphs").join(id)).unwrap();
        std::fs::write(data.join("graphs").join(id).join("meta.json"), "{}").unwrap();
    }
    // A graph directory renamed for deletion but still in use then: swept.
    std::fs::create_dir_all(data.join("graphs").join("trash-g-000000000000001")).unwrap();
    std::fs::write(data.join("graphs").join("trash-g-000000000000001").join("meta.json"), "{}").unwrap();
    // Archives named by import time; one with an unparseable name falls back to mtime (now).
    let recent_archive = ts(10).replace(':', "-");
    for d in ["2020-01-02T03-04-05Z", &recent_archive, "manual-copy"] {
        std::fs::create_dir_all(data.join("archive").join(d)).unwrap();
        std::fs::write(data.join("archive").join(d).join("x.json"), "{}").unwrap();
    }
    // Uploads: one stale, one fresh.
    let synth = data.join("synth");
    ch_synth::generate(&ch_synth::SynthConfig { users: 50, computers: 10, groups: 5, seed: 1 }, &synth).unwrap();
    let mut synth_files: Vec<_> = std::fs::read_dir(&synth).unwrap().flatten().map(|e| e.path()).collect();
    synth_files.sort();
    for f in &synth_files {
        std::fs::copy(f, data.join("uploads").join(f.file_name().unwrap())).unwrap();
    }
    std::fs::write(data.join("uploads").join("stale.json"), r#"{"data":[],"meta":{"type":"users","count":0,"version":6}}"#).unwrap();
    let aged = |f: &str| std::fs::File::options().write(true).open(data.join("uploads").join(f)).unwrap().set_modified(ago(90)).unwrap();
    aged("stale.json");
    // Audit and alert history: old and recent lines.
    let line = |t: String| json!({"ts": t, "user": "x", "action": "a", "method": "GET", "path": "/", "status": 200}).to_string();
    std::fs::write(data.join("audit.1.jsonl"), format!("{}\n{}\n", line(ts(800)), line(ts(500)))).unwrap();
    std::fs::write(data.join("audit.jsonl"), format!("{}\nnot json\n{}\n", line(ts(400)), line(ts(1)))).unwrap();
    std::fs::write(data.join("alerts.jsonl"), format!("{}\n{}\n", json!({"ts": ts(800)}), json!({"ts": ts(3)}))).unwrap();
    // SIEM export queue: two old events, one recent.
    std::fs::create_dir_all(data.join("siem")).unwrap();
    let ev = |seq: u64, t: String| format!("{{\"seq\":{seq},\"id\":\"i-{seq}\",\"ts\":\"{t}\",\"kind\":\"audit\",\"action\":\"a\",\"severity\":\"info\",\"message\":\"m\",\"data\":null}}");
    std::fs::write(data.join("siem").join("events.jsonl"), format!("{}\n{}\n{}\n", ev(1, ts(900)), ev(2, ts(460)), ev(3, ts(5)))).unwrap();

    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    // One in progress (after the start, which removes those of an earlier run).
    std::fs::write(data.join("uploads").join(".spool.part"), "x").unwrap();
    aged(".spool.part");
    let app = ch_server::router(st.clone());
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await;
    let a = v["token"].as_str().unwrap().to_string();
    let a = a.as_str();

    // While an ingest writes and installs a graph, graphs are left alone.
    {
        let _writing = st.graph_write.lock();
        let (s, v) = call(&app, "GET", "/api/v1/retention", a, Value::Null).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["would_remove"]["graphs"], json!([]));
    }

    // Nothing is removed by default.
    let (s, v) = call(&app, "GET", "/api/v1/retention", a, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut expected_graphs = vec![graph_ids[0].clone(), graph_ids[1].clone()];
    expected_graphs.sort();
    assert_eq!(names(&v["would_remove"]["graphs"]), expected_graphs, "beyond the 3 kept by default");
    let mut nothing = v["would_remove"].clone();
    nothing["graphs"] = json!([]);
    assert_eq!(nothing, json!({"snapshots": [], "graphs": [], "archives": [], "uploads": [], "audit_entries": 0, "alert_entries": 0, "siem_events": 0}));

    // Limits.
    let (_, cur) = call(&app, "GET", "/api/v1/settings", a, Value::Null).await;
    let mut settings = cur["settings"].clone();
    settings["retention"] = json!({"history_days": 99999999u64});
    let (s, _) = call(&app, "PUT", "/api/v1/settings", a, settings.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    settings["retention"] = json!({"history_days": 365, "archive_days": 30, "uploads_days": 60, "audit_days": 450});
    let (s, v) = call(&app, "PUT", "/api/v1/settings", a, settings).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Preview changes nothing.
    let (_, v) = call(&app, "GET", "/api/v1/retention", a, Value::Null).await;
    let w = &v["would_remove"];
    assert_eq!(names(&w["snapshots"]), ["g-old"]);
    assert_eq!(names(&w["archives"]), ["2020-01-02T03-04-05Z"]);
    assert_eq!(names(&w["uploads"]), ["stale.json"]);
    assert_eq!((w["audit_entries"].as_u64(), w["alert_entries"].as_u64(), w["siem_events"].as_u64()), (Some(2), Some(1), Some(2)));
    assert!(data.join("uploads").join("stale.json").exists() && data.join("snapshots").join("g-old.json").exists());
    let alerts_before = std::fs::read_to_string(data.join("alerts.jsonl")).unwrap();
    let (_, again) = call(&app, "GET", "/api/v1/retention", a, Value::Null).await;
    assert_eq!(again["would_remove"], v["would_remove"], "a preview leaves the logs alone");
    assert_eq!(std::fs::read_to_string(data.join("alerts.jsonl")).unwrap(), alerts_before);

    // Viewers cannot see or run it.
    let (s, _) = call(&app, "POST", "/api/v1/users", a, json!({"username": "v", "password": "Viewer-password-1", "role": "viewer"})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, lv) = call(&app, "POST", "/api/v1/login", "", json!({"username": "v", "password": "Viewer-password-1"})).await;
    let vt = lv["token"].as_str().unwrap();
    assert_eq!(call(&app, "GET", "/api/v1/retention", vt, Value::Null).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", "/api/v1/retention/run", vt, Value::Null).await.0, StatusCode::FORBIDDEN);

    // Run.
    let (s, v) = call(&app, "POST", "/api/v1/retention/run", a, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(names(&v["removed"]["uploads"]), ["stale.json"]);
    assert_eq!(names(&v["removed"]["graphs"]), expected_graphs);
    for (i, id) in graph_ids.iter().enumerate() {
        assert_eq!(data.join("graphs").join(id).exists(), i >= 2, "{id}");
    }
    assert!(!data.join("graphs").join("trash-g-000000000000001").exists(), "leftover removals are swept");
    let history: Value = serde_json::from_slice(&std::fs::read(data.join("posture.json")).unwrap()).unwrap();
    let ids: Vec<&str> = history.as_array().unwrap().iter().map(|s| s["snapshot_id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["g-mid", "g-new"]);
    assert!(!data.join("snapshots").join("g-old.json").exists() && data.join("snapshots").join("g-mid.json").exists());
    assert!(!data.join("archive").join("2020-01-02T03-04-05Z").exists());
    assert!(data.join("archive").join(&recent_archive).exists() && data.join("archive").join("manual-copy").exists());
    assert!(!data.join("uploads").join("stale.json").exists());
    assert!(data.join("uploads").join(".spool.part").exists(), "in-progress files are left alone");
    assert_eq!(std::fs::read_dir(data.join("uploads")).unwrap().count(), synth_files.len() + 1);
    let audit_old = std::fs::read_to_string(data.join("audit.1.jsonl")).unwrap();
    assert_eq!(audit_old, "", "both old entries dropped");
    let audit = std::fs::read_to_string(data.join("audit.jsonl")).unwrap();
    // 400 and 1 days old are inside the 450-day limit; unparseable lines stay.
    assert!(audit.contains("not json") && audit.matches("\"user\":\"x\"").count() == 2, "{audit}");
    assert!(audit.contains("\"retention\""), "the run is audited: {audit}");
    let alerts = std::fs::read_to_string(data.join("alerts.jsonl")).unwrap();
    assert_eq!(alerts.lines().count(), 1);
    let siem = std::fs::read_to_string(data.join("siem").join("events.jsonl")).unwrap();
    assert_eq!(siem.lines().map(|l| &l[..8]).collect::<Vec<_>>(), ["{\"seq\":3"], "{siem}");
    // The audit log still works after its file was replaced.
    let (_, entries) = call(&app, "GET", "/api/v1/audit?limit=500", a, Value::Null).await;
    assert!(entries["entries"].as_array().unwrap().iter().any(|e| e["action"] == "retention"));
    // Removing uploads re-ingests.
    let (_, jobs) = call(&app, "GET", "/api/v1/jobs", a, Value::Null).await;
    assert!(jobs.as_array().unwrap().iter().any(|j| j["trigger"] == "retention"), "{jobs}");

    // A second run removes nothing. A newest snapshot is kept even when old.
    let (_, v) = call(&app, "POST", "/api/v1/retention/run", a, Value::Null).await;
    assert_eq!(v["removed"]["snapshots"], json!([]));
    std::fs::write(data.join("posture.json"), json!([snapshot("only", 900)]).to_string()).unwrap();
    let (_, v) = call(&app, "GET", "/api/v1/retention", a, Value::Null).await;
    assert_eq!(v["would_remove"]["snapshots"], json!([]));
    let _ = std::fs::remove_dir_all(&data);
}
