//! `copperhound-agent` collector clients end to end: registration, targets,
//! uploads (in-process and over real HTTP with the agent's own client),
//! validation, ingest and re-ingest after a busy upload.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_ingest::agent::{Block, File, LocalGroup, Member, Meta, Record, SessionRow, Stats};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tower::ServiceExt;

const D: &str = "S-1-5-21-8-8-8";

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn req(method: &str, uri: &str, token: &str, body: impl Into<Body>) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(body.into())
        .unwrap()
}

fn get(uri: &str, token: &str) -> Request<Body> {
    req("GET", uri, token, Body::empty())
}

async fn wait_jobs_idle(app: &axum::Router, t: &str) -> Value {
    for _ in 0..600 {
        let (_, v) = call(app, get("/api/v1/jobs", t)).await;
        let busy = v.as_array().unwrap().iter().any(|j| j["state"] == "queued" || j["state"] == "running");
        if !busy {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("jobs never finished");
}

async fn query(app: &axum::Router, t: &str, q: &str) -> Vec<Value> {
    let (s, v) = call(app, req("POST", "/api/v1/query", t, json!({ "query": q }).to_string())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["rows"].as_array().unwrap().clone()
}

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

fn directory(up: &std::path::Path) {
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    std::fs::write(up.join("20261101000000_domains.json"), wrap("domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}}]))).unwrap();
    std::fs::write(
        up.join("20261101000000_users.json"),
        wrap("users", json!([{"ObjectIdentifier": sid(1101), "Properties": {"name": "ALICE@CORP.LOCAL", "enabled": true}}])),
    )
    .unwrap();
    std::fs::write(
        up.join("20261101000000_groups.json"),
        wrap("groups", json!([{"ObjectIdentifier": sid(512), "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}, "Members": []}])),
    )
    .unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let c = |rid: u32, name: &str, enabled: bool, llt: Option<i64>| {
        let mut p = json!({"name": name, "enabled": enabled, "domain": "CORP.LOCAL"});
        if let Some(t) = llt {
            p["lastlogontimestamp"] = json!(t);
        }
        json!({"ObjectIdentifier": sid(rid), "Properties": p})
    };
    std::fs::write(
        up.join("20261101000000_computers.json"),
        wrap(
            "computers",
            json!([
                c(1201, "WS01.CORP.LOCAL", true, Some(now - 86_400)),
                c(1202, "WS02.CORP.LOCAL", false, Some(now)),
                c(1203, "WS03.CORP.LOCAL", true, Some(1_600_000_000)),
                c(1204, "WS04.CORP.LOCAL", true, None)
            ]),
        ),
    )
    .unwrap();
    // WS04 runs an enterprise CA.
    std::fs::write(
        up.join("20261101000000_enterprisecas.json"),
        wrap("enterprisecas", json!([{"ObjectIdentifier": "E-0001", "HostingComputer": sid(1204), "Properties": {"name": "CORP-CA@CORP.LOCAL"}}])),
    )
    .unwrap();
}

fn result(collected: &str, admins: &[&str], user: u32) -> File {
    File {
        meta: Meta { collected: collected.into(), agent: Some("AGENT01".into()), stats: Some(Stats { targets: 2, reachable: 1, failed_calls: 1, sessions: 1, seconds: 3 }), ..Meta::default() },
        data: vec![Record {
            computersid: Some(sid(1201)),
            computer: Some("WS01.CORP.LOCAL".into()),
            domain: Some("CORP.LOCAL".into()),
            time: Some(collected.into()),
            status: "ok".into(),
            sessions: Some(Block { collected: true, results: vec![SessionRow { user: Some(sid(user)), source: Some("session".into()), ..Default::default() }] }),
            localgroups: vec![LocalGroup {
                rid: 544,
                collected: true,
                results: admins.iter().map(|s| Member { sid: Some(s.to_string()), ty: Some("Group".into()) }).collect(),
            }],
            ..Default::default()
        }],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_collector_end_to_end() {
    let data = std::env::temp_dir().join(format!("ch-server-agent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    directory(&up);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st.clone());
    let (_, v) = call(&app, req("POST", "/api/v1/login", "", json!({"username":"admin","password":"test-password"}).to_string())).await;
    let admin = v["token"].as_str().unwrap().to_string();
    let (s, _) = call(&app, req("POST", "/api/v1/ingest", &admin, "{}")).await;
    assert_eq!(s, StatusCode::OK);
    wait_jobs_idle(&app, &admin).await;

    // Register an agent client.
    let mut r = req("POST", "/api/v1/collectors", &admin, json!({"name": "Agent HQ", "kind": "agent", "interval_hours": 1}).to_string());
    r.headers_mut().insert(header::HOST, "ch.example.com".parse().unwrap());
    let (s, v) = call(&app, r).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let token = v["token"].as_str().unwrap().to_string();
    let script = v["commands"]["script"].as_str().unwrap();
    assert!(script.contains(&token) && script.contains("run --server http://ch.example.com"), "{script}");
    assert!(v["commands"]["schedule"].as_str().unwrap().contains("/SC HOURLY /MO 1"));

    // Targets: enabled and not stale by default; all enabled with stale_days=0.
    let (s, v) = call(&app, get("/api/v1/agent/targets", &token)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let names = |v: &Value| v["targets"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(names(&v), ["ws01.corp.local", "ws04.corp.local"]);
    assert_eq!(v["targets"][0], json!({"sid": sid(1201), "name": "ws01.corp.local", "domain": "CORP.LOCAL"}));
    assert_eq!(v["targets"][1], json!({"sid": sid(1204), "name": "ws04.corp.local", "domain": "CORP.LOCAL", "ca": true}));
    let (_, v) = call(&app, get("/api/v1/agent/targets?stale_days=0", &token)).await;
    assert_eq!(names(&v), ["ws01.corp.local", "ws03.corp.local", "ws04.corp.local"]);
    // Still upload-only for everything else.
    let (s, _) = call(&app, get("/api/v1/stats", &token)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Validation.
    for (body, why) in [
        ("not json".to_string(), "garbage"),
        (json!({"meta": {"type": "users", "version": 1, "collected": "2026-11-05T00:00:00Z"}, "data": []}).to_string(), "wrong type"),
        (json!({"meta": {"type": "copperhound-agent", "version": 2, "collected": "2026-11-05T00:00:00Z"}, "data": []}).to_string(), "future version"),
        (json!({"meta": {"type": "copperhound-agent", "version": 1, "collected": "yesterday"}, "data": []}).to_string(), "bad time"),
    ] {
        let (s, v) = call(&app, req("POST", "/api/v1/agent/upload", &token, body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {v}");
    }

    // A real upload over HTTP with the agent's own client.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let served = ch_server::router(st.clone());
    tokio::spawn(async move { axum::serve(listener, served.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    let url = format!("http://{addr}");
    let tok = token.clone();
    let (targets, answer) = tokio::task::spawn_blocking(move || {
        let srv = ch_agent::client::Server::new(&url, &tok, None, false, false).unwrap();
        let t = srv.targets().unwrap();
        let a = srv.upload(&result("2026-11-05T00:00:00Z", &[&sid(512)], 1101)).unwrap();
        (t, a)
    })
    .await
    .unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].sid.as_deref(), Some(sid(1201).as_str()));
    assert!(answer.saved.starts_with("agent-collector-agent-hq-2"), "{answer:?}");
    assert!(answer.ingest.is_some() || answer.note.is_some());
    wait_jobs_idle(&app, &admin).await;
    if st.ingest_rerun.load(Ordering::SeqCst) {
        panic!("rerun flag left set");
    }
    let rows = query(&app, &admin, "MATCH (g)-[:AdminTo]->(c {name:'WS01.CORP.LOCAL'}) RETURN g.name").await;
    assert_eq!(rows, [json!(["DOMAIN ADMINS@CORP.LOCAL"])]);
    let rows = query(&app, &admin, "MATCH (c {name:'WS01.CORP.LOCAL'})-[r:HasSession]->(u) RETURN u.name, r.lastseen").await;
    assert_eq!(rows, [json!(["ALICE@CORP.LOCAL", 1_793_836_800])]);

    // Check-in and run counters on the client.
    let (_, v) = call(&app, get("/api/v1/collectors", &admin)).await;
    assert_eq!(v[0]["status"], "ok");
    assert_eq!(v[0]["uploads"], 1);
    assert_eq!(v[0]["last_stats"]["failed_calls"], 1);

    // An upload while an ingest runs: the server ingests again afterwards.
    st.ingest_rerun.store(true, Ordering::SeqCst);
    let (s, _) = call(&app, req("POST", "/api/v1/ingest", &admin, "{}")).await;
    assert_eq!(s, StatusCode::OK);
    let jobs = wait_jobs_idle(&app, &admin).await;
    // Newest first: the re-run, then the manual one.
    assert_eq!(jobs[0]["trigger"], "agent", "{jobs}");
    assert_eq!(jobs[0]["state"], "done");
    assert_eq!(jobs[1]["trigger"], "manual");
    assert!(!st.ingest_rerun.load(Ordering::SeqCst));
    let _ = std::fs::remove_dir_all(&data);
}

/// Results sent at the same moment are all kept, and nothing is left behind.
#[tokio::test(flavor = "multi_thread")]
async fn simultaneous_uploads_are_all_stored() {
    let data = std::env::temp_dir().join(format!("ch-server-agent-many-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, req("POST", "/api/v1/login", "", json!({"username":"admin","password":"test-password"}).to_string())).await;
    let admin = v["token"].as_str().unwrap().to_string();
    let tasks: Vec<_> = (0..12)
        .map(|i| {
            let (app, r) = (app.clone(), req("POST", "/api/v1/agent/upload", &admin, serde_json::to_string(&result("2026-11-05T00:00:00Z", &[], 1101 + i)).unwrap()));
            tokio::spawn(async move { call(&app, r).await })
        })
        .collect();
    let mut saved = std::collections::BTreeSet::new();
    for t in tasks {
        let (s, v) = t.await.unwrap();
        assert_eq!(s, StatusCode::OK, "{v}");
        saved.insert(v["saved"].as_str().unwrap().to_string());
    }
    assert_eq!(saved.len(), 12);
    let mut users = std::collections::BTreeSet::new();
    for f in &saved {
        let v: Value = serde_json::from_slice(&std::fs::read(data.join("uploads").join(f)).unwrap()).unwrap();
        users.insert(v["data"][0]["sessions"].to_string());
    }
    assert_eq!(users.len(), 12, "each file holds its own result");
    let left = std::fs::read_dir(&data).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(".agent-")).count();
    assert_eq!(left, 0);
    wait_jobs_idle(&app, &admin).await;
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn viewers_read_targets_but_cannot_upload() {
    let data = std::env::temp_dir().join(format!("ch-server-agent-rbac-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, req("POST", "/api/v1/login", "", json!({"username":"admin","password":"test-password"}).to_string())).await;
    let admin = v["token"].as_str().unwrap().to_string();
    let (s, _) = call(&app, req("POST", "/api/v1/users", &admin, json!({"username": "vic", "password": "viewer-password-1", "role": "viewer"}).to_string())).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, req("POST", "/api/v1/login", "", json!({"username":"vic","password":"viewer-password-1"}).to_string())).await;
    let viewer = v["token"].as_str().unwrap().to_string();
    let (s, v) = call(&app, get("/api/v1/agent/targets", &viewer)).await;
    assert_eq!((s, v["targets"].clone()), (StatusCode::OK, json!([])), "no graph: empty list");
    let body = serde_json::to_string(&result("2026-11-05T00:00:00Z", &[], 1101)).unwrap();
    let (s, _) = call(&app, req("POST", "/api/v1/agent/upload", &viewer, body)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(&data);
}
