use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use ch_server::state::AppState;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn json_req(method: &str, uri: &str, token: Option<&str>, body: Value) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

fn get(uri: &str, token: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end_api() {
    let data = std::env::temp_dir().join(format!("ch-server-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);

    // Health is public; everything else needs a token.
    let (s, v) = call(&app, Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["graph_loaded"], false);
    let (s, _) = call(&app, Request::builder().uri("/api/v1/stats").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"nope"}))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    assert_eq!(s, StatusCode::OK);
    let token = v["token"].as_str().unwrap().to_string();
    let t = token.as_str();

    // Query before any graph → 409.
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH (n) RETURN n"}))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Password writeback on: synced cloud users get their path back to AD (unified Tier Zero check below).
    let (s, v) = call(&app, json_req("PUT", "/api/v1/settings", Some(t), json!({"ingest": {"password_writeback": true}}))).await;
    assert_eq!((s, v["settings"]["ingest"]["password_writeback"].clone()), (StatusCode::OK, json!(true)), "{v}");

    // Upload synthetic SharpHound files via multipart.
    let src = data.join("synth-src");
    ch_synth::generate(&ch_synth::SynthConfig { users: 300, computers: 60, groups: 40, seed: 3 }, &src).unwrap();
    let boundary = "XBOUNDARYX";
    let mut body = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\nContent-Type: application/json\r\n\r\n").as_bytes(),
        );
        body.extend_from_slice(&std::fs::read(&p).unwrap());
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/upload")
        .header(header::AUTHORIZATION, format!("Bearer {t}"))
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["uploaded"].as_array().unwrap().len(), 5);
    let (_, v) = call(&app, get("/api/v1/uploads", t)).await;
    assert_eq!(v.as_array().unwrap().len(), 5);

    // Ingest job and poll.
    let (s, v) = call(&app, json_req("POST", "/api/v1/ingest", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK);
    let job = v["job_id"].as_str().unwrap().to_string();
    let mut state = String::new();
    for _ in 0..200 {
        let (_, v) = call(&app, get(&format!("/api/v1/jobs/{job}"), t)).await;
        state = v["state"].as_str().unwrap().to_string();
        if state == "done" || state == "failed" {
            assert_eq!(state, "done", "{v}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(state, "done");

    let (_, v) = call(&app, get("/api/v1/stats", t)).await;
    // users + computers + groups + 5 built-in groups + SYNTH/PARTNER domains,
    // + CHILD/FABRIKAM domains and AZUREADSSOACC,
    // + Entra tenant, 30 synced and 2 cloud-only users, 1 group, 3 roles.
    assert_eq!(v["nodes"].as_u64().unwrap(), 300 + 60 + 40 + 5 + 2 + (1 + 1 + 1) + (1 + 30 + 2 + 1 + 3));
    assert!(v["edge_kinds"]["MemberOf"].as_u64().unwrap() > 0);

    // Source manifest of the loaded graph, and per upload.
    let (s, v) = call(&app, get("/api/v1/sources", t)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["merge_policy"], "newest");
    let srcs = v["sources"].as_array().unwrap();
    assert_eq!(srcs.len(), 5);
    let users = srcs.iter().find(|s| s["file"] == "synth_users.json").unwrap();
    assert_eq!(users["format"], "sharphound");
    assert_eq!(users["objects"], 300);
    assert!(users["collected_at"].is_null(), "undated synth files");
    let (_, v) = call(&app, get("/api/v1/uploads", t)).await;
    let up = v.as_array().unwrap().iter().find(|u| u["name"] == "synth_users.json").unwrap().clone();
    assert_eq!(up["in_graph"], true);
    assert_eq!(up["sources"][0]["objects"], 300);

    let (_, v) = call(&app, get("/api/v1/search?q=svc_&limit=5", t)).await;
    let svc = &v.as_array().unwrap()[0];
    assert_eq!(svc["name"], "SVC_BACKUP@SYNTH.LOCAL");
    let svc_id = svc["id"].as_u64().unwrap();

    // Property filters over columns.
    let f = json!({"filter": {"and": [{"kind": "User"}, {"cmp": {"key": "domain", "op": "eq", "value": "synth.local"}}, {"cmp": {"key": "name", "op": "contains", "value": "vc_back"}}]}});
    let (s, v) = call(&app, json_req("POST", "/api/v1/nodes/filter", Some(t), f)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["total"], 1);
    assert_eq!(v["nodes"][0]["id"].as_u64(), Some(svc_id));
    let f = json!({"filter": {"kind": "User"}, "limit": 7, "offset": 295});
    let (_, v) = call(&app, json_req("POST", "/api/v1/nodes/filter", Some(t), f)).await;
    assert_eq!(v["total"], 300);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 5);
    let (s, _) = call(&app, json_req("POST", "/api/v1/nodes/filter", Some(t), json!({"filter": {"kind": "Nope"}}))).await;
    assert!(s.is_client_error());
    let (_, v) = call(&app, get("/api/v1/columns", t)).await;
    assert_eq!(v["ready"], true, "{v}");
    assert!(v["columns"].as_array().unwrap().iter().any(|c| c["key"] == "domain" && c["type"] == "str"));
    // Substring matches once columns are ready.
    let (_, v) = call(&app, get("/api/v1/search?q=vc_back&limit=5", t)).await;
    assert_eq!(v[0]["id"].as_u64(), Some(svc_id), "{v}");

    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{svc_id}"), t)).await;
    assert_eq!(v["kind"], "User");
    assert_eq!(v["properties"]["domain"], "SYNTH.LOCAL");
    assert!(v["edge_counts"]["out"]["DCSync"].as_u64().unwrap() == 1);

    let (s, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": svc_id, "to_tier0": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["edges"][0]["kind"], "DCSync");

    // Edge composition: the replication rights behind the DCSync edge.
    let dom = v["edges"][0]["dst"].as_u64().unwrap();
    let (s, c) = call(&app, get(&format!("/api/v1/edges/composition?src={svc_id}&dst={dom}&kind=DCSync"), t)).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    assert_eq!(c["complete"], true, "{c}");
    let kinds: Vec<&str> = c["edges"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"GetChanges") && kinds.contains(&"GetChangesAll"), "{kinds:?}");
    assert!(!c["notes"].as_array().unwrap().is_empty());
    let (s, _) = call(&app, get(&format!("/api/v1/edges/composition?src={svc_id}&dst={dom}&kind=MemberOf"), t)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, get(&format!("/api/v1/edges/composition?src={dom}&dst={svc_id}&kind=DCSync"), t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = call(
        &app,
        json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH (g:Group)-[:AdminTo]->(c:Computer) RETURN g.name, count(c) LIMIT 3"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["columns"], json!(["g.name", "count(c)"]));
    assert_eq!(v["rows"].as_array().unwrap().len(), 3);

    let (s, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH (n:Nope) RETURN n"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["position"].is_number());

    // ---- v1.1 additions
    let (_, h) = call(&app, Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap()).await;
    assert_eq!(h["generation"], 1);
    assert_eq!(h["limits"]["max_query_limit"], 100_000);
    let (_, v) = call(&app, get("/api/v1/edge-kinds", t)).await;
    let member_of = v.as_array().unwrap().iter().find(|k| k["name"] == "MemberOf").unwrap();
    assert_eq!(member_of["category"], "Active Directory");
    assert!(member_of["count"].as_u64().unwrap() > 0);
    assert!(v.as_array().unwrap().iter().any(|k| k["name"] == "ADCSESC1" && k["category"] == "ADCS" && k["composite"] == true));
    let (_, v) = call(&app, get("/api/v1/node-kinds", t)).await;
    assert!(v.as_array().unwrap().iter().any(|k| k["name"] == "User" && k["count"].as_u64().unwrap() == 300));
    assert!(v.as_array().unwrap().iter().any(|k| k["name"] == "AZTenant" && k["category"] == "Azure"));

    // All shortest paths agree with CHQL's allShortestPaths (separate implementation).
    let (s, all) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": "USER7@SYNTH.LOCAL", "to_tier0": true, "all": true}))).await;
    assert_eq!(s, StatusCode::OK, "{all}");
    let (_, q) = call(
        &app,
        json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH p = allShortestPaths((u {name:'USER7@SYNTH.LOCAL'})-[*1..]->(x {tier0:true})) RETURN p", "limit": 100000})),
    )
    .await;
    let edge_set = |v: &Value| {
        let mut e: Vec<String> = v["edges"].as_array().unwrap().iter().map(|e| format!("{}-{}-{}", e["src"], e["kind"], e["dst"])).collect();
        e.sort();
        e
    };
    assert!(!edge_set(&all).is_empty());
    assert_eq!(edge_set(&all), edge_set(&q), "all-shortest subgraphs differ");
    assert_eq!(all["all_paths"]["length"].as_u64().unwrap() as usize + 1, all["paths"][0].as_array().unwrap().len());

    let (_, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": "USER7@SYNTH.LOCAL", "to_tier0": true}))).await;
    let hops = v["hops"].as_array().unwrap();
    assert_eq!(hops.len(), v["paths"][0].as_array().unwrap().len() - 1);
    assert_eq!(hops[0]["src"], v["paths"][0][0]);

    let (s, v) = call(
        &app,
        json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH p = shortestPath((u:User {name:'USER7@SYNTH.LOCAL'})-[*1..]->(t {tier0:true})) RETURN p", "query_id": "abc", "timeout_ms": 10000})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["path_hops"][0].as_array().unwrap().len(), v["paths"][0].as_array().unwrap().len() - 1);
    let (_, v) = call(&app, Request::builder().method("DELETE").uri("/api/v1/query/abc").header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(v["cancelled"], false, "finished queries are deregistered");

    let (_, v) = call(&app, get("/api/v1/nodes?ids=0,1,999999999", t)).await;
    assert_eq!(v.as_array().unwrap().len(), 2);
    let (_, v) = call(&app, json_req("POST", "/api/v1/nodes/resolve", Some(t), json!({"objectids": [svc["objectid"], "NOPE"]}))).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": svc_id, "to_tier0": true}))).await;
    assert_eq!(v["generation"], 1);
    let ids: Vec<u64> = v["nodes"].as_array().unwrap().iter().map(|n| n["id"].as_u64().unwrap()).collect();
    let (_, v) = call(&app, json_req("POST", "/api/v1/subgraph", Some(t), json!({"ids": ids}))).await;
    assert!(v["edges"].as_array().unwrap().iter().any(|e| e["kind"] == "DCSync"));
    let (_, v) = call(&app, get("/api/v1/queries", t)).await;
    let qs = v.as_array().unwrap();
    assert!(qs.len() >= 80);
    assert!(qs.iter().all(|q| q["id"].is_string() && q["tags"].is_array()));

    let (s, v) = call(&app, json_req("POST", "/api/v1/saved-queries", Some(t), json!({"name": "Admins", "query": "MATCH (u:User {admincount:true}) RETURN u"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["category"], "Custom");
    let sid = v["id"].as_str().unwrap().to_string();
    let (s, v) = call(&app, json_req("POST", "/api/v1/saved-queries", Some(t), json!({"name": "Broken", "query": "MATCH (u RETURN u"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["code"], "syntax");
    let (s, v) = call(&app, json_req("PUT", &format!("/api/v1/saved-queries/{sid}"), Some(t), json!({"name": "Admins 2", "category": "Mine", "query": "MATCH (u:User) RETURN u LIMIT 5"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["category"], "Mine");
    let (_, v) = call(&app, get("/api/v1/saved-queries", t)).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert!(data.join("saved_queries.json").exists());
    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/saved-queries/{sid}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);

    let (_, v) = call(&app, get(&format!("/api/v1/jobs/{job}"), t)).await;
    assert_eq!((v["phase"].as_str(), v["percent"].as_u64()), (Some("done"), Some(100)));

    let (_, v) = call(&app, get("/api/v1/tier0?top=5", t)).await;
    assert!(v["exposed_principals"].as_u64().unwrap() > 0);
    assert!(v["choke_points"].as_array().unwrap().len() <= 5);

    // Unified Tier Zero switch (settings.analysis.unified_tier0, default on).
    let unified = v["exposed_principals"].as_u64().unwrap();
    let (s, v) = call(&app, json_req("PUT", "/api/v1/settings", Some(t), json!({"analysis": {"unified_tier0": false}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"]["analysis"]["unified_tier0"], false);
    let (_, v) = call(&app, get("/api/v1/tier0?top=5", t)).await;
    assert!(v["exposed_principals"].as_u64().unwrap() < unified, "synced cloud users lose their AD paths");
    // What-if, the plan and the zone view count the same paths as the Tier Zero page.
    let split = v["exposed_principals"].as_u64().unwrap();
    let (s, v) = call(&app, json_req("POST", "/api/v1/simulate", Some(t), json!({}))).await;
    assert_eq!((s, v["before"]["exposed_principals"].as_u64()), (StatusCode::OK, Some(split)), "{v}");
    let (s, v) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"steps": 2, "protect_target_membership": false}))).await;
    assert_eq!((s, v["baseline"].as_u64()), (StatusCode::OK, Some(split)), "{v}");
    let (s, v) = call(&app, get("/api/v1/zones/tier0/exposure", t)).await;
    assert_eq!((s, v["exposed_principals"].as_u64()), (StatusCode::OK, Some(split)), "{v}");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/settings", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, get("/api/v1/tier0?top=5", t)).await;
    assert_eq!(v["exposed_principals"].as_u64().unwrap(), unified);
    let (_, v) = call(&app, get("/api/v1/edge-kinds", t)).await;
    let sso = v.as_array().unwrap().iter().find(|k| k["name"] == "SeamlessSSO").unwrap();
    assert_eq!(sso["category"], "Hybrid");
    assert!(sso["count"].as_u64().unwrap() > 0 && sso["help"]["remediation"].is_string());

    // Marks persist and survive a re-ingest.
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/nodes/{svc_id}/marks"), Some(t), json!({"owned": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["owned"], true);
    let (_, v) = call(&app, json_req("POST", "/api/v1/ingest", Some(t), json!({}))).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..200 {
        let (_, v) = call(&app, get(&format!("/api/v1/jobs/{job}"), t)).await;
        if v["state"] == "done" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query":"MATCH (o {owned:true}) RETURN o"}))).await;
    assert_eq!(v["nodes"][0]["name"], "SVC_BACKUP@SYNTH.LOCAL");

    let (s, _) = call(&app, Request::builder().method("DELETE").uri("/api/v1/uploads/..%2Fadmin_password").header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_ne!(s, StatusCode::OK);
    assert!(data.join("admin_password").exists() || std::env::var("COPPERHOUND_ADMIN_PASSWORD").is_ok());

    let _ = std::fs::remove_dir_all(&data);
}

async fn ingest_and_wait(app: &axum::Router, t: &str) {
    let (_, v) = call(app, json_req("POST", "/api/v1/ingest", Some(t), json!({}))).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..400 {
        let (_, v) = call(app, get(&format!("/api/v1/jobs/{job}"), t)).await;
        if v["state"] == "done" {
            return;
        }
        assert_ne!(v["state"], "failed", "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ingest did not finish");
}

async fn wait_findings(app: &axum::Router, t: &str) -> Value {
    for _ in 0..400 {
        let resp = app.clone().oneshot(get("/api/v1/findings", t)).await.unwrap();
        let status = resp.status();
        let body: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        if status == StatusCode::OK {
            return body;
        }
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["status"], "computing");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("findings never became ready");
}

#[tokio::test(flavor = "multi_thread")]
async fn v12_findings_simulation_zones_posture() {
    let data = std::env::temp_dir().join(format!("ch-server-v12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    // Tests share the process environment; use the same admin password as end_to_end_api.
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 800, computers: 160, groups: 80, seed: 9 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let token = v["token"].as_str().unwrap().to_string();
    let t = token.as_str();

    ingest_and_wait(&app, t).await;
    let f = wait_findings(&app, t).await;
    let list = f["findings"].as_array().unwrap();
    assert!(list.iter().any(|x| x["id"] == "dcsync-non-tier0"), "{f}");
    assert!(f["summary"]["critical"].as_u64().unwrap() >= 1);
    let first_snapshot = f["snapshot_id"].as_str().unwrap().to_string();

    // Reports: HTML (self-contained, script-free), Markdown, CSV.
    for (fmt, ctype, needle) in [("html", "text/html", "<h1>Attack path assessment</h1>"), ("md", "text/markdown", "## Executive summary"), ("csv", "text/csv", "finding_id,severity")] {
        let resp = app.clone().oneshot(get(&format!("/api/v1/report?format={fmt}&download=1"), t)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with(ctype));
        assert!(resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains(&format!(".{fmt}")));
        let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        assert!(body.contains(needle), "{fmt}: {}", &body[..body.len().min(400)]);
        if fmt == "html" {
            assert!(!body.contains("<script"));
            assert!(body.contains("dcsync-non-tier0") && body.contains("Remediation plan"));
        }
        if fmt == "csv" {
            assert!(body.lines().count() > 5);
        }
    }
    // PDF: the full report carries the same findings and plan as the HTML.
    let html = {
        let resp = app.clone().oneshot(get("/api/v1/report?format=html", t)).await.unwrap();
        String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
    };
    let resp = app.clone().oneshot(get("/api/v1/report?format=pdf&download=1", t)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/pdf");
    assert!(resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains("copperhound-report-"));
    let pdf = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert!(pdf.starts_with(b"%PDF-"));
    let text = ch_analysis::pdf::extract_text(&pdf).join("\n");
    for f in list {
        let title = f["title"].as_str().unwrap();
        assert!(html.contains(title) && text.contains(title), "PDF lacks finding {title}");
    }
    assert!(text.contains("3. Remediation plan") && text.contains("Finding details"));
    // Executive summary: html, pdf and md; not csv.
    for (fmt, ctype) in [("html", "text/html"), ("pdf", "application/pdf"), ("md", "text/markdown")] {
        let resp = app.clone().oneshot(get(&format!("/api/v1/report?format={fmt}&kind=executive&download=1"), t)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{fmt}");
        assert!(resp.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with(ctype));
        assert!(resp.headers()[header::CONTENT_DISPOSITION].to_str().unwrap().contains(&format!("copperhound-executive-summary-{first_snapshot}.{fmt}")));
        let body = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
        let text = if fmt == "pdf" { ch_analysis::pdf::extract_text(&body).join("\n") } else { String::from_utf8(body).unwrap() };
        for needle in ["Biggest risks", "What to fix first", "Posture grade"] {
            assert!(text.contains(needle), "{fmt}: {needle}");
        }
        assert!(!text.contains("Finding details"), "{fmt}: the summary is not the full report");
    }
    for bad in ["format=csv&kind=executive", "format=pdf&kind=brief", "format=docx"] {
        let (s, _) = call(&app, get(&format!("/api/v1/report?{bad}"), t)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }

    let (s, v) = call(&app, get("/api/v1/findings/privileged-sessions?limit=2", t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert!(v["total"].as_u64().unwrap() >= 2);
    assert!(!v["graph"]["edges"].as_array().unwrap().is_empty());
    assert!(!v["remediation"].as_str().unwrap().is_empty());

    // What-if: removing every HasSession edge reduces exposure.
    let (s, v) = call(&app, json_req("POST", "/api/v1/simulate", Some(t), json!({"remove_kinds": ["HasSession"]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["after"]["exposed_principals"].as_u64() < v["before"]["exposed_principals"].as_u64());
    assert!(v["reduction_percent"].as_f64().unwrap() > 0.0);
    let (s, _) = call(&app, json_req("POST", "/api/v1/simulate", Some(t), json!({"remove_kinds": ["Nope"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Each choke point's `cut` is exactly what the simulator reports for
    // removing only that edge, on /tier0 (cached) and on the zone report.
    for url in ["/api/v1/tier0?top=8", "/api/v1/tier0?top=8", "/api/v1/zones/tier0/exposure?top=8"] {
        let (s, rep) = call(&app, get(url, t)).await;
        assert_eq!(s, StatusCode::OK, "{rep}");
        let cps = rep["choke_points"].as_array().unwrap();
        assert!(!cps.is_empty(), "{rep}");
        for cp in cps {
            let edge = json!({"src": cp["src"]["id"], "dst": cp["dst"]["id"], "kind": cp["kind"]});
            let (s, v) = call(&app, json_req("POST", "/api/v1/simulate", Some(t), json!({"remove_edges": [edge]}))).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            assert_eq!(cp["cut"].as_u64(), v["reduction"].as_u64(), "{url}: {cp}");
        }
    }

    let (s, v) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"steps": 3}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let steps = v["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    assert!(steps.last().unwrap()["cumulative_reduction_percent"].as_f64() >= steps[0]["cumulative_reduction_percent"].as_f64());
    assert!(steps[0]["node"]["name"].is_string());
    assert!(steps[0]["principals_cut"].as_u64().unwrap() > 0);
    assert!(steps[0]["edges"][0]["kind"].is_string());

    // Zones.
    let (_, v) = call(&app, get("/api/v1/zones", t)).await;
    assert_eq!(v[0]["id"], "tier0");
    assert!(v[0]["builtin"].as_bool().unwrap());
    let (s, v) = call(&app, json_req("POST", "/api/v1/zones", Some(t), json!({"name": "Workstations", "selector": "MATCH (c:Computer) WHERE c.name STARTS WITH 'WS' RETURN c"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let zid = v["id"].as_str().unwrap().to_string();
    assert_eq!(v["member_count"], 157); // 160 computers - 2 DCs - AADC01
    assert!(v["color"].as_str().unwrap().starts_with('#'));
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/members?limit=5"), t)).await;
    assert_eq!((v["total"].as_u64(), v["items"].as_array().unwrap().len()), (Some(157), 5));
    let (s, v) = call(&app, get(&format!("/api/v1/zones/{zid}/exposure?top=3"), t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["exposed_principals"].as_u64().unwrap() > 0);
    let (s, v) = call(&app, json_req("POST", "/api/v1/zones", Some(t), json!({"name": "Bad", "selector": "MATCH (c RETURN c"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["code"], "syntax");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/zones/tier0", Some(t), json!({"name": "x", "selector": "MATCH (n) RETURN n"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"zone": zid, "steps": 2}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Zone weights and the cross-zone (weighted) plan.
    let (_, v) = call(&app, get("/api/v1/zones", t)).await;
    assert!(v.as_array().unwrap().iter().all(|z| z["weight"] == 1), "{v}");
    let (s, v) = call(&app, json_req("PUT", "/api/v1/zones/tier0/weight", Some(t), json!({"weight": 5}))).await;
    assert_eq!((s, &v["weight"]), (StatusCode::OK, &json!(5)), "{v}");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/zones/tier0/weight", Some(t), json!({"weight": 101}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/zones/z-nope/weight", Some(t), json!({"weight": 2}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = call(&app, get("/api/v1/zones", t)).await;
    assert_eq!(v[0]["weight"], 5);
    let (s, v) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"weighted": true, "steps": 4, "weights": {zid.clone(): 2}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let zones = v["zones"].as_array().unwrap();
    assert_eq!(zones.iter().map(|z| (z["id"].as_str().unwrap(), z["weight"].as_u64().unwrap())).collect::<Vec<_>>(), vec![("tier0", 5), (zid.as_str(), 2)]);
    let base: u64 = zones.iter().map(|z| z["weight"].as_u64().unwrap() * z["baseline"].as_u64().unwrap()).sum();
    assert_eq!(v["baseline"].as_u64(), Some(base));
    let steps = v["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    let mut left = base;
    for s in steps {
        let per = s["zones"].as_array().unwrap();
        let score: u64 = per.iter().zip(zones).map(|(c, z)| c["principals_cut"].as_u64().unwrap() * z["weight"].as_u64().unwrap()).sum();
        assert_eq!(s["score"].as_u64(), Some(score), "{s}");
        left -= score;
        assert_eq!(s["score_after"].as_u64(), Some(left));
    }
    // With the other zone at weight 0, the plan is the Tier Zero plan.
    let (_, w) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"weighted": true, "steps": 3, "weights": {zid.clone(): 0}}))).await;
    let (_, p) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"steps": 3}))).await;
    assert_eq!(w["excluded_zones"], json!([zid]));
    let ids = |v: &Value| v["steps"].as_array().unwrap().iter().map(|s| (s["node"]["id"].as_u64(), s["principals_cut"].as_u64())).collect::<Vec<_>>();
    assert_eq!(ids(&w), ids(&p));
    let (s, _) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"weighted": true, "weights": {"z-nope": 1}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, json_req("POST", "/api/v1/remediation-plan", Some(t), json!({"weighted": true, "weights": {"tier0": 0, zid.clone(): 0}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // The report has a zone section and the cross-zone plan.
    let resp = app.clone().oneshot(get("/api/v1/report?format=md&plan_steps=3", t)).await.unwrap();
    let md = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(md.contains("\n## Zones\n") && md.contains("| Workstations | 1 | 157 |"), "{md}");
    assert!(md.contains("### Across all zones, by weight") && md.contains("Weights: Tier Zero ×5, Workstations ×1."), "{md}");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/zones/tier0/weight", Some(t), json!({"weight": 1}))).await;
    assert_eq!(s, StatusCode::OK);

    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/members?limit=1"), t)).await;
    let ws_id = v["items"][0]["id"].as_u64().unwrap();
    let (_, v) = call(&app, json_req("POST", "/api/v1/zones/membership", Some(t), json!({"ids": [ws_id]}))).await;
    assert!(v[ws_id.to_string()].as_array().unwrap().iter().any(|z| z == &json!(zid)), "{v}");

    // Zone review: everything starts pending; revoked objects leave the zone.
    let (s, v) = call(&app, get(&format!("/api/v1/zones/{zid}/review?limit=3"), t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["counts"]["pending"], 157);
    let oids: Vec<String> = v["items"].as_array().unwrap().iter().map(|r| r["node"]["objectid"].as_str().unwrap().to_lowercase()).collect();
    assert_eq!(oids.len(), 3);
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/review"), Some(t), json!({"objectids": [oids[0].clone(), oids[1].clone()], "status": "certified", "note": "owner confirmed"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/review"), Some(t), json!({"objectids": [oids[2].clone()], "status": "revoked"}))).await;
    assert_eq!(v["updated"], 1);
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/review?status=certified"), t)).await;
    assert_eq!((v["counts"]["pending"].as_u64(), v["counts"]["certified"].as_u64(), v["counts"]["revoked"].as_u64()), (Some(154), Some(2), Some(1)));
    assert_eq!(v["items"].as_array().unwrap().len(), 2);
    assert_eq!(v["items"][0]["decision"]["note"], "owner confirmed");
    assert_eq!(v["items"][0]["decision"]["by"], "admin");
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/members?limit=1"), t)).await;
    assert_eq!(v["total"], 156, "revoked object left the zone");
    let (_, v) = call(&app, get("/api/v1/zones", t)).await;
    assert_eq!(v.as_array().unwrap().iter().find(|z| z["id"] == json!(zid)).unwrap()["member_count"], 156);

    // Objects added by hand: a zone without a selector, and re-adding a revoked object.
    let rev = oids[2].to_uppercase();
    let (s, v) = call(&app, json_req("POST", "/api/v1/zones", Some(t), json!({"name": "Hand-picked", "selector": "", "objects": [oids[0].clone()]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let hid = v["id"].as_str().unwrap().to_string();
    assert_eq!((v["member_count"].as_u64(), v["objects"].clone()), (Some(1), json!([oids[0].to_uppercase()])));
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{hid}/review"), t)).await;
    assert_eq!((v["counts"]["certified"].as_u64(), v["items"][0]["decision"]["note"].as_str()), (Some(1), Some("added by hand")));
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{hid}/objects"), Some(t), json!({"add": [oids[1].clone(), "S-1-5-21-NOPE"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("S-1-5-21-NOPE"));
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{hid}/objects"), Some(t), json!({"add": [oids[1].clone(), oids[1].to_lowercase()]}))).await;
    assert_eq!((s, v["added"].as_u64(), v["zone"]["member_count"].as_u64()), (StatusCode::OK, Some(1), Some(2)), "{v}");
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones/tier0/objects", Some(t), json!({"add": [oids[1].clone()]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{hid}/objects"), Some(t), json!({"remove": [oids[0].clone()]}))).await;
    assert_eq!((s, v["removed"].as_u64(), v["zone"]["member_count"].as_u64(), v["still_matched"].clone()), (StatusCode::OK, Some(1), Some(1), json!([])), "{v}");
    // The revoked workstation, added by hand, is certified and back in the zone.
    let (_, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/objects"), Some(t), json!({"add": [rev.clone()]}))).await;
    assert_eq!(v["zone"]["member_count"], 157, "{v}");
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/review?status=revoked"), t)).await;
    assert_eq!(v["counts"]["revoked"], 0);
    // Removing it again: the selector still matches it, so it stays (pending).
    let (_, v) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/objects"), Some(t), json!({"remove": [rev.clone()]}))).await;
    assert_eq!((v["zone"]["member_count"].as_u64(), v["still_matched"].clone()), (Some(157), json!([rev])), "{v}");
    // Adding and removing objects by hand changes the zone: both are audited.
    let (_, a) = call(&app, get("/api/v1/audit?limit=500", t)).await;
    let zone_edits = a["entries"].as_array().unwrap().iter().filter(|e| e["action"] == "POST /zones/{id}/objects").count();
    assert!(zone_edits >= 2, "zone object edits audited: {a}");
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/review"), Some(t), json!({"objectids": [oids[2].clone()], "status": "revoked"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/zones/{hid}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    // Back to pending restores membership.
    let (_, _) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/review"), Some(t), json!({"objectids": [oids[2].clone()], "status": "pending"}))).await;
    let (_, v) = call(&app, get(&format!("/api/v1/zones/{zid}/members?limit=1"), t)).await;
    assert_eq!(v["total"], 157);
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/zones/{zid}/review"), Some(t), json!({"objectids": ["x"], "status": "maybe"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, get("/api/v1/zones/tier0/review", t)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones/nope/review", Some(t), json!({"objectids": ["x"], "status": "certified"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": "USER5@SYNTH.LOCAL", "to_zone": zid}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!v["hops"].as_array().unwrap().is_empty());
    let (_, v) = call(&app, get("/api/v1/findings/dcsync-non-tier0", t)).await;
    let svc = v["items"][0]["src"]["id"].as_u64().unwrap();
    let (_, v) = call(&app, get(&format!("/api/v1/findings-involving?node={svc}"), t)).await;
    assert!(v.as_array().unwrap().iter().any(|f| f["id"] == "dcsync-non-tier0"), "{v}");

    // Posture: drop the domains file (removes the DCSync grant) and re-ingest.
    let domains = std::fs::read_dir(data.join("uploads")).unwrap().filter_map(|e| e.ok()).find(|e| e.file_name().to_string_lossy().contains("domains")).unwrap();
    std::fs::remove_file(domains.path()).unwrap();
    ingest_and_wait(&app, t).await;
    let f2 = wait_findings(&app, t).await;
    let second_snapshot = f2["snapshot_id"].as_str().unwrap().to_string();
    assert_ne!(first_snapshot, second_snapshot);
    let (_, v) = call(&app, get("/api/v1/posture", t)).await;
    let hist = v.as_array().unwrap();
    assert_eq!(hist.len(), 2, "{v}");
    assert!(hist[0]["finding_counts"]["dcsync-non-tier0"].as_u64().unwrap() >= 1);
    let (s, v) = call(&app, get(&format!("/api/v1/posture/diff?from={first_snapshot}&to={second_snapshot}"), t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let dc = v["findings"].as_array().unwrap().iter().find(|x| x["id"] == "dcsync-non-tier0").expect("dcsync diff");
    assert!(dc["removed"].as_u64().unwrap() >= 1);
    assert!(dc["removed_items"][0]["label"].as_str().unwrap().contains("DCSync"));
    // Per-finding history.
    let (s, v) = call(&app, get("/api/v1/findings/dcsync-non-tier0/history", t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pts = v["points"].as_array().unwrap();
    assert_eq!(pts.len(), 2);
    assert!(pts[0]["count"].as_u64().unwrap() >= 1);
    assert_eq!(pts[1]["count"], 0);
    assert!(v["latest_change"]["removed"].as_u64().unwrap() >= 1, "{v}");
    assert!(v["latest_change"]["removed_sample"][0].as_str().unwrap().contains("DCSync"));
    let (s, _) = call(&app, get("/api/v1/findings/nope/history", t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, get("/api/v1/posture/diff?from=../../x&to=y", t)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/posture/{first_snapshot}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);

    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn upload_names_are_sanitized() {
    use ch_server::api::sanitize_upload_name as s;
    assert_eq!(s("20240101_BloodHound.zip").as_deref(), Some("20240101_BloodHound.zip"));
    assert_eq!(s("../../etc/passwd.json").as_deref(), Some("passwd.json"));
    assert_eq!(s("C:\\x\\evil name.json").as_deref(), Some("evil_name.json"));
    assert_eq!(s("notes.doc"), None);
    assert_eq!(s(".hidden.json"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn rbac_users_tokens_audit() {
    let data = std::env::temp_dir().join(format!("ch-server-rbac-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let login = |u: &'static str, p: &'static str| {
        let app = app.clone();
        async move { call(&app, json_req("POST", "/api/v1/login", None, json!({"username":u,"password":p}))).await }
    };
    let (_, v) = login("admin", "test-password").await;
    assert_eq!(v["role"], "admin");
    let admin = v["token"].as_str().unwrap().to_string();

    // Create a viewer and an analyst.
    let (s, v) = call(&app, json_req("POST", "/api/v1/users", Some(&admin), json!({"username":"vera","password":"short","role":"viewer"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    for (u, r) in [("vera", "viewer"), ("andy", "analyst"), ("ulla", "uploader")] {
        let (s, v) = call(&app, json_req("POST", "/api/v1/users", Some(&admin), json!({"username":u,"password":"long-enough-pass","role":r}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (_, v) = login("vera", "long-enough-pass").await;
    let vera = v["token"].as_str().unwrap().to_string();
    let (_, v) = login("andy", "long-enough-pass").await;
    let andy = v["token"].as_str().unwrap().to_string();

    // Viewer: reads and analysis yes, changes no.
    let (s, v) = call(&app, get("/api/v1/me", &vera)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["permissions"]["modify"], false);
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(&vera), json!({"query":"MATCH (n) RETURN n"}))).await;
    assert_eq!(s, StatusCode::CONFLICT); // allowed, just no graph yet
    let zone = json!({"name":"Z","selector":"MATCH (n:User) RETURN n"});
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones", Some(&vera), zone.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, json_req("POST", "/api/v1/ingest", Some(&vera), json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Uploader: upload, ingest and jobs only; no graph access.
    let (_, v) = login("ulla", "long-enough-pass").await;
    let ulla = v["token"].as_str().unwrap().to_string();
    let (s, v) = call(&app, get("/api/v1/me", &ulla)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["role"], "uploader");
    assert_eq!((v["permissions"]["upload"].clone(), v["permissions"]["analyse"].clone()), (json!(true), json!(false)));
    let boundary = "UB";
    let part = r#"{"data":[],"meta":{"type":"users"}}"#;
    let body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"u.json\"\r\nContent-Type: application/json\r\n\r\n{part}\r\n--{boundary}--\r\n"
    );
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/upload")
        .header(header::AUTHORIZATION, format!("Bearer {ulla}"))
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, get("/api/v1/uploads", &ulla)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, get("/api/v1/jobs", &ulla)).await;
    assert_eq!(s, StatusCode::OK);
    for uri in ["/api/v1/stats", "/api/v1/search?q=a", "/api/v1/findings", "/api/v1/queries"] {
        let (s, _) = call(&app, get(uri, &ulla)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{uri}");
    }
    let (s, v) = call(&app, json_req("POST", "/api/v1/query", Some(&ulla), json!({"query":"MATCH (n) RETURN n"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(v["error"].as_str().unwrap().contains("upload-only"));
    let (s, _) = call(&app, Request::builder().method("DELETE").uri("/api/v1/uploads/u.json").header(header::AUTHORIZATION, format!("Bearer {ulla}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "uploaders cannot delete uploads");
    let (s, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&ulla), json!({"name":"collector"}))).await;
    assert_eq!(s, StatusCode::OK, "uploaders can create API tokens for collectors: {v}");
    let (s, _) = call(&app, Request::builder().method("DELETE").uri("/api/v1/uploads/u.json").header(header::AUTHORIZATION, format!("Bearer {admin}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);

    // Analyst: changes yes, admin no.
    let (s, v) = call(&app, json_req("POST", "/api/v1/zones", Some(&andy), zone)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, get("/api/v1/users", &andy)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, get("/api/v1/audit", &andy)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // API token for automation.
    let (s, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&andy), json!({"name":"ci","expires_days":7}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pat = v["token"].as_str().unwrap().to_string();
    let tid = v["id"].as_str().unwrap().to_string();
    let (s, v) = call(&app, get("/api/v1/me", &pat)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["username"], "andy");
    assert_eq!(v["via_token"], true);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/password", Some(&pat), json!({"current_password":"long-enough-pass","new_password":"another-long-pass"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // A token cannot create further tokens (a leaked one would outlive its expiry).
    let (s, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&pat), json!({"name":"forever"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // Demotion applies immediately; disabling revokes sessions and tokens.
    let (s, _) = call(&app, json_req("PUT", "/api/v1/users/andy", Some(&admin), json!({"role":"viewer"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones", Some(&pat), json!({"name":"Z2","selector":"MATCH (n:User) RETURN n"}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/users/andy", Some(&admin), json!({"disabled":true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(call(&app, get("/api/v1/me", &andy)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, get("/api/v1/me", &pat)).await.0, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&app, json_req("DELETE", &format!("/api/v1/users/andy/tokens/{tid}"), Some(&admin), json!({}))).await;
    assert_eq!(s, StatusCode::OK);

    // The last admin cannot be removed or demoted.
    let (s, _) = call(&app, json_req("PUT", "/api/v1/users/admin", Some(&admin), json!({"role":"viewer"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Lockout after repeated failures.
    for _ in 0..5 {
        assert_eq!(login("vera", "wrong-password").await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(login("vera", "long-enough-pass").await.0, StatusCode::TOO_MANY_REQUESTS);

    // Audit trail.
    let (s, v) = call(&app, get("/api/v1/audit?limit=500", &admin)).await;
    assert_eq!(s, StatusCode::OK);
    let actions: Vec<&str> = v["entries"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    for want in ["login", "login-failed", "login-locked", "denied", "POST /zones", "PUT /users/{name}"] {
        assert!(actions.contains(&want), "missing {want} in {actions:?}");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn opengraph_custom_kinds_api() {
    let data = std::env::temp_dir().join(format!("ch-server-og-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let og = json!({"metadata": {"source_kind": "Okta"}, "graph": {
        "nodes": [
            {"id": "okta-u1", "kinds": ["OktaUser"], "properties": {"name": "bob@example.com"}},
            {"id": "okta-app", "kinds": ["OktaApplication"], "properties": {"name": "payroll"}}],
        "edges": [{"kind": "OktaAssignedTo", "start": {"value": "okta-u1"}, "end": {"value": "okta-app"}}]}});
    std::fs::write(data.join("uploads").join("okta.json"), og.to_string()).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    let (_, v) = call(&app, get("/api/v1/search?q=bob&kind=OktaUser", t)).await;
    assert_eq!(v[0]["kind"], "OktaUser", "{v}");
    let (_, v) = call(&app, get("/api/v1/node-kinds", t)).await;
    let k = v.as_array().unwrap().iter().find(|k| k["name"] == "OktaApplication").expect("custom kind listed");
    assert_eq!(k["category"], "Custom");
    assert_eq!(k["count"], 1);
    let (s, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH p=(u:OktaUser)-[:OktaAssignedTo]->(a) RETURN p"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["nodes"].as_array().unwrap().iter().any(|n| n["kind"] == "OktaApplication"), "{v}");
    let (s, _) = call(&app, json_req("POST", "/api/v1/saved-queries", Some(t), json!({"name": "okta", "query": "MATCH (n:LaterKind) RETURN n"}))).await;
    assert_eq!(s, StatusCode::OK, "saved queries may use labels of graphs loaded later");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn database_clear() {
    let data = std::env::temp_dir().join(format!("ch-server-clear-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 200, computers: 40, groups: 20, seed: 5 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    // Data quality per domain / tenant.
    let (s, q) = call(&app, get("/api/v1/quality", t)).await;
    assert_eq!(s, StatusCode::OK, "{q}");
    let d = &q["domains"][0];
    assert_eq!(d["name"], "SYNTH.LOCAL");
    assert!(d["session_coverage"].as_f64().unwrap() > 0.0, "{d}");
    assert!(d["sources"].as_u64().unwrap() > 0);
    assert!(q["tenants"].is_array());
    assert_eq!(d["warnings"].as_array().unwrap().len(), d["warning_codes"].as_array().unwrap().len());
    assert!(q["advice"]["sessions"].as_str().is_some());
    assert!(q["unknown_objects"].is_u64());
    // Every domain is either collected (has users, groups or computers) or listed as not collected.
    let (_, doms) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH (d:Domain) RETURN count(d)"}))).await;
    let (collected, uncollected) = (q["domains"].as_array().unwrap(), q["uncollected_domains"].as_array().unwrap());
    assert_eq!(json!(collected.len() + uncollected.len()), doms["rows"][0][0], "{q}");
    assert!(uncollected.iter().all(|u| !collected.iter().any(|c| c["objectid"] == u["objectid"])), "{q}");
    // Findings the data can't support: synth has sessions but no Conditional Access.
    let gaps = q["not_checked"].as_array().unwrap();
    let gap = |id: &str| gaps.iter().find(|g| g["source"] == id);
    assert!(gap("sessions").is_none(), "{q}");
    let ca = gap("conditional_access").expect("conditional access reported");
    assert!(ca["how"].as_str().unwrap().contains("Collectors"));
    assert!(ca["findings"].as_array().unwrap().iter().any(|f| f["id"] == "entra-users-no-mfa" && f["severity"].is_string()), "{ca}");
    // Tiers: counts add up to the enabled computers (this synth data has no
    // operating systems, so nothing beyond Tier Zero is tiered).
    let (s, tiers) = call(&app, get("/api/v1/tiers", t)).await;
    assert_eq!(s, StatusCode::OK, "{tiers}");
    assert_eq!(tiers["tiered"], false, "{tiers}");
    let c = &tiers["computers"];
    let total: u64 = ["tier0", "tier1", "tier2", "untiered"].iter().map(|k| c[k].as_u64().unwrap()).sum();
    let (_, enabled) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH (c:Computer) WHERE c.enabled = true RETURN count(c)"}))).await;
    assert_eq!(json!(total), enabled["rows"][0][0], "{tiers}");
    assert!(c["tier0"].as_u64().unwrap() > 0 && c["untiered"].as_u64().unwrap() > 0, "{tiers}");

    let (_, v) = call(&app, get("/api/v1/search?q=USER1@&limit=1", t)).await;
    let id = v[0]["id"].as_u64().unwrap();
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{id}/marks"), Some(t), json!({"owned": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones", Some(t), json!({"name":"Z","selector":"MATCH (n:User) RETURN n"}))).await;
    assert_eq!(s, StatusCode::OK);

    let (s, _) = call(&app, json_req("POST", "/api/v1/database/clear", Some(t), json!({"marks": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "confirmation required");
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/clear", Some(t), json!({"confirm": "DELETE", "marks": true, "zones": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["marks_cleared"], true);
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{id}"), t)).await;
    assert_eq!(v["owned"], false, "marks are no longer applied");
    let (_, v) = call(&app, get("/api/v1/zones", t)).await;
    assert!(v.as_array().unwrap().iter().all(|z| z["name"] != "Z"), "{v}");
    let (_, v) = call(&app, get("/api/v1/stats", t)).await;
    assert!(v["nodes"].as_u64().unwrap() > 0, "the graph stays loaded");

    // Remove every upload; rebuilding with nothing left unloads the graph.
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/clear", Some(t), json!({"confirm": "DELETE", "uploads": "all", "rebuild": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["uploads_removed"].as_array().unwrap().len(), 5);
    let (_, v) = call(&app, get("/api/v1/uploads", t)).await;
    assert_eq!(v.as_array().unwrap().len(), 0);
    let (_, h) = call(&app, Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap()).await;
    assert_eq!(h["graph_loaded"], false, "{h}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn hmac_signed_requests() {
    use ch_server::hmac_auth::{canonical, sign};
    use sha2::{Digest, Sha256};
    let data = std::env::temp_dir().join(format!("ch-server-hmac-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let (_, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&t), json!({"name":"signer"}))).await;
    let (token, id) = (v["token"].as_str().unwrap().to_string(), v["id"].as_str().unwrap().to_string());

    let hex = |b: &[u8]| Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
    let signed = |method: &str, uri: &str, body: &str, date: &str, content: Option<&str>| {
        let content = content.map(String::from).unwrap_or_else(|| hex(body.as_bytes()));
        let sig = sign(&token, &canonical(method, uri, date, &content));
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("CH-HMAC {id}"))
            .header("x-ch-date", date)
            .header("x-ch-content-sha256", content)
            .header("x-ch-signature", sig)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let now = ch_server::rfc3339::format_rfc3339_seconds(std::time::SystemTime::now()).to_string();
    let (s, v) = call(&app, signed("GET", "/api/v1/me", "", &now, None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["username"], "admin");
    assert_eq!(v["via_token"], true);
    // Replay of the identical request.
    let (s, v) = call(&app, signed("GET", "/api/v1/me", "", &now, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v["error"].as_str().unwrap().contains("replayed"));
    // Nor after a restart: the used signatures are on disk.
    let (st2, _) = AppState::new(data.clone(), None).unwrap();
    let (s, v) = call(&ch_server::router(st2), signed("GET", "/api/v1/me", "", &now, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    assert!(v["error"].as_str().unwrap().contains("replayed"));
    // Signed body.
    let body = r#"{"name":"q","query":"MATCH (n) RETURN n"}"#;
    let (s, v) = call(&app, signed("POST", "/api/v1/saved-queries", body, &now, None)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Body changed after signing.
    let mut req = signed("POST", "/api/v1/saved-queries", body, &now, Some(&hex(b"other")));
    *req.body_mut() = Body::from(body.to_string());
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(v["error"].as_str().unwrap().contains("body does not match"), "{v}");
    // Signature for another path.
    let mut req = signed("GET", "/api/v1/me", "", &now, Some(&format!("{:0>64}", "1")));
    *req.uri_mut() = "/api/v1/users".parse().unwrap();
    let (s, _) = call(&app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Old date.
    let old = ch_server::rfc3339::format_rfc3339_seconds(std::time::SystemTime::now() - std::time::Duration::from_secs(900)).to_string();
    let (s, v) = call(&app, signed("GET", "/api/v1/me", "", &old, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(v["error"].as_str().unwrap().contains("5 minutes"), "{v}");
    // UNSIGNED-PAYLOAD is accepted (bodies too large to buffer, e.g. uploads).
    let (s, v) = call(&app, signed("GET", "/api/v1/uploads", "", &now, Some("UNSIGNED-PAYLOAD"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Revoked token.
    let (_, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/me/tokens/{id}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    let (s, _) = call(&app, signed("GET", "/api/v1/stats", "", &now, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn risk_acceptance() {
    let data = std::env::temp_dir().join(format!("ch-server-risk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 40, seed: 9 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;
    let f = wait_findings(&app, t).await;
    // Environments: per-domain / per-tenant scoping partitions the items.
    let (s, envs) = call(&app, get("/api/v1/environments", t)).await;
    assert_eq!(s, StatusCode::OK, "{envs}");
    let envs = envs.as_array().unwrap().clone();
    assert!(envs.iter().any(|e| e["kind"] == "ad" && e["name"] == "SYNTH.LOCAL"), "{envs:?}");
    assert!(envs.iter().any(|e| e["kind"] == "tenant"), "{envs:?}");
    let total = |v: &Value, id: &str| v["findings"].as_array().unwrap().iter().find(|x| x["id"] == id).map_or(0, |x| x["count"].as_u64().unwrap());
    let fid = f["findings"][0]["id"].as_str().unwrap().to_string();
    let mut scoped_sum = 0;
    for e in &envs {
        let (s, v) = call(&app, get(&format!("/api/v1/findings?env={}", e["id"].as_str().unwrap()), t)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["environment"]["id"], e["id"]);
        scoped_sum += total(&v, &fid);
    }
    assert!(scoped_sum <= total(&f, &fid) && scoped_sum > 0, "{scoped_sum} vs {}", total(&f, &fid));
    let dom = envs.iter().find(|e| e["name"] == "SYNTH.LOCAL").unwrap()["id"].as_str().unwrap().to_string();
    let (s, v) = call(&app, get(&format!("/api/v1/findings?env={dom}"), t)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["findings"].as_array().unwrap().iter().all(|x| x["category"] != "Azure"), "AD scope has no Entra findings");
    let (s, _) = call(&app, get("/api/v1/findings?env=nope", t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let resp = app.clone().oneshot(get(&format!("/api/v1/report?format=md&env={dom}"), t)).await.unwrap();
    let md = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(md.starts_with("# Attack path assessment — SYNTH.LOCAL"), "{}", &md[..80.min(md.len())]);

    let first = &f["findings"][0];
    let (id, sev) = (first["id"].as_str().unwrap().to_string(), first["severity"].as_str().unwrap().to_string());
    let open_before = f["summary"][&sev].as_u64().unwrap();

    // Compliance: controls citing `id` fail while it is open; the posture
    // snapshot carries the same scores.
    let control_status = |c: &Value, fw: &str, finding: &str| -> Vec<String> {
        let fw = c["frameworks"].as_array().unwrap().iter().find(|x| x["id"] == fw).unwrap();
        fw["controls"].as_array().unwrap().iter()
            .filter(|ctl| ctl["findings"].as_array().unwrap().iter().any(|x| x["id"] == finding))
            .map(|ctl| ctl["status"].as_str().unwrap().to_string()).collect()
    };
    let (s, c) = call(&app, get("/api/v1/compliance", t)).await;
    assert_eq!(s, StatusCode::OK, "{c}");
    let h = c["hygiene"].as_u64().unwrap();
    assert!(h < 100, "{c}");
    let st_nist = control_status(&c, "nist", &id);
    assert!(!st_nist.is_empty() && st_nist.iter().all(|s| s == "fail"), "{st_nist:?}");
    for fw in c["frameworks"].as_array().unwrap() {
        let n = |k: &str| fw[k].as_u64().unwrap();
        assert_eq!(n("passed") + n("partial") + n("failed") + n("not_checked"), fw["controls"].as_array().unwrap().len() as u64, "{fw}");
    }
    let (_, posture) = call(&app, get("/api/v1/posture", t)).await;
    let snap = posture.as_array().unwrap().last().unwrap().clone();
    assert_eq!(snap["scores"]["hygiene"], c["hygiene"], "{snap}");
    assert_eq!(snap["scores"]["nist"], c["frameworks"][1]["score"], "{snap}");
    let (s, ce) = call(&app, get(&format!("/api/v1/compliance?env={dom}"), t)).await;
    assert_eq!((s, ce["environment"]["id"].as_str()), (StatusCode::OK, Some(dom.as_str())), "{ce}");
    assert_eq!(first["accepted"], Value::Null);

    let (s, _) = call(&app, json_req("PUT", &format!("/api/v1/findings/{id}/acceptance"), Some(t), json!({"reason": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a reason is required");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/findings/nope/acceptance", Some(t), json!({"reason": "x"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&app, json_req("PUT", &format!("/api/v1/findings/{id}/acceptance"), Some(t), json!({"reason": "compensating control", "expires_days": 30}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["acceptance"]["accepted_by"], "admin");
    let f = wait_findings(&app, t).await;
    let fi = f["findings"].as_array().unwrap().iter().find(|x| x["id"] == id.as_str()).unwrap();
    assert_eq!(fi["accepted"]["reason"], "compensating control");
    // Accepted: no longer counts against the controls or the hygiene score.
    let (_, c2) = call(&app, get("/api/v1/compliance", t)).await;
    for ctl in c2["frameworks"][1]["controls"].as_array().unwrap() {
        let fs = ctl["findings"].as_array().unwrap();
        if ctl["status"] == "fail" && fs.iter().any(|x| x["id"] == id.as_str()) {
            assert!(fs.iter().any(|x| x["id"] != id.as_str() && x["count"].as_u64() > Some(0) && x["accepted"] == false), "{ctl}");
        }
    }
    assert!(c2["hygiene"].as_u64().unwrap() > h, "{} -> {}", h, c2["hygiene"]);
    let f_ctl = c2["frameworks"][1]["controls"].as_array().unwrap().iter()
        .flat_map(|ctl| ctl["findings"].as_array().unwrap().iter())
        .find(|x| x["id"] == id.as_str()).unwrap().clone();
    assert_eq!(f_ctl["accepted"], true, "{f_ctl}");
    assert_eq!(f["summary"][&sev].as_u64().unwrap(), open_before - 1);
    assert_eq!(f["summary_all"][&sev].as_u64().unwrap(), open_before);
    assert_eq!(f["accepted_count"], 1);
    let resp = app.clone().oneshot(get("/api/v1/report?format=md", t)).await.unwrap();
    let md = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(md.contains("### Accepted risks") && md.contains("compensating control"), "{}", &md[..md.len().min(400)]);
    assert!(md.contains("## Hygiene and frameworks") && md.contains("### NIST SP 800-53 Rev. 5"), "report has the framework section");
    let (_, v) = call(&app, get("/api/v1/findings/accepted", t)).await;
    assert_eq!(v[0]["id"], id.as_str());
    assert_eq!(v[0]["active"], true);

    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/findings/{id}/acceptance")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let f = wait_findings(&app, t).await;
    assert_eq!(f["summary"][&sev].as_u64().unwrap(), open_before);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn collector_clients() {
    let data = std::env::temp_dir().join(format!("ch-server-coll-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let admin = v["token"].as_str().unwrap().to_string();

    let (s, _) = call(&app, json_req("POST", "/api/v1/collectors", Some(&admin), json!({"name":"Corp DC","kind":"nope"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut req = json_req("POST", "/api/v1/collectors", Some(&admin), json!({"name":"Corp DC","kind":"sharphound","interval_hours":24}));
    req.headers_mut().insert(header::HOST, "ch.example.com".parse().unwrap());
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let token = v["token"].as_str().unwrap().to_string();
    let id = v["collector"]["id"].as_str().unwrap().to_string();
    assert_eq!(v["collector"]["username"], "collector-corp-dc");
    assert_eq!(v["collector"]["status"], "never");
    // The token goes into a file once (setup); the scheduled script only reads it.
    let script = v["commands"]["script"].as_str().unwrap();
    assert!(!script.contains(&token) && script.contains("http://ch.example.com/api/v1/upload"), "{script}");
    assert!(v["commands"]["setup"].as_str().unwrap().contains(&token), "{v}");

    // The collector's token is upload-only.
    let (s, _) = call(&app, get("/api/v1/stats", &token)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let boundary = "CB";
    let part = r#"{"data":[],"meta":{"type":"users"}}"#;
    let body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"c.json\"\r\nContent-Type: application/json\r\n\r\n{part}\r\n--{boundary}--\r\n");
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/upload")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, get("/api/v1/collectors", &admin)).await;
    assert_eq!(v[0]["status"], "ok", "{v}");
    assert_eq!(v[0]["uploads"], 1);
    assert_eq!(v[0]["last_files"][0], "c.json");

    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/collectors/{id}")).header(header::AUTHORIZATION, format!("Bearer {admin}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, get("/api/v1/me", &token)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "account and token are gone");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_sign_in() {
    use ch_server::mfa::{base32_decode, code_at, STEP_SECS};
    let data = std::env::temp_dir().join(format!("ch-server-mfa-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let login = |otp: Option<&str>| {
        let mut b = json!({"username":"admin","password":"test-password"});
        if let Some(o) = otp {
            b["otp"] = json!(o);
        }
        json_req("POST", "/api/v1/login", None, b)
    };
    let (_, v) = call(&app, login(None)).await;
    let t = v["token"].as_str().unwrap().to_string();
    let step = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / STEP_SECS;
    let code = |secret: &str, s: u64| format!("{:06}", code_at(&base32_decode(secret).unwrap(), s));

    let (s, v) = call(&app, json_req("POST", "/api/v1/me/mfa/setup", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let secret = v["secret"].as_str().unwrap().to_string();
    assert!(v["qr_svg"].as_str().unwrap().contains("<svg") && v["uri"].as_str().unwrap().starts_with("otpauth://totp/"));
    let (s, _) = call(&app, json_req("POST", "/api/v1/me/mfa/enable", Some(&t), json!({"code": "000000"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let now = step();
    let (s, v) = call(&app, json_req("POST", "/api/v1/me/mfa/enable", Some(&t), json!({"code": code(&secret, now)}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let recovery: Vec<String> = v["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect();
    assert_eq!(recovery.len(), 10);

    // Password alone is no longer enough.
    let (s, v) = call(&app, login(None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["mfa_required"], true);
    let (s, _) = call(&app, login(Some("123456"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The enrolment step's code was used; the next step's works, once.
    let next = code(&secret, now + 1);
    let (s, v) = call(&app, login(Some(&next))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, login(Some(&next))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "codes are single-use");
    // Recovery code, once.
    let (s, _) = call(&app, login(Some(&recovery[0].to_ascii_uppercase()))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, login(Some(&recovery[0]))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, v) = call(&app, get("/api/v1/me/mfa", &t)).await;
    assert_eq!((v["enabled"].clone(), v["recovery_codes_left"].clone()), (json!(true), json!(9)));
    let (_, v) = call(&app, get("/api/v1/users", &t)).await;
    assert_eq!(v["users"][0]["mfa"], true);
    // Disable with a recovery code, then the password works alone again.
    let (s, v) = call(&app, json_req("POST", "/api/v1/me/mfa/disable", Some(&t), json!({"code": recovery[1]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, login(None)).await;
    assert_eq!(s, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_and_restore() {
    let data = std::env::temp_dir().join(format!("ch-server-backup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let login = |app: axum::Router| async move {
        let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
        v["token"].as_str().unwrap().to_string()
    };
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let t = login(app.clone()).await;
    let (s, _) = call(&app, json_req("POST", "/api/v1/zones", Some(&t), json!({"name":"Crown jewels","selector":"MATCH (n:User) RETURN n"}))).await;
    assert_eq!(s, StatusCode::OK);
    let resp = app.clone().oneshot(get("/api/v1/backup", &t)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/zip");
    let zip_bytes = resp.into_body().collect().await.unwrap().to_bytes().to_vec();
    assert!(zip_bytes.starts_with(b"PK"));

    // Change state after the backup.
    let (_, z) = call(&app, get("/api/v1/zones", &t)).await;
    let zid = z.as_array().unwrap().iter().find(|z| z["name"] == "Crown jewels").unwrap()["id"].as_str().unwrap().to_string();
    let del = Request::builder().method("DELETE").uri(format!("/api/v1/zones/{zid}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap();
    assert_eq!(call(&app, del).await.0, StatusCode::OK);

    // Restore: staged, applied on restart.
    let boundary = "RB";
    let mut body = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"backup\"; filename=\"b.zip\"\r\nContent-Type: application/zip\r\n\r\n").into_bytes();
    body.extend_from_slice(&zip_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/restore")
        .header(header::AUTHORIZATION, format!("Bearer {t}"))
        .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
        .body(Body::from(body))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["restart_required"], true);
    let (_, z) = call(&app, get("/api/v1/zones", &t)).await;
    assert!(!z.as_array().unwrap().iter().any(|z| z["name"] == "Crown jewels"), "not applied before restart");
    drop(app);
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let t = login(app.clone()).await;
    let (_, z) = call(&app, get("/api/v1/zones", &t)).await;
    assert!(z.as_array().unwrap().iter().any(|z| z["name"] == "Crown jewels"), "{z}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn bloodhound_compatible_upload_api() {
    use ch_server::compat::bh_signature;
    let data = std::env::temp_dir().join(format!("ch-server-v2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    // BloodHound-style login.
    let (s, v) = call(&app, json_req("POST", "/api/v2/login", None, json!({"login_method":"secret","username":"admin","secret":"test-password"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let session = v["data"]["session_token"].as_str().unwrap().to_string();
    let (_, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&session), json!({"name":"bh"}))).await;
    let (id, key, bearer) = (v["id"].as_str().unwrap().to_string(), v["bloodhound_key"].as_str().unwrap().to_string(), v["token"].as_str().unwrap().to_string());

    let signed = |method: &str, uri: &str, body: Vec<u8>, ctype: &str, key: &str| {
        let date = ch_server::rfc3339::format_rfc3339_micros(std::time::SystemTime::now()).to_string().replace('Z', "+00:00");
        let sig = bh_signature(key.as_bytes(), method, uri, &date, &body);
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("bhesignature {id}"))
            .header("RequestDate", date)
            .header("Signature", sig)
            .header(header::CONTENT_TYPE, ctype)
            .body(Body::from(body))
            .unwrap()
    };
    let (s, v) = call(&app, signed("POST", "/api/v2/file-upload/start", vec![], "application/json", &key)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let job = v["data"]["id"].as_u64().unwrap();
    let file = br#"{"data":[],"meta":{"type":"users","count":0,"version":6}}"#.to_vec();
    let req = signed("POST", &format!("/api/v2/file-upload/{job}"), file.clone(), "application/json", &key);
    let replay = signed("POST", &format!("/api/v2/file-upload/{job}"), file.clone(), "application/json", &key);
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, replay).await;
    assert_eq!(s, StatusCode::OK, "BloodHound signatures cover the hour only; repeats are accepted like BloodHound does");
    // Two uploads to one job at the same time get a file each.
    let up = || signed("POST", &format!("/api/v2/file-upload/{job}"), file.clone(), "application/json", &key);
    let ((s1, a), (s2, b)) = tokio::join!(call(&app, up()), call(&app, up()));
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK), "{a} {b}");
    assert_ne!(a["data"]["file"], b["data"]["file"]);
    for v in [&a, &b] {
        assert_eq!(std::fs::read(data.join("uploads").join(v["data"]["file"].as_str().unwrap())).unwrap(), file);
    }
    // Wrong key.
    let (s, _) = call(&app, signed("POST", &format!("/api/v2/file-upload/{job}"), file.clone(), "application/json", "nope")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Bodies over 8 MiB are spooled to disk while the signature is checked;
    // the spool is gone afterwards whether the signature was good or not.
    let spools = || std::fs::read_dir(&data).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with(".bhsig-")).count();
    let mut big = br#"{"data":["#.to_vec();
    big.resize(9 << 20, b' ');
    big.extend_from_slice(br#"],"meta":{"type":"users","count":0,"version":6}}"#);
    let (s, _) = call(&app, signed("POST", &format!("/api/v2/file-upload/{job}"), big.clone(), "application/json", "nope")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(spools(), 0, "spool left after a rejected signature");
    let (s, v) = call(&app, signed("POST", &format!("/api/v2/file-upload/{job}"), big, "application/json", &key)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(spools(), 0, "spool left after the upload");
    // Routes that take no files do not read that much before checking.
    let (s, _) = call(&app, signed("POST", "/api/v2/file-upload/start", vec![b' '; (16 << 20) + 1], "application/json", "nope")).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(spools(), 0);
    // Bearer API token works too.
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v2/file-upload/{job}"))
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/zip")
        .body(Body::from(b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec()))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["data"]["file"].as_str().unwrap().ends_with(".zip"));
    let (s, v) = call(&app, signed("POST", &format!("/api/v2/file-upload/{job}/end"), vec![], "application/json", &key)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["data"]["ingest_job"].is_string(), "{v}");
    let (_, v) = call(&app, get("/api/v1/uploads", &session)).await;
    assert!(v.as_array().unwrap().len() >= 2, "{v}");
    tokio::time::sleep(std::time::Duration::from_millis(30)).await; // a new RequestDate, not a replay
    let (s, v) = call(&app, signed("POST", &format!("/api/v2/file-upload/{job}"), file, "application/json", &key)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "job already ended: {v}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn ldap_collector_targets() {
    let data = std::env::temp_dir().join(format!("ch-server-ldapc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let put = |b: Value| json_req("PUT", "/api/v1/collect/ldap", Some(&t), b);
    let (s, _) = call(&app, put(json!({"name":"corp","url":"ldap://dc01","bind_dn":"svc@corp.local","password":"x"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "plain LDAP needs StartTLS or an explicit opt-in");
    let (s, v) = call(&app, put(json!({"name":"corp","url":"ldaps://dc01.corp.local","bind_dn":"svc@corp.local","password":"s3cret","interval_hours":12}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("password").is_none() && v["password_set"] == true, "{v}");
    let id = v["id"].as_str().unwrap().to_string();
    // Update without a password keeps it.
    let (s, v) = call(&app, put(json!({"id": id, "name":"corp dc","url":"ldaps://dc01.corp.local","bind_dn":"svc@corp.local","interval_hours":24}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["password_set"], true);
    assert_eq!(v["name"], "corp dc");
    // The collected file follows a rename, and no other target may write it.
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::fs::write(up.join("ldap-corp-dc.ldif.gz"), b"collected").unwrap();
    let other = |name: &str| put(json!({"name": name, "url":"ldaps://dc02.corp.local","bind_dn":"svc@corp.local","password":"x"}));
    let (s, v) = call(&app, other("Corp-DC")).await;
    assert!(s == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains("ldap-corp-dc.ldif.gz"), "{s} {v}");
    let rename = |name: &str| put(json!({"id": id, "name": name, "url":"ldaps://dc01.corp.local","bind_dn":"svc@corp.local","interval_hours":24}));
    let (s, v) = call(&app, rename("Corp main")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!up.join("ldap-corp-dc.ldif.gz").exists());
    assert_eq!(std::fs::read(up.join("ldap-corp-main.ldif.gz")).unwrap(), b"collected");
    let (s, v) = call(&app, rename("corp dc")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Pointing the target elsewhere (or weakening TLS) does not carry the stored password along.
    let (s, v) = call(&app, put(json!({"id": id, "name":"corp dc","url":"ldaps://attacker.example","bind_dn":"svc@corp.local","interval_hours":24}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "password must be entered again for another server: {v}");
    let (s, v) = call(&app, put(json!({"id": id, "name":"corp dc","url":"ldaps://dc01.corp.local","bind_dn":"svc@corp.local","insecure_skip_verify":true,"interval_hours":24}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "password must be entered again when certificate checks are turned off: {v}");
    let (_, v) = call(&app, get("/api/v1/collect/ldap", &t)).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert!(!std::fs::read_to_string(data.join("ldap_collect.json")).unwrap().is_empty());
    // Unreachable DC: the test reports the error instead of hanging.
    let (_, v) = call(&app, json_req("POST", &format!("/api/v1/collect/ldap/{id}/test"), Some(&t), json!({}))).await;
    assert_eq!(v["ok"], false, "{v}");
    let (s, _) = call(&app, Request::builder().method("DELETE").uri(format!("/api/v1/collect/ldap/{id}")).header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn kind_styles() {
    let data = std::env::temp_dir().join(format!("ch-server-styles-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let (s, _) = call(&app, json_req("PUT", "/api/v1/kind-styles", Some(&t), json!({"GHUser": {"color": "red"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = call(&app, json_req("PUT", "/api/v1/kind-styles", Some(&t), json!({"GHUser": {"color": "#ff8800", "icon": "🐙"}, "Empty": {}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v.get("Empty").is_none(), "empty styles are dropped");
    // BloodHound custom-nodes API merges colours.
    let (s, _) = call(&app, json_req("POST", "/api/v2/custom-nodes", Some(&t), json!({"custom_types": {"GHRepository": {"icon": {"type": "font-awesome", "name": "box", "color": "#00AA55"}}}}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, get("/api/v1/kind-styles", &t)).await;
    assert_eq!(v["GHUser"]["icon"], "🐙");
    assert_eq!(v["GHRepository"]["color"], "#00AA55");
    assert_eq!(v["GHRepository"]["icon_name"], "box");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn network_conduits() {
    let data = std::env::temp_dir().join(format!("ch-server-net-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 40, seed: 21 }, &up).unwrap();
    // Every computer in zone SERVERS (OpenGraph enrichment).
    let comps: Value = serde_json::from_slice(&std::fs::read(up.join("synth_computers.json")).unwrap()).unwrap();
    let nodes: Vec<Value> = comps["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| json!({"id": c["ObjectIdentifier"], "kinds": ["Computer"], "properties": {"net_zone": "SERVERS"}}))
        .collect();
    let n_hosts = nodes.len();
    std::fs::write(up.join("zones.json"), json!({"graph": {"nodes": nodes}}).to_string()).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let token = v["token"].as_str().unwrap().to_string();
    let t = token.as_str();
    ingest_and_wait(&app, t).await;

    let (s, v) = call(&app, get("/api/v1/network", t)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["conduits"].is_null());
    let path_req = json!({"from": "USER1@SYNTH.LOCAL", "to_tier0": true, "network": true});
    let (s, _) = call(&app, json_req("POST", "/api/v1/path", Some(t), path_req.clone())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "network path without conduits");

    let (s, v) = call(&app, json_req("PUT", "/api/v1/network", Some(t), json!({"attacker_zone": "IT", "conduits": [{"from": "IT", "to": "SERVERS", "services": ["telnet"]}]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // No conduit into SERVERS: remote access and session theft on computers are blocked.
    let (s, v) = call(&app, json_req("PUT", "/api/v1/network", Some(t), json!({"attacker_zone": "IT", "conduits": []}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let zones = v["zones"].as_array().unwrap();
    assert!(zones.iter().any(|z| z["name"] == "SERVERS" && z["hosts"] == n_hosts as u64), "{v}");
    let (s, closed) = call(&app, get("/api/v1/network/exposure", t)).await;
    assert_eq!(s, StatusCode::OK, "{closed}");
    assert!(closed["network_exposed"].as_u64().unwrap() < closed["identity_exposed"].as_u64().unwrap(), "{closed}");

    // Everything open: network exposure equals identity exposure.
    let (s, _) = call(&app, json_req("PUT", "/api/v1/network", Some(t), json!({"attacker_zone": "IT", "conduits": [{"from": "*", "to": "*", "services": ["*"]}]}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, open) = call(&app, get("/api/v1/network/exposure", t)).await;
    assert_eq!(open["network_exposed"], open["identity_exposed"], "{open}");
    let (s, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), path_req)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["network"], true);

    let (s, v) = call(&app, json_req("DELETE", "/api/v1/network", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["conduits"].is_null());
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn logon_sessions_api() {
    let data = std::env::temp_dir().join(format!("ch-server-logons-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let d = "S-1-5-21-6-6-6";
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    std::fs::write(up.join("20261101000000_users.json"), wrap("users", json!([{"ObjectIdentifier": format!("{d}-1101"), "Properties": {"name": "ALICE@CORP.LOCAL", "enabled": true}}]))).unwrap();
    std::fs::write(up.join("20261101000000_computers.json"), wrap("computers", json!([{"ObjectIdentifier": format!("{d}-1201"), "Properties": {"name": "WS01.CORP.LOCAL", "enabled": true}}]))).unwrap();
    // A Defender XDR export uploaded as CSV.
    std::fs::write(
        up.join("DeviceLogonEvents.csv"),
        format!("Timestamp,DeviceName,ActionType,LogonType,AccountSid\n2026-11-10T08:15:30Z,ws01.corp.local,LogonSuccess,RemoteInteractive,{d}-1101\n"),
    )
    .unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    let (s, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH (c)-[r:HasSession]->(u) RETURN c.objectid, u.objectid, r.lastseen"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let row = &v["rows"][0];
    assert_eq!(row[2], 1_794_298_530, "{v}");
    let ws = call(&app, get("/api/v1/search?q=WS01.CORP.LOCAL", t)).await.1[0]["id"].as_u64().unwrap();
    let alice = call(&app, get("/api/v1/search?q=ALICE@CORP.LOCAL", t)).await.1[0]["id"].as_u64().unwrap();
    let (s, v) = call(&app, get(&format!("/api/v1/edges/session?src={ws}&dst={alice}"), t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["last_seen"], "2026-11-10T08:15:30Z");
    assert_eq!(v["sources"], json!(["defender"]));
    assert_eq!(v["logon_types"], json!([10]));
    let (s, _) = call(&app, get(&format!("/api/v1/edges/session?src={alice}&dst={ws}"), t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&data);
}

/// Password audits: `.txt` uploads must be DSInternals reports; a report sets
/// flags, the job message counts matches, and the findings use it.
#[tokio::test(flavor = "multi_thread")]
async fn password_audit_api() {
    let data = std::env::temp_dir().join(format!("ch-server-passwords-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let d = "S-1-5-21-6-6-7";
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    std::fs::write(up.join("20261101000000_domains.json"), wrap("domains", json!([{"ObjectIdentifier": d, "Properties": {"name": "CORP.LOCAL"}}]))).unwrap();
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": format!("{d}-{rid}"), "Properties": {"name": format!("{name}@CORP.LOCAL"), "enabled": true, "domainsid": d}});
    std::fs::write(up.join("20261101000000_users.json"), wrap("users", json!([user(1101, "ALICE"), user(1102, "BOB")]))).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();

    let upload = |name: &str, body: &str| {
        let b = "XBOUNDARYX";
        let payload = format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\nContent-Type: text/plain\r\n\r\n{body}\r\n--{b}--\r\n"
        );
        Request::builder()
            .method("POST")
            .uri("/api/v1/upload")
            .header(header::AUTHORIZATION, format!("Bearer {t}"))
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={b}"))
            .body(Body::from(payload))
            .unwrap()
    };
    let (s, v) = call(&app, upload("notes.txt", "shopping list")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(!up.join("notes.txt").exists() && !up.join(".notes.txt.part").exists());
    let report = "Active Directory Password Quality Report\r\n----------------------------------------\r\n\r\n\
                  Passwords of these accounts have been found in the dictionary:\r\n  CORP\\bob\r\n  CORP\\ghost\r\n\r\n\
                  These groups of accounts have the same passwords:\r\n  Group 1:\r\n    CORP\\alice\r\n    CORP\\bob\r\n";
    let (s, v) = call(&app, upload("pwquality.txt", report)).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (_, v) = call(&app, json_req("POST", "/api/v1/ingest", Some(t), json!({}))).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    let mut done = Value::Null;
    for _ in 0..400 {
        let (_, v) = call(&app, get(&format!("/api/v1/jobs/{job}"), t)).await;
        if v["state"] == "done" {
            done = v;
            break;
        }
        assert_ne!(v["state"], "failed", "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let msg = done["message"].as_str().unwrap();
    assert!(msg.ends_with("; password audit: 2 accounts matched, 1 names not matched"), "{msg}");
    assert_eq!(done["report"]["passwords"]["shared_password_edges"], 2, "{done}");

    let bob = call(&app, get("/api/v1/search?q=BOB@CORP.LOCAL", t)).await.1[0]["id"].as_u64().unwrap();
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{bob}"), t)).await;
    assert!(v["flags"].as_array().unwrap().contains(&json!("weakpassword")), "{v}");
    let f = wait_findings(&app, t).await;
    let ids: Vec<&str> = f["findings"].as_array().unwrap().iter().filter_map(|x| x["id"].as_str()).collect();
    assert!(ids.contains(&"weak-passwords") && ids.contains(&"shared-passwords"), "{ids:?}");
    let _ = std::fs::remove_dir_all(&data);
}

/// Past graphs: kept on rebuild, queried by snapshot id, compared with the
/// current graph, and pruned by `keep_graphs` and snapshot deletion.
#[tokio::test(flavor = "multi_thread")]
async fn past_snapshot_queries() {
    let data = std::env::temp_dir().join(format!("ch-server-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let d = "S-1-5-21-6-6-8";
    let users = |names: &[(u32, &str)]| {
        let data: Vec<Value> = names
            .iter()
            .map(|(rid, n)| json!({"ObjectIdentifier": format!("{d}-{rid}"), "Properties": {"name": format!("{n}@CORP.LOCAL"), "enabled": true}}))
            .collect();
        json!({"data": data, "meta": {"type": "users", "count": names.len(), "version": 6}}).to_string()
    };
    std::fs::write(up.join("users.json"), users(&[(1101, "ALICE"), (1102, "BOB")])).unwrap();
    // OPS (ALICE is a member) is in both graphs.
    let ops = json!([{"ObjectIdentifier": format!("{d}-1200"), "Properties": {"name": "OPS@CORP.LOCAL"},
                      "Members": [{"ObjectIdentifier": format!("{d}-1101"), "ObjectType": "User"}]}]);
    std::fs::write(up.join("groups.json"), json!({"data": ops, "meta": {"type": "groups", "count": 1, "version": 6}}).to_string()).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;
    wait_findings(&app, t).await;
    let (_, h) = call(&app, get("/api/v1/history/graphs", t)).await;
    assert_eq!(h["keep"], 3, "{h}");
    let first = h["graphs"][0]["snapshot_id"].as_str().unwrap().to_string();

    std::fs::write(up.join("users.json"), users(&[(1101, "ALICE"), (1103, "CAROL")])).unwrap();
    ingest_and_wait(&app, t).await;
    wait_findings(&app, t).await;
    let (_, h) = call(&app, get("/api/v1/history/graphs", t)).await;
    let g = h["graphs"].as_array().unwrap();
    assert_eq!(g.len(), 2, "{h}");
    assert_eq!((g[0]["active"].clone(), g[1]["active"].clone()), (json!(true), json!(false)));
    assert_eq!(g[1]["snapshot_id"], first.as_str());
    assert_eq!(g[1]["nodes"], 3, "{h}");
    assert!(g[1]["created_at"].as_str().unwrap().ends_with('Z'));
    let current = g[0]["snapshot_id"].as_str().unwrap().to_string();

    // The same query, then and now.
    let q = "MATCH (u:User) RETURN u.name ORDER BY u.name";
    let (s, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": q, "snapshot": first}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rows"], json!([["ALICE@CORP.LOCAL"], ["BOB@CORP.LOCAL"]]));
    assert_eq!(v["snapshot"], first.as_str());
    let (_, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": q, "snapshot": current}))).await;
    assert_eq!(v["rows"], json!([["ALICE@CORP.LOCAL"], ["CAROL@CORP.LOCAL"]]), "the current graph by its id");
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": q, "snapshot": "../graphs"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": q, "snapshot": "g-1"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (s, v) = call(&app, json_req("POST", "/api/v1/query/compare", Some(t), json!({"query": q, "snapshot": first}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["from"].as_str(), v["to"].as_str(), v["truncated"].as_bool()), (Some(first.as_str()), Some(current.as_str()), Some(false)));
    assert_eq!(v["rows"]["added"], json!([["CAROL@CORP.LOCAL"]]), "{v}");
    assert_eq!(v["rows"]["removed"], json!([["BOB@CORP.LOCAL"]]));
    assert_eq!((v["rows"]["before"].as_u64(), v["rows"]["after"].as_u64()), (Some(2), Some(2)));
    let (_, v) = call(&app, json_req("POST", "/api/v1/query/compare", Some(t), json!({"query": "MATCH (u:User) RETURN u", "snapshot": first}))).await;
    assert_eq!(v["nodes"]["added"][0]["objectid"], format!("{d}-1103"), "{v}");
    assert_eq!(v["nodes"]["removed"][0]["name"], "BOB@CORP.LOCAL");
    assert_eq!((v["nodes"]["added_count"].as_u64(), v["nodes"]["removed_count"].as_u64()), (Some(1), Some(1)));
    assert!(v.get("rows").is_none());

    // A past graph opened earlier picks up marks made since: marking ALICE
    // (in both graphs) Tier Zero is not a difference between them.
    let tq = "MATCH (u:User) WHERE u.tier0 RETURN u.name";
    let (_, v) = call(&app, json_req("POST", "/api/v1/query/compare", Some(t), json!({"query": tq, "snapshot": first}))).await;
    assert_eq!((v["rows"]["before"].as_u64(), v["rows"]["after"].as_u64()), (Some(0), Some(0)), "{v}");
    let (_, v) = call(&app, json_req("POST", "/api/v1/nodes/resolve", Some(t), json!({"objectids": [format!("{d}-1101")]}))).await;
    let alice = v[0]["id"].as_u64().unwrap_or_else(|| panic!("{v}"));
    // A mark that names the generation its node id came from is refused once
    // the graph was rebuilt: the id would be another object's.
    let (_, stats) = call(&app, get("/api/v1/stats", t)).await;
    let gen = stats["generation"].as_u64().unwrap();
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/nodes/{alice}/marks"), Some(t), json!({"tier0": true, "generation": gen - 1}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/nodes/{alice}/marks"), Some(t), json!({"tier0": true, "generation": gen}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, json_req("POST", "/api/v1/query/compare", Some(t), json!({"query": tq, "snapshot": first}))).await;
    assert_eq!(v["rows"]["added"], json!([]), "{v}");
    assert_eq!((v["rows"]["before"].as_u64(), v["rows"]["after"].as_u64()), (Some(1), Some(1)), "{v}");
    // Tier Zero derived from a mark is derived in past graphs too: with OPS
    // marked instead of ALICE, ALICE is Tier Zero then and now as a member.
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/nodes/{alice}/marks"), Some(t), json!({"tier0": false, "reason": "test"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, json_req("POST", "/api/v1/nodes/resolve", Some(t), json!({"objectids": [format!("{d}-1200")]}))).await;
    let ops = v[0]["id"].as_u64().unwrap_or_else(|| panic!("{v}"));
    let (s, v) = call(&app, json_req("POST", &format!("/api/v1/nodes/{ops}/marks"), Some(t), json!({"tier0": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, json_req("POST", "/api/v1/query/compare", Some(t), json!({"query": tq, "snapshot": first}))).await;
    assert_eq!((v["rows"]["before"].as_u64(), v["rows"]["after"].as_u64(), v["rows"]["added"].clone()), (Some(1), Some(1), json!([])), "{v}");

    // Deleting a posture snapshot removes its graph.
    let (s, v) = call(&app, json_req("DELETE", &format!("/api/v1/posture/{first}"), Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!data.join("graphs").join(&first).exists());
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": q, "snapshot": first}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // keep_graphs bounds how many are kept; 0 keeps none.
    let (s, v) = call(&app, json_req("PUT", "/api/v1/settings", Some(t), json!({"retention": {"keep_graphs": 0}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/settings", Some(t), json!({"retention": {"keep_graphs": 101}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    ingest_and_wait(&app, t).await;
    let (_, h) = call(&app, get("/api/v1/history/graphs", t)).await;
    assert_eq!(h["graphs"].as_array().unwrap().len(), 1, "{h}");
    let dirs = std::fs::read_dir(data.join("graphs")).unwrap().count();
    assert_eq!(dirs, 1);
    let _ = std::fs::remove_dir_all(&data);
}

/// `session_max_age_days` on /path, /tier0 and /tier0/cheapest ignores old sessions.
#[tokio::test(flavor = "multi_thread")]
async fn session_age_per_request() {
    let data = std::env::temp_dir().join(format!("ch-server-session-age-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let d = "S-1-5-21-4-4-4";
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": format!("{d}-{rid}"), "Properties": {"name": name, "enabled": true}, "Aces": []});
    std::fs::write(up.join("users.json"), wrap("users", json!([user(1101, "CAROL@CORP.LOCAL"), user(1102, "BOB@CORP.LOCAL"), user(1103, "ALICE@CORP.LOCAL")]))).unwrap();
    std::fs::write(
        up.join("groups.json"),
        wrap("groups", json!([{"ObjectIdentifier": format!("{d}-512"), "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                               "Members": [{"ObjectIdentifier": format!("{d}-1102"), "ObjectType": "User"}], "Aces": []}])),
    )
    .unwrap();
    // CAROL administers WS01, where the domain admin BOB logged on 40 days before the newest logon.
    std::fs::write(
        up.join("computers.json"),
        wrap("computers", json!([
            {"ObjectIdentifier": format!("{d}-1201"), "Properties": {"name": "WS01.CORP.LOCAL", "enabled": true},
             "LocalAdmins": {"Collected": true, "Results": [{"ObjectIdentifier": format!("{d}-1101"), "ObjectType": "User"}]}},
            {"ObjectIdentifier": format!("{d}-1202"), "Properties": {"name": "WS02.CORP.LOCAL", "enabled": true}}
        ])),
    )
    .unwrap();
    std::fs::write(
        up.join("DeviceLogonEvents.csv"),
        format!(
            "Timestamp,DeviceName,ActionType,LogonType,AccountSid
2026-10-01T08:00:00Z,ws01.corp.local,LogonSuccess,Interactive,{d}-1102
2026-11-10T08:00:00Z,ws02.corp.local,LogonSuccess,Interactive,{d}-1103
"
        ),
    )
    .unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    let hops = |age: Option<u64>, cost: Option<&str>| {
        json!({"from": "CAROL@CORP.LOCAL", "to_tier0": true, "session_max_age_days": age, "cost": cost})
    };
    for cost in [None, Some("effort")] {
        for (age, found) in [(None, true), (Some(0), true), (Some(60), true), (Some(30), false)] {
            let (s, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), hops(age, cost))).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            assert_eq!(!v["hops"].as_array().unwrap().is_empty(), found, "age {age:?} cost {cost:?}: {v}");
        }
    }
    let exposed = |v: &Value| v["exposed_principals"].as_u64().unwrap_or_else(|| panic!("{v}"));
    let all = call(&app, get("/api/v1/tier0", t)).await.1;
    let recent = call(&app, get("/api/v1/tier0?session_max_age_days=30", t)).await.1;
    // CAROL and WS01 reach Tier Zero only through BOB's old session.
    assert_eq!((exposed(&all), exposed(&recent)), (2, 0));
    assert_eq!(exposed(&call(&app, get("/api/v1/tier0", t)).await.1), exposed(&all), "the cached default report is unchanged");
    let base = call_reach(&app, "", t).await;
    assert_eq!(call_reach(&app, "&session_max_age_days=60", t).await, base);
    assert_eq!((base, call_reach(&app, "&session_max_age_days=30", t).await), (2, 0));
    let _ = std::fs::remove_dir_all(&data);
}

async fn call_reach(app: &axum::Router, extra: &str, t: &str) -> u64 {
    let (s, v) = call(app, get(&format!("/api/v1/tier0/cheapest?profile=effort{extra}"), t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["reachable"].as_u64().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn path_costs_api() {
    let data = std::env::temp_dir().join(format!("ch-server-costs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let d = "S-1-5-21-5-5-5";
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    // alice → Tier Zero two ways, one hop each: ForceChangePassword on a DA
    // member (loud), or GenericAll on a group nested in DA (quiet). Members of
    // DA are Tier Zero themselves.
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": format!("{d}-{rid}"), "Properties": {"name": name, "enabled": true}, "Aces": []});
    let ace = |rid: u32, right: &str| json!({"PrincipalSID": format!("{d}-{rid}"), "PrincipalType": "User", "RightName": right, "IsInherited": false});
    let mut admin = user(1102, "ADMIN@CORP.LOCAL");
    admin["Aces"] = json!([ace(1101, "ForceChangePassword")]);
    std::fs::write(up.join("users.json"), wrap("users", json!([user(1101, "ALICE@CORP.LOCAL"), admin]))).unwrap();
    std::fs::write(
        up.join("groups.json"),
        wrap(
            "groups",
            json!([
                {"ObjectIdentifier": format!("{d}-512"), "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                 "Members": [{"ObjectIdentifier": format!("{d}-1102"), "ObjectType": "User"}, {"ObjectIdentifier": format!("{d}-1300"), "ObjectType": "Group"}], "Aces": []},
                {"ObjectIdentifier": format!("{d}-1300"), "Properties": {"name": "OPS@CORP.LOCAL"}, "Members": [], "Aces": [ace(1101, "GenericAll")]}
            ]),
        ),
    )
    .unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    let kinds = |v: &Value| v["hops"].as_array().unwrap().iter().map(|h| h["kind"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let body = |cost: Option<&str>| json!({"from": "ALICE@CORP.LOCAL", "to_tier0": true, "cost": cost});
    let (s, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), body(None))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(kinds(&v).len(), 1, "both routes are one hop");
    let (_, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), body(Some("stealth")))).await;
    assert_eq!(kinds(&v), ["GenericAll"], "a password reset is loud");
    assert_eq!(v["cost"], json!({"profile": "stealth", "total": 2, "hop_costs": [2]}));
    let (_, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), body(Some("effort")))).await;
    assert_eq!(v["cost"]["total"], 1);
    let (s, _) = call(&app, json_req("POST", "/api/v1/path", Some(t), json!({"from": "ALICE@CORP.LOCAL", "to_tier0": true, "cost": "speed"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Overrides: make GenericAll expensive for stealth.
    let (s, v) = call(&app, json_req("PUT", "/api/v1/path-costs", Some(t), json!({"stealth": {"GenericAll": 20}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, v) = call(&app, json_req("POST", "/api/v1/path", Some(t), body(Some("stealth")))).await;
    assert_eq!(kinds(&v), ["ForceChangePassword"]);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/path-costs", Some(t), json!({"stealth": {"GenericAll": 5000}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, v) = call(&app, get("/api/v1/path-costs", t)).await;
    assert_eq!(v["overrides"]["stealth"]["GenericAll"], 20);
    assert_eq!(v["defaults"]["stealth"]["ForceChangePassword"], 6);

    // Cheapest principals to Tier Zero (effort): alice at 1 (the DA member is Tier Zero).
    let (s, v) = call(&app, get("/api/v1/tier0/cheapest?profile=effort&limit=5", t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items: Vec<(String, u64)> =
        v["items"].as_array().unwrap().iter().map(|i| (i["node"]["name"].as_str().unwrap().to_string(), i["cost"].as_u64().unwrap())).collect();
    assert_eq!(items, [("ALICE@CORP.LOCAL".to_string(), 1)]);
    assert_eq!(v["reachable"], 1);
    assert_eq!(v["by_cost"], json!([{"cost": 1, "count": 1}]));
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn web_ui_cache_headers() {
    let data = std::env::temp_dir().join(format!("ch-server-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let web = data.join("web");
    std::fs::create_dir_all(web.join("assets")).unwrap();
    std::fs::write(web.join("index.html"), "<!doctype html><title>t</title>").unwrap();
    std::fs::write(web.join("assets/index-abc123.js"), "console.log(1)").unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.join("d"), Some(ch_server::web::WebUi::Dir(web))).unwrap();
    let app = ch_server::router(st);
    let cache = |uri: &str| {
        let app = app.clone();
        let uri = uri.to_string();
        async move {
            let r = tower::ServiceExt::oneshot(app, Request::get(&uri).body(Body::empty()).unwrap()).await.unwrap();
            (r.status(), r.headers().get("cache-control").map(|v| v.to_str().unwrap().to_string()))
        }
    };
    assert_eq!(cache("/").await, (StatusCode::OK, Some("no-cache".into())));
    assert_eq!(cache("/zones/abc").await, (StatusCode::OK, Some("no-cache".into())), "client-side route");
    assert_eq!(cache("/assets/index-abc123.js").await, (StatusCode::OK, Some("public, max-age=31536000, immutable".into())));
    assert_eq!(cache("/api/v1/health").await.1, None, "API responses unchanged");

    // The UI built into the binary (when this build has one) follows the same rules.
    if ch_server::web::builtin_files() > 0 {
        let (st, _) = AppState::new(data.join("d2"), Some(ch_server::web::WebUi::BuiltIn)).unwrap();
        let app = ch_server::router(st);
        let get = |uri: &str| {
            let app = app.clone();
            let uri = uri.to_string();
            async move {
                let r = tower::ServiceExt::oneshot(app, Request::get(&uri).body(Body::empty()).unwrap()).await.unwrap();
                let h = |n: &str| r.headers().get(n).map(|v| v.to_str().unwrap().to_string());
                let out = (r.status(), h("cache-control"), h("content-type"));
                let body = axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap();
                (out, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let (head, index) = get("/").await;
        assert_eq!(head, (StatusCode::OK, Some("no-cache".into()), Some("text/html".into())));
        assert!(index.contains("<div id=\"root\"") || index.contains("id=root"), "{index}");
        assert_eq!(get("/zones/abc").await.1, index, "client-side route");
        let asset = index.split('"').find(|s| s.starts_with("/assets/") && s.ends_with(".js")).expect("index.html links a script");
        assert_eq!(get(asset).await.0 .1.as_deref(), Some("public, max-age=31536000, immutable"));
        assert_eq!(get("/assets/missing-0000.js").await.0 .0, StatusCode::NOT_FOUND);
        assert_eq!(get("/api/v1/nope").await.0 .2.as_deref(), Some("application/json"), "API 404 stays JSON");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn identity_risk_api() {
    let data = std::env::temp_dir().join(format!("ch-server-identity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 40, seed: 5 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;
    wait_findings(&app, t).await;

    let (s, v) = call(&app, get("/api/v1/identities?limit=1000", t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let items = v["items"].as_array().unwrap();
    let scored = v["scored"].as_u64().unwrap();
    assert!(scored > 0 && items.len() as u64 == scored.min(1000), "{}", v["scored"]);
    let b = &v["bands"];
    assert_eq!(["critical", "high", "medium", "low"].iter().map(|k| b[k].as_u64().unwrap()).sum::<u64>(), scored);
    let scores: Vec<u64> = items.iter().map(|x| x["score"].as_u64().unwrap()).collect();
    assert!(scores.windows(2).all(|w| w[0] >= w[1]), "sorted");
    for x in items {
        let counted: u64 = x["factors"].as_array().unwrap().iter().map(|f| f["counted"].as_u64().unwrap()).sum();
        assert_eq!(counted, x["score"].as_u64().unwrap(), "{x}");
        assert!(x["enabled"] == true && x["score"].as_u64().unwrap() <= 100);
    }
    let top = &items[0];
    let (s, one) = call(&app, get(&format!("/api/v1/nodes/{}/risk", top["id"]), t)).await;
    assert_eq!(s, StatusCode::OK, "{one}");
    assert_eq!((one["score"].clone(), one["rank"].clone(), one["factors"].clone()), (top["score"].clone(), json!(1), top["factors"].clone()));

    // Filters.
    let (_, hi) = call(&app, get("/api/v1/identities?band=high&limit=1000", t)).await;
    assert_eq!(hi["total"].as_u64().unwrap(), b["critical"].as_u64().unwrap() + b["high"].as_u64().unwrap());
    assert!(hi["items"].as_array().unwrap().iter().all(|x| x["score"].as_u64().unwrap() >= 60));
    let (_, comp) = call(&app, get("/api/v1/identities?kind=computer&limit=5&offset=1", t)).await;
    assert!(comp["items"].as_array().unwrap().iter().all(|x| x["kind"] == "Computer"), "{comp}");
    assert_eq!(comp["offset"], 1);
    let (_, envs) = call(&app, get("/api/v1/environments", t)).await;
    let mut in_envs = 0;
    for e in envs.as_array().unwrap() {
        let (s, v) = call(&app, get(&format!("/api/v1/identities?env={}&limit=1", e["id"].as_str().unwrap()), t)).await;
        assert_eq!((s, &v["environment"]["id"]), (StatusCode::OK, &e["id"]), "{v}");
        in_envs += v["scored"].as_u64().unwrap();
    }
    assert!(in_envs > 0 && in_envs <= scored, "{in_envs} of {scored}");
    let (s, _) = call(&app, get("/api/v1/identities?env=nope", t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, get("/api/v1/identities?band=severe", t)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, get("/api/v1/nodes/999999999/risk", t)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The report lists the riskiest identities.
    let resp = app.clone().oneshot(get("/api/v1/report?format=md", t)).await.unwrap();
    let md = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let sec = md.split("## Riskiest identities").nth(1).expect("identity section");
    assert!(sec.contains(top["name"].as_str().unwrap()), "{}", &sec[..sec.len().min(600)]);

    // Accepting a finding removes its points.
    let fid = top["factors"].as_array().unwrap().iter().find(|f| f["part"] == "exposure" && f["counted"].as_u64() > Some(0)).map(|f| f["id"].as_str().unwrap().to_string());
    if let Some(fid) = fid {
        let (s, _) = call(&app, json_req("PUT", &format!("/api/v1/findings/{fid}/acceptance"), Some(t), json!({"reason": "test"}))).await;
        assert_eq!(s, StatusCode::OK);
        let (_, after) = call(&app, get(&format!("/api/v1/nodes/{}/risk", top["id"]), t)).await;
        assert!(after["factors"].as_array().unwrap().iter().all(|f| f["id"] != fid.as_str()), "{after}");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn detection_coverage_api() {
    let data = std::env::temp_dir().join(format!("ch-server-detection-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 40, seed: 3 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;

    let (s, v) = call(&app, get("/api/v1/detection", t)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["coverage"], Value::Null);
    let exposed = v["exposed_principals"].as_u64().unwrap();
    assert!(exposed > 0);
    assert_eq!(v["silent_principals"].as_u64().unwrap(), exposed, "nothing is detected yet");
    let kinds = v["kinds"].as_array().unwrap();
    assert!(!kinds.is_empty() && kinds.iter().all(|k| k["state"] == "undetected" || k["state"] == "unknown"), "{kinds:?}");

    // Cover every technique on the paths: no silent path is left (passive steps alone never reach Tier Zero here).
    let mut techs: Vec<String> = kinds.iter().flat_map(|k| k["techniques"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string())).collect();
    techs.sort();
    techs.dedup();
    let layer = json!({"name": "SOC rules", "domain": "enterprise-attack", "techniques": techs.iter().map(|id| json!({"techniqueID": id, "score": 1})).collect::<Vec<_>>()});
    let (s, v) = call(&app, json_req("PUT", "/api/v1/detection/coverage", Some(t), json!({"text": layer.to_string()}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["coverage"]["techniques"].as_u64(), v["coverage"]["source"].as_str()), (Some(techs.len() as u64), Some("SOC rules")));
    let (_, v) = call(&app, get("/api/v1/detection", t)).await;
    assert!(v["kinds"].as_array().unwrap().iter().all(|k| k["state"] == "detected" || k["state"] == "unknown"), "{}", v["kinds"]);
    assert!(v["silent_principals"].as_u64().unwrap() < exposed, "{v}");

    // Only one technique: most paths are silent again.
    let (s, _) = call(&app, json_req("PUT", "/api/v1/detection/coverage", Some(t), json!({"techniques": ["T1003.006"]}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/detection/coverage", Some(t), json!({"text": "no ids here"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Exports.
    let resp = app.clone().oneshot(get("/api/v1/detection/export?format=csv", t)).await.unwrap();
    assert_eq!(resp.headers()["content-type"], "text/csv; charset=utf-8");
    assert!(resp.headers()["content-disposition"].to_str().unwrap().starts_with("attachment; filename=\"copperhound-test-plan-"));
    let csv = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(csv.starts_with("ID,Edge kind,ATT&CK techniques,Coverage,") && csv.contains("\r\nCH-001,"), "{}", &csv[..csv.len().min(300)]);
    let resp = app.clone().oneshot(get("/api/v1/detection/export?format=navigator", t)).await.unwrap();
    let layer: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(layer["domain"], "enterprise-attack");
    assert!(layer["techniques"].as_array().unwrap().iter().any(|x| x["techniqueID"] == "T1003.006" && x["metadata"][0]["value"] == "covered"), "{layer}");
    let resp = app.clone().oneshot(get("/api/v1/detection/export?format=json", t)).await.unwrap();
    let plan: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(plan["cases"][0]["id"], "CH-001");
    let (s, _) = call(&app, get("/api/v1/detection/export?format=xml", t)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = call(&app, Request::builder().method("DELETE").uri("/api/v1/detection/coverage").header(header::AUTHORIZATION, format!("Bearer {t}")).body(Body::empty()).unwrap()).await;
    assert_eq!((s, &v["coverage"]), (StatusCode::OK, &Value::Null));
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_endpoint() {
    let data = std::env::temp_dir().join(format!("ch-server-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 40, seed: 4 }, &data.join("uploads")).unwrap();
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let admin = v["token"].as_str().unwrap().to_string();
    ingest_and_wait(&app, &admin).await;
    wait_findings(&app, &admin).await;
    // A viewer limited to the AD domain, calling with a personal API token.
    let (_, envs) = call(&app, get("/api/v1/environments", &admin)).await;
    let dom = envs.as_array().unwrap().iter().find(|e| e["name"] == "SYNTH.LOCAL").unwrap()["id"].as_str().unwrap().to_string();
    for (u, r, e) in [("vic", "viewer", json!([dom])), ("upl", "uploader", json!([]))] {
        let (s, v) = call(&app, json_req("POST", "/api/v1/users", Some(&admin), json!({"username": u, "password": "long-enough-pass", "role": r, "environments": e}))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let login = |u: &'static str| {
        let app = app.clone();
        async move {
            let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username": u, "password": "long-enough-pass"}))).await;
            v["token"].as_str().unwrap().to_string()
        }
    };
    let session = login("vic").await;
    let (_, v) = call(&app, json_req("POST", "/api/v1/me/tokens", Some(&session), json!({"name": "assistant"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();

    let rpc = |id: u64, method: &str, params: Value| json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let mcp = |token: String, body: Value| {
        let app = app.clone();
        async move { call(&app, json_req("POST", "/api/v1/mcp", Some(&token), body)).await }
    };
    let tool = |name: &'static str, args: Value| {
        let t = t.to_string();
        async move {
            let (s, v) = mcp(t, json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": name, "arguments": args}})).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let r = &v["result"];
            let text = r["content"][0]["text"].as_str().unwrap().to_string();
            (r["isError"].as_bool().unwrap(), text)
        }
    };

    let (s, v) = mcp(t.into(), rpc(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["id"].as_u64(), v["result"]["protocolVersion"].as_str()), (Some(1), Some("2025-06-18")));
    assert_eq!(v["result"]["serverInfo"]["name"], "copperhound");
    assert!(v["result"]["capabilities"]["tools"].is_object());
    let (s, v) = mcp(t.into(), rpc(1, "initialize", json!({"protocolVersion": "1999-01-01"}))).await;
    assert_eq!((s, v["result"]["protocolVersion"].as_str()), (StatusCode::OK, Some(ch_server::mcp::PROTOCOL_VERSIONS[0])));
    // A misspelt argument is named, not ignored.
    let (err, text) = tool("search_objects", json!({"query": "a", "limits": 5})).await;
    assert!(err && text.contains("'limits'"), "{text}");
    // Notifications get 202 and no body.
    let resp = app.clone().oneshot(json_req("POST", "/api/v1/mcp", Some(t), json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let (_, v) = mcp(t.into(), rpc(2, "ping", json!({}))).await;
    assert_eq!(v["result"], json!({}));

    let (_, v) = mcp(t.into(), rpc(3, "tools/list", json!({}))).await;
    let tools = v["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|x| x["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["graph_summary", "search_objects", "get_object", "get_edges", "shortest_path", "run_chql", "list_findings", "get_finding", "tier_zero_exposure", "identity_risk", "detection_coverage"]);
    for x in tools {
        assert_eq!(x["inputSchema"]["type"], "object", "{x}");
        assert_eq!(x["annotations"]["readOnlyHint"], true);
    }

    // Tools.
    let (err, text) = tool("graph_summary", json!({})).await;
    assert!(!err && text.contains("\"nodes\""), "{text}");
    let (err, text) = tool("search_objects", json!({"query": "DOMAIN ADMINS", "limit": 5})).await;
    assert!(!err, "{text}");
    let found: Value = serde_json::from_str(&text).unwrap();
    let da = found.as_array().unwrap().iter().find(|n| n["objectid"].as_str().unwrap().ends_with("-512")).unwrap_or_else(|| panic!("Domain Admins: {text}")).clone();
    let (err, text) = tool("get_object", json!({"objectid": da["objectid"]})).await;
    assert!(!err && text.contains("\"edge_counts\""), "{text}");
    let (err, text) = tool("get_edges", json!({"id": da["id"], "direction": "in", "kind": "MemberOf", "limit": 3})).await;
    assert!(!err && text.contains("MemberOf"), "{text}");
    let (err, text) = tool("run_chql", json!({"query": "MATCH (u:User) RETURN u.name LIMIT 3"})).await;
    assert!(!err && text.contains("\"rows\""), "{text}");
    let (err, text) = tool("run_chql", json!({"query": "MATCH (u:User RETURN u"})).await;
    assert!(err && text.starts_with("Error 400"), "{text}");
    // The environment's findings compute on first use: the tool says so.
    let (mut err, mut text) = tool("list_findings", json!({"severity": "critical"})).await;
    for _ in 0..120 {
        if !text.contains("still running") {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        (err, text) = tool("list_findings", json!({"severity": "critical"})).await;
    }
    assert!(!err, "{text}");
    let lf: Value = serde_json::from_str(&text).unwrap();
    let fs = lf["findings"].as_array().unwrap();
    assert!(fs.iter().all(|f| f["severity"] == "critical"));
    if let Some(f) = fs.first() {
        let (err, text) = tool("get_finding", json!({"id": f["id"], "limit": 2})).await;
        assert!(!err && text.contains("\"remediation\"") && !text.contains("\"graph\""), "{}", &text[..text.len().min(300)]);
    }
    let (err, text) = tool("tier_zero_exposure", json!({"top": 3})).await;
    assert!(!err && text.contains("exposed_principals"), "{text}");
    let (err, text) = tool("identity_risk", json!({"band": "high", "limit": 3})).await;
    assert!(!err && text.contains("\"bands\""), "{text}");
    let (err, text) = tool("detection_coverage", json!({})).await;
    assert!(!err && text.contains("silent_principals"), "{text}");
    let (err, text) = tool("shortest_path", json!({"from": "nobody-at-all", "to_tier_zero": true})).await;
    assert!(err && text.starts_with("Error 404"), "{text}");
    // Bad arguments are tool errors the model can read.
    let (err, text) = tool("get_edges", json!({"id": "x"})).await;
    assert!(err && text.contains("'id'"), "{text}");
    let (err, text) = tool("shortest_path", json!({"from": 1})).await;
    assert!(err && text.contains("to_tier_zero"), "{text}");
    // The account's environment limit applies: no Entra objects.
    let (_, text) = tool("run_chql", json!({"query": "MATCH (u:AZUser) RETURN u LIMIT 5"})).await;
    let r: Value = serde_json::from_str(&text).unwrap();
    assert!(r["nodes"].as_array().is_none_or(|n| n.is_empty()) && r["rows"].as_array().is_none_or(|n| n.is_empty()), "{text}");

    // Protocol errors.
    let (_, v) = mcp(t.into(), json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "drop_tables", "arguments": {}}})).await;
    assert_eq!(v["error"]["code"], -32602);
    let (_, v) = mcp(t.into(), rpc(6, "resources/list", json!({}))).await;
    assert_eq!(v["error"]["code"], -32601);
    let (s, v) = mcp(t.into(), json!([rpc(7, "ping", json!({}))])).await;
    assert_eq!((s, v["error"]["code"].as_i64()), (StatusCode::BAD_REQUEST, Some(-32600)));
    let resp = app
        .clone()
        .oneshot(Request::builder().method("POST").uri("/api/v1/mcp").header(header::AUTHORIZATION, format!("Bearer {t}")).header("content-type", "application/json").body(Body::from("{nope")).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let with = |h: &'static str, val: &'static str| {
        Request::builder()
            .method("POST")
            .uri("/api/v1/mcp")
            .header(header::AUTHORIZATION, format!("Bearer {t}"))
            .header("content-type", "application/json")
            .header("host", "copperhound.example:8443")
            .header(h, val)
            .body(Body::from(rpc(8, "ping", json!({})).to_string()))
            .unwrap()
    };
    assert_eq!(app.clone().oneshot(with("origin", "https://evil.example")).await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(app.clone().oneshot(with("origin", "https://copperhound.example:8443")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(app.clone().oneshot(with("mcp-protocol-version", "2020-01-01")).await.unwrap().status(), StatusCode::BAD_REQUEST);
    assert_eq!(app.clone().oneshot(with("mcp-protocol-version", "2025-06-18")).await.unwrap().status(), StatusCode::OK);
    let (s, _) = call(&app, get("/api/v1/mcp", t)).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    let (s, _) = call(&app, json_req("POST", "/api/v1/mcp", None, rpc(1, "ping", json!({})))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let upl = login("upl").await;
    let (s, _) = mcp(upl, rpc(1, "ping", json!({}))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "upload-only accounts can't use MCP");
    let _ = std::fs::remove_dir_all(&data);
}

/// Fixes from usability testing: Tier Zero reasons, marks that re-derive
/// Tier Zero and say what changed in the audit log, actionable DCSync fixes,
/// item-level risk acceptance and the server-side fix list.
#[tokio::test(flavor = "multi_thread")]
async fn persona_fixes_api() {
    let data = std::env::temp_dir().join(format!("ch-server-persona-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ingest/tests/fixtures/corp/sharphound");
    for f in std::fs::read_dir(&fixtures).unwrap() {
        let f = f.unwrap().path();
        std::fs::copy(&f, data.join("uploads").join(f.file_name().unwrap())).unwrap();
    }
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st.clone());
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let t = t.as_str();
    ingest_and_wait(&app, t).await;
    wait_findings(&app, t).await;
    let node_id = |name: &'static str| {
        let app = app.clone();
        async move {
            let (_, v) = call(&app, get(&format!("/api/v1/search?q={}", name.replace(' ', "%20")), t)).await;
            v.as_array().unwrap().iter().find(|n| n["name"] == name).unwrap_or_else(|| panic!("{name}: {v}"))["id"].as_u64().unwrap()
        }
    };
    let da = node_id("DOMAIN ADMINS@CORP.LOCAL").await;
    let alice = node_id("ALICE@CORP.LOCAL").await;

    // Why Tier Zero.
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{da}"), t)).await;
    assert_eq!(v["tier0_reason"], "Built-in Tier Zero group (Domain Admins).");
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{alice}"), t)).await;
    assert_eq!(v["tier0"], true);
    assert!(v["tier0_reason"].as_str().unwrap().starts_with("Member of the Tier Zero group"), "{v}");

    let helpdesk0 = node_id("HELPDESK@CORP.LOCAL").await;
    let (_, h) = call(&app, get(&format!("/api/v1/nodes/{helpdesk0}"), t)).await;
    assert!(h["flags"].as_array().unwrap().contains(&json!("tier0_derived")), "{h}");
    // Unmarking needs a reason, and a built-in Tier Zero group an explicit confirmation.
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{da}/marks"), Some(t), json!({"tier0": false}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, e) = call(&app, json_req("POST", &format!("/api/v1/nodes/{da}/marks"), Some(t), json!({"tier0": false, "reason": "lab test"}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{e}");
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{da}"), t)).await;
    assert_eq!((v["tier0"].clone(), v["tier0_builtin"].clone()), (json!(true), json!(true)));
    // Unmarking Domain Admins takes its members along, and the audit log says so.
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{da}/marks"), Some(t), json!({"tier0": false, "reason": "lab test", "confirm_builtin": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{alice}"), t)).await;
    let helpdesk = node_id("HELPDESK@CORP.LOCAL").await;
    let (_, h) = call(&app, get(&format!("/api/v1/nodes/{helpdesk}"), t)).await;
    assert_eq!(v["tier0"], false, "{v}
{h}");
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{da}"), t)).await;
    assert_eq!((v["tier0"].clone(), v["tier0_unmarked"].clone()), (json!(false), json!(true)));
    let (s, _) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH (n:User) RETURN n LIMIT 1"}))).await;
    assert_eq!(s, StatusCode::OK);
    // A BloodHound Legacy habit that matches nothing gets a hint.
    let (_, v) = call(&app, json_req("POST", "/api/v1/query", Some(t), json!({"query": "MATCH (n) WHERE n.highvalue = true RETURN n"}))).await;
    assert!(v["notices"][0].as_str().unwrap().contains("tier0"), "{v}");
    let (_, v) = call(&app, get("/api/v1/audit", t)).await;
    let entries = v["entries"].as_array().unwrap();
    let mark = entries.iter().find(|e| e["action"] == "POST /nodes/{id}/marks").expect("mark audited");
    let detail = mark["detail"].as_str().unwrap();
    assert!(detail.starts_with("DOMAIN ADMINS@CORP.LOCAL (S-1-5-21-1000-2000-3000-512): tier0 true -> false") && detail.ends_with("; reason: lab test"), "{detail}");
    assert!(!entries.iter().any(|e| e["action"] == "POST /query"), "read-only calls are not audited");
    let (_, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{da}/marks"), Some(t), json!({"tier0": true}))).await;
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{alice}"), t)).await;
    assert_eq!(v["tier0"], true, "back with the mark");
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{da}"), t)).await;
    assert_eq!((v["tier0_builtin"].clone(), v["tier0_unmarked"].clone()), (json!(true), json!(false)), "{v}");
    // Unmarking a derived Tier Zero group and marking it again restores the
    // rule-based state: derived again, not an operator mark.
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{helpdesk}/marks"), Some(t), json!({"tier0": false, "reason": "lab test"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{helpdesk}/marks"), Some(t), json!({"tier0": true}))).await;
    let (_, h) = call(&app, get(&format!("/api/v1/nodes/{helpdesk}"), t)).await;
    assert!(h["tier0"] == json!(true) && h["flags"].as_array().unwrap().contains(&json!("tier0_derived")) && h["tier0_unmarked"] == json!(false), "{h}");
    wait_findings(&app, t).await;

    // CAROL's DCSync comes from two groups: the fix acts on the groups, not on CAROL's own ACEs.
    let (s, v) = call(&app, json_req("POST", "/api/v1/remediation/commands", Some(t), json!({"edges": [{"src": "CAROL@CORP.LOCAL", "kind": "DCSync", "dst": "CORP.LOCAL"}]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let cmd = v["items"][0]["command"].as_str().unwrap();
    assert!(cmd.contains("function Fix-Option1") && cmd.contains("Remove-ADGroupMember") && cmd.trim_end().ends_with("Fix-Option1"), "{cmd}");

    // Node findings carry their fix: an account setting (pseudo edge to itself) has a command but nothing to simulate.
    let (_, f) = call(&app, get("/api/v1/findings/asrep-roastable", t)).await;
    let item = &f["items"][0];
    assert_eq!((item["fix"][0]["kind"].as_str(), item["fix_edges"].as_array().map(Vec::len)), (Some("NoPreAuth"), Some(0)), "{item}");
    let oid = item["node"]["objectid"].as_str().unwrap();
    let (_, v) = call(&app, json_req("POST", "/api/v1/remediation/commands", Some(t), json!({"edges": [{"src": oid, "kind": "NoPreAuth", "dst": oid}]}))).await;
    let cmd = v["items"][0]["command"].as_str().unwrap_or_default();
    assert!(cmd.contains("-DoesNotRequirePreAuth $false") && v["items"][0]["guidance"].is_string(), "{v}");
    // Accepting the account as AS-REP roastable accepts that fix only, not another
    // account setting of the same account.
    let key = item["key"].as_str().unwrap();
    let (s, v) = call(&app, json_req("PUT", "/api/v1/findings/asrep-roastable/acceptance", Some(t), json!({"reason": "legacy app", "items": [key]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pseudo = |k: &str| json!({"src": oid, "kind": k, "dst": oid});
    let (_, v) = call(&app, json_req("POST", "/api/v1/remediation/commands", Some(t), json!({"edges": [pseudo("NoPreAuth"), pseudo("HasSPN")]}))).await;
    assert_eq!(v["items"][0]["accepted"]["reason"], "legacy app", "{v}");
    assert!(v["items"][1].get("accepted").is_none(), "an SPN fix is not accepted by the AS-REP acceptance: {v}");
    let (s, _) = call(&app, json_req("DELETE", "/api/v1/findings/asrep-roastable/acceptance", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK);

    // Item-level risk acceptance: one item, then all of them.
    let (_, f) = call(&app, get("/api/v1/findings/dcsync-non-tier0", t)).await;
    let keys: Vec<String> = f["items"].as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap().to_string()).collect();
    assert_eq!(keys.len(), 2, "{f}");
    let (s, v) = call(&app, json_req("PUT", "/api/v1/findings/dcsync-non-tier0/acceptance", Some(t), json!({"reason": "sync account", "items": [keys[0]]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The audit log says what was accepted and why.
    let (_, a) = call(&app, get("/api/v1/audit", t)).await;
    let e = a["entries"].as_array().unwrap().iter().find(|e| e["action"] == "PUT /findings/{id}/acceptance").expect("audited");
    assert!(e["detail"].as_str().is_some_and(|d| d.starts_with("accepted item ") && d.contains("-[DCSync]->") && d.ends_with(" of dcsync-non-tier0; reason: sync account")), "{e}");
    // The register names the item.
    let (_, reg) = call(&app, get("/api/v1/findings/accepted", t)).await;
    assert!(reg[0]["title"].is_string() && reg[0]["label"].as_str().is_some_and(|l| l.contains("-[DCSync]->")), "{reg}");
    let (_, f) = call(&app, get("/api/v1/findings/dcsync-non-tier0", t)).await;
    let accepted: Vec<bool> = f["items"].as_array().unwrap().iter().map(|i| !i["accepted"].is_null()).collect();
    assert_eq!(accepted.iter().filter(|a| **a).count(), 1, "{f}");
    let (_, list) = call(&app, get("/api/v1/findings", t)).await;
    let row = |l: &Value| l["findings"].as_array().unwrap().iter().find(|x| x["id"] == "dcsync-non-tier0").unwrap().clone();
    assert_eq!(row(&list)["accepted_items"], 1);
    assert!(row(&list)["accepted"].is_null(), "one item left open");
    let (_, _) = call(&app, json_req("PUT", "/api/v1/findings/dcsync-non-tier0/acceptance", Some(t), json!({"reason": "also expected", "items": [keys[1]]}))).await;
    let (_, list) = call(&app, get("/api/v1/findings", t)).await;
    assert!(row(&list)["accepted"]["reason"].as_str().unwrap().starts_with("Every item accepted one by one"), "{}", row(&list));
    // The posture snapshot of a rebuild scores that finding as accepted, as /compliance does.
    ingest_and_wait(&app, t).await;
    wait_findings(&app, t).await;
    let (_, p) = call(&app, get("/api/v1/posture", t)).await;
    let last = p.as_array().unwrap().last().unwrap().clone();
    let (_, c) = call(&app, get("/api/v1/compliance", t)).await;
    assert!(c["hygiene"].is_number() && last["scores"]["hygiene"] == c["hygiene"], "snapshot {} vs compliance {}", last["scores"], c["hygiene"]);
    // A truncated finding is never accepted item by item: items past the cap were never listed.
    {
        let a = ch_server::analysis::current_analysis(&st).unwrap();
        let guard = st.graph.read();
        let g = &guard.as_ref().unwrap().graph;
        let mut f: Vec<_> = a.findings.iter().filter(|f| f.def.id == "dcsync-non-tier0").cloned().collect();
        assert!(ch_server::risk::active_for(&st, &f, g).contains_key("dcsync-non-tier0"));
        f[0].truncated = true;
        assert!(!ch_server::risk::active_for(&st, &f, g).contains_key("dcsync-non-tier0"));
    }
    let (s, _) = call(&app, json_req("DELETE", &format!("/api/v1/findings/dcsync-non-tier0/acceptance?item={}", keys[1].replace('|', "%7C")), Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, list) = call(&app, get("/api/v1/findings", t)).await;
    assert!(row(&list)["accepted"].is_null());
    // Fix commands say which item is accepted, so the script can skip it.
    let edge = |k: &str| {
        let p: Vec<&str> = k.split('|').collect();
        json!({"src": p[0], "kind": p[1], "dst": p[2]})
    };
    let (_, v) = call(&app, json_req("POST", "/api/v1/remediation/commands", Some(t), json!({"edges": [edge(&keys[0]), edge(&keys[1])]}))).await;
    assert_eq!(v["items"][0]["accepted"]["reason"], "sync account", "{v}");
    assert!(v["items"][1].get("accepted").is_none(), "{v}");
    // Revoking the finding without `item` also revokes the items accepted one by one.
    let (s, v) = call(&app, json_req("DELETE", "/api/v1/findings/dcsync-non-tier0/acceptance", Some(t), json!({}))).await;
    assert_eq!((s, v["revoked_items"].clone()), (StatusCode::OK, json!(1)), "{v}");
    let (_, list) = call(&app, get("/api/v1/findings", t)).await;
    assert_eq!(row(&list)["accepted_items"], 0);
    let (s, _) = call(&app, json_req("DELETE", "/api/v1/findings/dcsync-non-tier0/acceptance", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "nothing left to revoke");

    // The fix list lives on the server, per user.
    let (_, v) = call(&app, get("/api/v1/me/fixlist", t)).await;
    assert!(v.is_null());
    let list = json!({"zone": "tier0", "edges": [], "kinds": ["HasSession"], "nodes": [], "generation": 1});
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(t), list.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, get("/api/v1/me/fixlist", t)).await;
    assert_eq!(v, list);
    // A few thousand edges fit (over axum's default 2 MiB body limit); 8 MiB is the end.
    let pad = |n: usize| json!({"edges": [], "pad": "x".repeat(n)});
    let (s, v) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(t), pad(5 << 20))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(t), pad(8 << 20))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(t), list.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(t), json!([1, 2]))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // A deleted account's list goes with it: a new account of the same name starts empty.
    let login = |u: &'static str| {
        let app = app.clone();
        async move { call(&app, json_req("POST", "/api/v1/login", None, json!({"username": u, "password": "long-enough-pass"}))).await.1["token"].as_str().unwrap().to_string() }
    };
    let (s, v) = call(&app, json_req("POST", "/api/v1/users", Some(t), json!({"username": "jdoe", "password": "long-enough-pass", "role": "analyst"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let j = login("jdoe").await;
    let (s, _) = call(&app, json_req("PUT", "/api/v1/me/fixlist", Some(&j), list.clone())).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&app, json_req("DELETE", "/api/v1/users/jdoe", Some(t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = call(&app, json_req("POST", "/api/v1/users", Some(t), json!({"username": "jdoe", "password": "long-enough-pass", "role": "viewer"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let j = login("jdoe").await;
    let (_, v) = call(&app, get("/api/v1/me/fixlist", &j)).await;
    assert!(v.is_null(), "the old account's list is gone: {v}");

    // An operator mark on an object that is Tier Zero only through another
    // mark is kept when that other mark goes: mark a group, then its member,
    // then unmark the group.
    let repl = node_id("REPL CHANGES@CORP.LOCAL").await;
    let carol = node_id("CAROL@CORP.LOCAL").await;
    let tier0 = |id: u64| {
        let app = app.clone();
        async move { call(&app, get(&format!("/api/v1/nodes/{id}"), t)).await.1["tier0"] == json!(true) }
    };
    assert!(!tier0(repl).await && !tier0(carol).await, "neither is Tier Zero by ingest");
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{repl}/marks"), Some(t), json!({"tier0": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(tier0(carol).await, "member of a marked group");
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{carol}/marks"), Some(t), json!({"tier0": true}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{repl}/marks"), Some(t), json!({"tier0": false, "reason": "lab test"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!tier0(repl).await && tier0(carol).await, "CAROL keeps her own mark");
    // Unmarking her undoes her mark: the group is unmarked, so she is not Tier Zero.
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{carol}/marks"), Some(t), json!({"tier0": false, "reason": "lab test"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!tier0(carol).await);
    // Unmarking an object that is Tier Zero only through a marked group takes it out.
    let (_, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{repl}/marks"), Some(t), json!({"tier0": true}))).await;
    assert!(tier0(carol).await, "member of the marked group again");
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{carol}/marks"), Some(t), json!({"tier0": false, "reason": "lab\ntest\r\nfake log line"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) = call(&app, get(&format!("/api/v1/nodes/{carol}"), t)).await;
    assert_eq!((v["tier0"].clone(), v["tier0_unmarked"].clone()), (json!(false), json!(true)), "{v}");
    let (_, a) = call(&app, get("/api/v1/audit", t)).await;
    let last = a["entries"].as_array().unwrap().iter().find(|e| e["action"] == "POST /nodes/{id}/marks").unwrap()["detail"].as_str().unwrap().to_string();
    assert!(last.starts_with("CAROL@CORP.LOCAL") && last.contains("tier0 true -> false"), "the audit log says what happened: {last}");
    assert!(last.ends_with("reason: lab test  fake log line") && !last.chars().any(char::is_control), "one line in the audit log: {last:?}");
    // Marking a member of an unmarked built-in group stores the mark: the rules no longer reach it.
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{da}/marks"), Some(t), json!({"tier0": false, "reason": "lab test", "confirm_builtin": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!tier0(alice).await, "members follow the unmarked group");
    let (s, _) = call(&app, json_req("POST", &format!("/api/v1/nodes/{alice}/marks"), Some(t), json!({"tier0": true}))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(tier0(alice).await && !tier0(da).await);
    let (_, s) = call(&app, get("/api/v1/stats", t)).await;
    assert_eq!(s["rebuild_recommended"], false, "a graph built by this version needs no rebuild: {s}");

    // After a restart, the marks still give the same Tier Zero.
    drop(app);
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    for (id, want) in [(repl, true), (carol, false), (da, false), (alice, true)] {
        let (_, v) = call(&app, get(&format!("/api/v1/nodes/{id}"), &t)).await;
        assert_eq!(v["tier0"], want, "after restart: {v}");
    }
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn demo_data_loads_into_an_empty_server_only() {
    let data = std::env::temp_dir().join(format!("ch-server-demo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/demo", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let (_, j) = call(&app, get(&format!("/api/v1/jobs/{job}"), &t)).await;
        if j["state"] == "done" {
            break;
        }
        assert_ne!(j["state"], "failed", "{j}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, stats) = call(&app, get("/api/v1/stats", &t)).await;
    assert!(stats["nodes"].as_u64().unwrap() > 2000, "{stats}");
    // Never on top of real data.
    let (s, _) = call(&app, json_req("POST", "/api/v1/database/demo", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    // Not even when the uploads are gone but a graph is still loaded (retention,
    // or deleting only the uploads).
    std::fs::remove_dir_all(data.join("uploads")).unwrap();
    std::fs::create_dir_all(data.join("uploads")).unwrap();
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/demo", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    let _ = std::fs::remove_dir_all(&data);
}

/// The demo is one upload like any other: listed, and gone after clearing the
/// uploads, so it never merges into a later real ingest. A demo folder left by
/// a pre-release build goes too.
#[tokio::test(flavor = "multi_thread")]
async fn demo_data_is_an_ordinary_upload() {
    let data = std::env::temp_dir().join(format!("ch-server-demo-upload-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/demo", Some(&t), json!({}))).await;
    assert_eq!((s, v["file"].as_str()), (StatusCode::OK, Some("demo-synthetic.zip")), "{v}");
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let (_, j) = call(&app, get(&format!("/api/v1/jobs/{job}"), &t)).await;
        if j["state"] == "done" {
            break;
        }
        assert_ne!(j["state"], "failed", "{j}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_, stats) = call(&app, get("/api/v1/stats", &t)).await;
    assert!(stats["nodes"].as_u64().unwrap() > 2000, "the zip ingests: {stats}");
    let (_, v) = call(&app, get("/api/v1/uploads", &t)).await;
    let names: Vec<&str> = v.as_array().unwrap().iter().filter_map(|u| u["name"].as_str()).collect();
    assert_eq!(names, ["demo-synthetic.zip"], "{v}");
    assert!(!data.join("demo-tmp").exists() && !data.join("uploads/demo-synthetic.zip.part").exists());
    // Collected now: the zip entries carry the time (the format's 1980 default would be ignored).
    let graph = std::fs::read_dir(data.join("graphs")).unwrap().flatten().next().unwrap().path();
    let meta: Value = serde_json::from_slice(&std::fs::read(graph.join("meta.json")).unwrap()).unwrap();
    let sources = meta["ingest"]["sources"].as_array().unwrap();
    let today = &ch_server::state::now_rfc3339()[..10];
    assert!(
        !sources.is_empty() && sources.iter().all(|s| s["collected_at_source"] == "zip-entry" && s["collected_at"].as_str().is_some_and(|a| a.starts_with(today))),
        "{sources:?}"
    );
    std::fs::create_dir_all(data.join("uploads/demo-synthetic")).unwrap();
    std::fs::write(data.join("uploads/demo-synthetic/synth_users.json"), "{}").unwrap();
    let (s, v) = call(&app, json_req("POST", "/api/v1/database/clear", Some(&t), json!({"confirm": "DELETE", "uploads": "all", "rebuild": true}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut removed: Vec<&str> = v["uploads_removed"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    removed.sort_unstable();
    assert_eq!(removed, ["demo-synthetic.zip", "demo-synthetic/"], "{v}");
    assert!(std::fs::read_dir(data.join("uploads")).unwrap().next().is_none(), "nothing left to merge into a real ingest");
    let (_, h) = call(&app, Request::builder().uri("/api/v1/health").body(Body::empty()).unwrap()).await;
    assert_eq!(h["graph_loaded"], false, "{h}");
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn update_check_is_off_by_default_and_follows_the_configured_repo() {
    // A stand-in releases API: a fork with a stable release, a newer pre-release and a draft.
    let fake = axum::Router::new().route(
        "/api/v1/repos/me/fork/releases",
        axum::routing::get(|| async {
            axum::Json(json!([
                {"tag_name": "v99.1.0", "draft": true, "prerelease": false, "html_url": "https://example.invalid/draft"},
                {"tag_name": "v99.0.0-rc.1", "draft": false, "prerelease": true, "html_url": "https://example.invalid/rc"},
                {"tag_name": "v98.0.0", "draft": false, "prerelease": false, "html_url": "https://example.invalid/v98", "published_at": "2026-12-01T00:00:00Z"},
                {"tag_name": "v0.0.1", "draft": false, "prerelease": false, "html_url": "javascript:alert(1)"}
            ]))
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, fake).await.unwrap() });

    let data = std::env::temp_dir().join(format!("ch-server-upd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let (_, v) = call(&app, json_req("POST", "/api/v1/login", None, json!({"username":"admin","password":"test-password"}))).await;
    let t = v["token"].as_str().unwrap().to_string();

    let (s, v) = call(&app, get("/api/v1/updates", &t)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["enabled"], false, "{v}");
    let (s, _) = call(&app, json_req("POST", "/api/v1/updates/check", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "no request while off");

    let (_, mut settings) = call(&app, get("/api/v1/settings", &t)).await;
    assert_eq!(settings["settings"]["updates"]["repo"], "BenTheCyberOne/Copperhound");
    settings["settings"]["updates"] = json!({"enabled": true, "repo": "me/../x", "api_url": "https://api.github.com", "prereleases": false});
    let (s, _) = call(&app, json_req("PUT", "/api/v1/settings", Some(&t), settings["settings"].clone())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    settings["settings"]["updates"] = json!({"enabled": true, "repo": "me/fork", "api_url": format!("http://127.0.0.1:{port}/api/v1/"), "prereleases": false});
    let (s, v) = call(&app, json_req("PUT", "/api/v1/settings", Some(&t), settings["settings"].clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["settings"]["updates"]["api_url"], format!("http://127.0.0.1:{port}/api/v1"));

    let (s, v) = call(&app, json_req("POST", "/api/v1/updates/check", Some(&t), json!({}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["latest"], "v98.0.0", "{v}");
    assert_eq!(v["newer"], true);
    assert_eq!(v["url"], "https://example.invalid/v98");
    assert!(v["error"].is_null(), "{v}");

    // Pre-releases on request.
    settings["settings"]["updates"]["prereleases"] = json!(true);
    call(&app, json_req("PUT", "/api/v1/settings", Some(&t), settings["settings"].clone())).await;
    let (_, v) = call(&app, json_req("POST", "/api/v1/updates/check", Some(&t), json!({}))).await;
    assert_eq!(v["latest"], "v99.0.0-rc.1", "{v}");

    // A repo the API doesn't have: an error, and nothing stale from the old repo.
    settings["settings"]["updates"]["repo"] = json!("me/missing");
    call(&app, json_req("PUT", "/api/v1/settings", Some(&t), settings["settings"].clone())).await;
    let (_, v) = call(&app, json_req("POST", "/api/v1/updates/check", Some(&t), json!({}))).await;
    assert!(v["latest"].is_null() && v["error"].as_str().unwrap().contains("no repository me/missing"), "{v}");
    let _ = std::fs::remove_dir_all(&data);
}
