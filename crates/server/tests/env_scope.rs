//! Environment-scoped accounts: a viewer limited to one AD domain and an
//! analyst limited to one Entra tenant see only their environment through
//! every open route, are refused the global ones, and follow changes to their
//! account and to operator marks.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::time::Duration;
use tower::ServiceExt;

/// The second domain, next to the synthetic one.
const OTHER: &str = "S-1-5-21-777-777-777";

async fn raw(app: &axum::Router, method: &str, uri: &str, t: &str, body: Value) -> (StatusCode, String) {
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
    (s, String::from_utf8_lossy(&b).into_owned())
}

async fn call(app: &axum::Router, method: &str, uri: &str, t: &str, body: Value) -> (StatusCode, Value) {
    let (s, b) = raw(app, method, uri, t, body).await;
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

async fn login(app: &axum::Router, user: &str, pw: &str) -> String {
    let (s, v) = call(app, "POST", "/api/v1/login", "", json!({"username": user, "password": pw})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["token"].as_str().unwrap().to_string()
}

async fn ingest(app: &axum::Router, t: &str) {
    let (_, v) = call(app, "POST", "/api/v1/ingest", t, json!({})).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    for _ in 0..600 {
        let (_, v) = call(app, "GET", &format!("/api/v1/jobs/{job}"), t, Value::Null).await;
        if v["state"] == "done" {
            return;
        }
        assert_ne!(v["state"], "failed", "{v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("ingest did not finish");
}

async fn rows(app: &axum::Router, t: &str, q: &str) -> Vec<Value> {
    let (s, v) = call(app, "POST", "/api/v1/query", t, json!({"query": q, "limit": 100000})).await;
    assert_eq!(s, StatusCode::OK, "{q}: {v}");
    // Node-only results come back as `nodes`.
    v.get("rows").or_else(|| v.get("nodes")).and_then(Value::as_array).cloned().unwrap_or_default()
}

async fn ready(app: &axum::Router, t: &str, uri: &str) -> Value {
    for _ in 0..600 {
        let (s, v) = call(app, "GET", uri, t, Value::Null).await;
        if s == StatusCode::OK {
            return v;
        }
        assert_eq!(s, StatusCode::ACCEPTED, "{uri}: {v}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{uri} never ready");
}

fn other_domain(up: &std::path::Path, synth_user: &str) {
    let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
    let s = |rid: u32| format!("{OTHER}-{rid}");
    let synth = synth_user.rsplit_once('-').unwrap().0;
    std::fs::write(up.join("other_domains.json"), wrap("domains", json!([{"ObjectIdentifier": OTHER, "Properties": {"name": "OTHER.LOCAL", "domainsid": OTHER}}]))).unwrap();
    std::fs::write(
        up.join("other_users.json"),
        // One account without pre-authentication in each domain: a finding with items on both sides.
        wrap("users", json!([
            {"ObjectIdentifier": s(1105), "Properties": {"name": "EVE@OTHER.LOCAL", "enabled": true, "domainsid": OTHER, "dontreqpreauth": true}},
            {"ObjectIdentifier": format!("{synth}-990105"), "Properties": {"name": "ROAST@SYNTH.LOCAL", "enabled": true, "domainsid": synth, "dontreqpreauth": true}},
        ])),
    )
    .unwrap();
    // OTHER's Domain Admins holds eve and a user of the synthetic domain.
    let m = |id: &str| json!({"ObjectIdentifier": id, "ObjectType": "User"});
    std::fs::write(
        up.join("other_groups.json"),
        wrap("groups", json!([{"ObjectIdentifier": s(512), "Properties": {"name": "DOMAIN ADMINS@OTHER.LOCAL", "domainsid": OTHER}, "Members": [m(&s(1105)), m(synth_user)]}])),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn environment_scoped_accounts() {
    let data = std::env::temp_dir().join(format!("ch-server-envscope-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    let up = data.join("uploads");
    std::fs::create_dir_all(&up).unwrap();
    ch_synth::generate(&ch_synth::SynthConfig { users: 300, computers: 60, groups: 30, seed: 11 }, &up).unwrap();
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st);
    let admin = login(&app, "admin", "test-password").await;
    let a = admin.as_str();
    ingest(&app, a).await;
    let synth = rows(&app, a, "MATCH (d:Domain) WHERE d.name = 'SYNTH.LOCAL' RETURN d.objectid").await[0][0].as_str().unwrap().to_string();
    let tenant = rows(&app, a, "MATCH (t:AZTenant) RETURN t.objectid").await[0][0].as_str().unwrap().to_string();
    let synth_user = rows(&app, a, &format!("MATCH (u:User) WHERE u.objectid STARTS WITH '{synth}-' RETURN u.objectid LIMIT 1")).await[0][0].as_str().unwrap().to_string();
    other_domain(&up, &synth_user);
    ingest(&app, a).await;
    let (_, envs) = call(&app, "GET", "/api/v1/environments", a, Value::Null).await;
    assert!(envs.as_array().unwrap().iter().any(|e| e["id"] == OTHER), "{envs}");

    // ---- account management
    let mk = |name: &str, role: &str, envs: Value| json!({"username": name, "password": "Scoped-password-1", "role": role, "environments": envs});
    for (body, why) in [
        (mk("x-admin", "admin", json!([synth])), "admins see everything"),
        (mk("x-up", "uploader", json!([synth])), "uploaders have no graph"),
        (mk("x-bad", "viewer", json!(["S-1-5-21-1'] OR 1=1"])), "not an object id"),
    ] {
        let (s, v) = call(&app, "POST", "/api/v1/users", a, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{why}: {v}");
    }
    let (s, v) = call(&app, "POST", "/api/v1/users", a, mk("ad-viewer", "viewer", json!([synth.to_ascii_lowercase(), synth]))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["environments"], json!([synth.to_ascii_uppercase()]), "normalised and deduplicated");
    let (s, _) = call(&app, "POST", "/api/v1/users", a, mk("cloud-analyst", "analyst", json!([tenant]))).await;
    assert_eq!(s, StatusCode::OK);
    let vt = login(&app, "ad-viewer", "Scoped-password-1").await;
    let v = vt.as_str();
    let ct = login(&app, "cloud-analyst", "Scoped-password-1").await;
    let c = ct.as_str();
    let (_, me) = call(&app, "GET", "/api/v1/me", v, Value::Null).await;
    assert_eq!((me["scoped"].clone(), me["environments"].clone()), (json!(true), json!([synth.to_ascii_uppercase()])));

    // ---- isolation
    let (_, envs) = call(&app, "GET", "/api/v1/environments", v, Value::Null).await;
    assert_eq!(envs.as_array().unwrap().iter().map(|e| e["id"].as_str().unwrap().to_string()).collect::<Vec<_>>(), std::slice::from_ref(&synth));
    let (_, envs) = call(&app, "GET", "/api/v1/environments", c, Value::Null).await;
    assert_eq!(envs[0]["id"].as_str().unwrap().to_ascii_uppercase(), tenant.to_ascii_uppercase());
    assert_eq!(envs.as_array().unwrap().len(), 1);
    let (_, full) = call(&app, "GET", "/api/v1/stats", a, Value::Null).await;
    let (_, mine) = call(&app, "GET", "/api/v1/stats", v, Value::Null).await;
    let (_, cloud) = call(&app, "GET", "/api/v1/stats", c, Value::Null).await;
    let n = |x: &Value| x["nodes"].as_u64().unwrap();
    assert!(n(&mine) > 300 && n(&cloud) > 0 && n(&mine) + n(&cloud) <= n(&full), "{} {} {}", n(&mine), n(&cloud), n(&full));
    assert_eq!(mine["generation"], full["generation"], "views report the graph's generation");
    assert!(mine["node_kinds"].get("AZUser").is_none() && cloud["node_kinds"].get("User").is_none());
    // Every object the viewer can query belongs to its domain (or is attached to it).
    let all = rows(&app, v, "MATCH (n) RETURN n.objectid, n.domainsid").await;
    assert_eq!(all.len() as u64, n(&mine));
    assert!(all.iter().all(|r| !r[0].as_str().unwrap().to_ascii_uppercase().starts_with(OTHER) && r[1] != json!(OTHER)), "OTHER leaked");
    assert!(rows(&app, v, "MATCH (n) WHERE n.name CONTAINS 'OTHER.LOCAL' RETURN n").await.is_empty());
    assert!(!rows(&app, a, "MATCH (n) WHERE n.name CONTAINS 'OTHER.LOCAL' RETURN n").await.is_empty());
    // The cross-domain membership is cut at the boundary.
    let (_, hits) = call(&app, "GET", &format!("/api/v1/search?q={synth_user}"), v, Value::Null).await;
    let id = hits[0]["id"].as_u64().unwrap();
    let (_, edges) = call(&app, "GET", &format!("/api/v1/nodes/{id}/edges?dir=out&kind=MemberOf"), v, Value::Null).await;
    assert!(edges["nodes"].as_array().unwrap().iter().all(|x| !x["name"].as_str().unwrap().contains("OTHER")), "{edges}");
    let (_, hits) = call(&app, "GET", "/api/v1/search?q=EVE%40OTHER", v, Value::Null).await;
    assert_eq!(hits, json!([]));
    let (_, hits) = call(&app, "GET", "/api/v1/search?q=EVE%40OTHER", a, Value::Null).await;
    assert_eq!(hits.as_array().unwrap().len(), 1);
    let (s, _) = call(&app, "GET", &format!("/api/v1/nodes/{}", n(&mine) + 5), v, Value::Null).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "ids beyond the view do not exist");
    let (s, v2) = call(&app, "POST", "/api/v1/path", v, json!({"from": "EVE@OTHER.LOCAL", "to_tier0": true})).await;
    assert!(s.is_client_error(), "{v2}");

    // ---- analysis on the view
    let f = ready(&app, v, "/api/v1/findings").await;
    let fa = ready(&app, a, "/api/v1/findings").await;
    // Accepted items of other environments are not listed for a limited account.
    let eve = rows(&app, a, "MATCH (n) WHERE n.name STARTS WITH 'EVE@OTHER' RETURN n.objectid").await[0][0].as_str().unwrap().to_string();
    let fid = fa["findings"][0]["id"].as_str().unwrap().to_string();
    let (s, r) = call(&app, "PUT", &format!("/api/v1/findings/{fid}/acceptance"), a, json!({"reason": "known", "items": [eve, synth_user]})).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let accepted = |x: &Value| x.as_array().unwrap().iter().filter_map(|e| e["item"].as_str().map(str::to_string)).collect::<Vec<_>>();
    let (_, la) = call(&app, "GET", "/api/v1/findings/accepted", a, Value::Null).await;
    assert_eq!(accepted(&la).len(), 2, "{la}");
    let (_, lv) = call(&app, "GET", "/api/v1/findings/accepted", v, Value::Null).await;
    assert_eq!(accepted(&lv), vec![synth_user.clone()], "{lv}");
    assert!(!lv.to_string().to_ascii_uppercase().contains(OTHER), "{lv}");
    let (_, lc) = call(&app, "GET", "/api/v1/findings/accepted", c, Value::Null).await;
    assert!(accepted(&lc).is_empty(), "{lc}");
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/findings/{fid}/acceptance"), a, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    // A finding with every item accepted, those of the other domain last: the
    // limited account sees its own items' acceptance only.
    let shared = f["findings"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let mut checked = 0;
    for id in shared {
        let keys = |d: &Value| d["items"].as_array().unwrap().iter().map(|i| i["key"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let uri = format!("/api/v1/findings/{id}?limit=5000");
        let mine = keys(&call(&app, "GET", &uri, v, Value::Null).await.1);
        let theirs: Vec<String> = keys(&call(&app, "GET", &uri, a, Value::Null).await.1).into_iter().filter(|k| !mine.contains(k)).collect();
        if mine.is_empty() || theirs.is_empty() || mine.len() > 500 || theirs.len() > 500 {
            continue;
        }
        let put = |items: Vec<String>, why: &'static str| call(&app, "PUT", Box::leak(format!("/api/v1/findings/{id}/acceptance").into_boxed_str()), a, json!({"reason": why, "items": items}));
        assert_eq!(put(mine.clone(), "ours").await.0, StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(put(theirs, "secret payroll server").await.0, StatusCode::OK);
        let row = |l: &Value| l["findings"].as_array().unwrap().iter().find(|x| x["id"] == id.as_str()).unwrap().clone();
        let r = row(&ready(&app, v, "/api/v1/findings").await);
        assert_eq!(r["accepted_items"], json!(mine.len()), "{r}");
        assert!(r.to_string().contains("latest: ours"), "{r}");
        assert!(row(&ready(&app, a, "/api/v1/findings").await).to_string().contains("latest: secret payroll"), "the admin sees all");
        for uri in ["/api/v1/findings", &uri, "/api/v1/report?format=html", "/api/v1/report?format=md"] {
            let (s, text) = raw(&app, "GET", uri, v, Value::Null).await;
            assert!(s == StatusCode::OK && !text.contains("secret payroll"), "{uri}");
        }
        assert_eq!(call(&app, "DELETE", &format!("/api/v1/findings/{id}/acceptance"), a, Value::Null).await.0, StatusCode::OK);
        checked += 1;
        break;
    }
    assert_eq!(checked, 1, "no finding with items on both sides");
    // Data that stopped coming in from another domain is not theirs to see.
    let posture = data.join("posture.json");
    let kept = std::fs::read(&posture).unwrap();
    let mut history: Value = serde_json::from_slice(&kept).unwrap();
    let last = history.as_array().unwrap().last().unwrap().clone();
    let with = |id: &str, n: u64| {
        let mut s = last.clone();
        s["snapshot_id"] = json!(id);
        s["kinds"] = json!({"User|OTHER.LOCAL": n, "User|SYNTH.LOCAL": n, "User": 2 * n});
        s
    };
    history = json!([with("g-000000000000001", 40_000), with("g-000000000000002", 100)]);
    std::fs::write(&posture, history.to_string()).unwrap();
    let (_, q) = call(&app, "GET", "/api/v1/quality", a, Value::Null).await;
    assert!(q["data_drops"].to_string().contains("OTHER.LOCAL"), "{}", q["data_drops"]);
    let (_, q) = call(&app, "GET", "/api/v1/quality", v, Value::Null).await;
    let drops = q["data_drops"].as_array().unwrap();
    assert!(drops.iter().all(|d| d["domain"] == "SYNTH.LOCAL") && drops.len() == 1, "{drops:?}");
    std::fs::write(&posture, kept).unwrap();
    for item in f["findings"].as_array().unwrap() {
        let id = item["id"].as_str().unwrap();
        let (_, d) = call(&app, "GET", &format!("/api/v1/findings/{id}?limit=5000"), v, Value::Null).await;
        let text = d["items"].to_string();
        assert!(!text.contains("OTHER.LOCAL") && !text.contains(OTHER), "{id} leaks: {text}");
    }
    assert!(!fa["findings"].as_array().unwrap().is_empty());
    let (s, t0) = call(&app, "GET", "/api/v1/tier0", v, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{t0}");
    assert!(t0["total_principals"].as_u64().unwrap() <= n(&mine));
    let (s, csv) = raw(&app, "GET", "/api/v1/report?format=csv", v, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!csv.contains("OTHER.LOCAL"));
    let (s, html) = raw(&app, "GET", "/api/v1/report?format=html", v, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!html.contains("OTHER.LOCAL"));
    // Posture history is graph-wide: in the admin's report, not the viewer's.
    assert!(!html.contains("<th>Snapshot</th>"));
    let (_, html) = raw(&app, "GET", "/api/v1/report?format=html", a, Value::Null).await;
    assert!(html.contains("<th>Snapshot</th>"));
    // A zone with objects of both domains: the viewer sees only its own.
    let eve = format!("{OTHER}-1105");
    let (s, z) = call(&app, "POST", "/api/v1/zones", a, json!({"name": "Crown jewels", "selector": "", "objects": [eve, synth_user]})).await;
    assert_eq!(s, StatusCode::OK, "{z}");
    let (s, z) = call(&app, "GET", "/api/v1/zones", v, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{z}");
    let crown = z.as_array().unwrap().iter().find(|x| x["name"] == "Crown jewels").unwrap();
    assert_eq!(crown["objects"], json!([synth_user]), "{crown}");
    assert_eq!(crown["member_count"], json!(1));
    let (_, z) = call(&app, "GET", "/api/v1/zones", a, Value::Null).await;
    assert_eq!(z.as_array().unwrap().iter().find(|x| x["name"] == "Crown jewels").unwrap()["member_count"], json!(2));
    let (s, q) = call(&app, "GET", "/api/v1/quality", c, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((q["domains"].as_array().unwrap().len(), q["tenants"].as_array().unwrap().len()), (0, 1), "{q}");
    // A tenant-only view has no AD to run AD findings on.
    assert!(q["not_checked"].as_array().unwrap().iter().any(|g| g["source"] == "ad"), "{q}");

    // ---- closed routes
    for (method, uri) in [
        ("GET", "/api/v1/uploads"),
        ("GET", "/api/v1/sources"),
        ("GET", "/api/v1/jobs"),
        ("GET", "/api/v1/posture"),
        ("GET", "/api/v1/alerts"),
        ("GET", "/api/v1/tickets"),
        ("POST", "/api/v1/ingest"),
        ("POST", "/api/v1/zones"),
        ("POST", &format!("/api/v1/nodes/{id}/marks")),
        ("GET", "/api/v1/findings/kerberoastable-tier0/history"),
        ("PUT", "/api/v1/findings/kerberoastable-tier0/acceptance"),
    ] {
        let (s, body) = call(&app, method, uri, c, json!({"tier0": true, "name": "z", "selector": "MATCH (n) RETURN n", "reason": "x"})).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri}: {body}");
    }
    let (s, body) = call(&app, "GET", "/api/v1/uploads", v, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(body["error"].as_str().unwrap_or(&body.to_string()).contains("environments"), "{body}");

    // ---- marks retire views: the viewer sees a new Tier Zero object
    let before = mine["tier0"].as_u64().unwrap();
    let (_, hits) = call(&app, "GET", &format!("/api/v1/search?q={synth_user}"), a, Value::Null).await;
    let full_id = hits[0]["id"].as_u64().unwrap();
    let was = hits[0]["tier0"].as_bool().unwrap();
    let (s, _) = call(&app, "POST", &format!("/api/v1/nodes/{full_id}/marks"), a, json!({"tier0": !was, "reason": "test"})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, after) = call(&app, "GET", "/api/v1/stats", v, Value::Null).await;
    assert_eq!(after["tier0"].as_u64().unwrap(), if was { before - 1 } else { before + 1 });
    assert_eq!(after["nodes"], mine["nodes"], "same view, same objects");
    let (_, hits2) = call(&app, "GET", &format!("/api/v1/search?q={synth_user}"), v, Value::Null).await;
    assert_eq!(hits2[0]["id"].as_u64(), Some(id), "ids are stable across rebuilds");

    // ---- account changes apply to open sessions
    let (s, _) = call(&app, "PUT", "/api/v1/users/ad-viewer", a, json!({"environments": [synth, OTHER]})).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!rows(&app, v, "MATCH (n) WHERE n.name CONTAINS 'OTHER.LOCAL' RETURN n").await.is_empty(), "OTHER added");
    let (_, edges) = call(&app, "GET", &format!("/api/v1/search?q={synth_user}"), v, Value::Null).await;
    let id2 = edges[0]["id"].as_u64().unwrap();
    let (_, edges) = call(&app, "GET", &format!("/api/v1/nodes/{id2}/edges?dir=out&kind=MemberOf"), v, Value::Null).await;
    assert!(edges["nodes"].as_array().unwrap().iter().any(|x| x["name"] == "DOMAIN ADMINS@OTHER.LOCAL"), "both sides visible: the edge is back");
    let (s, _) = call(&app, "PUT", "/api/v1/users/ad-viewer", a, json!({"environments": []})).await;
    assert_eq!(s, StatusCode::OK);
    let (_, everything) = call(&app, "GET", "/api/v1/stats", v, Value::Null).await;
    assert_eq!(everything["nodes"], full["nodes"], "the limit is lifted");
    let (s, _) = call(&app, "GET", "/api/v1/uploads", v, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    // Promotion to admin drops the list.
    let (s, u) = call(&app, "PUT", "/api/v1/users/cloud-analyst", a, json!({"role": "admin"})).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["environments"], json!([]));
    let (s, _) = call(&app, "PUT", "/api/v1/users/cloud-analyst", a, json!({"role": "viewer", "environments": [tenant]})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = call(&app, "PUT", "/api/v1/users/cloud-analyst", a, json!({"role": "admin", "environments": [tenant]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // API tokens carry the limit.
    let (s, tok) = call(&app, "POST", "/api/v1/me/tokens", c, json!({"name": "ci"})).await;
    assert_eq!(s, StatusCode::OK, "{tok}");
    let token = tok["token"].as_str().unwrap();
    let (_, envs) = call(&app, "GET", "/api/v1/environments", token, Value::Null).await;
    assert_eq!(envs.as_array().unwrap().len(), 1, "{envs}");
    let (s, _) = call(&app, "GET", "/api/v1/uploads", token, Value::Null).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(&data);
}
