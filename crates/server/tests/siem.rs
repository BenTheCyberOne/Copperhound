//! SIEM export: every event reaches each destination exactly once and in
//! order (syslog over UDP, TCP and TLS, Splunk HEC, Sentinel, HTTP), with
//! per-destination filters, retries after receiver errors, TLS trust,
//! write-only secrets, the pull API, restart / rotation handling, and
//! posture and finding events after an ingest.

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::routing::post;
use ch_server::siem::{self, Event, Siem};
use ch_server::state::AppState;
use http_body_util::BodyExt;
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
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

fn data_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ch-siem-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn server(name: &str) -> (Arc<AppState>, axum::Router, String, std::path::PathBuf) {
    let data = data_dir(name);
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    let app = ch_server::router(st.clone());
    let (_, v) = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await;
    (st, app, v["token"].as_str().unwrap().to_string(), data)
}

// ------------------------------------------------------------ receivers

type Store<T> = Arc<Mutex<Vec<T>>>;

async fn udp_receiver() -> (u16, Store<String>) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let got: Store<String> = Default::default();
    let g = got.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, _)) = sock.recv_from(&mut buf).await {
            g.lock().push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });
    (port, got)
}

/// Raw bytes of every connection (TLS when `tls` is given).
async fn stream_receiver(tls: Option<tokio_rustls::TlsAcceptor>) -> (u16, Store<Vec<u8>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let got: Store<Vec<u8>> = Default::default();
    let g = got.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let g = g.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                match tls {
                    Some(a) => {
                        if let Ok(mut t) = a.accept(s).await {
                            let _ = t.read_to_end(&mut buf).await;
                        }
                    }
                    None => {
                        let mut s = s;
                        let _ = s.read_to_end(&mut buf).await;
                    }
                }
                if !buf.is_empty() {
                    g.lock().push(buf);
                }
            });
        }
    });
    (port, got)
}

fn octet_frames(b: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let sp = i + b[i..].iter().position(|&c| c == b' ').unwrap();
        let n: usize = std::str::from_utf8(&b[i..sp]).unwrap().parse().unwrap();
        out.push(String::from_utf8(b[sp + 1..sp + 1 + n].to_vec()).unwrap());
        i = sp + 1 + n;
    }
    out
}

fn self_signed() -> (tokio_rustls::TlsAcceptor, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    (tokio_rustls::TlsAcceptor::from(Arc::new(cfg)), ck.cert.pem())
}

#[derive(Default)]
struct Http {
    /// Splunk HEC events (`event` objects) and their envelopes.
    hec: Mutex<Vec<Value>>,
    /// Requests to fail with 503 before accepting.
    hec_fail: AtomicUsize,
    hec_auth: Mutex<Vec<String>>,
    plain: Mutex<Vec<Value>>,
    plain_key: Mutex<Vec<String>>,
    sentinel: Mutex<Vec<Value>>,
    sentinel_auth: Mutex<Vec<String>>,
    token_calls: AtomicUsize,
    token_form: Mutex<String>,
}

async fn hec(State(h): State<Arc<Http>>, hd: HeaderMap, body: String) -> (StatusCode, [(&'static str, &'static str); 1], String) {
    h.hec_auth.lock().push(hd.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").into());
    if h.hec_fail.load(Ordering::SeqCst) > 0 {
        h.hec_fail.fetch_sub(1, Ordering::SeqCst);
        return (StatusCode::SERVICE_UNAVAILABLE, [("retry-after", "1")], "busy".into());
    }
    // Concatenated JSON objects.
    let mut it = serde_json::Deserializer::from_str(&body).into_iter::<Value>();
    let mut got = Vec::new();
    for v in it.by_ref() {
        got.push(v.unwrap());
    }
    h.hec.lock().extend(got);
    (StatusCode::OK, [("content-type", "application/json")], r#"{"text":"Success","code":0}"#.into())
}

async fn plain(State(h): State<Arc<Http>>, hd: HeaderMap, body: String) -> StatusCode {
    h.plain_key.lock().push(hd.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or("").into());
    assert_eq!(hd.get("content-type").unwrap(), "application/x-ndjson");
    h.plain.lock().extend(body.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()));
    StatusCode::OK
}

async fn token(State(h): State<Arc<Http>>, body: String) -> axum::Json<Value> {
    h.token_calls.fetch_add(1, Ordering::SeqCst);
    *h.token_form.lock() = body;
    axum::Json(json!({"token_type": "Bearer", "expires_in": 3599, "access_token": "az-token-1"}))
}

async fn ingest(State(h): State<Arc<Http>>, hd: HeaderMap, body: String) -> StatusCode {
    h.sentinel_auth.lock().push(hd.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").into());
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    h.sentinel.lock().extend(rows);
    StatusCode::NO_CONTENT
}

async fn http_receiver() -> (String, Arc<Http>) {
    let h = Arc::new(Http::default());
    let app = axum::Router::new()
        .route("/services/collector/event", post(hec))
        .route("/ingest", post(plain))
        .route("/tenant-1/oauth2/v2.0/token", post(token))
        .route("/dataCollectionRules/dcr-0123/streams/Custom-CopperHound_CL", post(ingest))
        .with_state(h.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, h)
}

/// Run delivery rounds until every listed destination has nothing pending.
async fn drain(st: &AppState, app: &axum::Router, a: &str, names: &[&str]) -> Value {
    let mut v = Value::Null;
    for _ in 0..150 {
        siem::round(&st.siem).await;
        v = call(app, "GET", "/api/v1/siem", a, Value::Null).await.1;
        let done = v["destinations"].as_array().unwrap().iter().filter(|d| names.contains(&d["name"].as_str().unwrap())).all(|d| d["status"]["pending"] == 0);
        if done {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("not delivered: {v:#}");
}

async fn all_events(app: &axum::Router, a: &str) -> Vec<Event> {
    let (s, v) = call(app, "GET", "/api/v1/siem/events?after=0&limit=5000", a, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    serde_json::from_value(v["events"].clone()).unwrap()
}

fn cef_id(m: &str) -> String {
    m.split(" externalId=").nth(1).unwrap().split(' ').next().unwrap().to_string()
}

fn json_msg(m: &str) -> Event {
    serde_json::from_str(&m[m.find('{').unwrap()..]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_to_every_destination_type() {
    let (st, app, a, data) = server("deliver").await;
    let a = a.as_str();
    // Off by default: nothing is recorded.
    let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "nope"})).await;
    assert!(!data.join("siem").join("events.jsonl").exists());

    let (udp, udp_got) = udp_receiver().await;
    let (tcp, tcp_got) = stream_receiver(None).await;
    let (acceptor, ca) = self_signed();
    let (tls, tls_got) = stream_receiver(Some(acceptor.clone())).await;
    let (untrusted, untrusted_got) = stream_receiver(Some(acceptor)).await;
    let (base, h) = http_receiver().await;
    h.hec_fail.store(2, Ordering::SeqCst);
    let cfg = json!({"enabled": true, "destinations": [
        {"name": "udp", "type": "syslog", "host": "127.0.0.1", "port": udp, "transport": "udp", "format": "cef", "min_severity": "medium"},
        {"name": "tcp", "type": "syslog", "host": "127.0.0.1", "port": tcp, "transport": "tcp", "format": "json", "facility": 13},
        {"name": "tls", "type": "syslog", "host": "localhost", "port": tls, "transport": "tls", "format": "cef", "framing": "newline", "ca_pem": ca},
        {"name": "untrusted", "type": "syslog", "host": "localhost", "port": untrusted, "transport": "tls"},
        {"name": "hec", "type": "splunk", "url": base, "token": "hec-secret", "index": "sec", "sourcetype": "ch:json"},
        {"name": "http", "type": "http", "url": format!("{base}/ingest"), "token": "k-1", "header": "X-Api-Key", "kinds": ["audit"]},
        {"name": "sentinel", "type": "sentinel", "url": base, "tenant_id": "tenant-1", "client_id": "app-1", "token": "az-secret",
         "dcr_id": "dcr-0123", "authority": base},
    ]});
    let (s, v) = call(&app, "PUT", "/api/v1/siem", a, cfg).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Secrets are write-only.
    assert!(!v.to_string().contains("hec-secret") && !v.to_string().contains("az-secret") && !v.to_string().contains("\"k-1\""), "{v}");
    assert_eq!(v["destinations"][4]["token_set"], true);
    assert_eq!(v["destinations"][3]["port"], untrusted, "{v}");
    assert_eq!(v["destinations"][0]["status"]["pending"], 0);

    // Audit events: failures, a lock-out free success, a sensitive read.
    for _ in 0..3 {
        let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "wrong"})).await;
    }
    let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await;
    let _ = call(&app, "GET", "/api/v1/audit", a, Value::Null).await;

    let names = ["udp", "tcp", "tls", "hec", "http", "sentinel"];
    let v = drain(&st, &app, a, &names).await;
    let events = all_events(&app, a).await;
    // PUT /siem itself (audited after it applied), 3 failures, 1 login, GET /audit.
    assert_eq!(events.len(), 6, "{events:#?}");
    assert_eq!(events.iter().map(|e| e.seq).collect::<Vec<_>>(), (1..=6).collect::<Vec<_>>());
    assert!(events.iter().all(|e| e.kind == "audit"));
    let failed: Vec<&Event> = events.iter().filter(|e| e.action == "login-failed").collect();
    assert_eq!(failed.len(), 3);
    assert!(failed.iter().all(|e| e.severity == siem::Severity::Medium && e.user.as_deref() == Some("admin")));
    assert_eq!(events[0].action, "PUT /siem");
    assert_eq!(events[0].severity, siem::Severity::Low);
    let ids = |f: &dyn Fn(&Event) -> bool| events.iter().filter(|e| f(e)).map(|e| e.id.clone()).collect::<Vec<_>>();

    // UDP: CEF, medium and up only.
    let got = udp_got.lock().clone();
    assert_eq!(got.iter().map(|m| cef_id(m)).collect::<Vec<_>>(), ids(&|e| e.severity >= siem::Severity::Medium));
    assert!(got[0].starts_with("<132>1 "), "local0.warning: {}", got[0]);
    assert!(got[0].contains(" copperhound - audit - CEF:0|CopperHound|CopperHound|"), "{}", got[0]);
    assert!(got[0].contains("|audit:login-failed|login-failed by admin: 401|5|"), "{}", got[0]);
    assert!(got[0].contains(" act=login-failed ") && got[0].contains(" suser=admin ") && got[0].contains(" outcome=failure "), "{}", got[0]);

    // TCP: octet-counted RFC 5424 with the event JSON, everything.
    let frames: Vec<String> = tcp_got.lock().iter().flat_map(|b| octet_frames(b)).collect();
    let parsed: Vec<Event> = frames.iter().map(|m| json_msg(m)).collect();
    assert_eq!(parsed, events);
    assert!(frames[1].starts_with("<108>1 "), "facility 13, warning: {}", frames[1]);

    // TLS with the private CA: newline framing.
    let lines: Vec<String> = tls_got.lock().iter().flat_map(|b| String::from_utf8(b.clone()).unwrap().lines().map(String::from).collect::<Vec<_>>()).collect();
    assert_eq!(lines.iter().map(|m| cef_id(m)).collect::<Vec<_>>(), ids(&|_| true));

    // Splunk: two 503s (Retry-After honoured), then everything once.
    let hec_got = h.hec.lock().clone();
    assert_eq!(hec_got.iter().map(|v| v["event"]["id"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ids(&|_| true));
    assert!(h.hec_auth.lock().iter().all(|x| x == "Splunk hec-secret"));
    assert_eq!(h.hec_auth.lock().len(), 3);
    assert!(hec_got.iter().all(|v| v["index"] == "sec" && v["sourcetype"] == "ch:json" && v["source"] == "copperhound" && v["time"].as_f64().unwrap() > 1.7e9));

    // Generic HTTP: audit only, custom header.
    assert_eq!(h.plain.lock().iter().map(|v| v["id"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ids(&|e| e.kind == "audit"));
    assert!(h.plain_key.lock().iter().all(|k| k == "k-1"));

    // Sentinel: client-credentials sign-in, rows with the documented columns.
    let rows = h.sentinel.lock().clone();
    assert_eq!(rows.iter().map(|r| r["EventId"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ids(&|_| true));
    let r0 = &rows[0];
    for col in ["TimeGenerated", "EventId", "Seq", "Kind", "Action", "Severity", "Message", "Data"] {
        assert!(!r0[col].is_null(), "{col}: {r0}");
    }
    let form = h.token_form.lock().clone();
    assert!(form.contains("grant_type=client_credentials") && form.contains("client_id=app-1") && form.contains("client_secret=az-secret"), "{form}");
    assert!(form.contains("scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default"), "{form}");
    assert!(h.sentinel_auth.lock().iter().all(|x| x == "Bearer az-token-1"));

    // Untrusted certificate: nothing accepted, the error is shown, nothing lost.
    assert!(untrusted_got.lock().is_empty());
    let u = v["destinations"].as_array().unwrap().iter().find(|d| d["name"] == "untrusted").unwrap().clone();
    assert_eq!(u["status"]["pending"], 6, "{u}");
    assert!(u["status"]["last_error"].as_str().unwrap().contains("certificate"), "{u}");
    assert_eq!(u["status"]["failures"], 1);

    // More events later: only the new ones go out, and the token is reused.
    let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "wrong"})).await;
    drain(&st, &app, a, &names).await;
    assert_eq!(h.sentinel.lock().len(), 7);
    assert_eq!(h.hec.lock().len(), 7);
    assert_eq!(h.token_calls.load(Ordering::SeqCst), 1);
    assert_eq!(udp_got.lock().len(), 4);

    // Test sends one event outside the stream; skip drops the backlog.
    let dests = v["destinations"].as_array().unwrap().clone();
    let id_of = |n: &str| dests.iter().find(|d| d["name"] == n).unwrap()["id"].as_str().unwrap().to_string();
    let (_, t) = call(&app, "POST", &format!("/api/v1/siem/destinations/{}/test", id_of("hec")), a, Value::Null).await;
    assert_eq!(t, json!({"ok": true}));
    assert_eq!(h.hec.lock().last().unwrap()["event"]["kind"], "test");
    let (_, t) = call(&app, "POST", &format!("/api/v1/siem/destinations/{}/test", id_of("untrusted")), a, Value::Null).await;
    assert_eq!(t["ok"], false);
    let (_, v) = call(&app, "POST", &format!("/api/v1/siem/destinations/{}/skip", id_of("untrusted")), a, Value::Null).await;
    let u = v["destinations"].as_array().unwrap().iter().find(|d| d["name"] == "untrusted").unwrap().clone();
    assert_eq!((u["status"]["pending"].as_u64(), u["status"]["last_error"].is_null()), (Some(0), true), "{u}");
    assert!(u["status"]["skipped"].as_u64().unwrap() >= 7, "{u}");
    // The test call's own audit entries did not reach the stream as `test`.
    assert!(all_events(&app, a).await.iter().all(|e| e.kind != "test"));

    // Restart: cursors and sequence numbers carry on; no redelivery.
    drain(&st, &app, a, &["hec"]).await;
    let latest = st.siem.latest();
    drop(app);
    drop(st);
    let (st, _) = AppState::new(data.clone(), None).unwrap();
    assert_eq!(st.siem.latest(), latest);
    let app = ch_server::router(st.clone());
    let before = h.hec.lock().len();
    siem::round(&st.siem).await;
    assert_eq!(h.hec.lock().len(), before, "nothing new to send after a restart");
    let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "wrong"})).await;
    let a2 = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "test-password"})).await.1["token"].as_str().unwrap().to_string();
    drain(&st, &app, &a2, &["hec"]).await;
    let tail: Vec<u64> = h.hec.lock()[before..].iter().map(|v| v["event"]["seq"].as_u64().unwrap()).collect();
    assert_eq!(tail, vec![latest + 1, latest + 2]);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn configuration_is_validated_and_secrets_stay_put() {
    let (_st, app, a, data) = server("config").await;
    let a = a.as_str();
    let put = |d: Value| {
        let app = app.clone();
        async move { call(&app, "PUT", "/api/v1/siem", a, json!({"enabled": true, "destinations": [d]})).await }
    };
    for (bad, why) in [
        (json!({"name": "x", "type": "syslog"}), "host"),
        (json!({"name": "x", "type": "syslog", "host": "h", "facility": 24}), "facility"),
        (json!({"name": "x", "type": "syslog", "host": "h", "kinds": ["nope"]}), "kind"),
        (json!({"name": "x", "type": "syslog", "host": "h", "ca_pem": "not a cert"}), "CA"),
        (json!({"name": "x", "type": "splunk", "url": "https://s:8088"}), "token"),
        (json!({"name": "x", "type": "splunk", "url": "ftp://s", "token": "t"}), "http"),
        (json!({"name": "x", "type": "http", "url": "https://h/x", "header": "Bad Header"}), "header"),
        (json!({"name": "x", "type": "sentinel", "url": "http://dce.example.com", "tenant_id": "t", "client_id": "c", "token": "s", "dcr_id": "dcr-1"}), "https"),
        (json!({"name": "x", "type": "sentinel", "url": "https://dce.example.com", "tenant_id": "t", "client_id": "c", "token": "s", "dcr_id": "1"}), "dcr-"),
        (json!({"name": "", "type": "http", "url": "https://h/x"}), "name"),
    ] {
        let (s, v) = put(bad.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {v}");
        assert!(v.to_string().contains(why), "{bad}: {v}");
    }
    // Defaults.
    let (s, v) = put(json!({"name": "tls", "type": "syslog", "host": "siem.example.com", "transport": "tls"})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let d = &v["destinations"][0];
    assert_eq!((d["port"].as_u64(), d["facility"].as_u64(), d["format"].as_str(), d["framing"].as_str()), (Some(6514), Some(16), Some("cef"), Some("octet")));
    let (_, v) = put(json!({"name": "s", "type": "sentinel", "url": "https://dce.example.com/", "tenant_id": "t", "client_id": "c", "token": "s", "dcr_id": "dcr-1"})).await;
    let d = &v["destinations"][0];
    assert_eq!((d["stream"].as_str(), d["authority"].as_str(), d["url"].as_str()), (Some("Custom-CopperHound_CL"), Some("https://login.microsoftonline.com"), Some("https://dce.example.com")));

    // Token kept while the address stays; dropped (so required again) when it moves.
    let (_, v) = put(json!({"name": "hec", "type": "splunk", "url": "https://splunk.example.com:8088", "token": "t1"})).await;
    let id = v["destinations"][0]["id"].as_str().unwrap().to_string();
    let (s, v) = put(json!({"id": id, "name": "hec2", "type": "splunk", "url": "https://splunk.example.com:8088/services/collector/event"})).await;
    assert_eq!((s, v["destinations"][0]["token_set"].as_bool()), (StatusCode::OK, Some(true)), "{v}");
    let (s, v) = put(json!({"id": id, "name": "hec2", "type": "splunk", "url": "https://elsewhere.example.com:8088"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let stored = std::fs::read_to_string(data.join("siem.json")).unwrap();
    assert!(stored.contains("\"t1\""), "unchanged after the refused edit");
    // Sentinel: a different tenant or client also drops the secret.
    let (_, v) = put(json!({"name": "s", "type": "sentinel", "url": "https://dce.example.com", "tenant_id": "t", "client_id": "c", "token": "s1", "dcr_id": "dcr-1"})).await;
    let id = v["destinations"][0]["id"].as_str().unwrap().to_string();
    let (s, _) = put(json!({"id": id, "name": "s", "type": "sentinel", "url": "https://dce.example.com", "tenant_id": "t", "client_id": "c", "dcr_id": "dcr-2"})).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = put(json!({"id": id, "name": "s", "type": "sentinel", "url": "https://dce.example.com", "tenant_id": "other", "client_id": "c", "dcr_id": "dcr-2"})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Admin only, and closed to environment-limited accounts.
    for (m, p) in [("GET", "/api/v1/siem"), ("PUT", "/api/v1/siem"), ("GET", "/api/v1/siem/events"), ("POST", "/api/v1/siem/destinations/{id}/test"), ("POST", "/api/v1/siem/destinations/{id}/skip")] {
        let m: axum::http::Method = m.parse().unwrap();
        assert_eq!(ch_server::api::required_role(&m, p), ch_server::auth::Role::Admin, "{p}");
        assert!(!ch_server::view::scoped_may(&m, p), "{p}");
    }
    let (s, _) = call(&app, "GET", "/api/v1/siem", "", Value::Null).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn pull_api_pages_with_a_cursor() {
    let (_st, app, a, data) = server("pull").await;
    let a = a.as_str();
    call(&app, "PUT", "/api/v1/siem", a, json!({"enabled": true})).await;
    for _ in 0..5 {
        let _ = call(&app, "POST", "/api/v1/login", "", json!({"username": "admin", "password": "wrong"})).await;
    }
    let (_, v) = call(&app, "GET", "/api/v1/siem/events?after=0&limit=2", a, Value::Null).await;
    assert_eq!(v["events"].as_array().unwrap().len(), 2);
    assert_eq!((v["next"].as_u64(), v["latest"].as_u64(), v["skipped"].as_u64()), (Some(2), Some(6), Some(0)));
    let (_, v) = call(&app, "GET", "/api/v1/siem/events?after=2", a, Value::Null).await;
    let seqs: Vec<u64> = v["events"].as_array().unwrap().iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert_eq!((seqs, v["next"].as_u64()), (vec![3, 4, 5, 6], Some(6)));
    let (_, v) = call(&app, "GET", "/api/v1/siem/events?after=6", a, Value::Null).await;
    assert_eq!((v["events"].as_array().unwrap().len(), v["next"].as_u64()), (0, Some(6)));
    // Kind filter keeps the cursor moving past filtered events.
    let (_, v) = call(&app, "GET", "/api/v1/siem/events?after=0&kinds=alert", a, Value::Null).await;
    assert_eq!((v["events"].as_array().unwrap().len(), v["next"].as_u64()), (0, Some(6)));
    // A destination added now starts after what is already queued.
    let (base, h) = http_receiver().await;
    let (_, v) = call(&app, "PUT", "/api/v1/siem", a, json!({"enabled": true, "destinations": [
        {"name": "late", "type": "http", "url": format!("{base}/ingest")}]})).await;
    let late = &v["destinations"][0]["status"];
    assert_eq!((late["cursor"].as_u64(), late["pending"].as_u64()), (Some(6), Some(0)), "{v}");
    siem::round(&_st.siem).await;
    assert!(h.plain.lock().iter().all(|v| v["seq"].as_u64().unwrap() > 6), "{:?}", h.plain.lock());
    let _ = std::fs::remove_dir_all(&data);
}

fn ev(seq: u64) -> String {
    serde_json::to_string(&Event {
        seq,
        id: format!("i-{seq}"),
        ts: "2026-11-01T00:00:00Z".into(),
        kind: "audit".into(),
        action: "x".into(),
        severity: siem::Severity::Info,
        message: "m".into(),
        user: None,
        src_ip: None,
        data: Value::Null,
    })
    .unwrap()
}

#[test]
fn outbox_recovery_rotation_and_partial_lines() {
    let data = data_dir("outbox");
    let dir = data.join("siem");
    std::fs::create_dir_all(&dir).unwrap();
    // Rotated file 1-3, current 4-6 plus a half-written line.
    std::fs::write(dir.join("events.1.jsonl"), [1, 2, 3].map(ev).join("\n") + "\n").unwrap();
    std::fs::write(dir.join("events.jsonl"), [4, 5, 6].map(ev).join("\n") + "\n" + &ev(7)[..20]).unwrap();
    let s = Siem::load(&data);
    // The unfinished 7 is never parsed, and its number is not reused.
    assert_eq!(s.latest(), 7);
    // The unfinished line was ended, so it cannot swallow the next event.
    assert!(std::fs::read_to_string(dir.join("events.jsonl")).unwrap().ends_with('\n'));
    assert_eq!(s.oldest(), Some(1));
    let (e, last, skipped) = s.read_after(0, 100, 1 << 20);
    assert_eq!((e.iter().map(|e| e.seq).collect::<Vec<_>>(), last, skipped), ((1..=6).collect(), 6, 0));
    let (e, last, _) = s.read_after(2, 2, 1 << 20);
    assert_eq!((e.iter().map(|e| e.seq).collect::<Vec<_>>(), last), (vec![3, 4], 4));
    // Byte cap: at least one event, then stop.
    let (e, _, _) = s.read_after(0, 100, 10);
    assert_eq!(e.len(), 1);

    // A line still being appended is left for the next read, not skipped.
    let ev8 = ev(8) + "\n";
    let cur = dir.join("events.jsonl");
    let mut f = std::fs::OpenOptions::new().append(true).open(&cur).unwrap();
    std::io::Write::write_all(&mut f, &ev8.as_bytes()[..30]).unwrap();
    let (e, last, _) = s.read_after(6, 100, 1 << 20);
    assert_eq!((e.len(), last), (0, 6));
    std::io::Write::write_all(&mut f, &ev8.as_bytes()[30..]).unwrap();
    drop(f);
    let (e, last, _) = s.read_after(6, 100, 1 << 20);
    assert_eq!((e.iter().map(|e| e.seq).collect::<Vec<_>>(), last), (vec![8], 8));

    // The rotated file is gone: a reader at 1 lost 2 and 3.
    std::fs::remove_file(dir.join("events.1.jsonl")).unwrap();
    let (e, _, skipped) = s.read_after(1, 100, 1 << 20);
    assert_eq!((e[0].seq, skipped), (4, 2));
    let (_, _, skipped) = s.read_after(5, 100, 1 << 20);
    assert_eq!(skipped, 0);

    // Files removed but a destination's cursor is at 120: never reuse a number.
    std::fs::remove_file(dir.join("events.jsonl")).unwrap();
    let state: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("state.json")).unwrap()).unwrap();
    let inst = state["instance"].as_str().unwrap().to_string();
    std::fs::write(dir.join("state.json"), json!({"instance": inst, "destinations": {"d": {"cursor": 120}}}).to_string()).unwrap();
    let s = Siem::load(&data);
    assert_eq!(s.latest(), 120);

    // A line longer than the 256 KiB tail window, whose data has `{"seq":`
    // exactly where the window starts: that fragment is not a line.
    let inner = r#"{"seq":999999}"#;
    let head = format!(r#"{{"n":{inner},"pad":""#);
    let tail_len = 256 << 10;
    let pad = "x".repeat(tail_len - (head.len() - r#"{"n":"#.len()) - r#""}}"#.len() - 1);
    let line = ev(130).replace("\"data\":null}", &format!("\"data\":{head}{pad}\"}}}}"));
    let text = line + "\n";
    assert_eq!(text.len() - text.find(inner).unwrap(), tail_len);
    std::fs::write(dir.join("events.jsonl"), text).unwrap();
    let s = Siem::load(&data);
    assert_eq!(s.latest(), 130);
    let _ = std::fs::remove_dir_all(&data);
}

fn event(kind: &str, message: &str, data: Value) -> Event {
    Event { seq: 9, id: "abc-9".into(), ts: "2026-11-01T10:20:30.5Z".into(), kind: kind.into(), action: "act".into(), severity: siem::Severity::High, message: message.into(), user: Some("a=b".into()), src_ip: Some("10.0.0.5".into()), data }
}

fn dest(v: Value) -> siem::Dest {
    serde_json::from_value(v).unwrap()
}

#[test]
fn cef_and_syslog_formatting() {
    let e = event("alert", "pipe | back\\slash = eq\nnewline", json!({"k": "v=1"}));
    let c = siem::cef(&e, true);
    let head: Vec<&str> = c.splitn(8, '|').collect();
    assert_eq!(&head[..4], &["CEF:0", "CopperHound", "CopperHound", env!("CARGO_PKG_VERSION")]);
    assert_eq!(head[4], "alert:act");
    // Header: pipes and backslashes escaped, newline flattened.
    assert!(c.contains("|pipe \\| back\\\\slash = eq newline|8|"), "{c}");
    // Extension: '=' and backslash escaped, newline as \n; pipes literal.
    assert!(c.contains(" msg=pipe | back\\\\slash \\= eq\\nnewline "), "{c}");
    assert!(c.contains(" suser=a\\=b ") && c.contains(" src=10.0.0.5 ") && c.contains("rt=1793528430500 "), "{c}");
    assert!(c.ends_with("cs1Label=data cs1={\"k\":\"v\\=1\"}"), "{c}");
    assert!(!siem::cef(&e, false).contains("cs1="));
    // A source that is not an IP address is left out.
    let mut e2 = e.clone();
    e2.src_ip = Some("host; rm".into());
    assert!(!siem::cef(&e2, true).contains(" src="));

    // Syslog: PRI = facility * 8 + severity; timestamp, app, msgid.
    let d = dest(json!({"id": "d", "name": "d", "type": "syslog", "host": "h", "facility": 4, "format": "json"}));
    let line = siem::syslog_line(&d, &e, siem::TCP_MAX);
    assert!(line.starts_with("<35>1 2026-11-01T10:20:30.5Z "), "{line}");
    assert!(line.contains(" copperhound - alert - {\"seq\":9,"), "{line}");
    // Over the limit: data replaced, still valid JSON.
    let big = event("finding", "m", json!({"blob": "x".repeat(20_000)}));
    let line = siem::syslog_line(&d, &big, siem::UDP_MAX);
    assert!(line.len() <= siem::UDP_MAX);
    let msg: Event = serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
    assert_eq!(msg.data, json!({"truncated": true}));
    let d = dest(json!({"id": "d", "name": "d", "type": "syslog", "host": "h"}));
    let line = siem::syslog_line(&d, &big, siem::UDP_MAX);
    assert!(line.len() <= siem::UDP_MAX && !line.contains("cs1="), "{}", line.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn posture_and_finding_events_after_ingest() {
    let (st, app, a, data) = server("posture").await;
    let a = a.as_str();
    let (base, h) = http_receiver().await;
    let (s, v) = call(&app, "PUT", "/api/v1/siem", a, json!({"enabled": true, "destinations": [
        {"name": "posture-only", "type": "http", "url": format!("{base}/ingest"), "kinds": ["posture", "finding"]}]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let synth = data.join("synth");
    ch_synth::generate(&ch_synth::SynthConfig { users: 300, computers: 60, groups: 30, seed: 7 }, &synth).unwrap();
    for f in std::fs::read_dir(&synth).unwrap().flatten() {
        std::fs::copy(f.path(), data.join("uploads").join(f.file_name())).unwrap();
    }
    let (_, v) = call(&app, "POST", "/api/v1/ingest", a, json!({})).await;
    let job = v["job_id"].as_str().unwrap().to_string();
    // The posture event is queued before the finding events, so wait for
    // every finding with items, not just for posture.
    let mut events = Vec::new();
    for _ in 0..600 {
        events = all_events(&app, a).await;
        if events.iter().any(|e| e.kind == "posture") {
            let (_, history) = call(&app, "GET", "/api/v1/posture", a, Value::Null).await;
            let with_items = history.as_array().and_then(|h| h.last()).and_then(|s| s["finding_counts"].as_object()).map_or(0, |c| c.values().filter(|n| n.as_u64() > Some(0)).count());
            if events.iter().filter(|e| e.kind == "finding").count() >= with_items {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (_, j) = call(&app, "GET", &format!("/api/v1/jobs/{job}"), a, Value::Null).await;
    assert_eq!(j["state"], "done", "{j}");
    let posture: Vec<&Event> = events.iter().filter(|e| e.kind == "posture").collect();
    assert_eq!(posture.len(), 1, "{events:#?}");
    let (_, history) = call(&app, "GET", "/api/v1/posture", a, Value::Null).await;
    let snap = history["history"].as_array().or(history.as_array()).unwrap().last().unwrap().clone();
    let p = &posture[0].data;
    for k in ["snapshot_id", "exposure_percent", "exposed_principals", "tier0", "findings", "finding_counts"] {
        assert_eq!(p[k], snap[k], "{k}");
    }
    assert!(p["grade"].as_str().is_some_and(|g| g.len() == 1));
    // One finding event per finding with items, counts equal to the snapshot's.
    let findings: Vec<&Event> = events.iter().filter(|e| e.kind == "finding").collect();
    let expected: Vec<(String, u64)> = snap["finding_counts"].as_object().unwrap().iter().filter(|(_, c)| c.as_u64().unwrap() > 0).map(|(k, c)| (k.clone(), c.as_u64().unwrap())).collect();
    assert!(!expected.is_empty());
    let mut got: Vec<(String, u64)> = findings.iter().map(|e| (e.data["finding_id"].as_str().unwrap().to_string(), e.data["count"].as_u64().unwrap())).collect();
    got.sort();
    assert_eq!(got, expected);
    // First snapshot: every item is new.
    assert!(findings.iter().all(|e| e.action == "open" && e.data["added"] == e.data["count"] && e.data["removed"] == 0), "{findings:#?}");
    let (_, list) = call(&app, "GET", "/api/v1/findings", a, Value::Null).await;
    let fl = list["findings"].as_array().or(list.as_array()).unwrap();
    for e in &findings {
        let f = fl.iter().find(|f| f["id"] == e.data["finding_id"]).unwrap();
        assert_eq!(e.data["title"], f["title"]);
        assert_eq!(e.data["finding_severity"], f["severity"]);
        assert_eq!(serde_json::to_value(e.severity).unwrap(), f["severity"]);
    }
    // The kinds filter: posture and finding events only, every one of them.
    drain(&st, &app, a, &["posture-only"]).await;
    let events = all_events(&app, a).await;
    assert!(events.iter().any(|e| e.kind == "audit"));
    let want: Vec<String> = events.iter().filter(|e| e.kind == "posture" || e.kind == "finding").map(|e| e.id.clone()).collect();
    let got: Vec<String> = h.plain.lock().iter().map(|v| v["id"].as_str().unwrap().to_string()).collect();
    assert_eq!(got, want);

    // A later snapshot where one finding has no items left: it is no longer
    // among the findings, and is reported resolved from the diff.
    let first = snap["snapshot_id"].as_str().unwrap().to_string();
    let gone = expected[0].0.clone();
    let mut items: Value = serde_json::from_str(&std::fs::read_to_string(st.snapshot_items_path(&first)).unwrap()).unwrap();
    let had = items["findings"][&gone].as_object().unwrap().len() as u64;
    items["findings"].as_object_mut().unwrap().remove(&gone);
    std::fs::write(st.snapshot_items_path("s2"), items.to_string()).unwrap();
    let mut hist: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(st.posture_path()).unwrap()).unwrap();
    let mut next = hist.last().unwrap().clone();
    next["snapshot_id"] = json!("s2");
    hist.push(next);
    std::fs::write(st.posture_path(), serde_json::to_string(&hist).unwrap()).unwrap();
    let before = all_events(&app, a).await.last().unwrap().seq;
    siem::after_snapshot(&st, "s2", &[], &Default::default());
    let new: Vec<Event> = all_events(&app, a).await.into_iter().filter(|e| e.seq > before).collect();
    assert_eq!(new.len(), 2, "{new:#?}");
    assert_eq!((new[0].kind.as_str(), new[0].data["previous_snapshot_id"].as_str()), ("posture", Some(first.as_str())));
    let r = &new[1];
    assert_eq!((r.kind.as_str(), r.action.as_str(), r.severity), ("finding", "resolved", siem::Severity::Info));
    assert_eq!(r.data["finding_id"], json!(gone));
    assert_eq!((r.data["count"].as_u64(), r.data["added"].as_u64(), r.data["removed"].as_u64()), (Some(0), Some(0), Some(had)));
    assert!(r.data["title"].as_str().is_some_and(|t| !t.is_empty()));
    assert!(r.message.contains("resolved"), "{}", r.message);
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_ca_certificate_used_as_server_certificate_is_explained() {
    let (_st, app, a, data) = server("ca-leaf").await;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
        .unwrap();
    let (port, got) = stream_receiver(Some(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))).await;
    let (s, v) = call(&app, "PUT", "/api/v1/siem", &a, json!({"enabled": true, "destinations": [
        {"name": "x", "type": "syslog", "host": "localhost", "port": port, "transport": "tls", "ca_pem": cert.pem()}]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["destinations"][0]["id"].as_str().unwrap().to_string();
    let (_, t) = call(&app, "POST", &format!("/api/v1/siem/destinations/{id}/test"), &a, Value::Null).await;
    assert_eq!(t["ok"], false);
    assert!(t["error"].as_str().unwrap().contains("give it a server certificate issued by that CA"), "{t}");
    assert!(got.lock().is_empty());
    let _ = std::fs::remove_dir_all(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_checks_the_receiver_name() {
    let (_st, app, a, data) = server("tls-name").await;
    // Trusted certificate for "localhost" only.
    let (acceptor, ca) = self_signed();
    let (port, got) = stream_receiver(Some(acceptor)).await;
    let (s, v) = call(&app, "PUT", "/api/v1/siem", &a, json!({"enabled": true, "destinations": [
        {"name": "by-ip", "type": "syslog", "host": "127.0.0.1", "port": port, "transport": "tls", "ca_pem": ca},
        {"name": "by-name", "type": "syslog", "host": "localhost", "port": port, "transport": "tls", "ca_pem": ca}]})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = |n: usize| v["destinations"][n]["id"].as_str().unwrap().to_string();
    let (_, t) = call(&app, "POST", &format!("/api/v1/siem/destinations/{}/test", id(0)), &a, Value::Null).await;
    assert_eq!(t["ok"], false, "{t}");
    assert!(t["error"].as_str().unwrap().to_ascii_lowercase().contains("not valid for name"), "{t}");
    assert!(got.lock().is_empty());
    let (_, t) = call(&app, "POST", &format!("/api/v1/siem/destinations/{}/test", id(1)), &a, Value::Null).await;
    assert_eq!(t["ok"], true, "{t}");
    for _ in 0..50 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(got.lock().len(), 1);
    let _ = std::fs::remove_dir_all(&data);
}
