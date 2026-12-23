//! Talking to the server: which URLs may carry the token, retries, and
//! results that wait in the `--out` folder. The server here is a scripted
//! socket.

use ch_agent::client::Server;
use ch_agent::outbox;
use ch_ingest::agent::{File, Meta};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Answers request `i` with `script[i]` (0: hang up without an answer), then
/// 200. Returns the URL and the bodies received.
fn serve(script: &'static [u16]) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for (i, s) in l.incoming().enumerate() {
            let mut r = BufReader::new(s.unwrap());
            let (mut len, mut line) = (0, String::new());
            while r.read_line(&mut line).unwrap() > 2 {
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            log.lock().unwrap().push(String::from_utf8(body).unwrap());
            let status = script.get(i).copied().unwrap_or(200);
            if status == 0 {
                continue;
            }
            let body = if status == 200 { r#"{"saved":"x.json","targets":[{"name":"ws01.corp.local"}]}"# } else { r#"{"error":"no"}"# };
            let _ = write!(r.get_mut(), "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    (url, seen)
}

fn server(url: &str, retries: usize) -> Server {
    Server::new(url, "cht_x", None, false, false).unwrap().with_retry(&vec![Duration::from_millis(1); retries])
}

fn result(time: &str) -> File {
    File { meta: Meta { collected: time.into(), ..Meta::default() }, data: vec![] }
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-agent-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn names(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

#[test]
fn http_needs_a_flag_unless_loopback() {
    let new = |url: &str, allow| Server::new(url, "cht_x", None, false, allow).map(|_| ()).map_err(|e| e.to_string());
    for ok in ["https://ch.corp.local", "http://localhost:8090", "http://127.0.0.1:8090/", "http://[::1]:8090", "HTTPS://ch.corp.local"] {
        assert_eq!(new(ok, false), Ok(()), "{ok}");
    }
    for bad in ["http://ch.corp.local:8090", "http://10.0.0.5", "http://127.0.0.1@ch.corp.local", "http://localhost.corp.local", "http://127.0.0.1.corp.local"] {
        assert!(new(bad, false).unwrap_err().contains("--allow-http"), "{bad}");
        assert_eq!(new(bad, true), Ok(()), "{bad}");
    }
    assert!(new("ftp://ch.corp.local", true).is_err());
    assert!(new("ch.corp.local", true).is_err());
}

#[test]
fn retries_temporary_failures_only() {
    let (url, seen) = serve(&[503, 0, 429]);
    assert_eq!(server(&url, 3).targets().unwrap()[0].name, "ws01.corp.local");
    assert_eq!(seen.lock().unwrap().len(), 4);

    let (url, seen) = serve(&[503, 503, 503]);
    let e = server(&url, 1).upload(&result("2026-12-01T10:00:00Z")).unwrap_err();
    assert!(format!("{e:#}").contains("503"), "{e:#}");
    assert_eq!(seen.lock().unwrap().len(), 2);

    // A bad token stays bad.
    let (url, seen) = serve(&[401]);
    assert!(server(&url, 3).targets().is_err());
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn unsent_results_go_out_with_a_later_run() {
    let d = scratch("outbox");
    let (url, seen) = serve(&[503, 503, 200, 400]);
    let srv = server(&url, 0);
    let mut sent = 0;
    // Two runs during an outage; an older copy and a --no-upload one are not touched.
    outbox::save(&d, &result("2026-12-01T09:00:00Z"), "2026-12-01T09:00:00Z", false).unwrap();
    for t in ["2026-12-01T10:00:00Z", "2026-12-01T11:00:00Z"] {
        outbox::save(&d, &result(t), t, true).unwrap();
        let e = outbox::send_pending(&srv, &d, |_| sent += 1).unwrap_err();
        assert!(e.to_string().contains("next run"), "{e:#}");
    }
    assert_eq!(names(&d), ["agent-20261201T090000Z.json", "agent-20261201T100000Z.unsent.json", "agent-20261201T110000Z.unsent.json"]);
    // The next run sends all three, oldest first; the one the server refuses is not tried again.
    outbox::save(&d, &result("2026-12-01T12:00:00Z"), "2026-12-01T12:00:00Z", true).unwrap();
    outbox::send_pending(&srv, &d, |_| sent += 1).unwrap();
    assert_eq!(sent, 2);
    assert_eq!(names(&d), ["agent-20261201T090000Z.json", "agent-20261201T100000Z.json", "agent-20261201T110000Z.json", "agent-20261201T120000Z.json"]);
    let times: Vec<String> = seen.lock().unwrap().iter().map(|b| serde_json::from_str::<File>(b).unwrap().meta.collected[11..13].to_string()).collect();
    assert_eq!(times, ["10", "10", "10", "11", "12"]);
    outbox::send_pending(&srv, &d, |_| panic!("nothing is waiting")).unwrap();
    // Only the newest results are kept.
    for m in 10..10 + outbox::KEEP {
        let t = format!("2026-12-02T10:{m}:00Z");
        outbox::save(&d, &result(&t), &t, true).unwrap();
    }
    assert_eq!(names(&d).len(), outbox::KEEP);
    assert_eq!(names(&d)[0], "agent-20261202T101000Z.unsent.json");
    let _ = std::fs::remove_dir_all(&d);
}
