//! Active / standby over one data directory: the lock is exclusive, a
//! standby answers health but not readiness, it takes over when the lock
//! frees, and sessions survive the switch.

use ch_server::auth::Auth;
use std::net::SocketAddr;
use std::time::Duration;

fn dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("ch-server-ha-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn free_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

#[test]
fn lock_is_exclusive_and_released_on_drop() {
    let d = dir("lock");
    let a = ch_server::ha::try_acquire(&d).unwrap().expect("first instance gets the lock");
    assert!(ch_server::ha::try_acquire(&d).unwrap().is_none(), "second instance must wait");
    let who = std::fs::read_to_string(d.join("server.active")).unwrap();
    assert!(who.contains(&std::process::id().to_string()), "{who}");
    drop(a);
    assert!(ch_server::ha::try_acquire(&d).unwrap().is_some(), "freed on drop");
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread")]
async fn standby_serves_health_then_takes_over() {
    let d = dir("standby");
    let active = ch_server::ha::try_acquire(&d).unwrap().unwrap();
    let addr = free_port();
    let d2 = d.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let standby = tokio::spawn(async move { ch_server::ha::acquire_or_wait(&d2, addr, async { let _ = stop_rx.await; }).await });
    let http = ch_server::tls::http_client().build().unwrap();
    let mut health = None;
    for _ in 0..50 {
        if let Ok(r) = http.get(format!("http://{addr}/api/v1/health")).send().await {
            health = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let health = health.expect("standby listens");
    assert_eq!(health.status(), 200);
    assert_eq!(health.json::<serde_json::Value>().await.unwrap()["status"], "standby");
    assert_eq!(http.get(format!("http://{addr}/api/v1/ready")).send().await.unwrap().status(), 503);
    assert_eq!(http.post(format!("http://{addr}/api/v1/login")).send().await.unwrap().status(), 503);
    assert!(!standby.is_finished());

    drop(active);
    let got = tokio::time::timeout(Duration::from_secs(10), standby).await.expect("takes over within a poll").unwrap().unwrap();
    assert!(got.is_some(), "standby holds the lock now");
    assert!(http.get(format!("http://{addr}/api/v1/health")).send().await.is_err(), "standby listener closed for the real server");
    assert!(ch_server::ha::try_acquire(&d).unwrap().is_none());
    drop(stop_tx);
    drop(got);

    // Stopping a standby returns None.
    let held = ch_server::ha::try_acquire(&d).unwrap().unwrap();
    // A client that never finishes its request does not hold up the takeover.
    let addr = free_port();
    let d4 = d.clone();
    let standby = tokio::spawn(async move { ch_server::ha::acquire_or_wait(&d4, addr, std::future::pending()).await });
    let mut half = loop {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    tokio::io::AsyncWriteExt::write_all(&mut half, b"GET / HTTP/1.1\r\nHost: x").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(held);
    let held = tokio::time::timeout(Duration::from_secs(20), standby).await.expect("takes over").unwrap().unwrap().unwrap();
    drop(half);
    let addr = free_port();
    let d3 = d.clone();
    let r = ch_server::ha::acquire_or_wait(&d3, addr, async { tokio::time::sleep(Duration::from_millis(300)).await }).await.unwrap();
    assert!(r.is_none());
    drop(held);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sessions_survive_restart_and_revocations_persist() {
    let d = dir("sessions");
    std::env::set_var("COPPERHOUND_ADMIN_PASSWORD", "test-password");
    let (a, _) = Auth::init(&d).unwrap();
    let (keep, _) = a.login("admin", "test-password").unwrap();
    let (gone, _) = a.login("admin", "test-password").unwrap();
    a.logout(&gone);
    let stored = std::fs::read_to_string(d.join("sessions.json")).unwrap();
    assert!(!stored.contains(&keep) && !stored.contains(&gone), "only hashes are stored");
    drop(a);

    let (b, _) = Auth::init(&d).unwrap();
    assert!(b.check(&keep).is_some(), "session survives a restart / failover");
    assert!(b.check(&gone).is_none(), "logout persisted");
    b.drop_sessions_of("admin");
    drop(b);
    let (c, _) = Auth::init(&d).unwrap();
    assert!(c.check(&keep).is_none(), "revocation persisted");
    let _ = std::fs::remove_dir_all(&d);
}
