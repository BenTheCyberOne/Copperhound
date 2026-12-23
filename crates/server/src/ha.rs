//! Active / standby failover over a shared data directory.
//!
//! The serving instance holds an exclusive lock on `<data>/server.lock` for
//! its lifetime. Another instance started on the same data directory (a
//! second replica on shared storage) waits as a standby: it answers
//! `/api/v1/health` (alive) but `/api/v1/ready` and everything else with
//! `503`, so load balancers and Kubernetes send traffic to the active one.
//! When the lock frees (the active instance stops or its node dies and the
//! storage releases the lock), the standby loads the data and takes over;
//! sessions survive because they are persisted.
//!
//! The lock is an OS file lock: shared storage must support them (local
//! disks, NFSv4, SMB / Azure Files do; NFSv3 without lockd does not).

use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use std::fs::File;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

const POLL: Duration = Duration::from_secs(2);

pub fn lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join("server.lock")
}

/// The lock if it is free (keep the `File` alive to hold it).
pub fn try_acquire(data_dir: &Path) -> std::io::Result<Option<File>> {
    std::fs::create_dir_all(data_dir)?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(lock_path(data_dir))?;
    match f.try_lock() {
        Ok(()) => {
            // Who is active, for the standby's log (the lock file itself may
            // be unreadable while locked).
            let info = json!({"pid": std::process::id(), "host": hostname(), "since": crate::state::now_rfc3339()});
            let _ = std::fs::write(data_dir.join("server.active"), info.to_string());
            Ok(Some(f))
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")).unwrap_or_default()
}

fn standby_router() -> Router {
    let unavailable = || async { (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "standby: another instance is active", "status": "standby"}))) };
    Router::new()
        .route("/api/v1/health", get(|| async { Json(json!({"status": "standby", "version": env!("CARGO_PKG_VERSION")})) }))
        .route("/api/v1/ready", get(unavailable))
        .fallback(unavailable)
}

/// Hold the data directory's lock, serving as a standby on `listen` while
/// another instance has it. `None` if `stop` fired first.
pub async fn acquire_or_wait(data_dir: &Path, listen: SocketAddr, stop: impl std::future::Future<Output = ()>) -> anyhow::Result<Option<File>> {
    if let Some(f) = try_acquire(data_dir)? {
        return Ok(Some(f));
    }
    let active = std::fs::read_to_string(data_dir.join("server.active")).unwrap_or_default();
    tracing::warn!("{} is in use by another CopperHound instance ({active}); waiting as standby", data_dir.display());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let mut server = tokio::spawn(async move {
        let _ = axum::serve(listener, standby_router()).with_graceful_shutdown(async { let _ = rx.await; }).await;
    });
    tokio::pin!(stop);
    let got = loop {
        tokio::select! {
            _ = &mut stop => break None,
            _ = tokio::time::sleep(POLL) => {
                if let Some(f) = try_acquire(data_dir)? {
                    break Some(f);
                }
            }
        }
    };
    let _ = tx.send(());
    // A connection with half a request never ends by itself.
    if tokio::time::timeout(Duration::from_secs(5), &mut server).await.is_err() {
        server.abort();
        let _ = server.await;
    }
    if got.is_some() {
        tracing::info!("lock acquired: taking over as the active instance");
    }
    Ok(got)
}
