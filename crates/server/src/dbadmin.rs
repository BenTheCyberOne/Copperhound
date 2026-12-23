//! Database management (admin): selectively clear stored data.
//!
//! `POST /database/clear` with `"confirm": "DELETE"` and any of:
//!
//! * `uploads`: `"all"` or a list of upload names — removes the files;
//! * `graph`: unload the active graph and delete stored graph snapshots;
//! * `rebuild`: afterwards, ingest the remaining uploads (an empty uploads
//!   directory unloads the graph instead);
//! * `marks`: owned / Tier Zero marks made in the UI or API;
//! * `posture_history`: posture snapshots and their stored items;
//! * `saved_queries`, `zones`: user-defined queries and privilege zones.
//!
//! Users, SSO and notification settings and the audit log are never touched.
//! Refused (`409`) while an ingest job is queued or running.

use crate::api::{queue_ingest_or_later, ApiError, St};
use crate::audit::AuditEntry;
use crate::auth::Principal;
use crate::state::{now_rfc3339, store_json, store_saved, Analysis, AppState, Marks, ZoneDef};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use ch_store::Graph;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(untagged)]
pub enum Uploads {
    All(String),
    Names(Vec<String>),
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ClearReq {
    pub confirm: String,
    pub uploads: Option<Uploads>,
    pub graph: bool,
    pub rebuild: bool,
    pub marks: bool,
    pub posture_history: bool,
    pub saved_queries: bool,
    pub zones: bool,
}

/// Unload the active graph and remove every stored graph directory.
fn unload_graph(st: &AppState) -> usize {
    let _writing = st.graph_write.lock();
    let old = st.graph.write().take();
    st.generation.fetch_add(1, Ordering::SeqCst);
    drop(old); // unmap before deleting
    *st.analysis.write() = Analysis::Idle;
    st.zone_cache.lock().clear();
    st.identity_cache.clear();
    st.past.clear();
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(st.graphs_dir()) {
        for e in rd.flatten() {
            if e.path().is_dir() && std::fs::remove_dir_all(e.path()).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Reopen the active graph so marks are re-applied from scratch.
pub(crate) fn reload_graph(st: &Arc<AppState>) {
    // Not while an ingest installs a graph: this would put the old one back.
    let _writing = st.graph_write.lock();
    let dir = st.graph.read().as_ref().map(|l| l.dir.clone());
    crate::state::at(st, "reload");
    if let Some(dir) = dir {
        match Graph::open(&dir) {
            Ok(g) => {
                st.install(g, dir);
                crate::state::warm_columns(st);
                crate::analysis::start_analysis(st, false);
            }
            Err(e) => tracing::warn!("reloading {}: {e:#}", dir.display()),
        }
    }
}

pub async fn clear(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<ClearReq>) -> Result<Json<Value>, ApiError> {
    if r.confirm != "DELETE" {
        return Err(ApiError::bad(r#"set "confirm": "DELETE" to clear data"#));
    }
    // No ingest starts until everything is cleared: it would read files being
    // deleted and bring back a graph just removed.
    let hold = crate::api::hold_ingest(&st)?;
    let flags = [
        (r.uploads.is_some(), "uploads"),
        (r.graph, "graph"),
        (r.rebuild, "rebuild"),
        (r.marks, "marks"),
        (r.posture_history, "posture history"),
        (r.saved_queries, "saved queries"),
        (r.zones, "zones"),
    ];
    let rebuild = r.rebuild;
    let st2 = st.clone();
    let done = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let st = st2;
        let mut out = serde_json::Map::new();
        // Uploads.
        let mut removed: Vec<String> = Vec::new();
        let up = st.uploads_dir();
        match &r.uploads {
            None => {}
            Some(Uploads::All(s)) if s == "all" => {
                for e in std::fs::read_dir(&up).map_err(|e| ApiError::from(anyhow::anyhow!("{e}")))?.flatten() {
                    if e.path().is_file() && std::fs::remove_file(e.path()).is_ok() {
                        removed.push(e.file_name().to_string_lossy().into_owned());
                    } else if e.file_name() == LEGACY_DEMO_DIR && e.path().is_dir() && std::fs::remove_dir_all(e.path()).is_ok() {
                        removed.push(format!("{LEGACY_DEMO_DIR}/"));
                    }
                }
            }
            Some(Uploads::All(s)) => return Err(ApiError::bad(format!("uploads must be \"all\" or a list of names, not {s:?}"))),
            Some(Uploads::Names(names)) => {
                for n in names {
                    let clean = crate::api::sanitize_upload_name(n).filter(|c| c == n).ok_or_else(|| ApiError::bad(format!("invalid upload name {n:?}")))?;
                    if std::fs::remove_file(up.join(&clean)).is_ok() {
                        removed.push(clean);
                    }
                }
            }
        }
        removed.sort();
        out.insert("uploads_removed".into(), json!(removed));
        if r.marks {
            *st.marks.lock() = Marks::default();
            Marks::default().save(&st.marks_path()).map_err(ApiError::from)?;
            out.insert("marks_cleared".into(), json!(true));
        }
        if r.posture_history {
            crate::posture::clear(&st);
            out.insert("posture_history_cleared".into(), json!(true));
        }
        if r.saved_queries {
            st.saved.lock().clear();
            store_saved(&st.saved_path(), &[]).map_err(ApiError::from)?;
            out.insert("saved_queries_cleared".into(), json!(true));
        }
        if r.zones {
            st.zones.lock().clear();
            st.zone_cache.lock().clear();
            st.identity_cache.clear();
            store_json::<[ZoneDef]>(&st.zones_path(), &[]).map_err(ApiError::from)?;
            let _ = std::fs::remove_file(st.data_dir.join("zone_reviews.json"));
            st.zone_weights.lock().clear();
            let _ = std::fs::remove_file(st.zone_weights_path());
            out.insert("zones_cleared".into(), json!(true));
        }
        if r.graph {
            out.insert("graph_snapshots_removed".into(), json!(unload_graph(&st)));
        } else if r.marks {
            reload_graph(&st);
        }
        Ok(Value::Object(out))
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    let mut out = done;
    if rebuild {
        let any_left = std::fs::read_dir(st.uploads_dir()).map(|mut d| d.any(|e| e.is_ok_and(|e| e.path().is_file()))).unwrap_or(false);
        if any_left {
            drop(hold);
            out["job_id"] = json!(queue_ingest_or_later(&st, "database-clear"));
        } else {
            out["graph_snapshots_removed"] = json!(unload_graph(&st));
            drop(hold);
        }
    } else {
        drop(hold);
    }
    let what: Vec<&str> = flags
        .into_iter()
    .filter_map(|(on, n)| on.then_some(n))
    .collect();
    st.audit.record(AuditEntry {
        ts: now_rfc3339(),
        user: who.username,
        role: who.role.as_str().into(),
        action: "database-cleared".into(),
        method: "POST".into(),
        path: "/api/v1/database/clear".into(),
        status: 200,
        ip: None,
        detail: Some(format!("cleared: {}", if what.is_empty() { "nothing".into() } else { what.join(", ") })),
    });
    Ok(Json(out))
}

/// The upload `POST /database/demo` writes: one zip, listed, deleted and
/// cleared like any other upload.
pub const DEMO_FILE: &str = "demo-synthetic.zip";
/// The uploads subfolder pre-release builds wrote the demo to; cleared with
/// the uploads so it never merges into a later real ingest.
const LEGACY_DEMO_DIR: &str = "demo-synthetic";

/// `POST /database/demo` (admin): fill an empty server with made-up demo
/// data (one synthetic domain, collector-like properties) and ingest it, so a
/// first look needs no collector run. Refused (`409`) when anything is
/// uploaded already, a graph is loaded or stored (retention or the Danger
/// zone can empty the uploads under a real graph), or an ingest is running.
/// Delete it later under Data → Uploads (`demo-synthetic.zip`) or the Danger zone.
pub async fn demo(State(st): St, Extension(who): Extension<Principal>) -> Result<Json<Value>, ApiError> {
    let dir = st.uploads_dir();
    let hold = crate::api::hold_ingest(&st).ok();
    let has_uploads = std::fs::read_dir(&dir).map(|mut d| d.next().is_some()).unwrap_or(false);
    let has_graph = st.graph.read().is_some() || std::fs::read_dir(st.graphs_dir()).map(|mut d| d.next().is_some()).unwrap_or(false);
    let Some(hold) = hold.filter(|_| !has_uploads && !has_graph) else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "demo data only loads into an empty server: clear the uploads and the loaded graph first (Data → Danger zone)",
        ));
    };
    let tmp = st.data_dir.join("demo-tmp");
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        use std::io::Write;
        let _ = std::fs::remove_dir_all(&tmp);
        let cfg = ch_synth::SynthConfig { users: 2000, computers: 400, groups: 150, seed: 7 };
        let made = ch_synth::generate_with(&cfg, &ch_synth::SynthOptions { domains: 1, rich_props: true }, &tmp)?;
        std::fs::create_dir_all(&dir)?;
        // Written under another name, then renamed: never a half-written upload.
        let part = crate::state::Part::new(&dir);
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&part.0)?);
        // Entries dated now (UTC): ingest reads a zip entry's time as the
        // collection time, and the zip default (1980) would make it stale.
        let now = now_rfc3339();
        let n = |a: usize, b: usize| now.get(a..b).and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
        let when = zip::DateTime::from_date_and_time(n(0, 4), n(5, 7) as u8, n(8, 10) as u8, n(11, 13) as u8, n(14, 16) as u8, n(17, 19) as u8)
            .map_err(|e| anyhow::anyhow!("zip time: {e}"))?;
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated).last_modified_time(when);
        for f in &made.files {
            let name = f.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow::anyhow!("demo file name"))?;
            zip.start_file(name, opts)?;
            zip.write_all(&std::fs::read(f)?)?;
        }
        zip.finish()?;
        std::fs::rename(&part.0, dir.join(DEMO_FILE))?;
        let _ = std::fs::remove_dir_all(&tmp);
        Ok(())
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))?
    .map_err(ApiError::from)?;
    drop(hold);
    let job = queue_ingest_or_later(&st, "demo");
    st.audit.record(AuditEntry {
        ts: now_rfc3339(),
        user: who.username,
        role: who.role.as_str().into(),
        action: "demo-data-loaded".into(),
        method: "POST".into(),
        path: "/api/v1/database/demo".into(),
        status: 200,
        ip: None,
        detail: Some(format!("made-up demo data written to uploads/{DEMO_FILE}")),
    });
    Ok(Json(json!({ "job_id": job, "file": DEMO_FILE })))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An ingest that finishes during a reload is not undone by it (B27).
    #[test]
    fn a_reload_does_not_put_an_old_graph_back() {
        let data = std::env::temp_dir().join(format!("ch-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        ch_synth::generate(&ch_synth::SynthConfig { users: 30, computers: 5, groups: 10, seed: 3 }, &data.join("in")).unwrap();
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        let write = |id: &str| {
            let dir = st.graphs_dir().join(id);
            ch_ingest::build_graph(&[data.join("in")], &Default::default()).unwrap().graph.write(&dir).unwrap();
            (Graph::open(&dir).unwrap(), dir)
        };
        let (g, dir) = write("g-1000");
        st.install(g, dir);
        let (g, dir) = write("g-2000");
        let (st2, (done, installed)) = (st.clone(), std::sync::mpsc::channel());
        // The ingest gets all the time it needs, if it is let in.
        st.hooks.lock().insert("reload", Box::new(move || {
            let (ended, end) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _writing = st2.graph_write.lock();
                st2.install(g, dir);
                let _ = ended.send(());
                done.send(()).unwrap();
            });
            let _ = end.recv_timeout(std::time::Duration::from_millis(500));
        }));
        reload_graph(&st);
        installed.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        assert_eq!(st.graph.read().as_ref().unwrap().snapshot_id(), "g-2000");
        *st.graph.write() = None;
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Nothing is ingested while data is being cleared; what was asked for
    /// meanwhile follows.
    #[test]
    fn no_ingest_starts_while_data_is_held() {
        let data = std::env::temp_dir().join(format!("ch-hold-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        let hold = crate::api::hold_ingest(&st).map_err(|_| "held").unwrap();
        assert!(crate::api::queue_ingest(&st, "manual").is_err());
        assert!(crate::api::hold_ingest(&st).is_err());
        assert!(st.jobs.lock().is_empty());
        assert!(crate::api::queue_ingest_or_later(&st, "agent").is_none());
        drop(hold);
        assert_eq!(st.jobs.lock().len(), 1);
        let t = std::time::Instant::now();
        while st.jobs.lock().iter().any(|j| j.finished_at.is_none()) {
            assert!(t.elapsed().as_secs() < 30);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(&data);
    }
}
