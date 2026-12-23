//! Data retention: how long the server keeps history and raw data.
//!
//! Each limit is in days; 0 keeps forever (the default for all of them).
//!
//! * `history_days`: posture snapshots and their stored finding items. The
//!   newest snapshot is always kept, so the current posture survives.
//! * `archive_days`: uploads moved to `<data>/archive/` by replace-mode
//!   imports.
//! * `uploads_days`: collector files in `<data>/uploads/` not modified for
//!   this long. Their data leaves the graph at the next ingest, which a run
//!   that removes any starts.
//! * `audit_days`: audit log, alert history and SIEM export queue entries.
//!
//! A pass runs at start-up and daily; `GET /retention` previews it and
//! `POST /retention/run` runs it now (admin).

use crate::api::{ApiError, St};
use crate::auth::Principal;
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::State;
use axum::{Extension, Json};
use ch_analysis::posture::Snapshot;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const MAX_DAYS: u32 = 36_500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct RetentionSettings {
    pub history_days: u32,
    pub archive_days: u32,
    pub uploads_days: u32,
    pub audit_days: u32,
    /// Past graphs kept for past-snapshot queries (a count, not days); 0
    /// keeps none. See [`crate::history`].
    pub keep_graphs: u32,
}

impl Default for RetentionSettings {
    fn default() -> Self {
        Self { history_days: 0, archive_days: 0, uploads_days: 0, audit_days: 0, keep_graphs: crate::history::DEFAULT_KEEP }
    }
}

impl RetentionSettings {
    pub fn validate(&self) -> Result<(), String> {
        for (k, v) in [("history_days", self.history_days), ("archive_days", self.archive_days), ("uploads_days", self.uploads_days), ("audit_days", self.audit_days)] {
            if v > MAX_DAYS {
                return Err(format!("retention.{k} must be 0-{MAX_DAYS}"));
            }
        }
        if self.keep_graphs > crate::history::MAX_KEEP {
            return Err(format!("retention.keep_graphs must be 0-{}", crate::history::MAX_KEEP));
        }
        Ok(())
    }
}

/// What a pass removed (or, as a preview, would remove).
#[derive(Debug, Default, Serialize, PartialEq)]
pub struct Report {
    pub snapshots: Vec<String>,
    /// Past graphs (beyond `keep_graphs`, or older than `history_days`).
    pub graphs: Vec<String>,
    pub archives: Vec<String>,
    pub uploads: Vec<String>,
    pub audit_entries: u64,
    pub alert_entries: u64,
    pub siem_events: u64,
    /// What could not be removed, and why; the next pass tries again.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl Report {
    pub fn is_empty(&self) -> bool {
        *self == Report::default()
    }
}

fn cutoff(now: SystemTime, days: u32) -> Option<SystemTime> {
    (days > 0).then(|| now - Duration::from_secs(days as u64 * 86_400))
}

fn parse(ts: &str) -> Option<SystemTime> {
    crate::rfc3339::parse_rfc3339_weak(ts).ok()
}

fn modified(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// When an archive was made: its name (`2026-11-02T10-00-00Z`, the import
/// time with `:` replaced), else its modification time.
fn archive_time(p: &Path) -> Option<SystemTime> {
    let name = p.file_name()?.to_string_lossy().into_owned();
    let b = name.as_bytes();
    let stamp = (b.len() == 20 && b[13] == b'-' && b[16] == b'-').then(|| format!("{}:{}:{}", &name[..13], &name[14..16], &name[17..]));
    stamp.as_deref().and_then(parse).or_else(|| modified(p))
}

/// Rewrite a JSON-lines file without the lines whose `field` timestamp is
/// before `before` (lines without one are kept). Returns the lines dropped.
pub fn prune_jsonl(path: &Path, field: &str, before: SystemTime, apply: bool) -> std::io::Result<u64> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let mut kept = Vec::new();
    let mut dropped = 0;
    for line in BufReader::new(f).lines() {
        let line = line?;
        let old = serde_json::from_str::<Value>(&line).ok().and_then(|v| v.get(field).and_then(Value::as_str).and_then(parse)).is_some_and(|t| t < before);
        if old {
            dropped += 1;
        } else {
            kept.push(line);
        }
    }
    if apply && dropped > 0 {
        let tmp = path.with_extension("jsonl.tmp");
        {
            let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
            for l in &kept {
                w.write_all(l.as_bytes())?;
                w.write_all(b"\n")?;
            }
            w.flush()?;
        }
        std::fs::rename(&tmp, path)?;
    }
    Ok(dropped)
}

/// Both generations of a rotated log (`x.jsonl`, `x.1.jsonl`).
pub fn rotated(path: &Path) -> [PathBuf; 2] {
    [path.with_extension("1.jsonl"), path.to_path_buf()]
}

/// One retention pass at `now`; `apply` false only reports.
pub fn pass(st: &AppState, r: &RetentionSettings, now: SystemTime, apply: bool) -> anyhow::Result<Report> {
    let mut rep = Report::default();
    // Posture history: by snapshot time, newest always kept.
    if let Some(before) = cutoff(now, r.history_days) {
        let mut history: Vec<Snapshot> = load_json(&st.posture_path());
        let newest = history.iter().filter_map(|s| parse(&s.created_at)).max();
        let old = |s: &Snapshot| parse(&s.created_at).is_some_and(|t| t < before && Some(t) != newest);
        rep.snapshots = history.iter().filter(|s| old(s)).map(|s| s.snapshot_id.clone()).collect();
        if apply && !rep.snapshots.is_empty() {
            history.retain(|s| !old(s));
            store_json(&st.posture_path(), &history)?;
            for id in &rep.snapshots {
                let _ = std::fs::remove_file(st.snapshot_items_path(id));
            }
        }
    }
    // Past graphs; left for the next run while an ingest installs a graph.
    if let Some(_writing) = st.graph_write.try_lock() {
        if apply {
            crate::history::sweep(st);
        }
        for id in crate::history::expired(st, r.keep_graphs, r.history_days, now) {
            if !apply || crate::history::remove(st, &id) {
                rep.graphs.push(id);
            }
        }
    }
    // Archived uploads: one directory per import.
    if let Some(before) = cutoff(now, r.archive_days) {
        if let Ok(rd) = std::fs::read_dir(st.data_dir.join("archive")) {
            let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir() && archive_time(p).is_some_and(|t| t < before)).collect();
            dirs.sort();
            for d in dirs {
                if apply {
                    if let Err(e) = std::fs::remove_dir_all(&d) {
                        rep.errors.push(format!("{}: {e}", d.display()));
                        continue;
                    }
                }
                rep.archives.push(d.file_name().unwrap_or_default().to_string_lossy().into_owned());
            }
        }
    }
    // Collector files; in-progress files (dot-prefixed) are left alone.
    if let Some(before) = cutoff(now, r.uploads_days) {
        if let Ok(rd) = std::fs::read_dir(st.uploads_dir()) {
            let mut files: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && !p.file_name().unwrap_or_default().to_string_lossy().starts_with('.') && modified(p).is_some_and(|t| t < before))
                .collect();
            files.sort();
            for f in files {
                if apply {
                    if let Err(e) = std::fs::remove_file(&f) {
                        rep.errors.push(format!("{}: {e}", f.display()));
                        continue;
                    }
                }
                rep.uploads.push(f.file_name().unwrap_or_default().to_string_lossy().into_owned());
            }
        }
    }
    if let Some(before) = cutoff(now, r.audit_days) {
        let mut count = |what: &str, r: std::io::Result<u64>| {
            r.unwrap_or_else(|e| {
                rep.errors.push(format!("{what}: {e}"));
                0
            })
        };
        let audit = count("audit log", st.audit.prune(before, apply));
        let alerts = count("alert log", st.notify.alert_log.prune(before, apply));
        let siem = count("SIEM queue", st.siem.prune(before, apply));
        (rep.audit_entries, rep.alert_entries, rep.siem_events) = (audit, alerts, siem);
    }
    Ok(rep)
}

/// Apply the configured limits, record what was removed and re-ingest when
/// uploads were removed.
pub fn run(st: &Arc<AppState>, who: &str) -> anyhow::Result<Report> {
    let r = st.settings.lock().retention.clone();
    let rep = pass(st, &r, SystemTime::now(), true)?;
    for e in &rep.errors {
        tracing::warn!("retention: could not remove {e}");
    }
    if !rep.is_empty() {
        tracing::info!(
            "retention: {} snapshots, {} graphs, {} archives, {} uploads, {} audit, {} alert and {} SIEM entries removed",
            rep.snapshots.len(),
            rep.graphs.len(),
            rep.archives.len(),
            rep.uploads.len(),
            rep.audit_entries,
            rep.alert_entries,
            rep.siem_events
        );
        st.audit.record(crate::audit::AuditEntry {
            ts: now_rfc3339(),
            user: who.into(),
            role: String::new(),
            action: "retention".into(),
            method: String::new(),
            path: String::new(),
            status: 200,
            ip: None,
            detail: Some(format!(
                "{} snapshots, {} graphs, {} archives, {} uploads, {} audit, {} alert and {} SIEM entries",
                rep.snapshots.len(),
                rep.graphs.len(),
                rep.archives.len(),
                rep.uploads.len(),
                rep.audit_entries,
                rep.alert_entries,
                rep.siem_events
            )),
        });
    }
    if !rep.uploads.is_empty() && crate::api::queue_ingest(st, "retention").is_err() {
        st.ingest_rerun.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    Ok(rep)
}

/// Start-up and daily passes.
pub fn spawn(st: &Arc<AppState>) {
    let st = st.clone();
    tokio::spawn(async move {
        loop {
            let st2 = st.clone();
            match tokio::task::spawn_blocking(move || run(&st2, "retention")).await {
                Ok(Err(e)) => tracing::warn!("retention: {e:#}"),
                Err(e) => tracing::warn!("retention: {e}"),
                Ok(Ok(_)) => {}
            }
            tokio::time::sleep(Duration::from_secs(86_400)).await;
        }
    });
}

// ------------------------------------------------------------------ API

/// `GET /retention`: the limits and what a pass would remove now.
pub async fn preview(State(st): St) -> Result<Json<Value>, ApiError> {
    let r = st.settings.lock().retention.clone();
    let st2 = st.clone();
    let rep = tokio::task::spawn_blocking(move || pass(&st2, &r, SystemTime::now(), false))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    Ok(Json(json!({"settings": st.settings.lock().retention, "would_remove": rep})))
}

/// `POST /retention/run`
pub async fn run_now(State(st): St, Extension(who): Extension<Principal>) -> Result<Json<Value>, ApiError> {
    let st2 = st.clone();
    let rep = tokio::task::spawn_blocking(move || run(&st2, &who.username))
        .await
        .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    Ok(Json(json!({"removed": rep})))
}
