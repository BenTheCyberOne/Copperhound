//! The posture history file, `<data>/posture.json`: one entry per ingest,
//! oldest first, with the finding items beside it in `snapshots/<id>.json`.
//!
//! Findings whose query failed are named in `not_evaluated`: whether they have
//! items is unknown, which is neither "resolved" nor "none". Readers get the
//! last known result for them ([`history`], [`items`]), so nothing looks fixed
//! or new because a query failed once.

use crate::state::{load_json, store_json, AppState};
use ch_analysis::findings::{Severity, CATALOG};
use ch_analysis::posture::{Snapshot, SnapshotItems, MAX_ITEMS_PER_FINDING};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Recorded {
    #[serde(flatten)]
    pub snapshot: Snapshot,
    /// Finding ids. In [`history`] their counts are the last known ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_evaluated: Vec<String>,
}

impl std::ops::Deref for Recorded {
    type Target = Snapshot;
    fn deref(&self) -> &Snapshot {
        &self.snapshot
    }
}

pub fn severity_key(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn severity_of(id: &str) -> Option<&'static str> {
    CATALOG.iter().find(|d| d.id == id).map(|d| severity_key(d.severity))
}

/// Change the history; `f` says whether there is anything to save. Every
/// writer goes through here, so none undoes another's change.
pub fn change(st: &AppState, f: impl FnOnce(&mut Vec<Recorded>) -> bool) -> anyhow::Result<bool> {
    let _one = st.posture_lock.lock();
    let mut h: Vec<Recorded> = load_json(&st.posture_path());
    let changed = f(&mut h);
    if changed {
        store_json(&st.posture_path(), &h)?;
    }
    Ok(changed)
}

/// Remove the history and every stored item list.
pub fn clear(st: &AppState) {
    let _one = st.posture_lock.lock();
    let _ = std::fs::remove_file(st.posture_path());
    let _ = std::fs::remove_dir_all(st.data_dir.join("snapshots"));
}

/// The history, oldest first.
pub fn history(st: &AppState) -> Vec<Recorded> {
    let mut h: Vec<Recorded> = load_json(&st.posture_path());
    for i in 1..h.len() {
        let (before, now) = h.split_at_mut(i);
        let (before, now) = (&before[i - 1].snapshot, &mut now[0]);
        for id in &now.not_evaluated {
            if let Some(&n) = before.finding_counts.get(id).filter(|&&n| n > 0) {
                now.snapshot.finding_counts.insert(id.clone(), n);
                if let Some(s) = severity_of(id) {
                    *now.snapshot.findings.entry(s.into()).or_default() += 1;
                }
            }
        }
    }
    h
}

/// The history for a report whose own findings leave out those in `unknown`:
/// they are left out of the past too, or they would be listed as resolved.
pub fn history_without(st: &AppState, unknown: &[&str]) -> Vec<Snapshot> {
    let mut h: Vec<Snapshot> = history(st).into_iter().map(|r| r.snapshot).collect();
    for s in &mut h {
        for id in unknown {
            if s.finding_counts.remove(*id).is_some_and(|n| n > 0) {
                if let Some(n) = severity_of(id).and_then(|k| s.findings.get_mut(k)) {
                    *n = n.saturating_sub(1);
                }
            }
        }
    }
    h
}

/// The stored items of snapshot `h[at]`.
pub fn items(st: &AppState, h: &[Recorded], at: usize) -> SnapshotItems {
    let mut out: SnapshotItems = load_json(&st.snapshot_items_path(&h[at].snapshot_id));
    for id in &h[at].not_evaluated {
        let Some(known) = h[..at].iter().rev().find(|r| !r.not_evaluated.contains(id) && st.snapshot_items_path(&r.snapshot_id).exists()) else { continue };
        let mut known: SnapshotItems = load_json(&st.snapshot_items_path(&known.snapshot_id));
        let Some(m) = known.findings.remove(id) else { continue };
        let cut = known.truncated.map_or(m.len() >= MAX_ITEMS_PER_FINDING, |t| t.contains(id));
        if cut {
            out.truncated.get_or_insert_default().insert(id.clone());
        }
        out.findings.insert(id.clone(), m);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retention, a deleted snapshot and a recorded one at the same moment:
    /// each change stays.
    #[test]
    fn concurrent_changes_all_stay() {
        let data = std::env::temp_dir().join(format!("ch-posture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        let snap = |id: String| -> Recorded {
            serde_json::from_value(serde_json::json!({"snapshot_id": id, "created_at": "2026-12-01T00:00:00Z", "nodes": 0, "edges": 0, "tier0": 0,
                "exposed_principals": 0, "total_principals": 0, "exposure_percent": 0.0, "findings": {}, "finding_counts": {}}))
            .unwrap()
        };
        change(&st, |h| {
            h.extend((0..40).map(|i| snap(format!("old-{i}"))));
            true
        })
        .unwrap();
        std::thread::scope(|s| {
            for t in 0..4 {
                let (st, snap) = (&st, &snap);
                s.spawn(move || {
                    for i in 0..10 {
                        let gone = format!("old-{}", t * 10 + i);
                        change(st, |h| {
                            h.retain(|x| x.snapshot_id != gone);
                            h.push(snap(format!("new-{t}-{i}")));
                            true
                        })
                        .unwrap();
                    }
                });
            }
        });
        let h = history(&st);
        assert_eq!(h.len(), 40);
        assert!(h.iter().all(|s| s.snapshot_id.starts_with("new-")));
        let _ = std::fs::remove_dir_all(&data);
    }
}
