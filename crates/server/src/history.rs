//! Past graphs: queries against earlier snapshots.
//!
//! Each ingest writes a new graph directory (`<data>/graphs/g-<millis>`), whose
//! name is the posture snapshot id. Instead of deleting the previous graph on
//! install, the server keeps the newest `retention.keep_graphs` of them
//! (default 3); `retention.history_days` and deleting a posture snapshot remove
//! them too. A kept graph can be queried with CHQL (`POST /query` with
//! `snapshot`), and a query can be compared between a past graph and the
//! current one (`POST /query/compare`): rows, nodes and relationships only in
//! one of them. Results name objects by name and object id, which stay the same
//! across graphs; node ids do not.
//!
//! A past graph gets the operator's current Tier Zero marks and edge
//! overrides, so a comparison shows changes in the data, not in settings.
//! Accounts limited to environments see the same environments of it.

use crate::api::{ApiError, ApiResult, St};
use crate::auth::Principal;
use crate::state::{AppState, Loaded};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use ch_store::Graph;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Past graphs kept by default.
pub const DEFAULT_KEEP: u32 = 3;
pub const MAX_KEEP: u32 = 100;
/// Opened past graphs (per environment scope) kept in memory.
const CACHE: usize = 4;

/// A graph directory name: `g-` and the write time in milliseconds.
pub fn valid_id(id: &str) -> bool {
    id.len() > 2 && id.len() <= 32 && id.starts_with("g-") && id[2..].bytes().all(|b| b.is_ascii_digit())
}

/// Write time of a graph directory, from its name.
pub fn time_of(id: &str) -> Option<SystemTime> {
    valid_id(id).then(|| id[2..].parse::<u64>().ok()).flatten().map(|ms| UNIX_EPOCH + Duration::from_millis(ms))
}

type Entry = (String, Option<Arc<[String]>>, Arc<Loaded>);

/// Opened past graphs, most recently used last.
#[derive(Default)]
pub struct PastCache(parking_lot::Mutex<Vec<Entry>>);

impl PastCache {
    pub fn clear(&self) {
        self.0.lock().clear();
    }
    fn forget(&self, id: &str) {
        self.0.lock().retain(|e| e.0 != id);
    }
}

fn active_id(st: &AppState) -> Option<String> {
    st.graph.read_recursive().as_ref().map(|l| l.snapshot_id())
}

/// Graph number of a directory name (`g-<ms>`).
fn stamp(id: &str) -> Option<u64> {
    valid_id(id).then(|| id[2..].parse().ok()).flatten()
}

/// Past graph directories, newest first: older than the active graph (a
/// newer one is an ingest not installed yet), or all of them when no graph
/// is active.
fn past_dirs(st: &AppState) -> Vec<String> {
    let active = active_id(st).as_deref().and_then(stamp).unwrap_or(u64::MAX);
    let mut ids: Vec<(u64, String)> = std::fs::read_dir(st.graphs_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("meta.json").exists())
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            stamp(&n).filter(|&t| t < active).map(|t| (t, n))
        })
        .collect();
    ids.sort_by(|a, b| b.cmp(a));
    ids.into_iter().map(|x| x.1).collect()
}

/// Prefix of a graph directory being deleted ([`remove`]).
const TRASH: &str = "trash-";

/// Past graphs to remove: beyond the newest `keep`, or older than
/// `history_days` (0: no age limit).
pub fn expired(st: &AppState, keep: u32, history_days: u32, now: SystemTime) -> Vec<String> {
    let cutoff = (history_days > 0).then(|| now - Duration::from_secs(history_days as u64 * 86_400));
    past_dirs(st)
        .into_iter()
        .enumerate()
        .filter(|(i, id)| *i >= keep as usize || cutoff.is_some_and(|c| time_of(id).is_some_and(|t| t < c)))
        .map(|(_, id)| id)
        .collect()
}

/// Remove one past graph (never the active one). The directory is renamed
/// first: on Windows that fails while a query still maps the graph, which
/// leaves it whole (the next prune retries) instead of half-deleted. A
/// renamed directory that can't be deleted yet is swept by later prunes.
pub fn remove(st: &AppState, id: &str) -> bool {
    if !valid_id(id) || active_id(st).as_deref() == Some(id) {
        return false;
    }
    st.past.forget(id);
    let dir = st.graphs_dir().join(id);
    if !dir.exists() {
        return true;
    }
    let trash = st.graphs_dir().join(format!("{TRASH}{id}"));
    if std::fs::rename(&dir, &trash).is_err() {
        return false;
    }
    let _ = std::fs::remove_dir_all(&trash);
    true
}

/// Delete renamed graph directories left over from earlier removals.
pub fn sweep(st: &AppState) {
    for e in std::fs::read_dir(st.graphs_dir()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // Being deleted, or never finished: `meta.json` is written last.
        if name.starts_with(TRASH) || (valid_id(&name) && !e.path().join("meta.json").exists()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Apply `retention.keep_graphs` and `history_days`; returns what was removed.
pub fn prune(st: &AppState) -> Vec<String> {
    sweep(st);
    let r = st.settings.lock().retention.clone();
    expired(st, r.keep_graphs, r.history_days, SystemTime::now()).into_iter().filter(|id| remove(st, id)).collect()
}

/// The past graph `id` as `who` may see it.
pub fn loaded(st: &AppState, id: &str, who: &Principal) -> Result<Arc<Loaded>, ApiError> {
    if !valid_id(id) {
        return Err(ApiError::bad("invalid snapshot id"));
    }
    let key = who.envs.clone();
    {
        let mut c = st.past.0.lock();
        if let Some(i) = c.iter().position(|e| e.0 == id && e.1 == key) {
            let e = c.remove(i);
            let l = e.2.clone();
            c.push(e);
            return Ok(l);
        }
    }
    let dir: PathBuf = st.graphs_dir().join(id);
    if !dir.join("meta.json").exists() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("the graph of snapshot '{id}' is not kept")));
    }
    let mut g = Graph::open(&dir).map_err(ApiError::from)?;
    // Tier Zero as on the active graph: the same marks, derived the same way.
    let marks = st.marks.lock().clone();
    crate::state::apply_marks(&mut g, &marks);
    crate::extensions::apply(st, &mut g);
    let g = match &key {
        None => g,
        Some(envs) => {
            let e = crate::env::compute(&g);
            let keep = crate::view::keep_mask_with(&g, &e, envs);
            g.subgraph(&keep).map_err(ApiError::from)?.0
        }
    };
    // Generation 0 is never the active graph's.
    let l = Arc::new(Loaded::new(g, dir, 0));
    let mut c = st.past.0.lock();
    c.retain(|e| !(e.0 == id && e.1 == key));
    c.push((id.to_string(), key, l.clone()));
    while c.len() > CACHE {
        c.remove(0);
    }
    Ok(l)
}

fn rfc3339(t: SystemTime) -> String {
    crate::rfc3339::format_rfc3339_seconds(t).to_string()
}

/// `GET /history/graphs`: kept graphs, newest first, the active one included.
/// Accounts limited to environments get ids and times only (the counts are
/// for the whole graph).
pub async fn graphs(State(st): St, Extension(who): Extension<Principal>) -> ApiResult {
    let scoped = who.envs.is_some();
    let active = active_id(&st);
    let posture: Vec<ch_analysis::posture::Snapshot> = crate::state::load_json(&st.posture_path());
    let keep = st.settings.lock().retention.keep_graphs;
    let mut ids = past_dirs(&st);
    if let Some(a) = &active {
        ids.insert(0, a.clone());
    }
    let list: Vec<Value> = ids
        .iter()
        .map(|id| {
            let meta: Value = std::fs::read(st.graphs_dir().join(id).join("meta.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
            let snap = posture.iter().find(|s| &s.snapshot_id == id);
            if scoped {
                return json!({"snapshot_id": id, "created_at": time_of(id).map(rfc3339), "active": Some(id) == active.as_ref()});
            }
            json!({
                "snapshot_id": id,
                "created_at": time_of(id).map(rfc3339),
                "active": Some(id) == active.as_ref(),
                "nodes": meta["node_count"],
                "edges": meta["edge_count"],
                "findings": snap.map(|s| s.findings.values().sum::<u64>()),
                "hygiene": snap.and_then(|s| s.scores.get("hygiene")),
            })
        })
        .collect();
    Ok(Json(json!({ "keep": keep, "graphs": list })))
}

#[derive(Deserialize)]
pub struct CompareReq {
    query: String,
    /// The earlier graph.
    snapshot: String,
    /// The later graph; default the active one.
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// Differences listed per side.
const MAX_LISTED: usize = 5_000;

/// Rows as a multiset (JSON text → count).
fn row_counts(rows: &[Vec<Value>]) -> BTreeMap<String, (usize, &Vec<Value>)> {
    let mut m: BTreeMap<String, (usize, &Vec<Value>)> = BTreeMap::new();
    for r in rows {
        m.entry(serde_json::to_string(r).unwrap_or_default()).or_insert((0, r)).0 += 1;
    }
    m
}

/// `a` minus `b`, as a multiset.
fn only_in<'a>(a: &BTreeMap<String, (usize, &'a Vec<Value>)>, b: &BTreeMap<String, (usize, &Vec<Value>)>) -> Vec<&'a Vec<Value>> {
    let mut out = Vec::new();
    for (k, (n, r)) in a {
        let m = b.get(k).map_or(0, |x| x.0);
        for _ in m..*n {
            out.push(*r);
        }
    }
    out
}

/// One side of a comparison: rows, or nodes and relationships keyed by
/// object id.
struct Side {
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
    nodes: BTreeMap<String, Value>,
    edges: BTreeMap<(String, String, String), Value>,
    truncated: bool,
}

fn run_side(g: &Graph, q: &str, cancel: &ch_query::Cancel, opts: &ch_query::ExecOptions) -> Result<Side, ApiError> {
    let res = ch_query::run_opts(g, q, ch_query::MAX_LIMIT, ch_query::MAX_LIMIT, cancel, opts).map_err(crate::api::query_error)?;
    let node = |id: u32| json!({"objectid": g.oid(id), "name": g.name(id), "kind": g.kind_name(id)});
    Ok(Side {
        columns: res.columns.clone(),
        rows: res.rows.clone(),
        nodes: res.nodes.iter().map(|&n| (g.oid(n).to_string(), node(n))).collect(),
        edges: res
            .edges
            .iter()
            .map(|&(s, d, k)| {
                let kind = g.edge_kind_name(k).to_string();
                ((g.oid(s).to_string(), kind.clone(), g.oid(d).to_string()), json!({"src": node(s), "kind": kind, "dst": node(d)}))
            })
            .collect(),
        truncated: res.truncated,
    })
}

fn diff<K: Ord + Clone>(a: &BTreeMap<K, Value>, b: &BTreeMap<K, Value>) -> Vec<Value> {
    a.iter().filter(|(k, _)| !b.contains_key(k)).map(|(_, v)| v.clone()).take(MAX_LISTED).collect()
}

/// `POST /query/compare`: what a query returns in one graph and not the
/// other. Rows are compared as values (nodes appear by name); graph results by
/// object id. Both sides run without a row limit up to the server maximum;
/// `truncated` says a side hit it, so the comparison is incomplete.
pub async fn compare(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<CompareReq>) -> ApiResult {
    let timeout = r.timeout_ms.unwrap_or(crate::api::DEFAULT_QUERY_TIMEOUT_MS).clamp(1, crate::api::MAX_QUERY_TIMEOUT_MS);
    tokio::task::spawn_blocking(move || -> ApiResult {
        let cancel = ch_query::Cancel::new(Some(Duration::from_millis(timeout)));
        let opts = ch_query::ExecOptions { costs: Some(Arc::new(crate::costs::overrides(&st))), ..Default::default() };
        let before_l = loaded(&st, &r.snapshot, &who)?;
        let before = run_side(&before_l.graph, &r.query, &cancel, &opts)?;
        let active = active_id(&st);
        let to_id = r.to.clone().filter(|t| Some(t) != active.as_ref());
        let (to_label, after) = match &to_id {
            Some(t) => (t.clone(), run_side(&loaded(&st, t, &who)?.graph, &r.query, &cancel, &opts)?),
            None => {
                let l = crate::view::loaded(&st, &who)?;
                (l.snapshot_id(), run_side(&l.graph, &r.query, &cancel, &opts)?)
            }
        };
        let mut out = json!({
            "from": r.snapshot,
            "to": to_label,
            "truncated": before.truncated || after.truncated,
        });
        if !before.columns.is_empty() || !after.columns.is_empty() {
            let (a, b) = (row_counts(&before.rows), row_counts(&after.rows));
            let added = only_in(&b, &a);
            let removed = only_in(&a, &b);
            out["columns"] = json!(if after.columns.is_empty() { &before.columns } else { &after.columns });
            out["rows"] = json!({
                "before": before.rows.len(),
                "after": after.rows.len(),
                "added_count": added.len(),
                "removed_count": removed.len(),
                "added": added.into_iter().take(MAX_LISTED).collect::<Vec<_>>(),
                "removed": removed.into_iter().take(MAX_LISTED).collect::<Vec<_>>(),
            });
        }
        let count = |a: &BTreeMap<String, Value>, b: &BTreeMap<String, Value>| a.keys().filter(|k| !b.contains_key(*k)).count();
        let ecount = |a: &BTreeMap<(String, String, String), Value>, b: &BTreeMap<(String, String, String), Value>| a.keys().filter(|k| !b.contains_key(*k)).count();
        out["nodes"] = json!({
            "before": before.nodes.len(),
            "after": after.nodes.len(),
            "added_count": count(&after.nodes, &before.nodes),
            "removed_count": count(&before.nodes, &after.nodes),
            "added": diff(&after.nodes, &before.nodes),
            "removed": diff(&before.nodes, &after.nodes),
        });
        out["edges"] = json!({
            "before": before.edges.len(),
            "after": after.edges.len(),
            "added_count": ecount(&after.edges, &before.edges),
            "removed_count": ecount(&before.edges, &after.edges),
            "added": diff(&after.edges, &before.edges),
            "removed": diff(&before.edges, &after.edges),
        });
        Ok(Json(out))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_multisets() {
        assert!(valid_id("g-001794298530000"));
        assert!(!valid_id("g-") && !valid_id("g-12a") && !valid_id("../g-1") && !valid_id("x-1"));
        assert_eq!(time_of("g-000000000001000"), Some(UNIX_EPOCH + Duration::from_secs(1)));
        let a = vec![vec![json!("A")], vec![json!("A")], vec![json!("B")]];
        let b = vec![vec![json!("A")], vec![json!("C")]];
        let (ca, cb) = (row_counts(&a), row_counts(&b));
        assert_eq!(only_in(&ca, &cb), vec![&vec![json!("A")], &vec![json!("B")]]);
        assert_eq!(only_in(&cb, &ca), vec![&vec![json!("C")]]);
    }
}
