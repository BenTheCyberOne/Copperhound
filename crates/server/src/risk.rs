//! Risk acceptance: a finding can be accepted (with a reason and an optional
//! expiry) so that it no longer counts as open: it is left out of severity
//! counts, new-finding alerts and the report's findings (listed under
//! "Accepted risks" instead). Accepted findings are still computed and shown.
//! An expired acceptance lapses on its own.
//!
//! Single items of a finding (one edge, one object) can be accepted too:
//! they are marked accepted in the finding's item list, and a finding whose
//! every current item is accepted counts as accepted as a whole.
//!
//! Stored in `<data>/accepted_risks.json`, keyed by finding id, and
//! `<data>/accepted_items.json`, keyed by finding id then item key (the
//! stable key of [`ch_analysis::findings::FindingResult::item_labels`]).

use crate::api::{ApiError, St};
use crate::audit::json_with_detail;
use crate::auth::Principal;
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Acceptance {
    pub reason: String,
    pub accepted_by: String,
    pub accepted_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl Acceptance {
    pub fn active(&self, now: SystemTime) -> bool {
        self.expires_at.as_deref().and_then(|e| crate::rfc3339::parse_rfc3339_weak(e).ok()).is_none_or(|e| e > now)
    }
}

static LOCK: Mutex<()> = Mutex::new(());

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("accepted_risks.json")
}

/// Every stored acceptance, expired ones included.
pub fn all(st: &AppState) -> BTreeMap<String, Acceptance> {
    load_json(&path(st))
}

fn items_path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("accepted_items.json")
}

pub type ItemAcceptances = BTreeMap<String, BTreeMap<String, Acceptance>>;

/// Every stored item acceptance, expired ones included.
pub fn all_items(st: &AppState) -> ItemAcceptances {
    load_json(&items_path(st))
}

/// Item acceptances in force now, by finding id then item key.
pub fn active_items(st: &AppState) -> ItemAcceptances {
    let now = SystemTime::now();
    all_items(st)
        .into_iter()
        .map(|(f, m)| (f, m.into_iter().filter(|(_, a)| a.active(now)).collect::<BTreeMap<_, _>>()))
        .filter(|(_, m)| !m.is_empty())
        .collect()
}

/// Acceptances in force now: whole findings, plus findings of the current
/// analysis whose every item is accepted (they carry the most recent item
/// acceptance, with a note in the reason).
pub fn active(st: &AppState) -> BTreeMap<String, Acceptance> {
    if let Some(a) = crate::analysis::current_analysis(st) {
        let guard = st.graph.read_recursive();
        if let Some(l) = guard.as_ref().filter(|l| l.generation == a.generation) {
            return active_for(st, &a.findings, &l.graph);
        }
    }
    whole_findings(st)
}

/// Findings accepted as a whole, in force now.
fn whole_findings(st: &AppState) -> BTreeMap<String, Acceptance> {
    let now = SystemTime::now();
    all(st).into_iter().filter(|(_, a)| a.active(now)).collect()
}

/// [`active`] for the given findings of graph `g` (a posture snapshot is
/// recorded before its analysis becomes the current one).
pub fn active_for(st: &AppState, findings: &[ch_analysis::findings::FindingResult], g: &ch_store::Graph) -> BTreeMap<String, Acceptance> {
    let mut out = whole_findings(st);
    let items = active_items(st);
    if items.is_empty() {
        return out;
    }
    for f in findings {
        let (Some(acc), false) = (items.get(f.def.id), out.contains_key(f.def.id)) else { continue };
        // Items past the cap were never listed, so never accepted.
        if f.truncated || acc.len() < f.items.len() {
            continue;
        }
        // Only the acceptances of these items: others may be in environments
        // the caller does not see.
        let Some(own) = f.item_labels(g).iter().map(|(k, _)| acc.get(k)).collect::<Option<Vec<_>>>() else { continue };
        if let Some(latest) = own.into_iter().max_by(|x, y| x.accepted_at.cmp(&y.accepted_at)).cloned() {
            out.insert(f.def.id.to_string(), Acceptance { reason: format!("Every item accepted one by one (latest: {})", latest.reason), ..latest });
        }
    }
    out
}

/// Lookup key of [`accepted_by_key`]: an edge item (`src|kind|dst` object
/// ids) is the same risk in every finding that lists it; a node item (an
/// object id) is accepted for one finding only (accepting a user as
/// AS-REP roastable says nothing about its SPN).
pub fn item_lookup_key(finding: &str, key: &str) -> String {
    if key.contains('|') {
        key.to_string()
    } else {
        format!("{finding}:{key}")
    }
}

/// Acceptances in force now by [`item_lookup_key`]: accepted items, plus
/// every current item of a finding accepted as a whole.
pub fn accepted_by_key(st: &AppState) -> std::collections::HashMap<String, Acceptance> {
    let mut out = std::collections::HashMap::new();
    for (f, m) in active_items(st) {
        for (k, a) in m {
            out.entry(item_lookup_key(&f, &k)).or_insert(a);
        }
    }
    let now = SystemTime::now();
    let whole: BTreeMap<String, Acceptance> = all(st).into_iter().filter(|(_, a)| a.active(now)).collect();
    if whole.is_empty() {
        return out;
    }
    let Some(a) = crate::analysis::current_analysis(st) else { return out };
    let guard = st.graph.read_recursive();
    let Some(l) = guard.as_ref().filter(|l| l.generation == a.generation) else { return out };
    for f in a.findings.iter() {
        let Some(acc) = whole.get(f.def.id) else { continue };
        for (k, _) in f.item_labels(&l.graph) {
            out.entry(item_lookup_key(f.def.id, &k)).or_insert_with(|| acc.clone());
        }
    }
    out
}

#[derive(Deserialize)]
pub struct AcceptReq {
    reason: String,
    /// Days until the acceptance lapses (1–3650); omit for no expiry.
    #[serde(default)]
    expires_days: Option<u64>,
    /// Item keys (as listed by GET /findings/{id}) to accept one by one;
    /// omit to accept the whole finding.
    #[serde(default)]
    items: Option<Vec<String>>,
}

pub async fn accept(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>, Json(r): Json<AcceptReq>) -> Result<axum::response::Response, ApiError> {
    if !ch_analysis::findings::CATALOG.iter().any(|d| d.id == id) {
        return Err(ApiError::not_found(format!("no finding '{id}'")));
    }
    let reason = r.reason.trim();
    if reason.is_empty() || reason.len() > 2000 {
        return Err(ApiError::bad("a reason (1-2000 characters) is required"));
    }
    if r.expires_days.is_some_and(|d| d == 0 || d > 3650) {
        return Err(ApiError::bad("expires_days must be 1-3650"));
    }
    let a = Acceptance {
        reason: reason.to_string(),
        accepted_by: who.username,
        accepted_at: now_rfc3339(),
        expires_at: r.expires_days.map(|d| crate::rfc3339::format_rfc3339_seconds(SystemTime::now() + Duration::from_secs(d * 86_400)).to_string()),
    };
    if let Some(keys) = r.items {
        if keys.is_empty() || keys.len() > 10_000 || keys.iter().any(|k| k.is_empty() || k.len() > 1024) {
            return Err(ApiError::bad("items: 1-10000 item keys"));
        }
        {
            let _g = LOCK.lock();
            let mut m = all_items(&st);
            let e = m.entry(id.clone()).or_default();
            for k in &keys {
                e.insert(k.clone(), a.clone());
            }
            store_json(&items_path(&st), &m)?;
        }
        let what = if keys.len() == 1 {
            let named = item_labels(&st, |f| f == id).remove(&(id.clone(), keys[0].clone()));
            format!("item {}", named.unwrap_or_else(|| keys[0].clone()))
        } else {
            format!("{} items", keys.len())
        };
        let detail = format!("accepted {what} of {id}{}; reason: {}", until(&a), a.reason);
        return Ok(json_with_detail(json!({ "id": id, "items": keys, "acceptance": a }), &detail));
    }
    {
        let _g = LOCK.lock();
        let mut m = all(&st);
        m.insert(id.clone(), a.clone());
        store_json(&path(&st), &m)?;
    }
    let detail = format!("accepted {id}{}; reason: {}", until(&a), a.reason);
    Ok(json_with_detail(json!({ "id": id, "acceptance": a }), &detail))
}

#[derive(Deserialize, Default)]
pub struct RevokeQ {
    /// Revoke the acceptance of this one item instead of the whole finding.
    #[serde(default)]
    item: Option<String>,
}

fn until(a: &Acceptance) -> String {
    a.expires_at.as_deref().map(|e| format!(" until {}", &e[..e.len().min(10)])).unwrap_or_default()
}

pub async fn revoke(State(st): St, Path(id): Path<String>, axum::extract::Query(q): axum::extract::Query<RevokeQ>) -> Result<axum::response::Response, ApiError> {
    let _g = LOCK.lock();
    if let Some(item) = q.item {
        let mut m = all_items(&st);
        let gone = m.get_mut(&id).and_then(|e| e.remove(&item)).is_some();
        if !gone {
            return Err(ApiError::not_found(format!("item '{item}' of finding '{id}' is not accepted")));
        }
        m.retain(|_, e| !e.is_empty());
        store_json(&items_path(&st), &m)?;
        let detail = format!("revoked item {item} of {id}");
        return Ok(json_with_detail(json!({ "id": id, "item": item, "acceptance": null }), &detail));
    }
    // Without `item`: the whole-finding acceptance and every item accepted
    // one by one (a finding whose items are all accepted reads as accepted).
    let mut m = all(&st);
    let whole = m.remove(&id).is_some();
    let mut items = all_items(&st);
    let revoked_items = items.remove(&id).map_or(0, |e| e.len());
    if !whole && revoked_items == 0 {
        return Err(ApiError::not_found(format!("finding '{id}' is not accepted")));
    }
    if whole {
        store_json(&path(&st), &m)?;
    }
    if revoked_items > 0 {
        store_json(&items_path(&st), &items)?;
    }
    let detail = format!("revoked {id}{}", if revoked_items > 0 { format!(" and {revoked_items} item acceptance(s)") } else { String::new() });
    Ok(json_with_detail(json!({ "id": id, "acceptance": null, "revoked_items": revoked_items }), &detail))
}

/// Item keys are object ids: name them from the current analysis, for the
/// findings `want` picks (items no longer present get no label).
fn item_labels(st: &AppState, want: impl Fn(&str) -> bool) -> HashMap<(String, String), String> {
    let mut labels = HashMap::new();
    if let Some(a) = crate::analysis::current_analysis(st) {
        let guard = st.graph.read_recursive();
        if let Some(l) = guard.as_ref().filter(|l| l.generation == a.generation) {
            for f in a.findings.iter().filter(|f| want(f.def.id)) {
                for (k, label) in f.item_labels(&l.graph) {
                    labels.insert((f.def.id.to_string(), k), label);
                }
            }
        }
    }
    labels
}

/// Whether every object an item key names (`oid`, or `src|kind|dst`) is in `g`.
fn item_in_graph(g: &ch_store::Graph, key: &str) -> bool {
    let has = |oid: &str| g.lookup(oid).is_some_and(|n| g.oid(n).eq_ignore_ascii_case(oid));
    let parts: Vec<&str> = key.split('|').collect();
    match parts.as_slice() {
        [node] => has(node),
        [src, _, dst] => has(src) && has(dst),
        _ => false,
    }
}

pub async fn list(State(st): St, Extension(who): Extension<Principal>) -> Json<Value> {
    let now = SystemTime::now();
    // An account limited to some environments is shown the items of its own
    // view only: the others name objects it may not see.
    let view = who.envs.as_ref().map(|_| crate::view::loaded(&st, &who).ok());
    let hidden = |key: &str| match &view {
        None => false,
        Some(None) => true,
        Some(Some(v)) => !item_in_graph(&v.graph, key),
    };
    let title = |id: &str| ch_analysis::findings::CATALOG.iter().find(|d| d.id == id).map(|d| d.title);
    let items = all_items(&st);
    let labels = item_labels(&st, |id| items.contains_key(id));
    let mut v: Vec<Value> =
        all(&st).into_iter().map(|(id, a)| json!({"id": id, "title": title(&id), "active": a.active(now), "acceptance": a})).collect();
    for (id, m) in items {
        for (item, a) in m {
            if hidden(&item) {
                continue;
            }
            let label = labels.get(&(id.clone(), item.clone()));
            v.push(json!({"id": id, "title": title(&id), "item": item, "label": label, "active": a.active(now), "acceptance": a}));
        }
    }
    Json(json!(v))
}

