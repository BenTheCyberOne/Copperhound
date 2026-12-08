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
use crate::auth::Principal;
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Path, State};
use axum::{Extension, Json};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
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
    let now = SystemTime::now();
    let mut out: BTreeMap<String, Acceptance> = all(st).into_iter().filter(|(_, a)| a.active(now)).collect();
    let items = active_items(st);
    if items.is_empty() {
        return out;
    }
    let Some(a) = crate::analysis::current_analysis(st) else { return out };
    let guard = st.graph.read_recursive();
    let Some(l) = guard.as_ref().filter(|l| l.generation == a.generation) else { return out };
    for f in a.findings.iter() {
        let (Some(acc), false) = (items.get(f.def.id), out.contains_key(f.def.id)) else { continue };
        if acc.len() < f.items.len() {
            continue;
        }
        if f.item_labels(&l.graph).iter().all(|(k, _)| acc.contains_key(k)) {
            let latest = acc.values().max_by(|x, y| x.accepted_at.cmp(&y.accepted_at)).expect("non-empty").clone();
            out.insert(f.def.id.to_string(), Acceptance { reason: format!("Every item accepted one by one (latest: {})", latest.reason), ..latest });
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

pub async fn accept(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>, Json(r): Json<AcceptReq>) -> Result<Json<Value>, ApiError> {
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
        let _g = LOCK.lock();
        let mut m = all_items(&st);
        let e = m.entry(id.clone()).or_default();
        for k in &keys {
            e.insert(k.clone(), a.clone());
        }
        store_json(&items_path(&st), &m)?;
        return Ok(Json(json!({ "id": id, "items": keys, "acceptance": a })));
    }
    {
        let _g = LOCK.lock();
        let mut m = all(&st);
        m.insert(id.clone(), a.clone());
        store_json(&path(&st), &m)?;
    }
    Ok(Json(json!({ "id": id, "acceptance": a })))
}

#[derive(Deserialize, Default)]
pub struct RevokeQ {
    /// Revoke the acceptance of this one item instead of the whole finding.
    #[serde(default)]
    item: Option<String>,
}

pub async fn revoke(State(st): St, Path(id): Path<String>, axum::extract::Query(q): axum::extract::Query<RevokeQ>) -> Result<Json<Value>, ApiError> {
    let _g = LOCK.lock();
    if let Some(item) = q.item {
        let mut m = all_items(&st);
        let gone = m.get_mut(&id).and_then(|e| e.remove(&item)).is_some();
        if !gone {
            return Err(ApiError::not_found(format!("item '{item}' of finding '{id}' is not accepted")));
        }
        m.retain(|_, e| !e.is_empty());
        store_json(&items_path(&st), &m)?;
        return Ok(Json(json!({ "id": id, "item": item, "acceptance": null })));
    }
    let mut m = all(&st);
    if m.remove(&id).is_none() {
        return Err(ApiError::not_found(format!("finding '{id}' is not accepted")));
    }
    store_json(&path(&st), &m)?;
    Ok(Json(json!({ "id": id, "acceptance": null })))
}

pub async fn list(State(st): St) -> Json<Value> {
    let now = SystemTime::now();
    let mut v: Vec<Value> = all(&st).into_iter().map(|(id, a)| json!({"id": id, "active": a.active(now), "acceptance": a})).collect();
    for (id, m) in all_items(&st) {
        for (item, a) in m {
            v.push(json!({"id": id, "item": item, "active": a.active(now), "acceptance": a}));
        }
    }
    Json(json!(v))
}

