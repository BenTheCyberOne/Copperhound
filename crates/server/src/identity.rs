//! Identity risk scores ([`ch_analysis::identity`]): the ranked list and one
//! identity's score. Computed from the loaded graph (or the caller's
//! environment view) and its findings, and cached until the graph, its
//! flags, the accepted risks or the Tier Zero setting change.

use crate::analysis::ready;
use crate::api::{node_json, ApiError, St};
use crate::auth::Principal;
use crate::state::{AppState, Loaded};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ch_analysis::identity::{bands, score_all, Band, IdentityRisk};
use ch_engine::EdgeFilter;
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// `(graph cache key, view epoch, unified Tier Zero, accepted finding ids,
/// analysis run)`.
type Key = (u64, u64, bool, Vec<String>, u64);

/// Recent results (one per environment view in use).
#[derive(Default)]
pub struct Cache(Mutex<Vec<(Key, Arc<Scored>)>>);

const CACHED: usize = 4;

pub struct Scored {
    pub scores: Vec<IdentityRisk>,
    pub ms: f64,
}

impl Cache {
    pub fn clear(&self) {
        self.0.lock().clear();
    }
}

/// `f`'s response for `who`'s graph and its scores; 202 while the findings
/// are computing.
fn with_scores(st: &AppState, who: &Principal, f: impl FnOnce(&Loaded, &Scored) -> Response) -> Response {
    // Read before the findings: a mark made while this waits for the graph
    // starts a new run, and the scores of old findings stay under the old one.
    let run = st.analysis_run.load(Ordering::SeqCst);
    let a = match ready(st, who) {
        Ok(a) => a,
        Err(r) => return r,
    };
    crate::state::at(st, "identity");
    let l = match crate::view::loaded(st, who) {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    if l.generation != a.generation {
        return (StatusCode::ACCEPTED, Json(json!({"status": "computing", "progress": 0}))).into_response();
    }
    let unified = st.settings.lock().analysis.unified_tier0;
    let accepted: Vec<String> = crate::risk::active_for(st, &a.findings, &l.graph).into_keys().collect();
    let key: Key = (l.cache_key(), st.view_epoch.load(Ordering::SeqCst), unified, accepted, run);
    let g = &l.graph;
    if let Some(s) = st.identity_cache.0.lock().iter().find(|(k, _)| *k == key).map(|(_, s)| s.clone()) {
        return f(&l, &s);
    }
    let t = Instant::now();
    let filter = EdgeFilter::traversable(g).unified_tier0(unified);
    let scores = score_all(g, &filter, &a.findings, &|id| key.3.binary_search_by(|x| x.as_str().cmp(id)).is_ok());
    let s = Arc::new(Scored { scores, ms: t.elapsed().as_secs_f64() * 1e3 });
    {
        let mut c = st.identity_cache.0.lock();
        // Only the current generation and view epoch.
        let gen = crate::state::key_generation(key.0);
        c.retain(|(k, _)| crate::state::key_generation(k.0) == gen && k.1 == key.1 && k.4 == key.4);
        c.insert(0, (key, s.clone()));
        c.truncate(CACHED);
    }
    f(&l, &s)
}

fn item(g: &ch_store::Graph, r: &IdentityRisk) -> Value {
    let mut v = node_json(g, r.node);
    v["score"] = json!(r.score);
    v["band"] = json!(r.band);
    v["privilege"] = json!(r.privilege);
    v["exposure"] = json!(r.exposure);
    v["factors"] = json!(r.factors);
    v
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ListQ {
    limit: Option<usize>,
    offset: usize,
    /// Node kind (`User`, `Computer`, `AZUser`, …).
    kind: Option<String>,
    /// Lowest band shown: `critical`, `high`, `medium` or `low`.
    band: Option<String>,
    /// Name contains (case-insensitive).
    q: Option<String>,
    /// Domain or tenant object id: only its identities (scores still count
    /// paths through other environments).
    env: Option<String>,
}

pub async fn list(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<ListQ>) -> Response {
    tokio::task::spawn_blocking(move || -> Response {
        let band = match q.band.as_deref().map(str::to_ascii_lowercase).as_deref() {
            None | Some("") | Some("low") => Band::Low,
            Some("medium") => Band::Medium,
            Some("high") => Band::High,
            Some("critical") => Band::Critical,
            Some(b) => return ApiError::new(StatusCode::BAD_REQUEST, format!("unknown band '{b}'")).into_response(),
        };
        with_scores(&st, &who, |l, s| list_body(l, s, &q, band))
    })
    .await
    .unwrap_or_else(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response())
}

fn list_body(l: &Loaded, s: &Scored, q: &ListQ, band: Band) -> Response {
    let g = &l.graph;
    let (env, envs) = match q.env.as_deref().filter(|e| !e.is_empty()) {
        None => (None, None),
        Some(id) => {
            let envs = crate::env::of_loaded(l);
            let Some(ix) = envs.index(id) else {
                return ApiError::not_found(format!("no domain or tenant '{id}'")).into_response();
            };
            (Some(envs.list[ix as usize].clone()), Some((envs, ix)))
        }
    };
    let in_env: Vec<&IdentityRisk> = match &envs {
        None => s.scores.iter().collect(),
        Some((e, ix)) => s.scores.iter().filter(|r| e.env_of(r.node) == *ix).collect(),
    };
    let needle = q.q.as_deref().map(str::trim).filter(|x| !x.is_empty()).map(str::to_ascii_lowercase);
    let shown: Vec<&IdentityRisk> = in_env
        .iter()
        .copied()
        .filter(|r| r.band <= band)
        .filter(|r| q.kind.as_deref().is_none_or(|k| k.is_empty() || g.kind_name(r.node).eq_ignore_ascii_case(k)))
        .filter(|r| needle.as_deref().is_none_or(|n| g.name(r.node).to_ascii_lowercase().contains(n)))
        .collect();
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let items: Vec<Value> = shown.iter().skip(q.offset).take(limit).map(|r| item(g, r)).collect();
    let mut kinds: Vec<(&str, u64)> = Vec::new();
    for r in &in_env {
        let k = g.kind_name(r.node);
        match kinds.iter_mut().find(|x| x.0 == k) {
            Some(x) => x.1 += 1,
            None => kinds.push((k, 1)),
        }
    }
    kinds.sort();
    Json(json!({
        "environment": env,
        "scored": in_env.len(),
        "bands": bands(in_env.iter().copied()),
        "kinds": kinds.into_iter().map(|(k, n)| json!({"kind": k, "count": n})).collect::<Vec<_>>(),
        "total": shown.len(),
        "offset": q.offset,
        "items": items,
        "computed_ms": s.ms,
    }))
    .into_response()
}

pub async fn one(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<u32>) -> Response {
    tokio::task::spawn_blocking(move || -> Response {
        with_scores(&st, &who, |l, s| one_body(&l.graph, s, id))
    })
    .await
    .unwrap_or_else(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response())
}

fn one_body(g: &ch_store::Graph, s: &Scored, id: u32) -> Response {
    if id as usize >= g.node_count() {
        return ApiError::new(StatusCode::NOT_FOUND, "no such node").into_response();
    }
    let rank = s.scores.iter().position(|r| r.node == id);
    let mut body = match rank {
        Some(p) => {
            let mut v = item(g, &s.scores[p]);
            v["rank"] = json!(p + 1);
            v
        }
        None => {
            let mut v = node_json(g, id);
            let scored = g.has_flag(id, ch_model::flags::ENABLED) && ch_engine::is_principal(g.kind(id));
            v["score"] = if scored { json!(0) } else { Value::Null };
            v["factors"] = json!([]);
            v
        }
    };
    body["scored"] = json!(s.scores.len());
    Json(body).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Findings read before a mark, scored on the graph after it: not served
    /// once the marks have been analysed (B29).
    #[test]
    fn scores_of_old_findings_are_not_kept_for_new_marks() {
        let data = std::env::temp_dir().join(format!("ch-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        ch_synth::generate(&ch_synth::SynthConfig { users: 60, computers: 10, groups: 10, seed: 3 }, &data.join("in")).unwrap();
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        let g = ch_ingest::build_graph(&[data.join("in")], &Default::default()).unwrap().graph;
        st.install(g, data.join("g-1"));
        let analysed = |findings| {
            let l = st.graph.read();
            *st.analysis.write() = crate::state::Analysis::Ready(Arc::new(crate::state::AnalysisResult {
                generation: l.as_ref().unwrap().generation,
                snapshot_id: "g-1".into(),
                computed_ms: 0.0,
                findings,
                not_evaluated: vec![],
            }));
        };
        analysed(vec![]);
        let who = Principal { username: "t".into(), role: crate::auth::Role::Admin, via_token: false, envs: None };
        let st2 = st.clone();
        // A mark: flags and epoch change now, its analysis comes after.
        st.hooks.lock().insert("identity", Box::new(move || {
            st2.view_epoch.fetch_add(1, Ordering::SeqCst);
            st2.analysis_run.fetch_add(1, Ordering::SeqCst);
        }));
        let scored = std::cell::RefCell::new(Vec::new());
        let get = || {
            let r = with_scores(&st, &who, |_, s| {
                scored.borrow_mut().push(s as *const Scored as usize);
                StatusCode::OK.into_response()
            });
            assert_eq!(r.status(), StatusCode::OK);
        };
        get();
        let kept = st.identity_cache.0.lock().iter().map(|(_, s)| s.clone()).collect::<Vec<_>>(); // keeps the addresses apart
        analysed(vec![]);
        get();
        get();
        let s = scored.borrow();
        assert_ne!(s[0], s[1], "scored again with the new findings");
        assert_eq!(s[1], s[2], "and then cached");
        drop(kept);
        let _ = std::fs::remove_dir_all(&data);
    }
}
