//! v1.2: background analysis (findings + posture), zones, simulation and
//! remediation planning endpoints.

use crate::api::{node_json, ApiError, St};
use crate::state::{now_rfc3339, store_json, load_json, Analysis, AnalysisResult, AppState, ZoneDef};
use crate::auth::Principal;
use axum::extract::{Path, Query, State};
use axum::Extension;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use ch_analysis::findings::{baseline_in, sort_results, try_evaluate_one_in, FindingDef, FindingResult, Items, NotEvaluated, CATALOG};
use ch_analysis::posture::{snapshot_items, Snapshot, SnapshotItems};
use ch_analysis::simulate::{exposure_in, fix_costs, plan_in, plan_weighted_in, simulate_in, PlanOptions, WeightedZone};
use ch_engine::EdgeFilter;
use ch_analysis::Removal;
use ch_model::flags;
use ch_store::Graph;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

pub const TIER0_ZONE: &str = "tier0";

// ------------------------------------------------------------ background

/// Compute findings for the current graph; with `record_posture`, append a
/// posture snapshot (once per snapshot id) and store finding items for diffs.
/// The edges attack-path figures follow: traversable kinds, with AD and Entra
/// kept apart when the unified Tier Zero setting is off. Exposure, findings,
/// what-if and the plans all use it, so their numbers agree.
pub fn attack_filter(st: &AppState, g: &Graph) -> EdgeFilter {
    EdgeFilter::traversable(g).unified_tier0(st.settings.lock().analysis.unified_tier0)
}

/// Evaluate `def` into `found`, or note in `failed` that it could not be: a
/// failed query, or a bug in evaluating it, says nothing about its items and
/// does not stop the other findings. `before` runs first (tests).
#[allow(clippy::too_many_arguments)]
fn evaluate(
    g: &Graph,
    f: &EdgeFilter,
    def: &'static FindingDef,
    tier0: &[u32],
    base: u64,
    before: &dyn Fn(),
    found: &mut Vec<FindingResult>,
    failed: &mut Vec<NotEvaluated>,
) {
    let res = crate::state::no_panic(|| {
        before();
        try_evaluate_one_in(g, f, def, tier0, base, &ch_query::Cancel::never())
    });
    let error = match res {
        Ok(Ok(r)) => return found.extend(r),
        Ok(Err(e)) => e,
        Err(message) => ch_query::QueryError { message, position: None, code: "internal" },
    };
    tracing::warn!("finding '{}' could not be evaluated: {}", def.id, error.message);
    failed.push(NotEvaluated { id: def.id, title: def.title, error });
}

pub fn start_analysis(st: &Arc<AppState>, record_posture: bool) {
    let Some(generation) = st.graph.read_recursive().as_ref().map(|l| l.generation) else { return };
    // Runs are numbered: marks changed since an earlier run started make its
    // result stale, so only the newest run may finish.
    let run = {
        let mut a = st.analysis.write();
        *a = Analysis::Computing { generation, progress: 0 };
        st.analysis_run.fetch_add(1, Ordering::SeqCst) + 1
    };
    if record_posture {
        st.posture_pending.store(true, Ordering::SeqCst);
    }
    let st = st.clone();
    std::thread::spawn(move || {
        if let Err(error) = crate::state::no_panic(|| run_analysis(&st, run, generation)) {
            tracing::error!("analysis: {error}");
            let mut a = st.analysis.write();
            if st.analysis_run.load(Ordering::SeqCst) == run && matches!(*a, Analysis::Computing { .. }) {
                *a = Analysis::Failed { generation, error };
            }
        }
    });
}

/// Analysis run number `run`, for the graph of `generation`.
fn run_analysis(st: &Arc<AppState>, run: u64, generation: u64) {
    let t = Instant::now();
    crate::state::at(st, "analysis");
    let newest = |st: &AppState| st.analysis_run.load(Ordering::SeqCst) == run;
    // Hold the graph read lock per step only, so marks / installs (writers)
    // never wait for the whole analysis.
    let current = |st: &AppState| -> bool { st.graph.read_recursive().as_ref().is_some_and(|l| l.generation == generation) };
    let (snapshot_id, tier0, base) = {
        let guard = st.graph.read_recursive();
        let Some(l) = guard.as_ref().filter(|l| l.generation == generation) else { return };
        let tier0 = l.graph.nodes_with_flag(flags::TIER0);
        let base = baseline_in(&l.graph, &attack_filter(st, &l.graph), &tier0);
        (l.snapshot_id(), tier0, base)
    };
    let unified = st.settings.lock().analysis.unified_tier0;
    let (mut findings, mut not_evaluated) = (Vec::new(), Vec::new());
    for (i, def) in CATALOG.iter().enumerate() {
        {
            let mut a = st.analysis.write();
            if let Analysis::Computing { generation: gen, progress } = &mut *a {
                if *gen == generation {
                    *progress = (90 * i / CATALOG.len()) as u8;
                }
            }
        }
        if !newest(st) {
            return;
        }
        let guard = st.graph.read_recursive();
        let Some(l) = guard.as_ref().filter(|l| l.generation == generation) else { return };
        let f = EdgeFilter::traversable(&l.graph).unified_tier0(unified);
        evaluate(&l.graph, &f, def, &tier0, base, &|| crate::state::at(st, def.id), &mut findings, &mut not_evaluated);
    }
    sort_results(&mut findings);
    let mut new_snapshot = false;
    // Whichever run finishes records the snapshot an ingest asked for,
    // also when the run the ingest started gave way to a later one.
    if newest(st) && current(st) && st.posture_pending.swap(false, Ordering::SeqCst) {
        let guard = st.graph.read_recursive();
        if let Some(l) = guard.as_ref().filter(|l| l.generation == generation) {
            match record(st, &l.graph, &snapshot_id, &tier0, &findings, &not_evaluated) {
                Ok(new) => new_snapshot = new,
                Err(e) => tracing::warn!("posture snapshot failed: {e:#}"),
            }
        }
    }
    crate::state::at(st, "recorded");
    let result =
        Arc::new(AnalysisResult { generation, snapshot_id, computed_ms: t.elapsed().as_secs_f64() * 1e3, findings, not_evaluated });
    {
        let mut a = st.analysis.write();
        // A newer graph may have been installed meanwhile; keep only current results.
        if newest(st) && matches!(&*a, Analysis::Computing { generation: gen, .. } if *gen == generation) {
            *a = Analysis::Ready(result.clone());
            tracing::info!("analysis ready in {:.0} ms", t.elapsed().as_secs_f64() * 1e3);
        } else if !new_snapshot {
            return;
        }
    }
    // Change alerts: once per new posture snapshot (i.e. after each ingest),
    // sent by the run that recorded it even when a mark has started another.
    if new_snapshot {
        let guard = st.graph.read_recursive();
        if let Some(l) = guard.as_ref().filter(|l| l.generation == generation) {
            let accepted = crate::risk::active_for(st, &result.findings, &l.graph);
            crate::alerts::after_snapshot(st, &l.graph, &result.snapshot_id, &tier0, &result.findings);
            drop(guard);
            crate::siem::after_snapshot(st, &result.snapshot_id, &result.findings, &accepted);
        }
    }
}

fn severity_counts(findings: &[FindingResult]) -> BTreeMap<String, u64> {
    let mut m: BTreeMap<String, u64> = ["critical", "high", "medium", "low"].iter().map(|s| (s.to_string(), 0)).collect();
    for f in findings {
        *m.entry(crate::posture::severity_key(f.def.severity).to_string()).or_default() += 1;
    }
    m
}

/// Append a posture snapshot; `Ok(false)` if `snapshot_id` was already recorded.
fn record(st: &AppState, g: &Graph, snapshot_id: &str, tier0: &[u32], findings: &[FindingResult], not_evaluated: &[NotEvaluated]) -> anyhow::Result<bool> {
    if crate::posture::history(st).iter().any(|s| s.snapshot_id == snapshot_id) {
        return Ok(false);
    }
    let rep = exposure_in(g, &attack_filter(st, g), tier0, &Removal::default(), 0);
    let snapshot = Snapshot {
        snapshot_id: snapshot_id.to_string(),
        created_at: now_rfc3339(),
        nodes: g.node_count() as u64,
        edges: g.edge_count() as u64,
        tier0: tier0.len() as u64,
        exposed_principals: rep.exposed_principals,
        total_principals: rep.total_principals,
        exposure_percent: if rep.total_principals == 0 { 0.0 } else { 100.0 * rep.exposed_principals as f64 / rep.total_principals as f64 },
        findings: severity_counts(findings),
        finding_counts: findings.iter().map(|f| (f.def.id.to_string(), f.items.len() as u64)).collect(),
        scores: {
            let (counts, accepted, not_checked) = score_inputs(st, g, findings, not_evaluated);
            ch_analysis::frameworks::scores(&ch_analysis::frameworks::Inputs { counts: &counts, accepted: &accepted, not_checked: &not_checked })
        },
        kinds: ch_analysis::posture::collected_kind_counts(g),
    };
    store_json(&st.snapshot_items_path(snapshot_id), &snapshot_items(g, findings))?;
    crate::posture::change(st, |history| {
        let new = !history.iter().any(|s| s.snapshot_id == snapshot_id);
        if new {
            history.push(crate::posture::Recorded { snapshot, not_evaluated: not_evaluated.iter().map(|n| n.id.to_string()).collect() });
        }
        new
    })
}

/// Item counts, accepted findings and not-checked findings for the scores.
fn score_inputs(st: &AppState, g: &Graph, findings: &[FindingResult], not_evaluated: &[NotEvaluated]) -> (BTreeMap<String, u64>, HashSet<String>, HashSet<String>) {
    let counts = findings.iter().map(|f| (f.def.id.to_string(), f.items.len() as u64)).collect();
    let accepted = crate::risk::active_for(st, findings, g).into_keys().collect();
    let not_checked = ch_analysis::coverage::gaps(g).iter().flat_map(|gap| gap.findings.iter().map(|f| f.id.to_string())).chain(not_evaluated.iter().map(|n| n.id.to_string())).collect();
    (counts, accepted, not_checked)
}

/// `GET /compliance`: hygiene score and CIS / NIST / ANSSI control status,
/// optionally for one environment (`?env=`).
pub async fn compliance(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<EnvQ>) -> Response {
    let a = match ready(&st, &who) {
        Err(r) => return r,
        Ok(a) => a,
    };
    let res = tokio::task::spawn_blocking(move || {
        let (list, env) = scoped_findings(&st, &who, &a, q.env.as_deref())?;
        let l = loaded_for(&st, &who, a.generation)?;
        let (counts, accepted, not_checked) = score_inputs(&st, &l.graph, &list, &a.not_evaluated);
        let i = ch_analysis::frameworks::Inputs { counts: &counts, accepted: &accepted, not_checked: &not_checked };
        let frameworks: Vec<_> = ch_analysis::frameworks::FRAMEWORKS.iter().map(|fw| ch_analysis::frameworks::assess(fw, &i)).collect();
        Ok::<_, ApiError>(Json(json!({
            "snapshot_id": a.snapshot_id,
            "environment": env,
            "hygiene": ch_analysis::frameworks::hygiene(&i),
            "weights": {"critical": 10, "high": 5, "medium": 2, "low": 1},
            "frameworks": frameworks,
        })))
    })
    .await;
    match res {
        Ok(Ok(j)) => j.into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Finished analysis for the currently loaded graph, if any.
pub fn current_analysis(st: &AppState) -> Option<Arc<AnalysisResult>> {
    let gen = st.graph.read_recursive().as_ref().map(|l| l.generation)?;
    match &*st.analysis.read() {
        Analysis::Ready(r) if r.generation == gen => Some(r.clone()),
        _ => None,
    }
}

/// Findings for an environment view, computed in the background on first use.
fn start_view_analysis(v: &Arc<crate::view::View>, unified: bool) {
    {
        let mut a = v.analysis.write();
        if !matches!(*a, Analysis::Idle) {
            return;
        }
        *a = Analysis::Computing { generation: v.loaded.generation, progress: 0 };
    }
    let v = v.clone();
    std::thread::spawn(move || {
        if let Err(error) = crate::state::no_panic(|| run_view_analysis(&v, unified)) {
            tracing::error!("analysis of environment view {}: {error}", v.envs.join(","));
            *v.analysis.write() = Analysis::Failed { generation: v.loaded.generation, error };
        }
    });
}

fn run_view_analysis(v: &crate::view::View, unified: bool) {
    let t = Instant::now();
    let g = &v.loaded.graph;
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let f = EdgeFilter::traversable(g).unified_tier0(unified);
    let base = baseline_in(g, &f, &tier0);
    let (mut findings, mut not_evaluated) = (Vec::new(), Vec::new());
    for (i, def) in CATALOG.iter().enumerate() {
        if let Analysis::Computing { progress, .. } = &mut *v.analysis.write() {
            *progress = (100 * i / CATALOG.len()) as u8;
        }
        evaluate(g, &f, def, &tier0, base, &|| (), &mut findings, &mut not_evaluated);
    }
    sort_results(&mut findings);
    let r = AnalysisResult { generation: v.loaded.generation, snapshot_id: v.loaded.snapshot_id(), computed_ms: t.elapsed().as_secs_f64() * 1e3, findings, not_evaluated };
    *v.analysis.write() = Analysis::Ready(Arc::new(r));
    tracing::info!("analysis of environment view {} ready in {:.0} ms", v.envs.join(","), t.elapsed().as_secs_f64() * 1e3);
}

fn analysis_failed(error: &str) -> Response {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, format!("the analysis stopped: {error}; rebuild the graph to try again")).into_response()
}

/// `202 {"status":"computing"}` until analysis of what `who` sees is ready.
#[allow(clippy::result_large_err)] // the error is the HTTP response itself
pub(crate) fn ready(st: &AppState, who: &Principal) -> Result<Arc<AnalysisResult>, Response> {
    if who.scoped() {
        let l = crate::view::loaded(st, who).map_err(IntoResponse::into_response)?;
        let v = l.view().expect("scoped principals get a view").clone();
        drop(l);
        let state = match &*v.analysis.read() {
            Analysis::Ready(r) => return Ok(r.clone()),
            Analysis::Computing { progress, .. } => Some(*progress),
            Analysis::Idle => None,
            Analysis::Failed { error, .. } => return Err(analysis_failed(error)),
        };
        if state.is_none() {
            start_view_analysis(&v, st.settings.lock().analysis.unified_tier0);
        }
        return Err((StatusCode::ACCEPTED, Json(json!({"status": "computing", "progress": state.unwrap_or(0)}))).into_response());
    }
    let gen = st.graph.read_recursive().as_ref().map(|l| l.generation);
    match (&*st.analysis.read(), gen) {
        (_, None) => Err(ApiError::new(StatusCode::CONFLICT, "no graph loaded yet").into_response()),
        (Analysis::Ready(r), Some(g)) if r.generation == g => Ok(r.clone()),
        (Analysis::Failed { generation, error }, Some(g)) if *generation == g => Err(analysis_failed(error)),
        (Analysis::Computing { progress, .. }, _) => {
            Err((StatusCode::ACCEPTED, Json(json!({"status": "computing", "progress": progress}))).into_response())
        }
        _ => Err((StatusCode::ACCEPTED, Json(json!({"status": "computing", "progress": 0}))).into_response()),
    }
}

// ------------------------------------------------------------- findings

/// What fixes node `n` of a node finding, as edges for the fix commands
/// (`ch_model::fix_command`): the real edges the finding counts (true: they
/// can be simulated in the fix list), or an account-setting pseudo edge from
/// `n` to itself (false). Empty when the finding has no scripted fix.
fn node_fix<'a>(g: &'a Graph, finding: &str, n: u32) -> (Vec<(u32, u32, &'a str)>, bool) {
    match finding {
        "coerce-to-tgt" => {
            let Some(k) = g.edge_kind_id("CoerceToTGT") else { return (Vec::new(), true) };
            let (ds, ks) = g.out_edges(n);
            (ds.iter().zip(ks).filter(|(_, &kk)| kk == k).map(|(&d, _)| (n, d, "CoerceToTGT")).collect(), true)
        }
        "asrep-roastable" => (vec![(n, n, ch_model::FIX_NO_PREAUTH)], false),
        "kerberoastable-privileged" => (vec![(n, n, ch_model::FIX_SPN)], false),
        _ => (Vec::new(), false),
    }
}

/// The node finding an account-setting pseudo edge of [`node_fix`] fixes.
pub(crate) fn pseudo_fix_finding(kind: &str) -> Option<&'static str> {
    match kind {
        ch_model::FIX_NO_PREAUTH => Some("asrep-roastable"),
        ch_model::FIX_SPN => Some("kerberoastable-privileged"),
        _ => None,
    }
}

fn finding_json(f: &FindingResult, accepted: Option<&crate::risk::Acceptance>) -> Value {
    let d = f.def;
    json!({
        "accepted": accepted,
        "id": d.id, "title": d.title, "severity": d.severity, "category": d.category, "kind": d.kind,
        "count": f.items.len(), "truncated": f.truncated,
        "exposure": f.exposure,
        "description": d.description, "impact": d.impact, "remediation": d.remediation,
        "mitre": d.mitre, "query": d.query,
    })
}

#[derive(Deserialize, Default)]
pub struct EnvQ {
    /// Object id of an AD domain or Entra tenant (see `/environments`).
    #[serde(default)]
    env: Option<String>,
}

/// The graph `a`'s node ids belong to. When an ingest installed another one
/// since, 202 like [`ready`]: its analysis is on the way.
fn loaded_for<'a>(st: &'a AppState, who: &Principal, generation: u64) -> Result<crate::view::ViewRef<'a>, ApiError> {
    let l = crate::view::loaded(st, who)?;
    if l.generation != generation {
        return Err(ApiError::raw(StatusCode::ACCEPTED, json!({"status": "computing", "progress": 0})));
    }
    Ok(l)
}

/// Findings of `a`, restricted to environment `env` when given.
pub(crate) fn scoped_findings(st: &AppState, who: &Principal, a: &AnalysisResult, env: Option<&str>) -> Result<(Vec<FindingResult>, Option<crate::env::EnvInfo>), ApiError> {
    let Some(env) = env.filter(|e| !e.is_empty()) else {
        return Ok((a.findings.clone(), None));
    };
    let l = loaded_for(st, who, a.generation)?;
    let envs = crate::env::of_loaded(&l);
    let ix = envs.index(env).ok_or_else(|| ApiError::not_found(format!("no domain or tenant '{env}'")))?;
    Ok((crate::env::scope(&a.findings, &envs, ix), Some(envs.list[ix as usize].clone())))
}

pub async fn environments(State(st): St, Extension(who): Extension<Principal>) -> Result<Json<Value>, ApiError> {
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st2, &who)?;
        let mut list = crate::env::of_loaded(&l).list.clone();
        list.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
        Ok(Json(json!(list)))
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))?
}

pub async fn findings(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<EnvQ>) -> Response {
    match ready(&st, &who) {
        Err(r) => r,
        Ok(a) => {
            let st2 = st.clone();
            let scoped = tokio::task::spawn_blocking(move || {
                let (list, env) = scoped_findings(&st2, &who, &a, q.env.as_deref())?;
                // Acceptances of the items listed here, not of the whole graph.
                let l = loaded_for(&st2, &who, a.generation)?;
                let acc = crate::risk::active_for(&st2, &list, &l.graph);
                let all = crate::risk::active_items(&st2);
                let items: std::collections::BTreeMap<&str, usize> = list
                    .iter()
                    .filter_map(|f| all.get(f.def.id).map(|m| (f.def.id, f.item_labels(&l.graph).iter().filter(|(k, _)| m.contains_key(k)).count())))
                    .collect();
                Ok::<_, ApiError>((a, list, env, acc, items))
            })
            .await;
            let (a, list, env, acc, items) = match scoped {
                Ok(Ok(x)) => x,
                Ok(Err(e)) => return e.into_response(),
                Err(e) => return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            };
            let open: Vec<FindingResult> = list.iter().filter(|f| !acc.contains_key(f.def.id)).cloned().collect();
            let rows: Vec<Value> = list
                .iter()
                .map(|f| {
                    let mut v = finding_json(f, acc.get(f.def.id));
                    v["accepted_items"] = json!(items.get(f.def.id).copied().unwrap_or(0));
                    v
                })
                .collect();
            Json(json!({
                "status": "ready",
                "snapshot_id": a.snapshot_id,
                "computed_ms": a.computed_ms,
                "environment": env,
                "summary": severity_counts(&open),
                "summary_all": severity_counts(&list),
                "accepted_count": list.len() - open.len(),
                "not_evaluated": a.not_evaluated.iter().map(|n| json!({"id": n.id, "title": n.title, "error": n.error.message})).collect::<Vec<_>>(),
                "findings": rows,
            }))
            .into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct PageQ {
    offset: Option<usize>,
    limit: Option<usize>,
    top: Option<usize>,
    #[serde(default)]
    env: Option<String>,
}

pub async fn finding(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>, Query(q): Query<PageQ>) -> Response {
    let a = match ready(&st, &who) {
        Err(r) => return r,
        Ok(a) => a,
    };
    let generation = a.generation;
    let unknown = a.not_evaluated.iter().find(|n| n.id == id).map(|n| n.error.message.clone());
    let list = match q.env.as_deref() {
        None | Some("") => a.findings.clone(),
        Some(env) => {
            let st2 = st.clone();
            let env = env.to_string();
            let who = who.clone();
            match tokio::task::spawn_blocking(move || scoped_findings(&st2, &who, &a, Some(&env))).await {
                Ok(Ok((l, _))) => l,
                Ok(Err(e)) => return e.into_response(),
                Err(e) => return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            }
        }
    };
    let Some(f) = list.into_iter().find(|f| f.def.id == id) else {
        if let Some(e) = unknown {
            return ApiError::new(StatusCode::NOT_FOUND, format!("finding '{id}' could not be evaluated: {e}")).into_response();
        }
        return ApiError::new(StatusCode::NOT_FOUND, format!("no finding '{id}' in this snapshot or environment")).into_response();
    };
    let (offset, limit) = (q.offset.unwrap_or(0), q.limit.unwrap_or(100).min(5000));
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || {
        let l = match loaded_for(&st2, &who, generation) {
            Ok(l) => l,
            Err(e) => return e.into_response(),
        };
        let g = &l.graph;
        let mut v = finding_json(&f, crate::risk::active_for(&st2, std::slice::from_ref(&f), g).get(f.def.id));
        let item_acc = crate::risk::active_items(&st2).remove(f.def.id).unwrap_or_default();
        let accepted_item = |key: &str| item_acc.get(key).map(|a| json!(a)).unwrap_or(Value::Null);
        type Drawn = (Vec<Value>, Vec<u32>, Vec<(u32, u32, u16)>);
        let (items, gnodes, gedges): Drawn = match &f.items {
            Items::Edges(es) => {
                let page = es.iter().skip(offset).take(limit).map(|&(s, d, k)| {
                    let key = ch_analysis::edge_key(g, (s, d, k));
                    let mut item = json!({"src": node_json(g, s), "dst": node_json(g, d), "kind": g.edge_kind_name(k), "key": key, "accepted": accepted_item(&key)});
                    if let Some(c) = ch_model::fix_caution(g.edge_kind_name(k), g.name(s)) {
                        item["caution"] = json!(c);
                    }
                    item
                });
                let drawn: Vec<_> = es.iter().take(500).copied().collect();
                let mut ns: Vec<u32> = drawn.iter().flat_map(|e| [e.0, e.1]).collect();
                ns.sort_unstable();
                ns.dedup();
                (page.collect(), ns, drawn)
            }
            Items::Nodes(ns) => {
                let page = ns.iter().skip(offset).take(limit).map(|&n| {
                    let mut item = json!({"node": node_json(g, n), "key": g.oid(n), "accepted": accepted_item(g.oid(n))});
                    let (fix, real) = node_fix(g, f.def.id, n);
                    if !fix.is_empty() {
                        let edge = |&(s, d, k): &(u32, u32, &str)| json!({"src": node_json(g, s), "dst": node_json(g, d), "kind": k});
                        item["fix"] = Value::Array(fix.iter().map(edge).collect());
                        // Real edges only: the fix list simulates removing them.
                        item["fix_edges"] = Value::Array(fix.iter().filter(|_| real).map(edge).collect());
                    }
                    item
                });
                (page.collect(), ns.iter().take(500).copied().collect(), Vec::new())
            }
        };
        v["total"] = json!(f.items.len());
        v["items"] = Value::Array(items);
        v["graph"] = json!({
            "nodes": gnodes.iter().map(|&n| node_json(g, n)).collect::<Vec<_>>(),
            "edges": gedges.iter().map(|&(s, d, k)| json!({"src": s, "dst": d, "kind": g.edge_kind_name(k)})).collect::<Vec<_>>(),
            "paths": [], "truncated": f.items.len() > 500, "elapsed_ms": 0.0,
        });
        Json(v).into_response()
    })
    .await
    .unwrap_or_else(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response())
}

// ---------------------------------------------------------------- zones

const PALETTE: &[&str] = &["#e5484d", "#f76b15", "#ffc53d", "#30a46c", "#12a594", "#0090ff", "#6e56cf", "#d6409f"];

/// Time a zone's selector may run: it holds the graph, and every zone list,
/// report and plan waits for it.
const ZONE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// A selector that failed is not tried again for this long.
const ZONE_RETRY: std::time::Duration = std::time::Duration::from_secs(300);

pub(crate) fn zone_members(st: &AppState, l: &crate::state::Loaded, zone: &str) -> Result<Arc<Vec<u32>>, ApiError> {
    let (g, generation) = (&l.graph, l.cache_key());
    if zone == TIER0_ZONE {
        return Ok(Arc::new(g.nodes_with_flag(flags::TIER0)));
    }
    let failed = |e: &str| ApiError::new(StatusCode::BAD_REQUEST, e.to_string());
    match st.zone_cache.lock().get(&(generation, zone.to_string())) {
        Some(Ok(m)) => return Ok(m.clone()),
        Some(Err((e, at))) if at.elapsed() < ZONE_RETRY => return Err(failed(e)),
        _ => {}
    }
    // Objects revoked in zone review stay out of the zone.
    let revoked = crate::zonereview::revoked(st, zone);
    let (def, res) = zone_selector_run(st, g, zone)?;
    crate::state::at(st, "zone-selector");
    let res = res.map(|mut nodes| {
        if !revoked.is_empty() {
            nodes.retain(|&n| !revoked.contains(&g.oid(n).to_ascii_uppercase()));
        }
        Arc::new(nodes)
    });
    // Edited while the selector ran: this result is not the zone's any more.
    let current = st.zones.lock().iter().any(|z| z.id == zone && z.selector == def.selector && z.objects == def.objects);
    if !current {
        return res.map_err(|e| failed(&e));
    }
    let mut cache = st.zone_cache.lock();
    // Reviewed meanwhile: a review saves its decision, then clears this cache.
    if crate::zonereview::revoked(st, zone) != revoked {
        return res.map_err(|e| failed(&e));
    }
    cache.retain(|(key, _), _| crate::state::key_generation(*key) == crate::state::key_generation(generation));
    if cache.len() > 512 {
        cache.clear();
    }
    cache.insert((generation, zone.to_string()), res.clone().map_err(|e| (e, Instant::now())));
    res.map_err(|e| failed(&e))
}

/// Everything a custom zone's selector matches plus the objects added by
/// hand that are in the graph, sorted, before zone review.
pub(crate) fn zone_selector_matches(st: &AppState, g: &Graph, zone: &str) -> Result<Vec<u32>, ApiError> {
    zone_selector_run(st, g, zone)?.1.map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))
}

/// The zone as it was read, and what its selector matched or why it failed.
#[allow(clippy::type_complexity)]
fn zone_selector_run(st: &AppState, g: &Graph, zone: &str) -> Result<(ZoneDef, Result<Vec<u32>, String>), ApiError> {
    let def = st.zones.lock().iter().find(|z| z.id == zone).cloned().ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no zone '{zone}'")))?;
    let mut nodes = match run_selector(g, &def.selector, ZONE_TIMEOUT) {
        Ok(n) => n,
        Err(e) => return Ok((def, Err(e))),
    };
    nodes.extend(def.objects.iter().filter_map(|o| node_by_oid(g, o)));
    nodes.sort_unstable();
    nodes.dedup();
    Ok((def, Ok(nodes)))
}

fn run_selector(g: &Graph, selector: &str, timeout: std::time::Duration) -> Result<Vec<u32>, String> {
    if selector.trim().is_empty() {
        return Ok(Vec::new());
    }
    ch_query::run_capped(g, selector, usize::MAX, 50_000_000, &ch_query::Cancel::new(Some(timeout))).map(|r| r.nodes).map_err(|e| format!("zone selector: {e}"))
}

/// The node with exactly this object id (case-insensitive), not a name match.
fn node_by_oid(g: &Graph, oid: &str) -> Option<u32> {
    g.lookup(oid).filter(|&n| g.oid(n).eq_ignore_ascii_case(oid.trim()))
}

/// Most objects a zone can hold by hand.
const MAX_ZONE_OBJECTS: usize = 10_000;

/// Trimmed, upper-cased, deduplicated object ids; `400` on empty or overlong ones.
fn clean_oids(oids: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::with_capacity(oids.len());
    for o in oids {
        let o = o.trim();
        if o.is_empty() || o.len() > 256 {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "object ids must be 1-256 characters"));
        }
        out.push(o.to_ascii_uppercase());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// `400` if any of `oids` is not in the loaded graph (no check without one).
fn check_known(st: &AppState, oids: &[String]) -> Result<(), ApiError> {
    let guard = st.graph.read_recursive();
    let Some(l) = guard.as_ref() else { return Ok(()) };
    let unknown: Vec<&str> = oids.iter().filter(|o| node_by_oid(&l.graph, o).is_none()).map(String::as_str).take(5).collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::BAD_REQUEST, format!("not in the graph: {}", unknown.join(", "))))
    }
}

/// Largest zone weight.
pub(crate) const MAX_ZONE_WEIGHT: u32 = 100;

/// A zone's weight in cross-zone remediation plans (default 1).
pub(crate) fn zone_weight(st: &AppState, id: &str) -> u32 {
    st.zone_weights.lock().get(id).copied().unwrap_or(1)
}

fn check_weight(w: u32) -> Result<u32, ApiError> {
    if w > MAX_ZONE_WEIGHT {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("weight must be 0-{MAX_ZONE_WEIGHT}")));
    }
    Ok(w)
}

/// Store a zone's weight (1 is the default and is not stored).
fn store_weight(st: &AppState, id: &str, w: Option<u32>) -> Result<(), ApiError> {
    let mut m = st.zone_weights.lock();
    match w {
        Some(1) | None => m.remove(id),
        Some(w) => m.insert(id.to_string(), w),
    };
    store_json(&st.zone_weights_path(), &*m)?;
    Ok(())
}

fn zone_json(st: &AppState, z: Option<&ZoneDef>) -> Value {
    let guard = st.graph.read_recursive();
    zone_json_in(st, guard.as_ref(), z)
}

/// A zone as seen in `l` (the loaded graph or an environment view). In a
/// view, objects added by hand that are not part of it are left out.
fn zone_json_in(st: &AppState, l: Option<&crate::state::Loaded>, z: Option<&ZoneDef>) -> Value {
    let id = z.map(|z| z.id.as_str()).unwrap_or(TIER0_ZONE);
    let members = l.map(|l| zone_members(st, l, id));
    let error = members.as_ref().and_then(|m| m.as_ref().err()).map(|e| e.message().to_string());
    let count = members.and_then(|m| m.ok()).map(|m| m.len());
    let visible = |o: &String| l.is_none_or(|l| l.scope == 0 || node_by_oid(&l.graph, o).is_some());
    let objects: Vec<&String> = z.map(|z| z.objects.iter().filter(|o| visible(o)).collect()).unwrap_or_default();
    let weight = zone_weight(st, id);
    match z {
        None => json!({"id": TIER0_ZONE, "name": "Tier Zero", "description": "Objects tagged Tier Zero by ingest rules and operator marks.",
                       "selector": "MATCH (t {tier0:true}) RETURN t", "color": "#e5484d", "builtin": true, "member_count": count.unwrap_or(0),
                       "weight": weight, "objects": []}),
        Some(z) => json!({"id": z.id, "name": z.name, "description": z.description, "selector": z.selector, "color": z.color,
                          "builtin": false, "member_count": count.unwrap_or(0), "weight": weight, "objects": objects, "error": error}),
    }
}

pub async fn list_zones(State(st): St, Extension(who): Extension<Principal>) -> Json<Value> {
    let st2 = st.clone();
    let v = tokio::task::spawn_blocking(move || {
        let zones = st2.zones.lock().clone();
        let l = crate::view::loaded(&st2, &who).ok();
        let l = l.as_deref();
        let mut out = vec![zone_json_in(&st2, l, None)];
        out.extend(zones.iter().map(|z| zone_json_in(&st2, l, Some(z))));
        Value::Array(out)
    })
    .await
    .unwrap_or(Value::Null);
    Json(v)
}

#[derive(Deserialize)]
pub struct ZoneReq {
    name: String,
    description: Option<String>,
    /// May be empty when the zone has objects added by hand.
    #[serde(default)]
    selector: String,
    color: Option<String>,
    /// Weight in cross-zone remediation plans (0-100; unchanged if absent).
    weight: Option<u32>,
    /// Objects added by hand: on create, the initial set (certified); on
    /// update, replaces the set (unchanged if absent).
    objects: Option<Vec<String>>,
}

fn validate_zone(r: &ZoneReq) -> Result<(), ApiError> {
    if let Some(w) = r.weight {
        check_weight(w)?;
    }
    if r.name.trim().is_empty() || r.name.len() > 100 {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "name must be 1-100 characters"));
    }
    if let Some(c) = &r.color {
        let ok = c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit());
        if !ok {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "color must be #rrggbb"));
        }
    }
    if r.objects.as_ref().is_some_and(|o| o.len() > MAX_ZONE_OBJECTS) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("at most {MAX_ZONE_OBJECTS} objects added by hand")));
    }
    if r.selector.trim().is_empty() {
        return Ok(());
    }
    ch_query::parse_syntax(&r.selector).map(|_| ()).map_err(|e| {
        crate::api::ApiError::raw(StatusCode::BAD_REQUEST, json!({"error": e.message, "position": e.position, "code": e.code}))
    })
}

pub async fn create_zone(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<ZoneReq>) -> Result<Json<Value>, ApiError> {
    validate_zone(&r)?;
    let objects = clean_oids(r.objects.as_deref().unwrap_or_default())?;
    check_known(&st, &objects)?;
    let z = {
        let mut zones = st.zones.lock();
        let z = ZoneDef {
            id: format!("z-{}", crate::auth::random_hex(6)),
            name: r.name.trim().to_string(),
            description: r.description.unwrap_or_default(),
            selector: r.selector.trim().to_string(),
            color: r.color.unwrap_or_else(|| PALETTE[(zones.len() + 1) % PALETTE.len()].to_string()),
            objects,
        };
        zones.push(z.clone());
        store_json(&st.zones_path(), &*zones)?;
        z
    };
    if !z.objects.is_empty() {
        crate::zonereview::set_status(&st, &z.id, &z.objects, Some("certified"), &who.username, "added by hand")?;
    }
    if r.weight.is_some() {
        store_weight(&st, &z.id, r.weight)?;
    }
    let st2 = st.clone();
    Ok(Json(tokio::task::spawn_blocking(move || zone_json(&st2, Some(&z))).await.unwrap_or(Value::Null)))
}

pub async fn update_zone(State(st): St, Path(id): Path<String>, Json(r): Json<ZoneReq>) -> Result<Json<Value>, ApiError> {
    if id == TIER0_ZONE {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "the Tier Zero zone is built in; change it with Tier Zero marks"));
    }
    validate_zone(&r)?;
    let objects = r.objects.as_deref().map(clean_oids).transpose()?;
    let z = {
        let mut zones = st.zones.lock();
        let z = zones.iter_mut().find(|z| z.id == id).ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no zone '{id}'")))?;
        z.name = r.name.trim().to_string();
        z.description = r.description.unwrap_or_default();
        z.selector = r.selector.trim().to_string();
        if let Some(o) = objects {
            z.objects = o;
        }
        if let Some(c) = r.color {
            z.color = c;
        }
        let out = z.clone();
        store_json(&st.zones_path(), &*zones)?;
        out
    };
    if r.weight.is_some() {
        store_weight(&st, &id, r.weight)?;
    }
    st.zone_cache.lock().retain(|(_, zid), _| *zid != id);
    let st2 = st.clone();
    Ok(Json(tokio::task::spawn_blocking(move || zone_json(&st2, Some(&z))).await.unwrap_or(Value::Null)))
}

pub async fn delete_zone(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let mut zones = st.zones.lock();
    let before = zones.len();
    zones.retain(|z| z.id != id);
    if zones.len() == before {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no zone '{id}'")));
    }
    store_json(&st.zones_path(), &*zones)?;
    drop(zones);
    crate::zonereview::forget_zone(&st, &id)?;
    st.zone_cache.lock().retain(|(_, zid), _| *zid != id);
    if st.zone_weights.lock().contains_key(&id) {
        store_weight(&st, &id, None)?;
    }
    Ok(Json(json!({})))
}

#[derive(Deserialize)]
pub struct ZoneObjectsReq {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

/// `POST /zones/{id}/objects`: add objects to a zone by hand (certified in
/// zone review) or remove hand-added ones (their decision is cleared, so an
/// object the selector still matches stays, as pending).
pub async fn zone_objects(
    State(st): St,
    Extension(who): Extension<Principal>,
    Path(id): Path<String>,
    Json(r): Json<ZoneObjectsReq>,
) -> Result<Json<Value>, ApiError> {
    if id == TIER0_ZONE {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "add objects to Tier Zero with Mark Tier Zero"));
    }
    let (add, remove) = (clean_oids(&r.add)?, clean_oids(&r.remove)?);
    if add.is_empty() && remove.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "nothing to add or remove"));
    }
    check_known(&st, &add)?;
    let (added, removed) = {
        let mut zones = st.zones.lock();
        let z = zones.iter_mut().find(|z| z.id == id).ok_or_else(|| ApiError::not_found(format!("no zone '{id}'")))?;
        let added: Vec<String> = add.iter().filter(|o| !z.objects.contains(o)).cloned().collect();
        let removed: Vec<String> = remove.iter().filter(|o| z.objects.contains(o) && !add.contains(o)).cloned().collect();
        if z.objects.len() + added.len() - removed.len() > MAX_ZONE_OBJECTS {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("at most {MAX_ZONE_OBJECTS} objects added by hand")));
        }
        z.objects.retain(|o| !removed.contains(o));
        z.objects.extend(added.iter().cloned());
        z.objects.sort();
        store_json(&st.zones_path(), &*zones)?;
        (added, removed)
    };
    // Re-adding a revoked object certifies it again.
    let certify: Vec<String> = add.clone();
    if !certify.is_empty() {
        crate::zonereview::set_status(&st, &id, &certify, Some("certified"), &who.username, "added by hand")?;
    }
    if !removed.is_empty() {
        crate::zonereview::set_status(&st, &id, &removed, None, &who.username, "")?;
    }
    st.zone_cache.lock().retain(|(_, zid), _| *zid != id);
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || {
        // Removed objects the selector still matches stay in the zone.
        let still: Vec<String> = {
            let guard = st2.graph.read_recursive();
            match guard.as_ref() {
                Some(l) => {
                    let m = zone_selector_matches(&st2, &l.graph, &id).unwrap_or_default();
                    removed.iter().filter(|o| node_by_oid(&l.graph, o).is_some_and(|n| m.binary_search(&n).is_ok())).cloned().collect()
                }
                None => Vec::new(),
            }
        };
        let z = st2.zones.lock().iter().find(|z| z.id == id).cloned();
        Json(json!({"zone": zone_json(&st2, z.as_ref()), "added": added.len(), "removed": removed.len(), "still_matched": still}))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Deserialize)]
pub struct WeightReq {
    weight: u32,
}

/// `PUT /zones/{id}/weight`: set a zone's weight (Tier Zero included).
pub async fn set_zone_weight(State(st): St, Path(id): Path<String>, Json(r): Json<WeightReq>) -> Result<Json<Value>, ApiError> {
    let w = check_weight(r.weight)?;
    if id != TIER0_ZONE && !st.zones.lock().iter().any(|z| z.id == id) {
        return Err(ApiError::not_found(format!("no zone '{id}'")));
    }
    store_weight(&st, &id, Some(w))?;
    Ok(Json(json!({"id": id, "weight": w})))
}

async fn with_zone<T: Send + 'static>(
    st: Arc<AppState>,
    who: Principal,
    zone: String,
    f: impl FnOnce(&Graph, &[u32]) -> Result<T, ApiError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st, &who)?;
        let members = zone_members(&st, &l, &zone)?;
        f(&l.graph, &members)
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

pub async fn zone_members_api(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>, Query(q): Query<PageQ>) -> Result<Json<Value>, ApiError> {
    let (offset, limit) = (q.offset.unwrap_or(0), q.limit.unwrap_or(200).min(20_000));
    // Tier Zero members say why they are Tier Zero.
    let marked: Option<HashSet<String>> = (id == TIER0_ZONE).then(|| st.marks.lock().tier0_add.iter().map(|o| o.to_ascii_uppercase()).collect());
    with_zone(st, who, id, move |g, m| {
        let item = |n: u32| {
            let mut v = node_json(g, n);
            if let Some(marked) = &marked {
                let reason = if marked.contains(&g.oid(n).to_ascii_uppercase()) {
                    Some("Marked Tier Zero by an operator.".to_string())
                } else {
                    ch_ingest::postprocess::tier0_reason(g, n)
                };
                v["tier0_reason"] = json!(reason);
                v["tier0_derived"] = json!(g.has_flag(n, flags::TIER0_DERIVED));
            }
            v
        };
        Ok(Json(json!({"total": m.len(), "items": m.iter().skip(offset).take(limit).map(|&n| item(n)).collect::<Vec<_>>()})))
    })
    .await
}

pub async fn zone_exposure(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>, Query(q): Query<PageQ>) -> Result<Json<Value>, ApiError> {
    let top = q.top.unwrap_or(25).min(1000);
    let unified = st.settings.lock().analysis.unified_tier0;
    with_zone(st, who, id, move |g, m| {
        let t = Instant::now();
        let f = EdgeFilter::traversable(g).unified_tier0(unified);
        let rep = exposure_in(g, &f, m, &Removal::default(), top);
        // Flow counts shortest paths through an edge; most of those principals
        // have other routes. `cut` is what removing the edge alone changes:
        // the principals that lose every path into the zone. Same edge rule
        // as the exposure above.
        let cuts = crate::api::choke_cuts(g, m, &rep, top.min(crate::api::CHOKE_CUT_MAX), |s, d, k| f.permits(g, s, d, k));
        let mut out = crate::api::tier0_json(g, &rep, top, 0.0);
        crate::api::add_cuts(&mut out, &cuts);
        out["elapsed_ms"] = json!(t.elapsed().as_secs_f64() * 1e3);
        Ok(Json(out))
    })
    .await
}

#[derive(Deserialize)]
pub struct IdsReq {
    ids: Vec<u32>,
}

/// Zone ids each node belongs to: `{"<node id>": ["tier0", "z-…"]}` (max 20000 ids).
pub async fn zone_membership(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<IdsReq>) -> Result<Json<Value>, ApiError> {
    let st2 = st.clone();
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st2, &who)?;
        let l: &crate::state::Loaded = &l;
        let mut ids: Vec<String> = vec![TIER0_ZONE.to_string()];
        ids.extend(st2.zones.lock().iter().map(|z| z.id.clone()));
        let wanted: Vec<u32> = r.ids.into_iter().take(20_000).collect();
        let mut out = serde_json::Map::new();
        for zid in &ids {
            let members = zone_members(&st2, l, zid)?;
            for &n in &wanted {
                // Member lists are sorted (Tier Zero via an ordered parallel scan).
                if members.binary_search(&n).is_ok() {
                    out.entry(n.to_string()).or_insert_with(|| json!([])).as_array_mut().expect("array").push(json!(zid));
                }
            }
        }
        Ok(Json(Value::Object(out)))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

#[derive(Deserialize)]
pub struct InvolvingQ {
    node: u32,
}

/// Findings whose items involve a node: `[{"id","title","severity","items": n}]`.
pub async fn findings_involving(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<InvolvingQ>) -> Response {
    let a = match ready(&st, &who) {
        Err(r) => return r,
        Ok(a) => a,
    };
    let out: Vec<Value> = a
        .findings
        .iter()
        .filter_map(|f| {
            let n = match &f.items {
                Items::Edges(es) => es.iter().filter(|e| e.0 == q.node || e.1 == q.node).count(),
                Items::Nodes(ns) => ns.iter().filter(|&&x| x == q.node).count(),
            };
            (n > 0).then(|| json!({"id": f.def.id, "title": f.def.title, "severity": f.def.severity, "items": n}))
        })
        .collect();
    Json(Value::Array(out)).into_response()
}

// ------------------------------------------------------------- simulate

#[derive(Deserialize)]
pub struct EdgeRef {
    src: u32,
    dst: u32,
    kind: String,
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SimReq {
    zone: Option<String>,
    remove_edges: Vec<EdgeRef>,
    remove_kinds: Vec<String>,
    remove_nodes: Vec<u32>,
    add_targets: Vec<u32>,
}

fn summary(r: &ch_engine::Tier0Report) -> Value {
    json!({"exposed_principals": r.exposed_principals, "total_principals": r.total_principals, "exposure": r.exposure, "max_depth": r.max_depth})
}

pub async fn simulate_api(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<SimReq>) -> Result<Json<Value>, ApiError> {
    let zone = r.zone.clone().unwrap_or_else(|| TIER0_ZONE.into());
    let unified = st.settings.lock().analysis.unified_tier0;
    with_zone(st, who, zone, move |g, members| {
        let t = Instant::now();
        let kind = |k: &str| g.edge_kind_id(k).ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, format!("unknown edge kind '{k}'")));
        let mut removal = Removal::default();
        for e in &r.remove_edges {
            removal.edges.insert((e.src, e.dst, kind(&e.kind)?));
        }
        for k in &r.remove_kinds {
            removal.kinds.insert(kind(k)?);
        }
        removal.nodes.extend(r.remove_nodes.iter().copied());
        let add: Vec<u32> = r.add_targets.iter().copied().filter(|&i| (i as usize) < g.node_count()).collect();
        let s = simulate_in(g, &EdgeFilter::traversable(g).unified_tier0(unified), members, &add, &removal);
        Ok(Json(json!({
            "before": summary(&s.before), "after": summary(&s.after),
            "reduction": s.reduction, "reduction_percent": s.reduction_percent,
            "elapsed_ms": t.elapsed().as_secs_f64() * 1e3,
        })))
    })
    .await
}

#[derive(Deserialize)]
pub struct PlanReq {
    zone: Option<String>,
    steps: Option<usize>,
    #[serde(default)]
    fixed_kinds: Vec<String>,
    protect_target_membership: Option<bool>,
    /// Honour the `fix_cost` node property (default true).
    respect_fix_cost: Option<bool>,
    /// Propose fixes that need no maintenance window first.
    #[serde(default)]
    live_first: bool,
    /// Plan across every zone at once, by zone weight (`zone` is ignored).
    #[serde(default)]
    weighted: bool,
    /// Weights for this plan only, by zone id; others use the stored weight.
    #[serde(default)]
    weights: BTreeMap<String, u32>,
    timeout_ms: Option<u64>,
}

impl PlanReq {
    fn options(&self, g: &Graph) -> Result<PlanOptions, ApiError> {
        let mut fixed = Vec::new();
        for k in &self.fixed_kinds {
            fixed.push(g.edge_kind_id(k).ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, format!("unknown edge kind '{k}'")))?);
        }
        Ok(PlanOptions {
            steps: self.steps.unwrap_or(10).clamp(1, 50),
            fixed_kinds: fixed,
            protect_target_membership: self.protect_target_membership.unwrap_or(true),
            node_cost: if self.respect_fix_cost.unwrap_or(true) { fix_costs(g) } else { None },
            live_first: self.live_first,
        })
    }
    fn cancel(&self) -> ch_query::Cancel {
        ch_query::Cancel::new(Some(std::time::Duration::from_millis(self.timeout_ms.unwrap_or(120_000).clamp(1000, 600_000))))
    }
}

fn plan_edges_json(g: &Graph, edges: &[ch_analysis::EdgeKey]) -> Value {
    edges.iter().take(50).map(|&(a, b, k)| json!({"src": node_json(g, a), "dst": node_json(g, b), "kind": g.edge_kind_name(k)})).collect()
}

fn levers_json(levers: &[ch_analysis::simulate::Lever]) -> Value {
    levers
        .iter()
        .map(|l| {
            json!({
                "kind": l.kind, "edges": l.edges, "principals_cut": l.principals_cut, "percent": l.percent,
                "action": ch_analysis::report::lever_action(&l.kind),
            })
        })
        .collect()
}

/// `GET /zones/{id}/levers`: the kinds of access whose removal everywhere
/// cuts the most exposure into the zone (the remediation plan's `levers`,
/// without the plan).
pub async fn zone_levers(State(st): St, Extension(who): Extension<Principal>, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let unified = st.settings.lock().analysis.unified_tier0;
    with_zone(st, who, id, move |g, members| {
        let t = Instant::now();
        let levers = ch_analysis::simulate::kind_levers_in(g, &EdgeFilter::traversable(g).unified_tier0(unified), members, 5);
        Ok(Json(json!({"levers": levers_json(&levers), "elapsed_ms": t.elapsed().as_secs_f64() * 1e3})))
    })
    .await
}

pub async fn plan_api(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<PlanReq>) -> Result<Json<Value>, ApiError> {
    if r.weighted {
        return plan_weighted_api(st, who, r).await;
    }
    let zone = r.zone.clone().unwrap_or_else(|| TIER0_ZONE.into());
    let unified = st.settings.lock().analysis.unified_tier0;
    with_zone(st, who, zone, move |g, members| {
        let t = Instant::now();
        let opts = r.options(g)?;
        let f = EdgeFilter::traversable(g).unified_tier0(unified);
        let p = plan_in(g, &f, members, &opts, &r.cancel());
        let levers = ch_analysis::simulate::kind_levers_in(g, &f, members, 5);
        Ok(Json(json!({
            "baseline": p.baseline,
            "truncated": p.truncated,
            "levers": levers_json(&levers),
            "steps": p.steps.iter().map(|s| json!({
                "node": node_json(g, s.node),
                "edges": plan_edges_json(g, &s.edges),
                "edge_count": s.edges.len(),
                "principals_cut": s.principals_cut,
                "exposed_after": s.exposed_after,
                "cumulative_reduction_percent": s.cumulative_reduction_percent,
                "needs_window": s.needs_window,
            })).collect::<Vec<_>>(),
            "elapsed_ms": t.elapsed().as_secs_f64() * 1e3,
        })))
    })
    .await
}

/// Cross-zone plan: every zone with a weight above 0, scored by weight.
async fn plan_weighted_api(st: Arc<AppState>, who: Principal, r: PlanReq) -> Result<Json<Value>, ApiError> {
    for &w in r.weights.values() {
        check_weight(w)?;
    }
    let zones = st.zones.lock().clone();
    let mut list: Vec<(String, String, String)> = vec![(TIER0_ZONE.into(), "Tier Zero".into(), "#e5484d".into())];
    list.extend(zones.into_iter().map(|z| (z.id, z.name, z.color)));
    if let Some(id) = r.weights.keys().find(|id| !list.iter().any(|z| &z.0 == *id)) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, format!("no zone '{id}'")));
    }
    let weights: Vec<u32> = list.iter().map(|z| r.weights.get(&z.0).copied().unwrap_or_else(|| zone_weight(&st, &z.0))).collect();
    if weights.iter().all(|&w| w == 0) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "every zone has weight 0"));
    }
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st, &who)?;
        let l: &crate::state::Loaded = &l;
        let g = &l.graph;
        let t = Instant::now();
        // Weight-0 zones are left out (their members are not resolved).
        let used: Vec<usize> = (0..list.len()).filter(|&i| weights[i] > 0).collect();
        let mut members = Vec::with_capacity(used.len());
        for &i in &used {
            members.push(zone_members(&st, l, &list[i].0)?);
        }
        let wz: Vec<WeightedZone> = used.iter().zip(&members).map(|(&i, m)| WeightedZone { weight: weights[i], targets: m }).collect();
        let opts = r.options(g)?;
        let p = plan_weighted_in(g, &attack_filter(&st, g), &wz, &opts, &r.cancel());
        Ok(Json(json!({
            "weighted": true,
            "baseline": p.baseline,
            "truncated": p.truncated,
            "zones": used.iter().zip(&p.zone_baselines).map(|(&i, b)| json!({
                "id": list[i].0, "name": list[i].1, "color": list[i].2, "weight": weights[i], "baseline": b,
            })).collect::<Vec<_>>(),
            "excluded_zones": (0..list.len()).filter(|&i| weights[i] == 0).map(|i| list[i].0.clone()).collect::<Vec<_>>(),
            "steps": p.steps.iter().map(|s| json!({
                "node": node_json(g, s.node),
                "edges": plan_edges_json(g, &s.edges),
                "edge_count": s.edges.len(),
                "score": s.score,
                "score_after": s.score_after,
                "principals_cut": s.zones.iter().map(|z| z.principals_cut).sum::<u64>(),
                "exposed_after": s.zones.iter().map(|z| z.exposed_after).sum::<u64>(),
                "cumulative_reduction_percent": s.cumulative_reduction_percent,
                "needs_window": s.needs_window,
                "zones": used.iter().zip(&s.zones).map(|(&i, z)| json!({
                    "id": list[i].0, "principals_cut": z.principals_cut, "exposed_after": z.exposed_after,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "elapsed_ms": t.elapsed().as_secs_f64() * 1e3,
        })))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

// -------------------------------------------------------------- posture

pub async fn posture(State(st): St) -> Json<Value> {
    let history = crate::posture::history(&st);
    Json(serde_json::to_value(history).unwrap_or(Value::Null))
}

/// `GET /tiers`: computers and enabled accounts per tier of the AD tier model
/// (Tier Zero flag plus the Tier 1 / Tier 2 flags ingest sets).
pub async fn tiers(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let l = crate::view::loaded(&st, &who)?;
        let g = &l.graph;
        let (mut c0, mut c1, mut c2, mut cn) = (0u64, 0u64, 0u64, 0u64);
        let (mut a0, mut a1, mut a2, mut both) = (0u64, 0u64, 0u64, 0u64);
        for (i, &f) in g.flags_column().iter().enumerate() {
            if f & flags::ENABLED == 0 {
                continue;
            }
            let (t0, t1, t2) = (f & flags::TIER0 != 0, f & flags::TIER1 != 0, f & flags::TIER2 != 0);
            match g.kind(i as u32) {
                ch_model::NodeKind::Computer => match (t0, t1, t2) {
                    (true, _, _) => c0 += 1,
                    (_, true, _) => c1 += 1,
                    (_, _, true) => c2 += 1,
                    _ => cn += 1,
                },
                ch_model::NodeKind::User => match (t0, t1, t2) {
                    (true, _, _) => a0 += 1,
                    (_, true, true) => both += 1,
                    (_, true, _) => a1 += 1,
                    (_, _, true) => a2 += 1,
                    _ => {}
                },
                _ => {}
            }
        }
        Ok(Json(json!({
            "tiered": c1 + c2 > 0,
            "computers": {"tier0": c0, "tier1": c1, "tier2": c2, "untiered": cn},
            "accounts": {"tier0": a0, "tier1": a1, "tier2": a2, "tier1_and_tier2": both},
        })))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

/// `GET /pqc` — post-quantum readiness of the certification authorities
/// (forest-wide; not available to environment-scoped users).
pub async fn pqc(State(st): St) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let guard = st.graph.read_recursive();
        let l = guard.as_ref().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "no graph loaded yet"))?;
        let g = &l.graph;
        let inv = ch_analysis::crypto::ca_inventory(g);
        let cas: Vec<Value> = inv
            .iter()
            .flatten()
            .map(|c| {
                let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
                if let Some(o) = v.as_object_mut() {
                    o.remove("node");
                    o.insert("objectid".into(), json!(g.oid(c.node)));
                    o.insert("status_label".into(), json!(c.status.label()));
                    o.insert("expires".into(), json!(c.not_after.map(ch_analysis::crypto::date)));
                }
                v
            })
            .collect();
        Ok(Json(json!({
            "key_data": inv.is_some(),
            "cas": cas,
            "deprecated_after": "2030-12-31",
            "disallowed_after": "2035-12-31",
        })))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

#[derive(Deserialize)]
pub struct DiffQ {
    from: String,
    to: String,
}

fn valid_snapshot_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub async fn posture_diff(State(st): St, Query(q): Query<DiffQ>) -> Result<Json<Value>, ApiError> {
    if !valid_snapshot_id(&q.from) || !valid_snapshot_id(&q.to) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid snapshot id"));
    }
    let history = crate::posture::history(&st);
    let load = |id: &str| -> Result<SnapshotItems, ApiError> {
        let p = st.snapshot_items_path(id);
        if !p.exists() {
            return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no snapshot '{id}'")));
        }
        Ok(match history.iter().position(|s| s.snapshot_id == id) {
            Some(at) => crate::posture::items(&st, &history, at),
            None => load_json(&p),
        })
    };
    let (a, b) = (load(&q.from)?, load(&q.to)?);
    let kinds = |id: &str| history.iter().find(|s| s.snapshot_id == id).map(|s| s.kinds.clone()).unwrap_or_default();
    let drops = ch_analysis::posture::data_drops(&kinds(&q.from), &kinds(&q.to));
    Ok(Json(json!({"from": q.from, "to": q.to, "data_drops": drops, "findings": ch_analysis::posture::diff_with_data(&a, &b, &drops, 200)})))
}

/// One finding over the posture history: item count per snapshot (oldest
/// first) and the items that appeared / disappeared in the latest change.
pub async fn finding_history(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    if !ch_analysis::findings::CATALOG.iter().any(|d| d.id == id) {
        return Err(ApiError::not_found(format!("no finding '{id}'")));
    }
    let st2 = st.clone();
    let out = tokio::task::spawn_blocking(move || {
        let history = crate::posture::history(&st2);
        // Snapshots in which it could not be evaluated have no point.
        let unknown = |s: &crate::posture::Recorded| s.not_evaluated.contains(&id);
        let points: Vec<Value> = history
            .iter()
            .filter(|s| !unknown(s))
            .map(|s| json!({"snapshot_id": s.snapshot_id, "created_at": s.created_at, "count": s.finding_counts.get(&id).copied().unwrap_or(0)}))
            .collect();
        // Latest two snapshots with stored items.
        let with_items: Vec<&crate::posture::Recorded> = history.iter().rev().filter(|s| !unknown(s) && st2.snapshot_items_path(&s.snapshot_id).exists()).take(2).collect();
        let change = if let [to, from] = with_items.as_slice() {
            let a: SnapshotItems = load_json(&st2.snapshot_items_path(&from.snapshot_id));
            let b: SnapshotItems = load_json(&st2.snapshot_items_path(&to.snapshot_id));
            let empty = std::collections::BTreeMap::new();
            // Compared as the posture diff does: an upgrade alone changes nothing.
            let nodes = ch_analysis::findings::CATALOG.iter().any(|d| d.id == id && d.kind == ch_analysis::findings::ItemKind::Nodes);
            let items = |s: &'_ SnapshotItems| ch_analysis::posture::as_nodes(s.findings.get(&id).unwrap_or(&empty), nodes).into_owned();
            let (fa, fb) = (items(&a), items(&b));
            let cut = |s: &SnapshotItems, m: &BTreeMap<String, String>| {
                s.truncated.as_ref().map_or(m.len() >= ch_analysis::posture::MAX_ITEMS_PER_FINDING, |t| t.contains(&id))
            };
            let added: Vec<&String> = fb.iter().filter(|(k, _)| !fa.contains_key(*k) && a.covers(&id, k)).map(|(_, l)| l).collect();
            let removed: Vec<&String> = fa.iter().filter(|(k, _)| !fb.contains_key(*k) && b.covers(&id, k)).map(|(_, l)| l).collect();
            json!({
                "from": from.snapshot_id, "to": to.snapshot_id, "from_at": from.created_at, "to_at": to.created_at,
                "added": added.len(), "removed": removed.len(),
                "added_sample": added.iter().take(50).collect::<Vec<_>>(),
                "removed_sample": removed.iter().take(50).collect::<Vec<_>>(),
                // More items than a snapshot keeps: changes among the others are not counted.
                "truncated": cut(&a, &fa) || cut(&b, &fb),
            })
        } else {
            Value::Null
        };
        let not_evaluated: Vec<&str> = history.iter().filter(|s| unknown(s)).map(|s| s.snapshot_id.as_str()).collect();
        json!({"id": id, "points": points, "latest_change": change, "not_evaluated": not_evaluated})
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))?;
    Ok(Json(out))
}

pub async fn delete_snapshot(State(st): St, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    if !valid_snapshot_id(&id) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid snapshot id"));
    }
    let found = crate::posture::change(&st, |history| {
        let before = history.len();
        history.retain(|s| s.snapshot_id != id);
        history.len() != before
    })?;
    if !found {
        return Err(ApiError::new(StatusCode::NOT_FOUND, format!("no snapshot '{id}'")));
    }
    let _ = std::fs::remove_file(st.snapshot_items_path(&id));
    crate::history::remove(&st, &id);
    Ok(Json(json!({})))
}

// --------------------------------------------------------------- report

#[derive(Deserialize)]
pub struct ReportQ {
    /// `html` (default), `pdf`, `md` or `csv`.
    #[serde(default)]
    format: Option<String>,
    /// `full` (default) or `executive` (html, pdf or md).
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    plan_steps: Option<usize>,
    #[serde(default)]
    items: Option<usize>,
    /// `1` to send `Content-Disposition: attachment`.
    #[serde(default)]
    download: Option<u8>,
    /// Restrict findings to one domain / tenant (object id).
    #[serde(default)]
    env: Option<String>,
}

/// Which report: the full assessment or the executive summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportKind {
    Full,
    Executive,
}

impl ReportKind {
    /// `full` / `executive`, with the formats each supports.
    pub fn parse(kind: Option<&str>, format: &str) -> Result<Self, ApiError> {
        let k = match kind.map(|k| k.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("full") => ReportKind::Full,
            Some("executive") => ReportKind::Executive,
            Some(_) => return Err(ApiError::bad("kind must be full or executive")),
        };
        if k == ReportKind::Executive && format == "csv" {
            return Err(ApiError::bad("the executive summary is html, pdf or md"));
        }
        Ok(k)
    }
}

/// Content type of a report format.
pub fn report_content_type(ext: &str) -> &'static str {
    match ext {
        "md" => "text/markdown; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "pdf" => "application/pdf",
        _ => "text/html; charset=utf-8",
    }
}

/// Render the assessment report (`ext`: `html`, `pdf`, `md` or `csv`) for
/// the current graph; returns `(bytes, snapshot id)`. Blocking (runs the
/// planner).
pub fn render_report(
    st: &AppState,
    res: &AnalysisResult,
    ext: &str,
    kind: ReportKind,
    title: Option<&str>,
    plan_steps: usize,
    items: usize,
) -> Result<(Vec<u8>, String), ApiError> {
    let guard = st.graph.read_recursive();
    let l = guard.as_ref().ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "no graph loaded yet"))?;
    render_report_in(st, l, true, res, ext, kind, title, plan_steps, items)
}

/// [`render_report`] over `l` (the loaded graph or an environment view);
/// `with_posture` adds the server's posture history (graph-wide).
#[allow(clippy::too_many_arguments)]
pub fn render_report_in(
    st: &AppState,
    l: &crate::state::Loaded,
    with_posture: bool,
    res: &AnalysisResult,
    ext: &str,
    kind: ReportKind,
    title: Option<&str>,
    plan_steps: usize,
    items: usize,
) -> Result<(Vec<u8>, String), ApiError> {
    let unknown: Vec<&str> = res.not_evaluated.iter().map(|n| n.id).collect();
    let posture: Vec<Snapshot> = if with_posture { crate::posture::history_without(st, &unknown) } else { Vec::new() };
    let g = &l.graph;
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let filter = attack_filter(st, g);
    let rep = exposure_in(g, &filter, &tier0, &Removal::default(), 10);
    let steps = plan_steps.min(50);
    let opts = PlanOptions { steps, protect_target_membership: true, node_cost: if ext != "csv" { fix_costs(g) } else { None }, ..Default::default() };
    let p = (steps > 0 && ext != "csv").then(|| plan_in(g, &filter, &tier0, &opts, &ch_query::Cancel::new(Some(std::time::Duration::from_secs(120)))));
    // Zones (Tier Zero first) and the cross-zone plan; zones whose selector
    // fails are left out.
    let (zones, cross) = if ext == "csv" {
        (Vec::new(), None)
    } else {
        let defs = st.zones.lock().clone();
        let mut zs: Vec<(String, u32, Vec<u32>)> = vec![("Tier Zero".into(), zone_weight(st, TIER0_ZONE), tier0.clone())];
        for z in &defs {
            if let Ok(m) = zone_members(st, l, &z.id) {
                zs.push((z.name.clone(), zone_weight(st, &z.id), m.to_vec()));
            }
        }
        if zs.len() < 2 {
            (Vec::new(), None)
        } else {
            let cancel = ch_query::Cancel::new(Some(std::time::Duration::from_secs(120)));
            ch_analysis::report::zone_sections(g, &filter, &zs, (steps > 0).then_some(&opts), &cancel)
        }
    };
    let snap = l.snapshot_id();
    let title = title.filter(|t| !t.trim().is_empty()).unwrap_or("Attack path assessment");
    // Never a clean bill of health for what was not looked at.
    let incomplete = format!("{title} (incomplete: {} could not be evaluated)", res.not_evaluated.iter().map(|n| n.title).collect::<Vec<_>>().join("; "));
    let title = if unknown.is_empty() { title } else { &incomplete };
    let generated = now_rfc3339();
    let acc = crate::risk::active_for(st, &res.findings, g);
    let open: Vec<FindingResult> = res.findings.iter().filter(|f| !acc.contains_key(f.def.id)).cloned().collect();
    let accepted: Vec<ch_analysis::report::AcceptedRisk> = res
        .findings
        .iter()
        .filter_map(|f| {
            let a = acc.get(f.def.id)?;
            Some(ch_analysis::report::AcceptedRisk {
                id: f.def.id.to_string(),
                title: f.def.title.to_string(),
                severity: f.def.severity,
                items: f.items.len(),
                reason: a.reason.clone(),
                accepted_by: a.accepted_by.clone(),
                accepted_at: a.accepted_at.clone(),
                expires_at: a.expires_at.clone(),
            })
        })
        .collect();
    let input = ch_analysis::report::ReportInput {
        title,
        generated_at: &generated,
        snapshot_id: &snap,
        graph: g,
        tier0: &rep,
        findings: &open,
        accepted: &accepted,
        posture: &posture,
        plan: p.as_ref(),
        items_per_finding: items.min(10_000),
        zones: &zones,
        cross_zone_plan: cross.as_ref(),
        filter: Some(&filter),
    };
    let out = match (kind, ext) {
        (ReportKind::Executive, e) => ch_analysis::report::render_executive(&input, e),
        (ReportKind::Full, "html") => ch_analysis::report::render_html(&input).into_bytes(),
        (ReportKind::Full, "md") => ch_analysis::report::render_markdown(&input).into_bytes(),
        (ReportKind::Full, "pdf") => ch_analysis::report::render_pdf(&input),
        (ReportKind::Full, _) => {
            // Every finding, with each item's status: accepted ones are listed, not dropped.
            let item_acc = crate::risk::active_items(st);
            let accepted = |id: &str, key: &str| acc.contains_key(id) || item_acc.get(id).is_some_and(|m| m.contains_key(key));
            ch_analysis::report::render_csv_with_status(g, &res.findings, &accepted).into_bytes()
        }
    };
    Ok((out, snap))
}

/// Assessment report for the current snapshot (`GET /report`).
pub async fn report(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<ReportQ>) -> Response {
    let res = match ready(&st, &who) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let format = q.format.clone().unwrap_or_else(|| "html".into()).to_ascii_lowercase();
    let ext = match format.as_str() {
        "html" => "html",
        "pdf" => "pdf",
        "md" | "markdown" => "md",
        "csv" => "csv",
        _ => return ApiError::new(StatusCode::BAD_REQUEST, "format must be html, pdf, md or csv").into_response(),
    };
    let ctype = report_content_type(ext);
    let kind = match ReportKind::parse(q.kind.as_deref(), ext) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let st2 = st.clone();
    let body = tokio::task::spawn_blocking(move || {
        let (findings, env) = scoped_findings(&st2, &who, &res, q.env.as_deref())?;
        let res = AnalysisResult { generation: res.generation, snapshot_id: res.snapshot_id.clone(), computed_ms: res.computed_ms, findings, not_evaluated: res.not_evaluated.clone() };
        let title = match (&q.title, &env) {
            (Some(t), _) if !t.trim().is_empty() => t.clone(),
            (_, Some(e)) => format!("Attack path assessment — {}", e.name),
            _ => String::new(),
        };
        let l = loaded_for(&st2, &who, res.generation)?;
        // The history covers the whole graph, not one environment of it.
        render_report_in(&st2, &l, !who.scoped() && env.is_none(), &res, ext, kind, Some(&title), q.plan_steps.unwrap_or(10), q.items.unwrap_or(25))
    })
    .await;
    let (text, snap) = match body {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return e.into_response(),
        Err(e) => return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(axum::http::header::CONTENT_TYPE, axum::http::HeaderValue::from_static(ctype));
    // The HTML is self-contained: forbid scripts and remote loads outright.
    headers.insert(
        axum::http::header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src data:"),
    );
    if q.download == Some(1) {
        let name = match kind {
            ReportKind::Full => format!("copperhound-report-{snap}.{ext}"),
            ReportKind::Executive => format!("copperhound-executive-summary-{snap}.{ext}"),
        };
        if let Ok(v) = axum::http::HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
            headers.insert(axum::http::header::CONTENT_DISPOSITION, v);
        }
    }
    (StatusCode::OK, headers, text).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ch-analysis-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        ch_synth::generate(&ch_synth::SynthConfig { users: 200, computers: 40, groups: 40, seed: 3 }, &d.join("in")).unwrap();
        d
    }

    /// Install the graph of `data`/in as snapshot `id`; with `run`, analyse it to the end.
    fn install(st: &Arc<AppState>, data: &std::path::Path, id: &str, run: bool) {
        let g = ch_ingest::build_graph(&[data.join("in")], &Default::default()).unwrap().graph;
        st.install(g, data.join("srv").join("graphs").join(id));
        if run {
            start_analysis(st, true);
            wait(st, &|| current_analysis(st).is_some());
        }
    }

    fn wait(_: &AppState, done: &dyn Fn() -> bool) {
        let t = Instant::now();
        while !done() {
            assert!(t.elapsed().as_secs() < 60, "timed out");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    fn alert_state(st: &AppState) -> crate::alerts::PostureView {
        serde_json::from_slice(&std::fs::read(st.notify.alert_state_path()).unwrap_or_default()).unwrap_or_default()
    }

    /// A finding that could not be evaluated is unknown: neither resolved now
    /// nor new when it works again, in posture, alerts, SIEM events or reports.
    #[test]
    fn a_failed_finding_is_not_a_resolved_one() {
        let data = data_dir("failed");
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        st.notify.rules.lock().enabled = true;
        st.siem.config.lock().enabled = true;
        install(&st, &data, "g-1", true);
        wait(&st, &|| alert_state(&st).snapshot_id == "g-1");
        let a = current_analysis(&st).unwrap();
        let f = a.findings.iter().find(|f| matches!(f.def.severity, ch_analysis::findings::Severity::Critical | ch_analysis::findings::Severity::High)).expect("a serious finding").def;
        let n = a.findings.iter().find(|x| x.def.id == f.id).unwrap().items.len() as u64;
        let first = alert_state(&st);

        st.hooks.lock().insert(f.id, Box::new(|| panic!("a bug in one finding")));
        install(&st, &data, "g-2", true);
        wait(&st, &|| alert_state(&st).snapshot_id == "g-2");
        let b = current_analysis(&st).unwrap();
        assert_eq!(b.not_evaluated.iter().map(|x| x.id).collect::<Vec<_>>(), [f.id]);
        assert_eq!(b.findings.len(), a.findings.len() - 1, "the others are there");
        let h = crate::posture::history(&st);
        assert_eq!((h[1].not_evaluated.as_slice(), h[1].finding_counts[f.id]), (&[f.id.to_string()][..], n));
        assert_eq!(h[1].findings, h[0].findings, "severity counts, and so the grade");
        let raw: Value = load_json(&st.posture_path());
        assert!(raw[1]["finding_counts"].get(f.id).is_none(), "stored as unknown");
        let (x, y) = (crate::posture::items(&st, &h, 0), crate::posture::items(&st, &h, 1));
        assert!(ch_analysis::posture::diff(&x, &y, 10).iter().all(|d| d.id != f.id));
        assert_eq!((alert_state(&st).grade, alert_state(&st).finding_counts.get(f.id)), (first.grade, first.finding_counts.get(f.id)));
        let m = crate::schedule::summary_message(&st, &b, "Weekly");
        assert_eq!((m.data["delta"]["resolved_findings"].clone(), m.data["not_evaluated"].clone()), (json!([]), json!([f.id])));
        assert_eq!(m.data["grade"], first.grade.to_string());
        let (md, _) = render_report(&st, &b, "md", ReportKind::Executive, None, 0, 5).map_err(|_| "report").unwrap();
        let md = String::from_utf8(md).unwrap();
        assert!(md.contains("incomplete: ") && !md.contains("Resolved"), "{md}");

        // It works again: not a new finding.
        install(&st, &data, "g-3", true);
        wait(&st, &|| alert_state(&st).snapshot_id == "g-3");
        assert!(st.notify.alert_log.recent(10).is_empty(), "{:?}", st.notify.alert_log.recent(10));
        wait(&st, &|| st.siem.read_after(0, 5000, usize::MAX).0.iter().filter(|e| e.kind == "posture").count() == 3);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut events = st.siem.read_after(0, 5000, usize::MAX).0;
        events.retain(|e| e.data["snapshot_id"] != "g-1");
        assert!(!events.is_empty());
        assert!(events.iter().all(|e| e.kind != "finding" || e.action != "resolved"));
        let of: Vec<_> = events.iter().filter(|e| e.data["finding_id"] == f.id).collect();
        assert!(of.iter().all(|e| e.data["added"] == 0 && e.data["removed"] == 0), "{of:?}");
        let _ = std::fs::remove_dir_all(&data);
    }

    /// A bug outside the findings ends the run with an error, not "computing" for ever.
    #[test]
    fn a_panic_does_not_leave_the_analysis_computing() {
        let data = data_dir("panic");
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        install(&st, &data, "g-1", false);
        st.hooks.lock().insert("analysis", Box::new(|| panic!("a bug")));
        start_analysis(&st, true);
        wait(&st, &|| matches!(*st.analysis.read(), Analysis::Failed { .. }));
        let who = Principal { username: "t".into(), role: crate::auth::Role::Admin, via_token: false, envs: None };
        assert_eq!(ready(&st, &who).err().unwrap().status(), StatusCode::INTERNAL_SERVER_ERROR);
        start_analysis(&st, false);
        wait(&st, &|| ready(&st, &who).is_ok());
        assert_eq!(crate::posture::history(&st).len(), 1, "the snapshot is still recorded");
        let _ = std::fs::remove_dir_all(&data);
    }

    /// A mark that starts another run after the snapshot was recorded does not
    /// swallow the alerts of that snapshot (B34).
    #[test]
    fn alerts_are_sent_by_the_run_that_recorded_the_snapshot() {
        let data = data_dir("mark");
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        install(&st, &data, "g-1", false);
        let st2 = st.clone();
        st.hooks.lock().insert("recorded", Box::new(move || start_analysis(&st2, false)));
        start_analysis(&st, true);
        wait(&st, &|| alert_state(&st).snapshot_id == "g-1");
        wait(&st, &|| current_analysis(&st).is_some());
        let _ = std::fs::remove_dir_all(&data);
    }

    /// A decision made while the selector runs is not lost to the cache (B56).
    #[test]
    fn a_review_during_the_selector_run_counts() {
        let data = data_dir("review");
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        install(&st, &data, "g-1", false);
        st.zones.lock().push(ZoneDef { id: "z-1".into(), name: "Z".into(), description: String::new(), selector: "MATCH (u:User) RETURN u".into(), color: String::new(), objects: vec![] });
        let guard = st.graph.read_recursive();
        let l = guard.as_ref().unwrap();
        let user = (0..l.graph.node_count() as u32).find(|&n| l.graph.kind_name(n) == "User").unwrap();
        let (st2, oid) = (st.clone(), l.graph.oid(user).to_string());
        st.hooks.lock().insert("zone-selector", Box::new(move || {
            crate::zonereview::set_status(&st2, "z-1", &[oid], Some("revoked"), "t", "").unwrap();
            st2.zone_cache.lock().retain(|(_, z), _| z != "z-1");
        }));
        assert!(zone_members(&st, l, "z-1").map_err(|_| "zone").unwrap().contains(&user), "read before the decision");
        assert!(!zone_members(&st, l, "z-1").map_err(|_| "zone").unwrap().contains(&user));
        drop(guard);
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Old edge keys (B48), items past the cut of a long list (A7) and failed
    /// evaluations (A14) are not changes.
    #[tokio::test]
    async fn finding_history_reports_real_changes_only() {
        let data = std::env::temp_dir().join(format!("ch-find-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let (st, _) = AppState::new(data.clone(), None).unwrap();
        let snap = |id: &str, failed: &[&str]| json!({"snapshot_id": id, "created_at": "2026-12-01T00:00:00Z", "nodes": 1, "edges": 1, "tier0": 1,
            "exposed_principals": 0, "total_principals": 1, "exposure_percent": 0.0, "findings": {}, "finding_counts": {}, "not_evaluated": failed});
        let put = |snaps: Value| store_json(&st.posture_path(), &snaps).unwrap();
        let items = |id: &str, finding: &str, keys: &[&str], cut: bool| {
            let m: serde_json::Map<String, Value> = keys.iter().map(|k| (k.to_string(), json!(k))).collect();
            let v = json!({"findings": {finding: m}, "truncated": if cut { json!([finding]) } else { json!([]) }});
            store_json(&st.snapshot_items_path(id), &v).unwrap();
        };
        let get = |id: &str| finding_history(State(st.clone()), Path(id.to_string()));
        put(json!([snap("g-1", &[]), snap("g-2", &[])]));
        items("g-1", "coerce-to-tgt", &["A|CoerceToTGT|D", "B|CoerceToTGT|D"], false);
        items("g-2", "coerce-to-tgt", &["A", "C"], false);
        let v = get("coerce-to-tgt").await.map_err(|_| "history").unwrap().0;
        assert_eq!((v["latest_change"]["added_sample"].clone(), v["latest_change"]["removed_sample"].clone()), (json!(["C"]), json!(["B|CoerceToTGT|D"])));
        assert_eq!(v["latest_change"]["truncated"], false);

        let id = "asrep-roastable";
        items("g-1", id, &["a", "b", "c"], true);
        items("g-2", id, &["a", "c", "d"], true);
        let v = get(id).await.map_err(|_| "history").unwrap().0;
        let c = &v["latest_change"];
        assert_eq!((c["added"].as_u64(), c["removed_sample"].clone(), c["truncated"].as_bool()), (Some(0), json!(["b"]), Some(true)), "{v}");

        // Compared with the last snapshot that has a result.
        put(json!([snap("g-1", &[]), snap("g-2", &[]), snap("g-3", &[id])]));
        items("g-3", "coerce-to-tgt", &[], false);
        let v = get(id).await.map_err(|_| "history").unwrap().0;
        assert_eq!((v["points"].as_array().unwrap().len(), v["latest_change"]["to"].clone(), v["not_evaluated"].clone()), (2, json!("g-2"), json!(["g-3"])));
        let _ = std::fs::remove_dir_all(&data);
    }

    /// Node ids of findings are only looked up in the graph they came from.
    #[tokio::test]
    async fn findings_of_a_replaced_graph_are_not_mixed_with_the_new_one() {
        let data = std::env::temp_dir().join(format!("ch-find-gen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let up = data.join("in");
        std::fs::create_dir_all(&up).unwrap();
        ch_synth::generate(&ch_synth::SynthConfig { users: 20, computers: 5, groups: 10, seed: 3 }, &up).unwrap();
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        *st.graph.write() = Some(crate::state::Loaded::new(ch_ingest::build_graph(std::slice::from_ref(&up), &ch_ingest::IngestOptions::default()).unwrap().graph, data.join("g-2"), 2));
        let who = Principal { username: "t".into(), role: crate::auth::Role::Admin, via_token: false, envs: None };
        assert!(loaded_for(&st, &who, 2).is_ok());
        let e = loaded_for(&st, &who, 1).err().expect("another generation").into_response();
        assert_eq!(e.status(), StatusCode::ACCEPTED);
        let _ = std::fs::remove_dir_all(&data);
    }

    #[test]
    fn zone_selectors_are_bounded_and_failures_remembered() {
        let data = std::env::temp_dir().join(format!("ch-zone-timeout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        let up = data.join("in");
        std::fs::create_dir_all(&up).unwrap();
        ch_synth::generate(&ch_synth::SynthConfig { users: 300, computers: 60, groups: 50, seed: 3 }, &up).unwrap();
        let g = ch_ingest::build_graph(std::slice::from_ref(&up), &ch_ingest::IngestOptions::default()).unwrap().graph;

        let slow = "MATCH (a), (b), (c) WHERE a.name = b.name + c.name RETURN a";
        let t = Instant::now();
        let e = run_selector(&g, slow, std::time::Duration::from_millis(50)).unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
        assert!(!run_selector(&g, "MATCH (u:User) RETURN u", ZONE_TIMEOUT).unwrap().is_empty());
        assert!(run_selector(&g, " ", ZONE_TIMEOUT).unwrap().is_empty());

        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        let zone = |selector: &str| ZoneDef { id: "z-1".into(), name: "Z".into(), description: String::new(), selector: selector.into(), color: String::new(), objects: vec![] };
        st.zones.lock().push(zone("MATCH (u:User RETURN u"));
        let l = crate::state::Loaded::new(g, data.join("g-1"), 1);
        assert!(zone_members(&st, &l, "z-1").is_err());
        assert!(matches!(st.zone_cache.lock().values().next(), Some(Err(_))), "failure cached");
        // Shown in the zone list; still served from the cache although the
        // selector would work now, until an edit clears it.
        assert!(zone_json_in(&st, Some(&l), Some(&zone("")))["error"].as_str().unwrap().contains("zone selector"));
        st.zones.lock()[0] = zone("MATCH (u:User) RETURN u");
        assert!(zone_members(&st, &l, "z-1").is_err());
        st.zone_cache.lock().clear();
        assert!(zone_members(&st, &l, "z-1").is_ok_and(|m| !m.is_empty()));
        let _ = std::fs::remove_dir_all(&data);
    }
}
