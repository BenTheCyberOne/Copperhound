//! Detection coverage ([`ch_analysis::detection`]): the techniques the
//! operator's detections cover (`<data>/detections.json`), the attack paths
//! to Tier Zero they leave silent, and a purple-team test plan export.

use crate::api::{ApiError, St};
use crate::auth::Principal;
use crate::state::{load_json, now_rfc3339, store_json, AppState};
use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ch_analysis::detection::{analyse, navigator_layer, parse_coverage, test_plan, test_plan_csv};
use ch_engine::EdgeFilter;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::time::Instant;

/// Choke edges listed.
const TOP: usize = 15;
/// Example edges per test case.
const EXAMPLES: usize = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Coverage {
    pub techniques: Vec<String>,
    /// Where the list came from (a layer's name, a file name).
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub updated_by: String,
}

static LOCK: Mutex<()> = Mutex::new(());

fn path(st: &AppState) -> std::path::PathBuf {
    st.data_dir.join("detections.json")
}

pub fn load(st: &AppState) -> Option<Coverage> {
    let c: Coverage = load_json(&path(st));
    (!c.techniques.is_empty()).then_some(c)
}

fn coverage_json(c: &Option<Coverage>) -> Value {
    match c {
        None => Value::Null,
        Some(c) => json!({"techniques": c.techniques.len(), "list": c.techniques, "source": c.source, "updated_at": c.updated_at, "updated_by": c.updated_by}),
    }
}

pub async fn get(State(st): St, Extension(who): Extension<Principal>) -> Result<Json<Value>, ApiError> {
    tokio::task::spawn_blocking(move || {
        let t = Instant::now();
        let cov = load(&st);
        let set: BTreeSet<String> = cov.iter().flat_map(|c| c.techniques.iter().cloned()).collect();
        let l = crate::view::loaded(&st, &who)?;
        let g = &l.graph;
        let f = EdgeFilter::traversable(g).unified_tier0(st.settings.lock().analysis.unified_tier0);
        let r = analyse(g, &f, &set, TOP);
        let choke: Vec<Value> = r
            .silent_choke
            .iter()
            .map(|c| {
                json!({"src": crate::api::node_json(g, c.src), "dst": crate::api::node_json(g, c.dst), "kind": g.edge_kind_name(c.kind), "flow": c.flow})
            })
            .collect();
        let mut v = serde_json::to_value(&r).map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
        v["silent_choke_points"] = json!(choke);
        v["coverage"] = coverage_json(&cov);
        v["elapsed_ms"] = json!(t.elapsed().as_secs_f64() * 1e3);
        Ok(Json(v))
    })
    .await
    .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
}

#[derive(Deserialize)]
pub struct PutReq {
    /// An ATT&CK Navigator layer (JSON text) or text with technique ids.
    #[serde(default)]
    text: Option<String>,
    /// Technique ids.
    #[serde(default)]
    techniques: Option<Vec<String>>,
    #[serde(default)]
    source: Option<String>,
}

pub async fn put(State(st): St, Extension(who): Extension<Principal>, Json(r): Json<PutReq>) -> Result<Json<Value>, ApiError> {
    let text = match (r.text, r.techniques) {
        (Some(t), None) => t,
        (None, Some(list)) => list.join(" "),
        _ => return Err(ApiError::bad("give either text (a Navigator layer or technique ids) or techniques")),
    };
    let techniques = parse_coverage(&text).map_err(ApiError::bad)?;
    // A layer's own name, unless a source is given.
    let layer_name = serde_json::from_str::<Value>(text.trim()).ok().and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string));
    let source: String = r.source.or(layer_name).unwrap_or_default().chars().take(200).collect();
    let c = Coverage { techniques, source, updated_at: now_rfc3339(), updated_by: who.username };
    {
        let _g = LOCK.lock();
        store_json(&path(&st), &c)?;
    }
    Ok(Json(json!({"coverage": coverage_json(&Some(c))})))
}

pub async fn delete(State(st): St) -> Result<Json<Value>, ApiError> {
    let _g = LOCK.lock();
    let p = path(&st);
    if p.exists() {
        std::fs::remove_file(&p).map_err(|e| ApiError::from(anyhow::anyhow!(e)))?;
    }
    Ok(Json(json!({"coverage": null})))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ExportQ {
    /// `csv` (default), `json` or `navigator`.
    format: Option<String>,
}

pub async fn export(State(st): St, Extension(who): Extension<Principal>, Query(q): Query<ExportQ>) -> Response {
    let fmt = q.format.unwrap_or_else(|| "csv".into()).to_ascii_lowercase();
    if !matches!(fmt.as_str(), "csv" | "json" | "navigator") {
        return ApiError::bad("format must be csv, json or navigator").into_response();
    }
    let res = tokio::task::spawn_blocking(move || -> Result<(String, &'static str, String), ApiError> {
        let cov = load(&st);
        let set: BTreeSet<String> = cov.iter().flat_map(|c| c.techniques.iter().cloned()).collect();
        let l = crate::view::loaded(&st, &who)?;
        let g = &l.graph;
        let f = EdgeFilter::traversable(g).unified_tier0(st.settings.lock().analysis.unified_tier0);
        let snap = l.snapshot_id();
        Ok(match fmt.as_str() {
            "navigator" => {
                let r = analyse(g, &f, &set, 0);
                let layer = navigator_layer(&r, &format!("CopperHound attack paths {snap}"));
                (serde_json::to_string_pretty(&layer).unwrap_or_default(), "application/json", format!("copperhound-attack-layer-{snap}.json"))
            }
            "json" => {
                let plan = test_plan(g, &f, &set, EXAMPLES);
                let body = json!({"snapshot_id": snap, "generated_at": now_rfc3339(), "coverage": coverage_json(&cov), "cases": plan});
                (serde_json::to_string_pretty(&body).unwrap_or_default(), "application/json", format!("copperhound-test-plan-{snap}.json"))
            }
            _ => (test_plan_csv(&test_plan(g, &f, &set, EXAMPLES)), "text/csv; charset=utf-8", format!("copperhound-test-plan-{snap}.csv")),
        })
    })
    .await;
    match res {
        Ok(Ok((body, ctype, name))) => {
            let mut resp = body.into_response();
            let h = resp.headers_mut();
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
            if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            resp
        }
        Ok(Err(e)) => e.into_response(),
        Err(e) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}
