//! Environment-scoped views: what an account limited to some AD domains and
//! Entra tenants sees.
//!
//! A scoped account never reads the loaded graph. It gets a view: the
//! subgraph of the objects of its environments (see [`crate::env`]), plus
//! unattributed objects (no domain or tenant) directly connected to them,
//! with only the edges between those. Everything it asks — search, nodes,
//! queries, paths, Tier Zero, findings, zones, reports — runs on the view, so
//! objects of other environments simply do not exist for it. Paths that
//! cross into another environment stop at the boundary.
//!
//! Views are built on first use and cached per environment set until a new
//! graph is installed or operator marks change it ([`invalidate`]).
//! Routes that read global state (uploads, jobs, posture history, tickets…)
//! are closed to scoped accounts ([`scoped_may`]).

use crate::api::ApiError;
use crate::auth::Principal;
use crate::state::{Analysis, AppState, Loaded};
use parking_lot::{Mutex, RwLock, RwLockReadGuard};
use std::ops::Deref;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// One environment set's view of one graph generation.
pub struct View {
    pub loaded: Loaded,
    /// The environment set (upper-case object ids, sorted).
    pub envs: Arc<[String]>,
    base_generation: u64,
    epoch: u64,
    /// Findings for this view (computed on first request).
    pub analysis: RwLock<Analysis>,
    /// Cached Tier Zero report, like [`Loaded::tier0_cache`].
    pub tier0: Mutex<Option<(usize, ch_engine::Tier0Report, f64)>>,
}

pub type Views = Mutex<ahash::AHashMap<Arc<[String]>, Arc<View>>>;

/// The graph a request works on.
pub enum ViewRef<'a> {
    Full(RwLockReadGuard<'a, Option<Loaded>>),
    Scoped(Arc<View>),
}

impl Deref for ViewRef<'_> {
    type Target = Loaded;
    fn deref(&self) -> &Loaded {
        match self {
            // `loaded` checks the graph is present before building a `Full`.
            ViewRef::Full(g) => g.as_ref().expect("graph present"),
            ViewRef::Scoped(v) => &v.loaded,
        }
    }
}

impl ViewRef<'_> {
    pub fn view(&self) -> Option<&Arc<View>> {
        match self {
            ViewRef::Full(_) => None,
            ViewRef::Scoped(v) => Some(v),
        }
    }
}

/// The loaded graph for `who`: the full graph, or its environment view.
pub fn loaded<'a>(st: &'a AppState, who: &Principal) -> Result<ViewRef<'a>, ApiError> {
    let guard = st.graph.read_recursive();
    let Some(full) = guard.as_ref() else { return Err(ApiError::no_graph()) };
    match &who.envs {
        None => Ok(ViewRef::Full(guard)),
        Some(envs) => Ok(ViewRef::Scoped(view_for(st, full, envs)?)),
    }
}

/// The view of `envs`, building it if needed.
pub fn view_for(st: &AppState, full: &Loaded, envs: &Arc<[String]>) -> Result<Arc<View>, ApiError> {
    let epoch = st.view_epoch.load(Ordering::SeqCst);
    let fresh = |v: &View| v.base_generation == full.generation && v.epoch == epoch;
    // Held while building: concurrent requests for the same view wait for
    // one build instead of each making their own.
    let mut views = st.views.lock();
    if let Some(v) = views.get(envs).filter(|v| fresh(v)) {
        return Ok(v.clone());
    }
    views.retain(|_, v| fresh(v));
    let t = std::time::Instant::now();
    let keep = keep_mask(full, envs);
    let (graph, _) = full.graph.subgraph(&keep).map_err(ApiError::from)?;
    let scope = (st.view_seq.fetch_add(1, Ordering::SeqCst) % ((1 << 23) - 1)) + 1;
    let mut loaded = Loaded::new(graph, full.dir.clone(), full.generation);
    loaded.scope = scope;
    tracing::info!(
        "environment view {} built in {:.0} ms: {} of {} objects",
        envs.join(","),
        t.elapsed().as_secs_f64() * 1e3,
        loaded.graph.node_count(),
        full.graph.node_count()
    );
    let v = Arc::new(View {
        loaded,
        envs: envs.clone(),
        base_generation: full.generation,
        epoch,
        analysis: RwLock::new(Analysis::Idle),
        tier0: Mutex::new(None),
    });
    views.insert(envs.clone(), v.clone());
    Ok(v)
}

/// Objects of `envs`, plus unattributed objects adjacent to them.
pub fn keep_mask(full: &Loaded, envs: &[String]) -> Vec<bool> {
    keep_mask_with(&full.graph, &crate::env::of_loaded(full), envs)
}

/// [`keep_mask`] with the graph's environment attribution given.
pub fn keep_mask_with(g: &ch_store::Graph, e: &crate::env::Envs, envs: &[String]) -> Vec<bool> {
    let allowed: Vec<bool> = e.list.iter().map(|x| envs.iter().any(|w| w.eq_ignore_ascii_case(&x.id))).collect();
    let n = g.node_count();
    let mut keep: Vec<bool> = (0..n as u32).map(|i| e.env_of(i) != crate::env::NONE && allowed[e.env_of(i) as usize]).collect();
    let near = |i: u32, keep: &[bool]| {
        let (o, _) = g.out_edges(i);
        let (inn, _) = g.in_edges(i);
        o.iter().chain(inn).any(|&x| keep[x as usize])
    };
    let extra: Vec<u32> = (0..n as u32).filter(|&i| e.env_of(i) == crate::env::NONE && near(i, &keep)).collect();
    for i in extra {
        keep[i as usize] = true;
    }
    keep
}

/// Drop every view (the full graph's flags changed).
pub fn invalidate(st: &AppState) {
    st.view_epoch.fetch_add(1, Ordering::SeqCst);
    st.views.lock().clear();
    // Past graphs carry the operator's marks as of when they were opened.
    st.past.clear();
}

/// Routes a scoped account may use (matched route templates, without the
/// `/api/v1` prefix). Every other route answers 403 for scoped accounts, so a
/// new endpoint is closed to them until it is made view-aware and listed.
pub fn scoped_may(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    if p.starts_with("/me") || p == "/logout" {
        return true;
    }
    const READ: &[&str] = &[
        "/stats",
        "/search",
        "/nodes",
        "/columns",
        "/nodes/{id}",
        "/nodes/{id}/edges",
        "/nodes/{id}/risk",
        "/identities",
        "/detection",
        "/detection/export",
        "/mcp",
        "/tier0",
        "/queries",
        "/saved-queries",
        "/findings",
        "/findings-involving",
        "/findings/{id}",
        "/findings/accepted",
        "/zones",
        "/zones/{id}/members",
        "/zones/{id}/exposure",
        "/network",
        "/network/exposure",
        "/report",
        "/edge-kinds",
        "/edges/composition",
        "/edges/session",
        "/path-costs",
        "/tier0/cheapest",
        "/quality",
        "/tiers",
        "/compliance",
        "/history/graphs",
        "/kind-styles",
        "/environments",
        "/node-kinds",
    ];
    const ANALYSE: &[&str] = &[
        "/nodes/resolve",
        "/nodes/filter",
        "/subgraph",
        "/path",
        "/query",
        "/query/compare",
        "/simulate",
        "/remediation-plan",
        "/zones/membership",
        "/remediation/commands",
        "/mcp",
    ];
    match *method {
        Method::GET => READ.contains(&p),
        Method::POST => ANALYSE.contains(&p) || p == "/saved-queries",
        Method::PUT => p == "/saved-queries/{id}",
        Method::DELETE => p == "/query/{id}" || p == "/saved-queries/{id}",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ch_store::Graph;
    use serde_json::{json, Value};

    const OTHER: &str = "S-1-5-21-777-777-777";
    const UNKNOWN: &str = "S-1-5-21-555-555-555-1234";

    fn graph() -> (Graph, String) {
        let d = std::env::temp_dir().join(format!("ch-view-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        ch_synth::generate(&ch_synth::SynthConfig { users: 300, computers: 60, groups: 30, seed: 5 }, &d).unwrap();
        let synth = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| e.file_name().to_string_lossy().contains("domains"))
            .map(|e| serde_json::from_slice::<Value>(&std::fs::read(e.path()).unwrap()).unwrap()["data"][0]["ObjectIdentifier"].as_str().unwrap().to_string())
            .unwrap();
        let wrap = |ty: &str, data: Value| json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string();
        let m = |id: &str| json!({"ObjectIdentifier": id, "ObjectType": "User"});
        std::fs::write(d.join("o_domains.json"), wrap("domains", json!([{"ObjectIdentifier": OTHER, "Properties": {"name": "OTHER.LOCAL"}}]))).unwrap();
        std::fs::write(
            d.join("o_groups.json"),
            wrap(
                "groups",
                json!([
                    {"ObjectIdentifier": format!("{OTHER}-512"), "Properties": {"name": "DOMAIN ADMINS@OTHER.LOCAL", "domainsid": OTHER}, "Members": [m(&format!("{synth}-1105"))]},
                    // A synthetic-domain group with a member from a domain nobody collected.
                    {"ObjectIdentifier": format!("{synth}-9999"), "Properties": {"name": "PARTNERS@SYNTH.LOCAL", "domainsid": synth}, "Members": [m(UNKNOWN)]}
                ]),
            ),
        )
        .unwrap();
        let b = ch_ingest::build_graph(std::slice::from_ref(&d), &ch_ingest::IngestOptions::default()).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        (b.graph, synth)
    }

    #[test]
    fn view_is_the_environment_plus_attached_unattributed_objects() {
        let (g, synth) = graph();
        let full = Loaded::new(g, std::path::PathBuf::from("snap"), 1);
        let e = crate::env::compute(&full.graph);
        let synth_ix = e.index(&synth).unwrap();
        let keep = keep_mask(&full, std::slice::from_ref(&synth));
        let g = &full.graph;
        let neighbours = |i: u32| g.out_edges(i).0.iter().chain(g.in_edges(i).0).copied().collect::<Vec<_>>();
        let (mut kept_unattributed, mut dropped) = (0, 0);
        for i in 0..g.node_count() as u32 {
            let env = e.env_of(i);
            let k = keep[i as usize];
            if env == synth_ix {
                assert!(k, "{} of the domain dropped", g.oid(i));
            } else if env != crate::env::NONE {
                assert!(!k, "{} of another environment kept", g.oid(i));
                dropped += 1;
            } else {
                let attached = neighbours(i).iter().any(|&x| e.env_of(x) == synth_ix);
                assert_eq!(k, attached, "{}", g.oid(i));
                kept_unattributed += k as usize;
            }
        }
        assert!(kept_unattributed >= 1 && dropped >= 3, "{kept_unattributed} {dropped}");
        assert!(keep[g.lookup(UNKNOWN).unwrap() as usize]);
        assert!(!keep[g.lookup(&format!("{OTHER}-512")).unwrap() as usize]);

        // The subgraph has exactly the edges between kept objects.
        let (s, old) = g.subgraph(&keep).unwrap();
        let expected: std::collections::BTreeSet<(String, String, u16)> = (0..g.node_count() as u32)
            .filter(|&u| keep[u as usize])
            .flat_map(|u| {
                let (d, k) = g.out_edges(u);
                d.iter().zip(k).filter(|(v, _)| keep[**v as usize]).map(move |(&v, &k)| (g.oid(u).to_string(), g.oid(v).to_string(), k)).collect::<Vec<_>>()
            })
            .collect();
        let got: std::collections::BTreeSet<(String, String, u16)> = (0..s.node_count() as u32)
            .flat_map(|u| {
                let (d, k) = s.out_edges(u);
                d.iter().zip(k).map(|(&v, &k)| (s.oid(u).to_string(), s.oid(v).to_string(), k)).collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(got, expected);
        assert_eq!(s.edge_count(), expected.len());
        assert_eq!(old.len(), keep.iter().filter(|&&k| k).count());
        for (j, &i) in old.iter().enumerate() {
            assert_eq!((s.oid(j as u32), s.flags(j as u32), s.props(j as u32)), (g.oid(i), g.flags(i), g.props(i)));
        }
        // Ids match whatever their case.
        assert_eq!(keep_mask(&full, &[synth.to_ascii_lowercase()]), keep);
        // Several environments at once; unknown ids select nothing.
        let both = keep_mask(&full, &[synth.to_ascii_lowercase(), OTHER.into()]);
        assert!(both[g.lookup(&format!("{OTHER}-512")).unwrap() as usize]);
        assert!(keep_mask(&full, &["S-1-5-21-0-0-0".into()]).iter().all(|&k| !k));
    }

    #[test]
    fn scoped_routes() {
        use axum::http::Method;
        for (m, p, ok) in [
            (Method::GET, "/api/v1/findings", true),
            (Method::GET, "/findings/{id}", true),
            (Method::POST, "/query", true),
            (Method::DELETE, "/query/{id}", true),
            (Method::POST, "/saved-queries", true),
            (Method::GET, "/me/tokens", true),
            (Method::GET, "/uploads", false),
            (Method::GET, "/sources", false),
            (Method::GET, "/posture", false),
            (Method::GET, "/pqc", false),
            (Method::GET, "/tiers", true),
            (Method::GET, "/compliance", true),
            (Method::GET, "/history/graphs", true),
            (Method::GET, "/identities", true),
            (Method::GET, "/detection/export", true),
            (Method::POST, "/mcp", true),
            (Method::PUT, "/detection/coverage", false),
            (Method::GET, "/nodes/{id}/risk", true),
            (Method::POST, "/query/compare", true),
            (Method::GET, "/findings/{id}/history", false),
            (Method::PUT, "/findings/{id}/acceptance", false),
            (Method::POST, "/zones", false),
            (Method::PUT, "/zones/{id}", false),
            (Method::POST, "/nodes/{id}/marks", false),
            (Method::GET, "/tickets", false),
            (Method::POST, "/tickets", false),
            (Method::POST, "/findings", false),
            (Method::GET, "/backup", false),
        ] {
            assert_eq!(scoped_may(&m, p), ok, "{m} {p}");
        }
    }
}
