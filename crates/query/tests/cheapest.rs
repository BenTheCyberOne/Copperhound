//! `cheapestPath` / `stealthiestPath` and `cost()` agree with the engine's
//! Dijkstra (`ch_engine::cost::cheapest_path`), for one start, for many starts
//! (the pre-filtered branch), in both directions and with cost overrides.

use ch_engine::cost::{cheapest_path, CostModel, CostOverrides, Profile};
use ch_engine::EdgeFilter;
use ch_query::{run_opts, Cancel, ExecOptions, MAX_LIMIT};
use ch_store::Graph;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

fn graph(seed: u64) -> (Graph, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("ch-cheapest-{seed}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    ch_synth::generate(&ch_synth::SynthConfig { users: 400, computers: 80, groups: 60, seed }, &dir).unwrap();
    let g = ch_ingest::build_graph(std::slice::from_ref(&dir), &ch_ingest::IngestOptions::default()).unwrap().graph;
    (g, dir)
}

fn opts(costs: Option<CostOverrides>) -> ExecOptions {
    ExecOptions { costs: costs.map(Arc::new), ..Default::default() }
}

fn rows(g: &Graph, q: &str, o: &ExecOptions) -> Vec<Vec<Value>> {
    run_opts(g, q, MAX_LIMIT, MAX_LIMIT, &Cancel::never(), o).unwrap_or_else(|e| panic!("{q}: {e}")).rows
}

/// objectid → (cost, hops) from the engine, for every user with a path to Tier Zero.
fn reference(g: &Graph, p: Profile, o: &CostOverrides) -> BTreeMap<String, (u64, usize)> {
    let f = EdgeFilter::traversable(g);
    let m = CostModel::new(g, p, o);
    let tier0 = g.nodes_with_flag(ch_model::flags::TIER0);
    let mut out = BTreeMap::new();
    for u in (0..g.node_count() as u32).filter(|&i| g.kind(i) == ch_model::NodeKind::User) {
        let targets: Vec<u32> = tier0.iter().copied().filter(|&t| t != u).collect();
        if let Some(cp) = cheapest_path(g, &[u], &targets, &f, &m) {
            out.insert(g.oid(u).to_string(), (cp.total, cp.kinds.len()));
        }
    }
    out
}

fn chql(g: &Graph, func: &str, profile: &str, o: &ExecOptions) -> BTreeMap<String, (u64, usize)> {
    let q = format!("MATCH p = {func}((a:User)-[*1..]->(t {{tier0:true}})) RETURN a.objectid, cost(p, '{profile}'), length(p)");
    rows(g, &q, o)
        .into_iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), (r[1].as_f64().unwrap() as u64, r[2].as_f64().unwrap() as usize)))
        .collect()
}

#[test]
fn many_starts_match_the_engine() {
    for seed in [3, 11] {
        let (g, dir) = graph(seed);
        let none = CostOverrides::default();
        let effort = chql(&g, "cheapestPath", "effort", &opts(None));
        assert!(effort.len() > 64, "exercise the pre-filtered branch ({} starts)", effort.len());
        assert_eq!(effort, reference(&g, Profile::Effort, &none), "seed {seed} effort");
        assert_eq!(chql(&g, "stealthiestPath", "stealth", &opts(None)), reference(&g, Profile::Stealth, &none), "seed {seed} stealth");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn overrides_change_the_answer() {
    let (g, dir) = graph(5);
    let mut o = CostOverrides::default();
    o.effort.insert("MemberOf".into(), 40);
    o.effort.insert("AdminTo".into(), 0);
    let with = chql(&g, "cheapestPath", "effort", &opts(Some(o.clone())));
    assert_eq!(with, reference(&g, Profile::Effort, &o));
    assert_ne!(with, chql(&g, "cheapestPath", "effort", &opts(None)), "the overrides must matter on this graph");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn single_start_both_directions() {
    let (g, dir) = graph(7);
    let none = CostOverrides::default();
    let refs = reference(&g, Profile::Effort, &none);
    let (oid, &(cost, hops)) = refs.iter().find(|(_, &(c, h))| c > 0 && h > 1).expect("a user with a non-trivial path");
    let q = format!("MATCH p = cheapestPath((a {{objectid:'{oid}'}})-[*]->(t:Tag_Tier_Zero)) RETURN cost(p), length(p), p");
    let r = rows(&g, &q, &opts(None));
    assert_eq!(r.len(), 1);
    assert_eq!((r[0][0].as_f64().unwrap() as u64, r[0][1].as_f64().unwrap() as usize), (cost, hops));

    // Reversed pattern: per Tier Zero node, the cheapest path from the user to it.
    let u = g.lookup(oid).unwrap();
    let f = EdgeFilter::traversable(&g);
    let m = CostModel::new(&g, Profile::Effort, &none);
    let q = format!("MATCH p = cheapestPath((t {{tier0:true}})<-[*1..]-(a {{objectid:'{oid}'}})) RETURN t.objectid, cost(p), nodes(p)[0].objectid");
    let got = rows(&g, &q, &opts(None));
    assert!(!got.is_empty());
    for row in got {
        let t = g.lookup(row[0].as_str().unwrap()).unwrap();
        let want = cheapest_path(&g, &[u], &[t], &f, &m).expect("reachable").total;
        assert_eq!(row[1].as_f64().unwrap() as u64, want, "to {}", g.name(t));
        assert_eq!(row[2].as_str(), row[0].as_str(), "the path value starts at the pattern's first node");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shapes_cypher_cannot_express_are_rejected() {
    let (g, dir) = graph(2);
    for q in [
        "MATCH p = cheapestPath((a:User)-[*1..3]->(t {tier0:true})) RETURN p",
        "MATCH p = cheapestPath((a:User)-[*2..]->(t {tier0:true})) RETURN p",
        "MATCH p = stealthiestPath((a:User)-[*]-(t {tier0:true})) RETURN p",
        "MATCH p = cheapestPath((a:User)-[:MemberOf]->(t {tier0:true})) RETURN p",
        "RETURN cheapestPath((a)-[*]->(b))",
    ] {
        assert!(run_opts(&g, q, 10, 10, &Cancel::never(), &opts(None)).is_err(), "{q} must fail");
    }
    // Unknown profile: null, not an error.
    let r = rows(&g, "MATCH p = shortestPath((a:User)-[*1..]->(t {tier0:true})) RETURN cost(p, 'loud') LIMIT 1", &opts(None));
    assert!(r[0][0].is_null());
    let _ = std::fs::remove_dir_all(&dir);
}
