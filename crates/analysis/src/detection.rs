//! Detection coverage of attack paths, and purple-team test plans.
//!
//! The operator lists the ATT&CK techniques their detections cover (an ATT&CK
//! Navigator layer or plain technique ids). Every active edge kind maps to the
//! techniques used to abuse it ([`ch_model::detect`]); a kind is
//! **detected** when all of them are covered (an attacker picks whichever
//! technique is not), **partly** when some are. A covered parent technique
//! (`T1003`) covers its sub-techniques. Passive kinds (membership,
//! containment) have nothing to detect.
//!
//! A **silent path** to Tier Zero uses only steps that are not detected:
//! passive ones, partly or not covered ones, and kinds without detection data.

use ch_engine::{exposure_analysis, par_bfs, ChokeEdge, Dir, EdgeFilter};
use ch_model::detect::{edge_detection, is_passive, is_technique_id};
use ch_model::{edge_help, flags};
use ch_store::Graph;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Largest coverage list accepted.
pub const MAX_TECHNIQUES: usize = 5000;

/// Technique ids from an ATT&CK Navigator layer (`techniques[].techniqueID`;
/// entries with `"enabled": false` or a score of 0 or less are left out) or
/// from text (every `T1234` / `T1234.001` in it). Sorted, unique, upper case.
pub fn parse_coverage(input: &str) -> Result<Vec<String>, String> {
    let t = input.trim().trim_start_matches('\u{feff}');
    let mut out: BTreeSet<String> = BTreeSet::new();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|e| format!("not a Navigator layer: {e}"))?;
        let list = v.get("techniques").and_then(Value::as_array).ok_or("a Navigator layer needs a \"techniques\" list")?;
        for e in list {
            let Some(id) = e.get("techniqueID").and_then(Value::as_str).map(|s| s.trim().to_ascii_uppercase()) else { continue };
            if e.get("enabled").and_then(Value::as_bool) == Some(false) {
                continue;
            }
            if e.get("score").and_then(Value::as_f64).is_some_and(|s| s <= 0.0) {
                continue;
            }
            if is_technique_id(&id) {
                out.insert(id);
            }
        }
    } else {
        for tok in t.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.')) {
            let id = tok.trim_end_matches('.').to_ascii_uppercase();
            if is_technique_id(&id) {
                out.insert(id);
            }
        }
    }
    if out.is_empty() {
        return Err("no ATT&CK technique ids found (expected ids like T1003.006)".into());
    }
    if out.len() > MAX_TECHNIQUES {
        return Err(format!("more than {MAX_TECHNIQUES} techniques"));
    }
    Ok(out.into_iter().collect())
}

/// Whether `t` is covered: listed itself, or its parent technique is.
pub fn covered(set: &BTreeSet<String>, t: &str) -> bool {
    set.contains(t) || t.split_once('.').is_some_and(|(p, _)| set.contains(p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Nothing to detect (membership, containment).
    Passive,
    Detected,
    Partly,
    Undetected,
    /// No detection data for the kind (custom kinds).
    Unknown,
}

pub fn kind_state(kind: &str, set: &BTreeSet<String>) -> State {
    if is_passive(kind) {
        return State::Passive;
    }
    let Some(d) = edge_detection(kind) else { return State::Unknown };
    let n = d.techniques.iter().filter(|t| covered(set, t)).count();
    match n {
        0 => State::Undetected,
        n if n == d.techniques.len() => State::Detected,
        _ => State::Partly,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Technique {
    pub id: &'static str,
    pub covered: bool,
}

/// An edge kind found on attack paths to Tier Zero.
#[derive(Debug, Clone, Serialize)]
pub struct KindRow {
    pub kind: String,
    pub state: State,
    /// Edges of the kind that lead toward Tier Zero (their target can reach it).
    pub on_paths: u64,
    pub techniques: Vec<Technique>,
    pub signals: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub techniques_covered: usize,
    pub tier0_nodes: u64,
    /// Principals with any path to Tier Zero.
    pub exposed_principals: u64,
    /// Principals with a path to Tier Zero that crosses no detected step.
    pub silent_principals: u64,
    pub total_principals: u64,
    /// Active kinds on paths to Tier Zero, most edges first.
    pub kinds: Vec<KindRow>,
    /// Undetected edges that the most silent paths cross.
    #[serde(skip)]
    pub silent_choke: Vec<ChokeEdge>,
}

/// Steps to Tier Zero for every node (`u32::MAX`: none).
fn distances(g: &Graph, f: &EdgeFilter) -> Vec<u32> {
    let targets = g.nodes_with_flag(flags::TIER0);
    if targets.is_empty() {
        return vec![u32::MAX; g.node_count()];
    }
    par_bfs(g, &targets, Dir::Reverse, &|s, d, k| f.permits(g, s, d, k)).dist
}

/// `(kind, edges)` on paths to Tier Zero: edges from outside Tier Zero whose
/// target reaches it.
fn on_paths(g: &Graph, f: &EdgeFilter, dist: &[u32]) -> Vec<Vec<(u32, u32)>> {
    let mut by_kind: Vec<Vec<(u32, u32)>> = vec![Vec::new(); g.edge_kind_count()];
    for s in 0..g.node_count() as u32 {
        if g.has_flag(s, flags::TIER0) {
            continue;
        }
        let (ds, ks) = g.out_edges(s);
        for (&d, &k) in ds.iter().zip(ks) {
            if dist[d as usize] != u32::MAX && f.permits(g, s, d, k) {
                by_kind[k as usize].push((s, d));
            }
        }
    }
    by_kind
}

pub fn analyse(g: &Graph, f: &EdgeFilter, set: &BTreeSet<String>, top_k: usize) -> Report {
    let states: Vec<State> = (0..g.edge_kind_count()).map(|k| kind_state(g.edge_kind_name(k as u16), set)).collect();
    let targets = g.nodes_with_flag(flags::TIER0);
    let all = exposure_analysis(g, &targets, |s, d, k| f.permits(g, s, d, k), 0, |_, _, _| true);
    let silent = exposure_analysis(
        g,
        &targets,
        |s, d, k| f.permits(g, s, d, k) && states[k as usize] != State::Detected,
        top_k,
        |_, _, k| states[k as usize] != State::Passive,
    );
    let dist = distances(g, f);
    let mut kinds: Vec<KindRow> = on_paths(g, f, &dist)
        .into_iter()
        .enumerate()
        .filter(|(k, es)| !es.is_empty() && states[*k] != State::Passive)
        .map(|(k, es)| {
            let name = g.edge_kind_name(k as u16);
            let d = edge_detection(name);
            KindRow {
                kind: name.to_string(),
                state: states[k],
                on_paths: es.len() as u64,
                techniques: d.map(|d| d.techniques.iter().map(|&id| Technique { id, covered: covered(set, id) }).collect()).unwrap_or_default(),
                signals: d.map_or(&[], |d| d.signals),
            }
        })
        .collect();
    kinds.sort_by(|a, b| b.on_paths.cmp(&a.on_paths).then_with(|| a.kind.cmp(&b.kind)));
    Report {
        techniques_covered: set.len(),
        tier0_nodes: all.tier0_nodes,
        exposed_principals: all.exposed_principals,
        silent_principals: silent.exposed_principals,
        total_principals: all.total_principals,
        kinds,
        silent_choke: silent.choke_points,
    }
}

/// One test case: an edge kind on paths to Tier Zero, with real examples.
#[derive(Debug, Clone, Serialize)]
pub struct TestCase {
    pub id: String,
    pub kind: String,
    pub state: State,
    pub techniques: Vec<Technique>,
    pub on_paths: u64,
    /// `(source, target)` names, closest to Tier Zero first.
    pub examples: Vec<(String, String)>,
    /// What to do (the edge's abuse text).
    pub procedure: &'static str,
    pub expected: &'static [&'static str],
}

/// A test case per active edge kind on paths to Tier Zero, undetected ones
/// first, then by number of edges.
pub fn test_plan(g: &Graph, f: &EdgeFilter, set: &BTreeSet<String>, examples: usize) -> Vec<TestCase> {
    let dist = distances(g, f);
    // (state, edges, kind, edges closest to Tier Zero first)
    type Row = (State, u64, String, Vec<(u32, u32)>);
    let mut rows: Vec<Row> = on_paths(g, f, &dist)
        .into_iter()
        .enumerate()
        .filter_map(|(k, mut es)| {
            let name = g.edge_kind_name(k as u16).to_string();
            let st = kind_state(&name, set);
            if es.is_empty() || st == State::Passive {
                return None;
            }
            es.sort_by_key(|&(s, d)| (dist[d as usize], s, d));
            Some((st, es.len() as u64, name, es))
        })
        .collect();
    let rank = |s: State| match s {
        State::Undetected | State::Unknown => 0,
        State::Partly => 1,
        _ => 2,
    };
    rows.sort_by(|a, b| rank(a.0).cmp(&rank(b.0)).then(b.1.cmp(&a.1)).then_with(|| a.2.cmp(&b.2)));
    rows.into_iter()
        .enumerate()
        .map(|(i, (state, n, kind, es))| {
            let d = edge_detection(&kind);
            TestCase {
                id: format!("CH-{:03}", i + 1),
                techniques: d.map(|d| d.techniques.iter().map(|&id| Technique { id, covered: covered(set, id) }).collect()).unwrap_or_default(),
                procedure: edge_help(&kind).map_or("", |h| h.abuse),
                expected: d.map_or(&[], |d| d.signals),
                examples: es.iter().take(examples).map(|&(s, d)| (g.name(s).to_string(), g.name(d).to_string())).collect(),
                kind,
                state,
                on_paths: n,
            }
        })
        .collect()
}

fn csv_field(s: &str) -> String {
    // Formula injection: a leading =, +, - or @ makes spreadsheets evaluate it.
    let s = if s.starts_with(['=', '+', '-', '@']) { format!("'{s}") } else { s.to_string() };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn state_label(s: State) -> &'static str {
    match s {
        State::Passive => "nothing to detect",
        State::Detected => "detected",
        State::Partly => "partly detected",
        State::Undetected => "not detected",
        State::Unknown => "no detection data",
    }
}

/// The plan as CSV, with empty columns for the team to fill in.
pub fn test_plan_csv(plan: &[TestCase]) -> String {
    let mut out = String::from("ID,Edge kind,ATT&CK techniques,Coverage,Edges on paths,Example,Procedure,Expected signals,Executed,Detected,Notes\r\n");
    for c in plan {
        let techs: Vec<String> = c.techniques.iter().map(|t| format!("{}{}", t.id, if t.covered { " (covered)" } else { "" })).collect();
        let example = c.examples.first().map(|(s, d)| format!("{s} -[{}]-> {d}", c.kind)).unwrap_or_default();
        let row = [
            c.id.clone(),
            c.kind.clone(),
            techs.join("; "),
            state_label(c.state).to_string(),
            c.on_paths.to_string(),
            example,
            c.procedure.to_string(),
            c.expected.join(" | "),
            String::new(),
            String::new(),
            String::new(),
        ];
        out.push_str(&row.iter().map(|f| csv_field(f)).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

/// ATT&CK Navigator layer (enterprise domain) of the techniques on paths to
/// Tier Zero: score = edges on paths, comment = edge kinds and coverage.
/// ICS techniques are left out.
pub fn navigator_layer(report: &Report, title: &str) -> Value {
    let mut by_tech: std::collections::BTreeMap<&str, (u64, Vec<&str>, bool)> = std::collections::BTreeMap::new();
    for k in &report.kinds {
        for t in &k.techniques {
            if t.id.starts_with("T0") {
                continue;
            }
            let e = by_tech.entry(t.id).or_insert((0, Vec::new(), t.covered));
            e.0 += k.on_paths;
            e.1.push(&k.kind);
        }
    }
    let max = by_tech.values().map(|v| v.0).max().unwrap_or(1).max(1);
    let techniques: Vec<Value> = by_tech
        .iter()
        .map(|(id, (n, kinds, cov))| {
            json!({
                "techniqueID": id,
                "score": n,
                "enabled": true,
                "comment": format!("{n} edges on paths to Tier Zero ({}); {}", kinds.join(", "), if *cov { "covered by your detections" } else { "not covered" }),
                "metadata": [{"name": "coverage", "value": if *cov { "covered" } else { "not covered" }}],
            })
        })
        .collect();
    json!({
        "name": title,
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques that abuse edges on attack paths to Tier Zero, scored by the number of edges (CopperHound).",
        "sorting": 3,
        "hideDisabled": false,
        "techniques": techniques,
        "gradient": {"colors": ["#fde8d7", "#a4502a"], "minValue": 0, "maxValue": max},
        "legendItems": [],
        "showTacticRowBackground": false,
        "selectTechniquesAcrossTactics": true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_states() {
        let layer = r#"{"name":"SOC","techniques":[
            {"techniqueID":"T1003","score":3},{"techniqueID":"T1098.007","enabled":true},
            {"techniqueID":"T1021.002","score":0},{"techniqueID":"T1047","enabled":false},{"techniqueID":"bogus"}]}"#;
        let set: BTreeSet<String> = parse_coverage(layer).unwrap().into_iter().collect();
        assert_eq!(set.iter().map(String::as_str).collect::<Vec<_>>(), ["T1003", "T1098.007"]);
        assert_eq!(parse_coverage("t1003.006, T1558.003\nfoo T1649.").unwrap(), ["T1003.006", "T1558.003", "T1649"]);
        assert!(parse_coverage("nothing here").is_err());
        assert!(parse_coverage("{\"x\":1}").is_err());
        // T1003 covers DCSync (T1003.006).
        assert_eq!(kind_state("DCSync", &set), State::Detected);
        assert_eq!(kind_state("AddMember", &set), State::Detected);
        assert_eq!(kind_state("HasSession", &set), State::Partly, "T1003.001 covered, T1134.001 not");
        assert_eq!(kind_state("AdminTo", &set), State::Undetected);
        assert_eq!(kind_state("MemberOf", &set), State::Passive);
        assert_eq!(kind_state("CustomRight", &set), State::Unknown);
        assert_eq!(csv_field("=cmd|x"), "'=cmd|x");
        assert_eq!(csv_field("a,\"b\""), "\"a,\"\"b\"\"\"");
    }
}
