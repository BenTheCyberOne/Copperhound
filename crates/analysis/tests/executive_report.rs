//! The executive summary: grade and its reasons, change since the previous
//! snapshot (deltas, new and resolved findings), the first fixes and
//! accepted risks; the same content in HTML, Markdown and PDF.

use ch_analysis::doc::{Block, Doc, Span, Tone};
use ch_analysis::findings::{evaluate, Severity, CATALOG};
use ch_analysis::posture::Snapshot;
use ch_analysis::report::{executive_doc, render_executive, AcceptedRisk, ReportInput};
use ch_analysis::simulate::{exposure_with, plan, PlanOptions};
use ch_analysis::Removal;
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

const D: &str = "S-1-5-21-4-4-4";

fn graph(name: &str) -> ch_store::Graph {
    let d = std::env::temp_dir().join(format!("ch-exec-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let da = format!("{D}-512");
    // Four users control Domain Admins (tier0-control); one name is hostile.
    let mut nodes = vec![json!({"id": da, "kinds": ["Group", "Tag_Tier_Zero"], "properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST"}})];
    let mut edges = Vec::new();
    for i in 0..4 {
        let u = format!("{D}-{}", 1100 + i);
        let n = if i == 0 { "<script>X</script> | **U0**@EXAMPLE.TEST".to_string() } else { format!("U{i}@EXAMPLE.TEST") };
        nodes.push(json!({"id": u, "kinds": ["User"], "properties": {"name": n, "enabled": true}}));
        edges.push(json!({"kind": "GenericAll", "start": {"value": u}, "end": {"value": da}}));
    }
    // One more user, Tier Zero, so exposure is not 100%.
    nodes.push(json!({"id": format!("{D}-1200"), "kinds": ["User"], "properties": {"name": "SAFE@EXAMPLE.TEST", "enabled": true}}));
    fs::write(d.join("og.json"), json!({"graph": {"nodes": nodes, "edges": edges}}).to_string()).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    let _ = fs::remove_dir_all(&d);
    g
}

fn snapshot(id: &str, at: &str, exposure: f64, exposed: u64, sev: &[(&str, u64)], counts: &[(&str, u64)]) -> Snapshot {
    Snapshot {
        snapshot_id: id.into(),
        created_at: at.into(),
        nodes: 6,
        edges: 4,
        tier0: 1,
        exposed_principals: exposed,
        total_principals: 5,
        exposure_percent: exposure,
        findings: sev.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        finding_counts: counts.iter().map(|(k, v)| (k.to_string(), *v)).collect::<BTreeMap<_, _>>(),
        scores: BTreeMap::new(),
        kinds: BTreeMap::new(),
    }
}

fn title(id: &str) -> &'static str {
    CATALOG.iter().find(|d| d.id == id).unwrap().title
}

fn text(spans: &[Span]) -> String {
    spans.iter().map(|s| s.text.as_str()).collect()
}

fn paras(d: &Doc) -> Vec<String> {
    d.blocks.iter().filter_map(|b| if let Block::Para(s) = b { Some(text(s)) } else { None }).collect()
}

fn headings(d: &Doc) -> Vec<&str> {
    d.blocks.iter().filter_map(|b| if let Block::Heading(t) = b { Some(t.as_str()) } else { None }).collect()
}

#[test]
fn change_since_previous_snapshot() {
    let g = graph("change");
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &Removal::default(), 10);
    let findings = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    assert!(findings.iter().any(|f| f.def.id == "tier0-control" && !f.items.is_empty()));
    let p = plan(&g, &tier0, &PlanOptions { steps: 3, protect_target_membership: true, ..Default::default() }, &ch_query::Cancel::never());
    let accepted = vec![AcceptedRisk {
        id: "asrep-roastable".into(),
        title: title("asrep-roastable").into(),
        severity: Severity::High,
        items: 2,
        reason: "legacy app".into(),
        accepted_by: "admin".into(),
        accepted_at: "2026-11-01T00:00:00Z".into(),
        expires_at: Some("2026-12-20T00:00:00Z".into()),
    }];
    let now_pct = 100.0 * rep.exposed_principals as f64 / rep.total_principals as f64;
    // History: two older snapshots, then the current one.
    let posture = vec![
        snapshot("s0", "2026-10-01T00:00:00Z", 10.0, 1, &[], &[]),
        // Previous: lower exposure, 1 critical and 2 high; kerberoastable-privileged was
        // open (now gone: resolved), asrep-roastable too (now accepted: not
        // "resolved"), tier0-control was not (now open: new).
        snapshot(
            "s1",
            "2026-11-20T00:00:00Z",
            20.0,
            1,
            &[("critical", 1), ("high", 2)],
            &[("kerberoastable-privileged", 3), ("asrep-roastable", 2), ("tier0-control", 0)],
        ),
        snapshot("s2", "2026-12-03T00:00:00Z", now_pct, rep.exposed_principals, &[("critical", 1)], &[]),
    ];
    let input = ReportInput {
        title: "Assessment",
        generated_at: "2026-12-03T10:00:00Z",
        snapshot_id: "s2",
        graph: &g,
        tier0: &rep,
        findings: &findings,
        posture: &posture,
        plan: Some(&p),
        items_per_finding: 10,
        accepted: &accepted,
        zones: &[],
        cross_zone_plan: None,
        filter: None,
    };
    let d = executive_doc(&input);
    assert_eq!(headings(&d), ["Since the last assessment", "Biggest risks", "What to fix first"]);
    let Block::Kpis(k) = &d.blocks[0] else { panic!("KPIs first") };
    assert!(now_pct >= 50.0, "{now_pct}");
    assert_eq!(k[0].value, "F", "half or more can reach Tier Zero");
    let (delta, tone) = k[1].delta.clone().expect("exposure delta");
    assert_eq!(tone, Tone::Bad);
    assert!(delta.starts_with("▲") && delta.ends_with("since 2026-11-20"), "{delta}");
    let crit_high = findings.iter().filter(|f| matches!(f.def.severity, Severity::Critical | Severity::High)).count();
    let (delta, tone) = k[3].delta.clone().expect("finding delta");
    // Three before, one of them accepted since: accepted findings do not count on either side.
    match crit_high.cmp(&2) {
        std::cmp::Ordering::Greater => assert_eq!((delta, tone), (format!("▲ {} more than before", crit_high - 2), Tone::Bad)),
        std::cmp::Ordering::Less => assert_eq!((delta, tone), (format!("▼ {} fewer than before", 2 - crit_high), Tone::Good)),
        std::cmp::Ordering::Equal => assert_eq!((delta.as_str(), tone), ("same as before", Tone::Normal)),
    }
    let ps = paras(&d);
    // Only the exposure condition holds (fewer than three critical findings).
    assert_eq!(ps[0].split(". ").next().unwrap(), format!("Grade F: {now_pct:.1}% of accounts and computers can reach Tier Zero"), "{}", ps[0]);
    let change = &ps[1];
    assert!(change.starts_with("Compared with 2026-11-20: exposure 20.0% → "), "{change}");
    assert!(change.contains(&format!("New: {}.", title("tier0-control"))), "{change}");
    assert!(change.contains(&format!("Resolved: {}.", title("kerberoastable-privileged"))), "{change}");
    assert!(!change.contains(title("asrep-roastable")), "accepted is not resolved: {change}");
    assert!(d.blocks.iter().any(|b| matches!(b, Block::Line { points, .. } if points.len() == 3)));
    // The planner's steps come last; findings with a measured cut, if any, are listed before them.
    let steps = d.blocks.iter().filter_map(|b| if let Block::Steps(s) = b { Some(s.len()) } else { None }).next_back().unwrap();
    assert_eq!(steps, p.steps.len().min(5));
    let with_cut = findings.iter().filter(|f| f.exposure.as_ref().is_some_and(|e| e.principals_cut > 0)).count();
    assert_eq!(ps.iter().any(|p| p == "Findings whose fix removes the most attack paths:"), with_cut > 0, "{ps:#?}");
    assert!(ps.iter().any(|p| p == "1 finding is accepted as risk and left out above. The acceptance expires within 30 days."), "{ps:#?}");

    // The same content in every format, with collected names escaped.
    let html = String::from_utf8(render_executive(&input, "html")).unwrap();
    // Names are upper-cased on ingest; U0 is a plan step.
    assert!(!html.contains("<SCRIPT>") && html.contains("&lt;SCRIPT&gt;X&lt;/SCRIPT&gt;"), "escaped in HTML");
    let first = d.blocks.iter().filter_map(|b| if let Block::Steps(s) = b { Some(text(&s[0])) } else { None }).next_back().unwrap();
    assert!(first.starts_with("Remove 1 relationship that makes ") && first.contains(": 1 fewer principal can reach"), "{first}");
    assert!(html.contains(&format!("New: </b>{}", title("tier0-control"))));
    let md = String::from_utf8(render_executive(&input, "md")).unwrap();
    assert!(!md.contains("<SCRIPT>") && md.contains("&lt;SCRIPT&gt;"), "escaped in Markdown");
    assert!(md.contains(r"\| \*\*U0") || !md.contains("| **U0"), "no table break or bold from a name");
    assert!(md.contains("## Since the last assessment") && md.contains("**New:**"));
    // Lines wrap, so compare without whitespace.
    let squash = |t: &str| t.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    // A finding open before and now is neither new nor resolved.
    let mut again = posture.clone();
    again[1].finding_counts.insert("tier0-control".into(), 4);
    let d2 = executive_doc(&ReportInput { posture: &again, ..input });
    let change2 = &paras(&d2)[1];
    assert!(!change2.contains("New:") && !change2.contains(title("tier0-control")), "{change2}");
    assert!(change2.contains(&format!("Resolved: {}.", title("kerberoastable-privileged"))), "{change2}");
    let pdf = squash(&ch_analysis::pdf::extract_text(&render_executive(&input, "pdf")).join("\n"));
    for needle in ["Since the last assessment", title("tier0-control"), title("kerberoastable-privileged"), "What to fix first"] {
        assert!(pdf.contains(&squash(needle)), "PDF lacks {needle}");
    }
}

#[test]
fn first_assessment_has_no_history() {
    let g = graph("first");
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &Removal::default(), 10);
    let findings = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    // Only the current snapshot recorded: nothing to compare with.
    let posture = vec![snapshot("s1", "2026-12-03T00:00:00Z", 80.0, 4, &[], &[])];
    let input = ReportInput {
        title: "Assessment",
        generated_at: "2026-12-03T10:00:00Z",
        snapshot_id: "s1",
        graph: &g,
        tier0: &rep,
        findings: &findings,
        posture: &posture,
        plan: None,
        items_per_finding: 10,
        accepted: &[],
        zones: &[],
        cross_zone_plan: None,
        filter: None,
    };
    let d = executive_doc(&input);
    assert_eq!(headings(&d), ["Biggest risks", "What to fix first"]);
    let Block::Kpis(k) = &d.blocks[0] else { panic!() };
    assert!(k.iter().all(|k| k.delta.is_none()));
    assert!(paras(&d).iter().any(|p| p == "The remediation plan was not computed for this report."));
    // A snapshot that is not the current one counts as the previous.
    let other = vec![snapshot("s0", "2026-11-01T00:00:00Z", 80.0, 4, &[], &[])];
    let d = executive_doc(&ReportInput { posture: &other, ..input });
    assert_eq!(headings(&d)[0], "Since the last assessment");
}

fn base<'a>(g: &'a ch_store::Graph, rep: &'a ch_engine::Tier0Report, findings: &'a [ch_analysis::findings::FindingResult]) -> ReportInput<'a> {
    ReportInput {
        title: "Assessment",
        generated_at: "2026-12-03T10:00:00Z",
        snapshot_id: "s2",
        graph: g,
        tier0: rep,
        findings,
        posture: &[],
        plan: None,
        items_per_finding: 10,
        accepted: &[],
        zones: &[],
        cross_zone_plan: None,
        filter: None,
    }
}

/// Accepting a risk is not an improvement: the counts of earlier snapshots,
/// which include it, are compared without it.
#[test]
fn accepting_a_risk_changes_no_trend() {
    let g = graph("accept");
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &Removal::default(), 10);
    let mut findings = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    findings.retain(|f| f.def.id == "tier0-control");
    let sev = |s: Severity| if s == Severity::Critical { "critical" } else { "high" };
    let mut n = BTreeMap::from([("critical", 0u64), ("high", 0u64)]);
    for id in ["tier0-control", "kerberoastable-privileged"] {
        *n.get_mut(sev(CATALOG.iter().find(|d| d.id == id).unwrap().severity)).unwrap() += 1;
    }
    let sevs: Vec<(&str, u64)> = n.into_iter().collect();
    let posture = vec![snapshot("s1", "2026-11-20T00:00:00Z", 80.0, 4, &sevs, &[("tier0-control", 4), ("kerberoastable-privileged", 1)]), snapshot("s2", "2026-12-03T00:00:00Z", 80.0, 4, &sevs, &[("tier0-control", 4), ("kerberoastable-privileged", 1)])];
    let accepted = vec![AcceptedRisk {
        id: "kerberoastable-privileged".into(),
        title: title("kerberoastable-privileged").into(),
        severity: Severity::High,
        items: 1,
        reason: "planned".into(),
        accepted_by: "admin".into(),
        accepted_at: "2026-12-01T00:00:00Z".into(),
        expires_at: None,
    }];
    let input = ReportInput { posture: &posture, accepted: &accepted, ..base(&g, &rep, &findings) };
    let d = executive_doc(&input);
    let Block::Kpis(k) = &d.blocks[0] else { panic!() };
    assert_eq!(k[3].delta, Some(("same as before".to_string(), Tone::Normal)));
    assert!(!paras(&d).iter().any(|p| p.contains("findings 1 → 0") || p.contains("findings 2 → 1")), "{:#?}", paras(&d));
    // Not measured per finding (an environment's report): no claim about it.
    for f in &mut findings {
        f.exposure = None;
    }
    let d = executive_doc(&base(&g, &rep, &findings));
    assert!(!paras(&d).iter().any(|p| p.starts_with("No single finding")), "{:#?}", paras(&d));
}

#[test]
fn an_empty_plan_is_not_a_missing_one() {
    let g = graph("noplan");
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &Removal::default(), 10);
    let findings = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    let says = |truncated: bool, needle: &str| {
        let p = ch_analysis::simulate::Plan { baseline: 4, steps: vec![], truncated };
        let ps = paras(&executive_doc(&ReportInput { plan: Some(&p), ..base(&g, &rep, &findings) }));
        assert!(ps.iter().any(|p| p.contains(needle)) && !ps.iter().any(|p| p.contains("not computed")), "{ps:#?}");
    };
    says(false, "found no object whose removable relationships");
    says(true, "ran out of time");
}

/// Domain Users nested in a Tier Zero group exposes everyone; the plan starts
/// from the same number and proposes to undo the nesting.
#[test]
fn plan_covers_a_broad_group_in_tier_zero() {
    let d = std::env::temp_dir().join(format!("ch-exec-broad-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    let id = |r: u32| format!("{D}-{r}");
    let mut nodes = vec![
        json!({"id": id(512), "kinds": ["Group", "Tag_Tier_Zero"], "properties": {"name": "DOMAIN ADMINS@EXAMPLE.TEST"}}),
        json!({"id": id(513), "kinds": ["Group"], "properties": {"name": "DOMAIN USERS@EXAMPLE.TEST"}}),
        json!({"id": id(1500), "kinds": ["Group"], "properties": {"name": "HELPDESK@EXAMPLE.TEST"}}),
    ];
    let edge = |a: u32, b: u32| json!({"kind": "MemberOf", "start": {"value": id(a)}, "end": {"value": id(b)}});
    let mut edges = vec![edge(513, 1500), edge(1500, 512)];
    for i in 1100..1105 {
        nodes.push(json!({"id": id(i), "kinds": ["User"], "properties": {"name": format!("U{i}@EXAMPLE.TEST"), "enabled": true}}));
        edges.push(edge(i, 513));
    }
    fs::write(d.join("og.json"), json!({"graph": {"nodes": nodes, "edges": edges}}).to_string()).unwrap();
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    let _ = fs::remove_dir_all(&d);
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let rep = exposure_with(&g, &tier0, &Removal::default(), 10);
    assert_eq!(rep.exposed_principals, 5);
    let p = plan(&g, &tier0, &PlanOptions { steps: 3, protect_target_membership: true, ..Default::default() }, &ch_query::Cancel::never());
    assert_eq!((p.baseline, p.steps.len(), p.steps[0].exposed_after), (5, 1, 0));
    assert_eq!(g.oid(p.steps[0].node), id(513));
}
