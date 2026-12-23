//! Assessment reports: a self-contained HTML document (inline CSS and SVG
//! charts, print styles so "Print → Save as PDF" gives a clean PDF), a
//! Markdown version for tickets and wikis, and a CSV of every finding item.

use crate::findings::{FindingResult, Items, Severity};
use crate::posture::Snapshot;
use crate::simulate::{exposure_in, plan_weighted_in, Plan, PlanOptions, WeightedPlan, WeightedZone};
use crate::{edge_label, EdgeKey};
use ch_engine::Tier0Report;
use ch_store::Graph;
use std::fmt::Write as _;

pub struct ReportInput<'a> {
    pub title: &'a str,
    pub generated_at: &'a str,
    pub snapshot_id: &'a str,
    pub graph: &'a Graph,
    pub tier0: &'a Tier0Report,
    pub findings: &'a [FindingResult],
    /// Oldest first.
    pub posture: &'a [Snapshot],
    pub plan: Option<&'a Plan>,
    /// Items listed per finding in the appendix.
    pub items_per_finding: usize,
    /// Findings accepted as risks (left out of `findings`).
    pub accepted: &'a [AcceptedRisk],
    /// Exposure per zone (Tier Zero first); the section appears with two or more.
    pub zones: &'a [ZoneReport],
    /// Remediation plan across every zone by weight.
    pub cross_zone_plan: Option<&'a CrossZonePlan>,
    /// Edges the figures above were computed over, for the ones the report
    /// computes itself; `None` is every traversable edge.
    pub filter: Option<&'a ch_engine::EdgeFilter>,
}

/// One zone in the report.
#[derive(Debug, Clone)]
pub struct ZoneReport {
    pub name: String,
    pub weight: u32,
    pub members: u64,
    pub exposure: Tier0Report,
}

/// A weighted plan with the names and weights of its zones (plan order).
#[derive(Debug, Clone)]
pub struct CrossZonePlan {
    pub zones: Vec<(String, u32)>,
    pub plan: WeightedPlan,
}

/// The zone section and cross-zone plan for `zones` (`(name, weight, members)`,
/// Tier Zero first). The plan is computed when `plan` is given and two or more
/// zones have a weight above 0. Both follow the edges `f` permits.
pub fn zone_sections(
    g: &Graph,
    f: &ch_engine::EdgeFilter,
    zones: &[(String, u32, Vec<u32>)],
    plan: Option<&PlanOptions>,
    cancel: &ch_query::Cancel,
) -> (Vec<ZoneReport>, Option<CrossZonePlan>) {
    let reports = zones
        .iter()
        .map(|(name, weight, m)| ZoneReport {
            name: name.clone(),
            weight: *weight,
            members: m.len() as u64,
            exposure: exposure_in(g, f, m, &crate::Removal::default(), 0),
        })
        .collect();
    let used: Vec<&(String, u32, Vec<u32>)> = zones.iter().filter(|z| z.1 > 0).collect();
    let cross = plan.filter(|o| o.steps > 0 && used.len() >= 2).map(|o| {
        let wz: Vec<WeightedZone> = used.iter().map(|z| WeightedZone { weight: z.1, targets: &z.2 }).collect();
        CrossZonePlan { zones: used.iter().map(|z| (z.0.clone(), z.1)).collect(), plan: plan_weighted_in(g, f, &wz, o, cancel) }
    });
    (reports, cross)
}

/// "Tier Zero −28, Finance −3" for a cross-zone step.
fn per_zone(c: &CrossZonePlan, s: &crate::simulate::WeightedStep) -> String {
    c.zones
        .iter()
        .zip(&s.zones)
        .filter(|(_, z)| z.principals_cut > 0)
        .map(|((n, _), z)| format!("{n} −{}", num(z.principals_cut)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A finding accepted as a risk, listed separately in the report.
#[derive(Debug, Clone)]
pub struct AcceptedRisk {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub items: usize,
    pub reason: String,
    pub accepted_by: String,
    pub accepted_at: String,
    pub expires_at: Option<String>,
}

/// ", N on paths": principals whose paths use the finding (when it differs
/// from the ones it cuts off entirely).
fn through(e: &crate::findings::Exposure) -> String {
    if e.principals_through > e.principals_cut {
        format!(", {} on paths", num(e.principals_through))
    } else {
        String::new()
    }
}

fn sev_str(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn num(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            o.push(',');
        }
        o.push(c);
    }
    o
}

fn pct(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        100.0 * a as f64 / b as f64
    }
}

/// " to OT controllers" for impact measured against another target than Tier Zero.
fn target_suffix(target: &str) -> String {
    if target == crate::findings::TIER0_LABEL {
        String::new()
    } else {
        format!(" to {target}")
    }
}

/// Letter grade and the rule that produced it.
pub fn grade(exposure_percent: f64, critical: usize, high: usize) -> (char, &'static str) {
    if exposure_percent >= 50.0 || critical >= 3 {
        ('F', "half or more of all principals can reach Tier Zero, or three or more critical findings")
    } else if exposure_percent >= 20.0 || critical > 0 {
        ('D', "a fifth or more of principals can reach Tier Zero, or a critical finding is open")
    } else if exposure_percent >= 5.0 || high > 0 {
        ('C', "more than 5% of principals can reach Tier Zero, or a high finding is open")
    } else if exposure_percent > 0.0 {
        ('B', "a small number of principals can reach Tier Zero")
    } else {
        ('A', "no principal outside Tier Zero has an attack path to it")
    }
}

/// [`grade`], or `-` when the data has no Tier Zero objects (a partial
/// collection): nothing can reach what is not there, which is no good news.
pub fn grade_for(tier0_nodes: u64, exposure_percent: f64, critical: usize, high: usize) -> (char, &'static str) {
    if tier0_nodes == 0 {
        return ('-', "the data has no Tier Zero objects, so exposure cannot be measured: check that domains and groups were collected");
    }
    grade(exposure_percent, critical, high)
}

struct Summary {
    exposure_percent: f64,
    by_sev: [usize; 4],
    grade: (char, &'static str),
}

fn summary(r: &ReportInput) -> Summary {
    let mut by_sev = [0usize; 4];
    for f in r.findings {
        by_sev[f.def.severity as usize] += 1;
    }
    let exposure_percent = pct(r.tier0.exposed_principals, r.tier0.total_principals);
    Summary { exposure_percent, by_sev, grade: grade_for(r.tier0.tier0_nodes, exposure_percent, by_sev[0], by_sev[1]) }
}

fn item_lines(g: &Graph, f: &FindingResult, limit: usize) -> Vec<String> {
    match &f.items {
        Items::Edges(es) => es.iter().take(limit).map(|&e: &EdgeKey| edge_label(g, e)).collect(),
        Items::Nodes(ns) => ns.iter().take(limit).map(|&n| format!("{} ({})", g.name(n), g.kind_name(n))).collect(),
    }
}

// ---------------------------------------------------------------- SVG

const W: f64 = 640.0;
const H: f64 = 180.0;
const PAD: f64 = 36.0;

pub(crate) fn line_chart(points: &[(String, f64)], unit: &str) -> String {
    if points.len() < 2 {
        return "<p class=\"muted\">The trend chart appears after two or more ingests.</p>".into();
    }
    let max = points.iter().map(|p| p.1).fold(0.0f64, f64::max).max(1e-9) * 1.1;
    let x = |i: usize| PAD + (W - 2.0 * PAD) * i as f64 / (points.len() - 1) as f64;
    let y = |v: f64| H - PAD + 8.0 - (H - 2.0 * PAD) * v / max;
    let mut s = format!("<svg viewBox=\"0 0 {W} {H}\" class=\"chart\" role=\"img\" aria-label=\"trend\">");
    let _ = write!(s, "<line x1=\"{PAD}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" class=\"axis\"/>", H - PAD + 8.0, W - PAD, H - PAD + 8.0);
    let path: Vec<String> = points.iter().enumerate().map(|(i, p)| format!("{:.1},{:.1}", x(i), y(p.1))).collect();
    let _ = write!(s, "<polyline points=\"{}\" class=\"line\"/>", path.join(" "));
    for (i, p) in points.iter().enumerate() {
        let _ = write!(
            s,
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"3\" class=\"dot\"><title>{}: {:.1}{unit}</title></circle>",
            x(i),
            y(p.1),
            esc(&p.0),
            p.1
        );
    }
    let first = &points[0];
    let last = points.last().expect("len >= 2");
    let _ = write!(s, "<text x=\"{PAD}\" y=\"{}\" class=\"lbl\">{}</text>", H - 6.0, esc(&first.0));
    let _ = write!(s, "<text x=\"{}\" y=\"{}\" class=\"lbl\" text-anchor=\"end\">{}</text>", W - PAD, H - 6.0, esc(&last.0));
    let _ = write!(s, "<text x=\"{:.1}\" y=\"{:.1}\" class=\"val\" text-anchor=\"end\">{:.1}{unit}</text>", x(points.len() - 1), y(last.1) - 8.0, last.1);
    s.push_str("</svg>");
    s
}

pub(crate) fn bar_chart(bars: &[(String, f64)], unit: &str) -> String {
    if bars.is_empty() {
        return String::new();
    }
    let row = 22.0;
    let label_w = 230.0;
    let h = row * bars.len() as f64 + 8.0;
    let max = bars.iter().map(|b| b.1).fold(0.0f64, f64::max).max(1e-9);
    let mut s = format!("<svg viewBox=\"0 0 {W} {h}\" class=\"chart\" role=\"img\" aria-label=\"bars\">");
    for (i, (l, v)) in bars.iter().enumerate() {
        let y = 4.0 + row * i as f64;
        let bw = (W - label_w - 70.0) * v / max;
        let short: String = if l.chars().count() > 34 { l.chars().take(33).collect::<String>() + "…" } else { l.clone() };
        let _ = write!(s, "<text x=\"{}\" y=\"{}\" class=\"lbl\" text-anchor=\"end\">{}<title>{}</title></text>", label_w - 8.0, y + 14.0, esc(&short), esc(l));
        let _ = write!(s, "<rect x=\"{label_w}\" y=\"{}\" width=\"{bw:.1}\" height=\"{}\" class=\"bar\"/>", y + 2.0, row - 6.0);
        let _ = write!(s, "<text x=\"{:.1}\" y=\"{}\" class=\"val\">{:.1}{unit}</text>", label_w + bw + 6.0, y + 14.0, v);
    }
    s.push_str("</svg>");
    s
}

// --------------------------------------------------------------- HTML

pub(crate) const CSS: &str = r#"
:root{--fg:#1d2330;--muted:#5d6678;--line:#d9dde5;--bg:#fff;--panel:#f5f7fa;--accent:#a4502a;
--crit:#b3261e;--high:#d0570f;--med:#a77a00;--low:#3c6e9f}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}
h3{font-size:15px;margin:22px 0 6px}.muted{color:var(--muted)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.kpi b{display:block;font-size:24px;line-height:1.2}.kpi span{color:var(--muted);font-size:12px}
.grade{font-size:40px!important;color:var(--accent)}
table{width:100%;border-collapse:collapse;margin:8px 0}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}td.n{text-align:right;white-space:nowrap}
.sev{display:inline-block;border-radius:4px;padding:1px 7px;font-size:11px;font-weight:600;color:#fff;text-transform:uppercase}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}.sev.low{background:var(--low)}
.finding{border:1px solid var(--line);border-radius:8px;padding:12px 16px;margin:12px 0;break-inside:avoid}
.finding p{margin:6px 0}.items{font:12px/1.45 ui-monospace,Consolas,monospace;background:var(--panel);padding:8px 10px;border-radius:6px;white-space:pre-wrap;word-break:break-all}
.chart{width:100%;height:auto}.axis{stroke:var(--line)}.line{fill:none;stroke:var(--accent);stroke-width:2}.dot{fill:var(--accent)}
.bar{fill:var(--accent);opacity:.85}.lbl{font-size:11px;fill:var(--muted)}.val{font-size:11px;fill:var(--fg)}
code{font:12px ui-monospace,Consolas,monospace}
@media print{main{padding:0;max-width:none}h2{break-after:avoid}.finding,.kpis,table{break-inside:avoid}a{color:inherit;text-decoration:none}}
"#;

/// Identity risk section blocks for `r` (`None` when nothing scores).
fn identities(r: &ReportInput) -> Option<Vec<Block>> {
    let accepted: Vec<&str> = r.accepted.iter().map(|a| a.id.as_str()).collect();
    let all;
    let f = match r.filter {
        Some(f) => f,
        None => {
            all = ch_engine::EdgeFilter::traversable(r.graph);
            &all
        }
    };
    crate::identity::section(r.graph, f, r.findings, &accepted)
}

/// Hygiene and framework section blocks for `r`.
fn compliance(r: &ReportInput) -> Vec<Block> {
    let accepted: Vec<&str> = r.accepted.iter().map(|a| a.id.as_str()).collect();
    crate::frameworks::section(r.graph, r.findings, &accepted, r.posture)
}

pub fn render_html(r: &ReportInput) -> String {
    let g = r.graph;
    let sm = summary(r);
    let mut h = String::with_capacity(64 << 10);
    let _ = write!(
        h,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\
         <title>{}</title><style>{CSS}</style></head><body><main>",
        esc(r.title)
    );
    let _ = write!(
        h,
        "<h1>{}</h1><p class=\"muted\">Generated {} · snapshot <code>{}</code> · {} objects, {} relationships · CopperHound</p>",
        esc(r.title),
        esc(r.generated_at),
        esc(r.snapshot_id),
        num(g.node_count() as u64),
        num(g.edge_count() as u64)
    );

    // Executive summary
    h.push_str("<h2>Executive summary</h2><div class=\"kpis\">");
    let _ = write!(h, "<div class=\"kpi\"><b class=\"grade\">{}</b><span>Posture grade</span></div>", sm.grade.0);
    let _ = write!(
        h,
        "<div class=\"kpi\"><b>{:.1}%</b><span>{} of {} principals have an attack path to Tier Zero</span></div>",
        sm.exposure_percent,
        num(r.tier0.exposed_principals),
        num(r.tier0.total_principals)
    );
    let _ = write!(h, "<div class=\"kpi\"><b>{}</b><span>Tier Zero objects</span></div>", num(r.tier0.tier0_nodes));
    let _ = write!(
        h,
        "<div class=\"kpi\"><b>{}</b><span>findings: {} critical · {} high · {} medium · {} low</span></div></div>",
        r.findings.len(),
        sm.by_sev[0],
        sm.by_sev[1],
        sm.by_sev[2],
        sm.by_sev[3]
    );
    let _ = write!(h, "<p>Grade {}: {}.</p>", sm.grade.0, sm.grade.1);
    // Tier Zero impact only: other targets (OT controllers) are not comparable.
    let mut top: Vec<&FindingResult> = r
        .findings
        .iter()
        .filter(|f| f.exposure.as_ref().is_some_and(|e| e.principals_cut > 0 && e.target == crate::findings::TIER0_LABEL))
        .collect();
    top.sort_by(|a, b| {
        let (x, y) = (a.exposure.as_ref().map_or(0, |e| e.principals_cut), b.exposure.as_ref().map_or(0, |e| e.principals_cut));
        y.cmp(&x)
    });
    if let Some(f) = top.first() {
        let e = f.exposure.as_ref().expect("filtered");
        let _ = write!(
            h,
            "<p><b>Highest-impact fix:</b> {} — resolving it removes every attack path for {} principals ({:.1}% of current exposure).</p>",
            esc(f.def.title),
            num(e.principals_cut),
            e.percent_of_exposed
        );
    }
    if let Some(p) = r.plan.filter(|p| !p.steps.is_empty()) {
        let last = p.steps.last().expect("non-empty");
        let _ = write!(
            h,
            "<p><b>Remediation plan:</b> the {} fixes in section 3 cut exposure by {:.1}% ({} → {} principals).</p>",
            p.steps.len(),
            last.cumulative_reduction_percent,
            num(p.baseline),
            num(last.exposed_after)
        );
    }
    if let Some(c) = r.cross_zone_plan.filter(|c| !c.plan.steps.is_empty()) {
        let last = c.plan.steps.last().expect("non-empty");
        let _ = write!(
            h,
            "<p><b>Across all {} weighted zones</b>, the {} fixes of the cross-zone plan cut weighted exposure by {:.1}%.</p>",
            c.zones.len(),
            c.plan.steps.len(),
            last.cumulative_reduction_percent
        );
    }

    // Findings overview
    h.push_str("<h2>1. Findings</h2>");
    if r.findings.is_empty() {
        h.push_str("<p>No findings.</p>");
    } else {
        h.push_str("<table><thead><tr><th>Severity</th><th>Finding</th><th>Category</th><th class=\"n\">Items</th><th class=\"n\">Fix removes</th></tr></thead><tbody>");
        for f in r.findings {
            let s = sev_str(f.def.severity);
            let impact = f
                .exposure
                .as_ref()
                .map(|e| format!("{:.1}% <span class=\"muted\">({}){}{}</span>", e.percent_of_exposed, num(e.principals_cut), target_suffix(e.target), through(e)))
                .unwrap_or_else(|| "—".into());
            let _ = write!(
                h,
                "<tr><td><span class=\"sev {s}\">{s}</span></td><td><a href=\"#f-{}\">{}</a></td><td>{}</td><td class=\"n\">{}{}</td><td class=\"n\">{impact}</td></tr>",
                esc(f.def.id),
                esc(f.def.title),
                esc(f.def.category),
                num(f.items.len() as u64),
                if f.truncated { "+" } else { "" }
            );
        }
        h.push_str("</tbody></table>");
        let bars: Vec<(String, f64)> =
            top.iter().take(10).map(|f| (f.def.title.to_string(), f.exposure.as_ref().map_or(0.0, |e| e.percent_of_exposed))).collect();
        if !bars.is_empty() {
            h.push_str("<h3>Exposure removed by fixing each finding</h3>");
            h.push_str(&bar_chart(&bars, "%"));
        }
    }

    if !r.accepted.is_empty() {
        h.push_str("<h3>Accepted risks</h3><p class=\"muted\">Findings accepted as risks; not counted above.</p><table><thead><tr><th>Severity</th><th>Finding</th><th class=\"n\">Items</th><th>Reason</th><th>Accepted by</th><th>Expires</th></tr></thead><tbody>");
        for a in r.accepted {
            let s = sev_str(a.severity);
            let _ = write!(
                h,
                "<tr><td><span class=\"sev {s}\">{s}</span></td><td>{}</td><td class=\"n\">{}</td><td>{}</td><td>{} <span class=\"muted\">{}</span></td><td>{}</td></tr>",
                esc(&a.title),
                num(a.items as u64),
                esc(&a.reason),
                esc(&a.accepted_by),
                esc(&a.accepted_at),
                esc(a.expires_at.as_deref().unwrap_or("never"))
            );
        }
        h.push_str("</tbody></table>");
    }

    // Posture
    h.push_str("<h2>2. Posture over time</h2>");
    let pts: Vec<(String, f64)> = r.posture.iter().map(|s| (s.created_at.chars().take(10).collect(), s.exposure_percent)).collect();
    h.push_str("<h3>Principals with a path to Tier Zero</h3>");
    h.push_str(&line_chart(&pts, "%"));
    if !r.posture.is_empty() {
        h.push_str("<table><thead><tr><th>Snapshot</th><th class=\"n\">Objects</th><th class=\"n\">Exposed</th><th class=\"n\">Exposure</th><th class=\"n\">Critical</th><th class=\"n\">High</th></tr></thead><tbody>");
        for s in r.posture.iter().rev().take(12) {
            let c = open_in(r, s);
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{:.1}%</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                esc(&s.created_at),
                num(s.nodes),
                num(s.exposed_principals),
                s.exposure_percent,
                c[0],
                c[1]
            );
        }
        h.push_str("</tbody></table>");
    }

    // Plan
    h.push_str("<h2>3. Remediation plan</h2>");
    match r.plan {
        Some(p) if !p.steps.is_empty() => {
            h.push_str("<p class=\"muted\">Ordered by impact. Each step removes every attack path for the principals it cuts; the counts are exact, not estimates.</p>");
            let bars: Vec<(String, f64)> =
                p.steps.iter().enumerate().map(|(i, s)| (format!("{}. {}", i + 1, g.name(s.node)), s.cumulative_reduction_percent)).collect();
            h.push_str(&bar_chart(&bars, "%"));
            h.push_str("<table><thead><tr><th>#</th><th>Object to cut off</th><th>Edges to remove</th><th class=\"n\">Cuts</th><th class=\"n\">Total cut</th></tr></thead><tbody>");
            for (i, s) in p.steps.iter().enumerate() {
                let edges: Vec<String> = s.edges.iter().take(4).map(|&e| esc(&edge_label(g, e))).collect();
                let more = if s.edges.len() > 4 { format!("<br><span class=\"muted\">… and {} more</span>", s.edges.len() - 4) } else { String::new() };
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td>{} <span class=\"muted\">({}){}</span></td><td><code>{}</code>{more}</td><td class=\"n\">{}</td><td class=\"n\">{:.1}%</td></tr>",
                    i + 1,
                    esc(g.name(s.node)),
                    esc(g.kind_name(s.node)),
                    if s.needs_window { " · maintenance window" } else { "" },
                    edges.join("<br>"),
                    num(s.principals_cut),
                    s.cumulative_reduction_percent
                );
            }
            h.push_str("</tbody></table>");
        }
        _ => h.push_str("<p>No remediation steps: nothing is exposed, or the plan was not computed.</p>"),
    }
    if let Some(c) = r.cross_zone_plan {
        h.push_str("<h3>Across all zones, by weight</h3>");
        let weights: Vec<String> = c.zones.iter().map(|(n, w)| format!("{} ×{w}", esc(n))).collect();
        let _ = write!(
            h,
            "<p class=\"muted\">Each step cuts the most weighted exposure: weight × principals cut off each zone, summed ({}). A principal exposed to two zones counts in both.</p>",
            weights.join(", ")
        );
        if c.plan.steps.is_empty() {
            h.push_str("<p>No remediation steps.</p>");
        } else {
            h.push_str("<table><thead><tr><th>#</th><th>Object to cut off</th><th>Cuts per zone</th><th class=\"n\">Weighted cut</th><th class=\"n\">Total cut</th></tr></thead><tbody>");
            for (i, s) in c.plan.steps.iter().enumerate() {
                let _ = write!(
                    h,
                    "<tr><td>{}</td><td>{} <span class=\"muted\">({}){}</span></td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{:.1}%</td></tr>",
                    i + 1,
                    esc(g.name(s.node)),
                    esc(g.kind_name(s.node)),
                    if s.needs_window { " · maintenance window" } else { "" },
                    esc(&per_zone(c, s)),
                    num(s.score),
                    s.cumulative_reduction_percent
                );
            }
            h.push_str("</tbody></table>");
        }
    }

    let mut sec = 3;
    if r.zones.len() > 1 {
        sec += 1;
        let _ = write!(h, "<h2>{sec}. Zones</h2><p class=\"muted\">Principals with an attack path into each privilege zone.</p>");
        let bars: Vec<(String, f64)> =
            r.zones.iter().map(|z| (z.name.clone(), pct(z.exposure.exposed_principals, z.exposure.total_principals))).collect();
        h.push_str(&bar_chart(&bars, "%"));
        h.push_str("<table><thead><tr><th>Zone</th><th class=\"n\">Weight</th><th class=\"n\">Members</th><th class=\"n\">Exposed principals</th><th class=\"n\">Exposure</th><th class=\"n\">Longest path</th></tr></thead><tbody>");
        for z in r.zones {
            let _ = write!(
                h,
                "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{:.1}%</td><td class=\"n\">{}</td></tr>",
                esc(&z.name),
                z.weight,
                num(z.members),
                num(z.exposure.exposed_principals),
                pct(z.exposure.exposed_principals, z.exposure.total_principals),
                z.exposure.max_depth
            );
        }
        h.push_str("</tbody></table>");
    }

    // Choke points
    if !r.tier0.choke_points.is_empty() {
        sec += 1;
        let _ = write!(h, "<h2>{sec}. Choke points</h2><p class=\"muted\">Relationships carrying the most shortest attack paths into Tier Zero. Most principals on those paths have another route, so removing one rarely cuts them off on its own: the remediation plan shows what does.</p>");
        h.push_str("<table><thead><tr><th>From</th><th>Relationship</th><th>To</th><th class=\"n\">Paths through it</th></tr></thead><tbody>");
        for c in &r.tier0.choke_points {
            let _ = write!(
                h,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td></tr>",
                esc(g.name(c.src)),
                esc(g.edge_kind_name(c.kind)),
                esc(g.name(c.dst)),
                num(c.flow.round() as u64)
            );
        }
        h.push_str("</tbody></table>");
    }

    if let Some(pq) = crate::crypto::section(g) {
        sec += 1;
        let _ = write!(h, "<h2>{sec}. Post-quantum readiness</h2>");
        h.push_str(&crate::doc::blocks_html(&pq));
    }
    if let Some(ids) = identities(r) {
        sec += 1;
        let _ = write!(h, "<h2>{sec}. Riskiest identities</h2>");
        h.push_str(&crate::doc::blocks_html(&ids));
    }
    sec += 1;
    let _ = write!(h, "<h2>{sec}. Hygiene and frameworks</h2>");
    h.push_str(&crate::doc::blocks_html(&compliance(r)));

    // Details
    let _ = write!(h, "<h2>{}. Finding details</h2>", sec + 1);
    for f in r.findings {
        let s = sev_str(f.def.severity);
        let _ = write!(h, "<div class=\"finding\" id=\"f-{}\"><h3><span class=\"sev {s}\">{s}</span> {}</h3>", esc(f.def.id), esc(f.def.title));
        let _ = write!(h, "<p>{}</p><p><b>Impact.</b> {}</p><p><b>Remediation.</b> {}</p>", esc(f.def.description), esc(f.def.impact), esc(f.def.remediation));
        if !f.def.mitre.is_empty() {
            let _ = write!(h, "<p class=\"muted\">MITRE ATT&amp;CK: {}</p>", esc(&f.def.mitre.join(", ")));
        }
        let lines = item_lines(g, f, r.items_per_finding);
        let more = f.items.len().saturating_sub(lines.len());
        let _ = write!(h, "<div class=\"items\">{}", esc(&lines.join("\n")));
        if more > 0 {
            let _ = write!(h, "\n… and {} more (full list in the CSV export)", num(more as u64));
        }
        h.push_str("</div></div>");
    }
    h.push_str("<p class=\"muted\">Grades: A no exposure · B some exposure · C &gt;5% or a high finding · D &gt;20% or a critical finding · F &gt;50% or three or more critical findings.</p>");
    h.push_str("</main></body></html>");
    h
}

// ----------------------------------------------------------- Markdown

/// A Markdown table cell: no column breaks, newlines or raw HTML.
fn md_cell(s: &str) -> String {
    md_escape(s)
}

/// Collected text for Markdown: no raw HTML, newlines, table breaks,
/// emphasis, code spans or links.
pub(crate) fn md_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\n' | '\r' => o.push(' '),
            '\\' | '|' | '*' | '_' | '`' | '[' | ']' => {
                o.push('\\');
                o.push(c);
            }
            _ => o.push(c),
        }
    }
    o
}

/// A code fence longer than any backtick run in `lines`, so collected names
/// cannot close it.
fn md_fence(lines: &[String]) -> String {
    let longest = lines.iter().flat_map(|l| l.split(|c| c != '`').map(str::len)).max().unwrap_or(0);
    "`".repeat(longest.max(2) + 1)
}

pub fn render_markdown(r: &ReportInput) -> String {
    let g = r.graph;
    let sm = summary(r);
    let mut m = String::new();
    let _ = writeln!(m, "# {}\n", r.title);
    let _ = writeln!(m, "_Generated {} · snapshot `{}` · {} objects, {} relationships_\n", r.generated_at, r.snapshot_id, num(g.node_count() as u64), num(g.edge_count() as u64));
    let _ = writeln!(m, "## Executive summary\n");
    let _ = writeln!(m, "- **Posture grade: {}** ({})", sm.grade.0, sm.grade.1);
    let _ = writeln!(
        m,
        "- **{:.1}%** of principals ({} of {}) have an attack path to Tier Zero ({} Tier Zero objects)",
        sm.exposure_percent,
        num(r.tier0.exposed_principals),
        num(r.tier0.total_principals),
        num(r.tier0.tier0_nodes)
    );
    let _ = writeln!(m, "- {} findings: {} critical, {} high, {} medium, {} low", r.findings.len(), sm.by_sev[0], sm.by_sev[1], sm.by_sev[2], sm.by_sev[3]);
    if let Some(p) = r.plan.filter(|p| !p.steps.is_empty()) {
        let last = p.steps.last().expect("non-empty");
        let _ = writeln!(m, "- The {}-step remediation plan cuts exposure by {:.1}%", p.steps.len(), last.cumulative_reduction_percent);
    }
    if let Some(c) = r.cross_zone_plan.filter(|c| !c.plan.steps.is_empty()) {
        let last = c.plan.steps.last().expect("non-empty");
        let _ = writeln!(m, "- Across all {} weighted zones, the {}-step cross-zone plan cuts weighted exposure by {:.1}%", c.zones.len(), c.plan.steps.len(), last.cumulative_reduction_percent);
    }
    let _ = writeln!(m, "\n## Findings\n\n| Severity | Finding | Category | Items | Fix removes |\n|---|---|---|---:|---:|");
    for f in r.findings {
        let impact = f
            .exposure
            .as_ref()
            .map(|e| format!("{:.1}% ({}){}{}", e.percent_of_exposed, num(e.principals_cut), target_suffix(e.target), through(e)))
            .unwrap_or_else(|| "—".into());
        let _ = writeln!(m, "| {} | {} | {} | {} | {} |", sev_str(f.def.severity), md_cell(f.def.title), md_cell(f.def.category), num(f.items.len() as u64), impact);
    }
    if let Some(p) = r.plan.filter(|p| !p.steps.is_empty()) {
        let _ = writeln!(m, "\n## Remediation plan\n\n| # | Object to cut off | Cuts | Total cut |\n|---:|---|---:|---:|");
        for (i, s) in p.steps.iter().enumerate() {
            let window = if s.needs_window { ", maintenance window" } else { "" };
            let _ = writeln!(m, "| {} | {} ({}{window}) | {} | {:.1}% |", i + 1, md_cell(g.name(s.node)), md_cell(g.kind_name(s.node)), num(s.principals_cut), s.cumulative_reduction_percent);
        }
    }
    if let Some(c) = r.cross_zone_plan.filter(|c| !c.plan.steps.is_empty()) {
        let weights: Vec<String> = c.zones.iter().map(|(n, w)| format!("{} ×{w}", md_cell(n))).collect();
        let _ = writeln!(m, "\n### Across all zones, by weight\n\nWeights: {}.\n\n| # | Object to cut off | Cuts per zone | Weighted cut | Total cut |\n|---:|---|---|---:|---:|", weights.join(", "));
        for (i, s) in c.plan.steps.iter().enumerate() {
            let window = if s.needs_window { ", maintenance window" } else { "" };
            let _ = writeln!(
                m,
                "| {} | {} ({}{window}) | {} | {} | {:.1}% |",
                i + 1,
                md_cell(g.name(s.node)),
                md_cell(g.kind_name(s.node)),
                md_cell(&per_zone(c, s)),
                num(s.score),
                s.cumulative_reduction_percent
            );
        }
    }
    if r.zones.len() > 1 {
        let _ = writeln!(m, "\n## Zones\n\n| Zone | Weight | Members | Exposed principals | Exposure |\n|---|---:|---:|---:|---:|");
        for z in r.zones {
            let _ = writeln!(
                m,
                "| {} | {} | {} | {} | {:.1}% |",
                md_cell(&z.name),
                z.weight,
                num(z.members),
                num(z.exposure.exposed_principals),
                pct(z.exposure.exposed_principals, z.exposure.total_principals)
            );
        }
    }
    if !r.accepted.is_empty() {
        let _ = writeln!(m, "\n### Accepted risks\n\n| Severity | Finding | Items | Reason | Accepted by | Expires |\n|---|---|---:|---|---|---|");
        for a in r.accepted {
            let _ = writeln!(
                m,
                "| {} | {} | {} | {} | {} ({}) | {} |",
                sev_str(a.severity),
                md_cell(&a.title),
                num(a.items as u64),
                md_cell(&a.reason),
                md_cell(&a.accepted_by),
                a.accepted_at,
                a.expires_at.as_deref().unwrap_or("never")
            );
        }
    }
    if let Some(pq) = crate::crypto::section(g) {
        let _ = writeln!(m, "\n## Post-quantum readiness\n");
        m.push_str(&crate::doc::blocks_md(&pq));
    }
    if let Some(ids) = identities(r) {
        let _ = writeln!(m, "\n## Riskiest identities\n");
        m.push_str(&crate::doc::blocks_md(&ids));
    }
    let _ = writeln!(m, "\n## Hygiene and frameworks\n");
    m.push_str(&crate::doc::blocks_md(&compliance(r)));
    let _ = writeln!(m, "\n## Finding details");
    for f in r.findings {
        let _ = writeln!(m, "\n### [{}] {}\n\n{}\n\n**Impact.** {}\n\n**Remediation.** {}\n", sev_str(f.def.severity).to_uppercase(), f.def.title, f.def.description, f.def.impact, f.def.remediation);
        if !f.def.mitre.is_empty() {
            let _ = writeln!(m, "MITRE ATT&CK: {}\n", f.def.mitre.join(", "));
        }
        let lines = item_lines(g, f, r.items_per_finding);
        let fence = md_fence(&lines);
        let _ = writeln!(m, "{fence}");
        for l in &lines {
            let _ = writeln!(m, "{l}");
        }
        if f.items.len() > lines.len() {
            let _ = writeln!(m, "… and {} more", num((f.items.len() - lines.len()) as u64));
        }
        let _ = writeln!(m, "{fence}");
    }
    m
}

// ---------------------------------------------------------------- CSV

fn csv_field(s: &str) -> String {
    // Quote always; neutralise spreadsheet formula injection.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// One row per finding item of `r.findings`, all open.
pub fn render_csv(r: &ReportInput) -> String {
    render_csv_with_status(r.graph, r.findings, &|_, _| false)
}

/// One row per finding item, with a `status` column: `accepted` when
/// `accepted(finding id, item key)` says so (item keys: [`crate::edge_key`]
/// for edges, the object id for nodes), else `open`. Pass every finding,
/// accepted ones included, so the export lists what was accepted rather than
/// leaving it out.
pub fn render_csv_with_status(g: &Graph, findings: &[FindingResult], accepted: &dyn Fn(&str, &str) -> bool) -> String {
    let mut c = String::from("finding_id,severity,finding,category,item_type,source,source_kind,relationship,target,target_kind,object_id,target_object_id,status\n");
    let status = |id: &str, key: &str| if accepted(id, key) { "accepted" } else { "open" };
    for f in findings {
        let id = f.def.id;
        let head = format!("{},{},{},{}", csv_field(id), sev_str(f.def.severity), csv_field(f.def.title), csv_field(f.def.category));
        match &f.items {
            Items::Edges(es) => {
                for &(s, d, k) in es {
                    let _ = writeln!(
                        c,
                        "{head},edge,{},{},{},{},{},{},{},{}",
                        csv_field(g.name(s)),
                        csv_field(g.kind_name(s)),
                        csv_field(g.edge_kind_name(k)),
                        csv_field(g.name(d)),
                        csv_field(g.kind_name(d)),
                        csv_field(g.oid(s)),
                        csv_field(g.oid(d)),
                        status(id, &crate::edge_key(g, (s, d, k)))
                    );
                }
            }
            Items::Nodes(ns) => {
                for &n in ns {
                    let _ = writeln!(c, "{head},node,{},{},,,,{},,{}", csv_field(g.name(n)), csv_field(g.kind_name(n)), csv_field(g.oid(n)), status(id, g.oid(n)));
                }
            }
        }
    }
    c
}

/// The practice that removes a kind of access, for the levers.
pub fn lever_action(kind: &str) -> String {
    match kind {
        "HasSession" => "Keep privileged and service accounts off hosts others administer (tiered logons)".into(),
        "AdminTo" => "Cut local administrator rights (LAPS, per-host admin groups)".into(),
        "CanRDP" | "CanPSRemote" | "ExecuteDCOM" => "Limit who can log on remotely".into(),
        "GenericAll" | "GenericWrite" | "WriteDacl" | "WriteOwner" | "Owns" | "AllExtendedRights" | "ForceChangePassword" | "AddMember" | "AddSelf" => {
            format!("Remove delegated directory rights ({kind})")
        }
        "ReadLAPSPassword" | "SyncLAPSPassword" | "ReadGMSAPassword" => "Narrow who can read managed passwords".into(),
        "AllowedToDelegate" | "AllowedToAct" | "AddAllowedToAct" | "CoerceToTGT" => "Remove unneeded Kerberos delegation".into(),
        "SharedPassword" => "Stop reusing passwords across accounts".into(),
        "DCSync" | "GetChanges" | "GetChangesAll" => "Remove replication rights outside Tier Zero".into(),
        k if k.starts_with("ADCS") || k == "Enroll" => "Lock down certificate templates and CAs".into(),
        k if k.starts_with("CoerceAndRelay") => "Require signing and channel binding (stop NTLM relay)".into(),
        k => format!("Remove {k} relationships"),
    }
}

// ------------------------------------------------------ Document model

use crate::doc::{Block, Cell, Col, Doc, Kpi, Span, Table, Tone};

fn subtitle(r: &ReportInput, what: &str) -> String {
    format!(
        "{what}Generated {} · snapshot {} · {} objects, {} relationships · CopperHound",
        r.generated_at,
        r.snapshot_id,
        num(r.graph.node_count() as u64),
        num(r.graph.edge_count() as u64)
    )
}

/// Findings with measured Tier Zero impact, largest first.
fn by_impact<'a>(r: &'a ReportInput) -> Vec<&'a FindingResult> {
    let mut top: Vec<&FindingResult> = r
        .findings
        .iter()
        .filter(|f| f.exposure.as_ref().is_some_and(|e| e.principals_cut > 0 && e.target == crate::findings::TIER0_LABEL))
        .collect();
    top.sort_by_key(|f| std::cmp::Reverse(f.exposure.as_ref().map_or(0, |e| e.principals_cut)));
    top
}

fn impact_cell(f: &FindingResult) -> Cell {
    match &f.exposure {
        Some(e) => Cell::spans(vec![
            Span::plain(format!("{:.1}%", e.percent_of_exposed)),
            Span::muted(format!(" ({}){}", num(e.principals_cut), target_suffix(e.target))),
        ]),
        None => Cell::text("—"),
    }
}

fn plan_table(g: &Graph, p: &Plan) -> Table {
    Table {
        cols: vec![Col::num("#"), Col::text("Object to cut off"), Col::text("Edges to remove"), Col::num("Cuts"), Col::num("Total cut")],
        rows: p
            .steps
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let mut edges: Vec<String> = s.edges.iter().take(4).map(|&e| edge_label(g, e)).collect();
                if s.edges.len() > 4 {
                    edges.push(format!("… and {} more", s.edges.len() - 4));
                }
                vec![
                    Cell::text((i + 1).to_string()),
                    Cell::spans(vec![
                        Span::plain(g.name(s.node)),
                        Span::muted(format!(" ({}){}", g.kind_name(s.node), if s.needs_window { " · maintenance window" } else { "" })),
                    ]),
                    Cell::text(edges.join("\n")),
                    Cell::text(num(s.principals_cut)),
                    Cell::text(format!("{:.1}%", s.cumulative_reduction_percent)),
                ]
            })
            .collect(),
    }
}

/// The full report as a document (same sections and numbers as
/// [`render_html`]), for the PDF.
pub fn full_doc(r: &ReportInput) -> Doc {
    let g = r.graph;
    let sm = summary(r);
    let mut b: Vec<Block> = Vec::new();
    b.push(Block::Heading("Executive summary".into()));
    b.push(Block::Kpis(vec![
        Kpi { value: sm.grade.0.to_string(), label: "Posture grade".into(), tone: grade_tone(sm.grade.0), delta: None },
        Kpi {
            value: format!("{:.1}%", sm.exposure_percent),
            label: format!("{} of {} principals have an attack path to Tier Zero", num(r.tier0.exposed_principals), num(r.tier0.total_principals)),
            tone: Tone::Normal,
            delta: None,
        },
        Kpi { value: num(r.tier0.tier0_nodes), label: "Tier Zero objects".into(), tone: Tone::Normal, delta: None },
        Kpi {
            value: r.findings.len().to_string(),
            label: format!("findings: {} critical · {} high · {} medium · {} low", sm.by_sev[0], sm.by_sev[1], sm.by_sev[2], sm.by_sev[3]),
            tone: Tone::Normal,
            delta: None,
        },
    ]));
    b.push(Block::Para(vec![Span::plain(format!("Grade {}: {}.", sm.grade.0, sm.grade.1))]));
    let top = by_impact(r);
    if let Some(f) = top.first() {
        let e = f.exposure.as_ref().expect("filtered");
        b.push(Block::Para(vec![
            Span::bold("Highest-impact fix: "),
            Span::plain(format!(
                "{} — resolving it removes every attack path for {} principals ({:.1}% of current exposure).",
                f.def.title,
                num(e.principals_cut),
                e.percent_of_exposed
            )),
        ]));
    }
    if let Some(p) = r.plan.filter(|p| !p.steps.is_empty()) {
        let last = p.steps.last().expect("non-empty");
        b.push(Block::Para(vec![
            Span::bold("Remediation plan: "),
            Span::plain(format!(
                "the {} fixes in section 3 cut exposure by {:.1}% ({} → {} principals).",
                p.steps.len(),
                last.cumulative_reduction_percent,
                num(p.baseline),
                num(last.exposed_after)
            )),
        ]));
    }
    if let Some(c) = r.cross_zone_plan.filter(|c| !c.plan.steps.is_empty()) {
        let last = c.plan.steps.last().expect("non-empty");
        b.push(Block::Para(vec![
            Span::bold(format!("Across all {} weighted zones", c.zones.len())),
            Span::plain(format!(", the {} fixes of the cross-zone plan cut weighted exposure by {:.1}%.", c.plan.steps.len(), last.cumulative_reduction_percent)),
        ]));
    }

    b.push(Block::Heading("1. Findings".into()));
    if r.findings.is_empty() {
        b.push(Block::Para(vec![Span::plain("No findings.")]));
    } else {
        b.push(Block::Table(Table {
            cols: vec![Col::text("Severity"), Col::text("Finding"), Col::text("Category"), Col::num("Items"), Col::num("Fix removes")],
            rows: r
                .findings
                .iter()
                .map(|f| {
                    vec![
                        Cell::sev(f.def.severity),
                        Cell::text(f.def.title),
                        Cell::text(f.def.category),
                        Cell::text(format!("{}{}", num(f.items.len() as u64), if f.truncated { "+" } else { "" })),
                        impact_cell(f),
                    ]
                })
                .collect(),
        }));
        let bars: Vec<(String, f64)> =
            top.iter().take(10).map(|f| (f.def.title.to_string(), f.exposure.as_ref().map_or(0.0, |e| e.percent_of_exposed))).collect();
        if !bars.is_empty() {
            b.push(Block::Subheading("Exposure removed by fixing each finding".into()));
            b.push(Block::Bars { bars, unit: "%".into() });
        }
    }
    if !r.accepted.is_empty() {
        b.push(Block::Subheading("Accepted risks".into()));
        b.push(Block::Para(vec![Span::muted("Findings accepted as risks; not counted above.")]));
        b.push(Block::Table(accepted_table(r)));
    }

    b.push(Block::Heading("2. Posture over time".into()));
    b.push(Block::Subheading("Principals with a path to Tier Zero".into()));
    let pts: Vec<(String, f64)> = r.posture.iter().map(|s| (s.created_at.chars().take(10).collect(), s.exposure_percent)).collect();
    b.push(Block::Line { points: pts, unit: "%".into() });
    if !r.posture.is_empty() {
        b.push(Block::Table(Table {
            cols: vec![Col::text("Snapshot"), Col::num("Objects"), Col::num("Exposed"), Col::num("Exposure"), Col::num("Critical"), Col::num("High")],
            rows: r
                .posture
                .iter()
                .rev()
                .take(12)
                .map(|s| {
                    let c = open_in(r, s);
                    vec![
                        Cell::text(s.created_at.clone()),
                        Cell::text(num(s.nodes)),
                        Cell::text(num(s.exposed_principals)),
                        Cell::text(format!("{:.1}%", s.exposure_percent)),
                        Cell::text(c[0].to_string()),
                        Cell::text(c[1].to_string()),
                    ]
                })
                .collect(),
        }));
    }

    b.push(Block::Heading("3. Remediation plan".into()));
    match r.plan {
        Some(p) if !p.steps.is_empty() => {
            b.push(Block::Para(vec![Span::muted(
                "Ordered by impact. Each step removes every attack path for the principals it cuts; the counts are exact, not estimates.",
            )]));
            let bars: Vec<(String, f64)> =
                p.steps.iter().enumerate().map(|(i, s)| (format!("{}. {}", i + 1, g.name(s.node)), s.cumulative_reduction_percent)).collect();
            b.push(Block::Bars { bars, unit: "%".into() });
            b.push(Block::Table(plan_table(g, p)));
        }
        _ => b.push(Block::Para(vec![Span::plain("No remediation steps: nothing is exposed, or the plan was not computed.")])),
    }
    if let Some(c) = r.cross_zone_plan {
        b.push(Block::Subheading("Across all zones, by weight".into()));
        let weights: Vec<String> = c.zones.iter().map(|(n, w)| format!("{n} ×{w}")).collect();
        b.push(Block::Para(vec![Span::muted(format!(
            "Each step cuts the most weighted exposure: weight × principals cut off each zone, summed ({}). A principal exposed to two zones counts in both.",
            weights.join(", ")
        ))]));
        if c.plan.steps.is_empty() {
            b.push(Block::Para(vec![Span::plain("No remediation steps.")]));
        } else {
            b.push(Block::Table(Table {
                cols: vec![Col::num("#"), Col::text("Object to cut off"), Col::text("Cuts per zone"), Col::num("Weighted cut"), Col::num("Total cut")],
                rows: c
                    .plan
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(i, s)| {
                        vec![
                            Cell::text((i + 1).to_string()),
                            Cell::spans(vec![
                                Span::plain(g.name(s.node)),
                                Span::muted(format!(" ({}){}", g.kind_name(s.node), if s.needs_window { " · maintenance window" } else { "" })),
                            ]),
                            Cell::text(per_zone(c, s)),
                            Cell::text(num(s.score)),
                            Cell::text(format!("{:.1}%", s.cumulative_reduction_percent)),
                        ]
                    })
                    .collect(),
            }));
        }
    }

    let mut sec = 3;
    if r.zones.len() > 1 {
        sec += 1;
        b.push(Block::Heading(format!("{sec}. Zones")));
        b.push(Block::Para(vec![Span::muted("Principals with an attack path into each privilege zone.")]));
        let bars: Vec<(String, f64)> = r.zones.iter().map(|z| (z.name.clone(), pct(z.exposure.exposed_principals, z.exposure.total_principals))).collect();
        b.push(Block::Bars { bars, unit: "%".into() });
        b.push(Block::Table(Table {
            cols: vec![Col::text("Zone"), Col::num("Weight"), Col::num("Members"), Col::num("Exposed principals"), Col::num("Exposure"), Col::num("Longest path")],
            rows: r
                .zones
                .iter()
                .map(|z| {
                    vec![
                        Cell::text(z.name.clone()),
                        Cell::text(z.weight.to_string()),
                        Cell::text(num(z.members)),
                        Cell::text(num(z.exposure.exposed_principals)),
                        Cell::text(format!("{:.1}%", pct(z.exposure.exposed_principals, z.exposure.total_principals))),
                        Cell::text(z.exposure.max_depth.to_string()),
                    ]
                })
                .collect(),
        }));
    }
    if !r.tier0.choke_points.is_empty() {
        sec += 1;
        b.push(Block::Heading(format!("{sec}. Choke points")));
        b.push(Block::Para(vec![Span::muted("Relationships carrying the most shortest attack paths into Tier Zero. Most principals on those paths have another route, so removing one rarely cuts them off on its own: the remediation plan shows what does.")]));
        b.push(Block::Table(Table {
            cols: vec![Col::text("From"), Col::text("Relationship"), Col::text("To"), Col::num("Paths through it")],
            rows: r
                .tier0
                .choke_points
                .iter()
                .map(|c| {
                    vec![
                        Cell::text(g.name(c.src)),
                        Cell::text(g.edge_kind_name(c.kind)),
                        Cell::text(g.name(c.dst)),
                        Cell::text(num(c.flow.round() as u64)),
                    ]
                })
                .collect(),
        }));
    }
    if let Some(pq) = crate::crypto::section(g) {
        sec += 1;
        b.push(Block::Heading(format!("{sec}. Post-quantum readiness")));
        b.extend(pq);
    }
    if let Some(ids) = identities(r) {
        sec += 1;
        b.push(Block::Heading(format!("{sec}. Riskiest identities")));
        b.extend(ids);
    }
    sec += 1;
    b.push(Block::Heading(format!("{sec}. Hygiene and frameworks")));
    b.extend(compliance(r));
    b.push(Block::Heading(format!("{}. Finding details", sec + 1)));
    for f in r.findings {
        let mut items = item_lines(g, f, r.items_per_finding);
        let more = f.items.len().saturating_sub(items.len());
        if more > 0 {
            items.push(format!("… and {} more (full list in the CSV export)", num(more as u64)));
        }
        b.push(Block::Finding {
            severity: f.def.severity,
            title: f.def.title.to_string(),
            paras: vec![
                (None, f.def.description.to_string()),
                (Some("Impact.".into()), f.def.impact.to_string()),
                (Some("Remediation.".into()), f.def.remediation.to_string()),
            ],
            note: (!f.def.mitre.is_empty()).then(|| format!("MITRE ATT&CK: {}", f.def.mitre.join(", "))),
            items,
        });
    }
    Doc {
        title: r.title.to_string(),
        subtitle: subtitle(r, ""),
        blocks: b,
        footnote: Some(
            "Grades: A no exposure · B some exposure · C >5% or a high finding · D >20% or a critical finding · F >50% or three or more critical findings."
                .into(),
        ),
    }
}

fn accepted_table(r: &ReportInput) -> Table {
    Table {
        cols: vec![Col::text("Severity"), Col::text("Finding"), Col::num("Items"), Col::text("Reason"), Col::text("Accepted by"), Col::text("Expires")],
        rows: r
            .accepted
            .iter()
            .map(|a| {
                vec![
                    Cell::sev(a.severity),
                    Cell::text(a.title.clone()),
                    Cell::text(num(a.items as u64)),
                    Cell::text(a.reason.clone()),
                    Cell::spans(vec![Span::plain(a.accepted_by.clone()), Span::muted(format!(" {}", a.accepted_at))]),
                    Cell::text(a.expires_at.clone().unwrap_or_else(|| "never".into())),
                ]
            })
            .collect(),
    }
}

/// Why a grade C, D or F was given, in plain words (the conditions of
/// [`grade`] that hold).
fn grade_reasons(grade: char, exposure: f64, critical: usize, high: usize) -> Vec<String> {
    let (min_exposure, findings) = match grade {
        'F' => (50.0, (critical >= 3).then(|| format!("{critical} critical findings are open"))),
        'D' => (20.0, (critical > 0).then(|| format!("{critical} critical finding{} open", if critical == 1 { " is" } else { "s are" }))),
        _ => (5.0, (high > 0).then(|| format!("{high} high finding{} open", if high == 1 { " is" } else { "s are" }))),
    };
    let mut out = Vec::new();
    if exposure >= min_exposure {
        out.push(format!("{exposure:.1}% of accounts and computers can reach Tier Zero"));
    }
    out.extend(findings);
    out
}

fn grade_tone(g: char) -> Tone {
    match g {
        'A' | 'B' => Tone::Good,
        'C' => Tone::Sev(Severity::Medium),
        'D' => Tone::Sev(Severity::High),
        '-' => Tone::Normal,
        _ => Tone::Sev(Severity::Critical),
    }
}

/// The snapshot before the current one in the posture history, if any.
fn previous<'a>(r: &'a ReportInput) -> Option<&'a Snapshot> {
    match r.posture.split_last() {
        Some((last, rest)) if last.snapshot_id == r.snapshot_id => rest.last(),
        Some((last, _)) => Some(last),
        None => None,
    }
}

/// Findings per severity (critical, high, medium, low) of a snapshot without
/// those `accepted` as risks now. A snapshot counts every finding; reports count
/// open ones, so accepting a risk must not look like a fix.
pub fn open_counts(s: &Snapshot, accepted: &dyn Fn(&str) -> bool) -> [usize; 4] {
    let mut n = ["critical", "high", "medium", "low"].map(|k| s.findings.get(k).copied().unwrap_or(0) as usize);
    for d in crate::findings::CATALOG.iter().filter(|d| accepted(d.id) && s.finding_counts.get(d.id).is_some_and(|&c| c > 0)) {
        let c = &mut n[d.severity as usize];
        *c = c.saturating_sub(1);
    }
    n
}

fn open_in(r: &ReportInput, s: &Snapshot) -> [usize; 4] {
    open_counts(s, &|id| r.accepted.iter().any(|a| a.id == id))
}

/// "3 → 2" or "3" when unchanged.
fn change(a: u64, b: u64) -> String {
    if a == b {
        num(b)
    } else {
        format!("{} → {}", num(a), num(b))
    }
}

/// The executive summary: grade, exposure and its trend, what changed since
/// the previous snapshot, the biggest risks in plain terms and the first
/// fixes. One or two pages.
pub fn executive_doc(r: &ReportInput) -> Doc {
    let g = r.graph;
    let sm = summary(r);
    let prev = previous(r);
    let mut b: Vec<Block> = Vec::new();

    let crit_high = (sm.by_sev[0] + sm.by_sev[1]) as u64;
    let exposure_delta = prev.map(|p| {
        let d = sm.exposure_percent - p.exposure_percent;
        let since = p.created_at.chars().take(10).collect::<String>();
        if d.abs() < 0.05 {
            (format!("unchanged since {since}"), Tone::Normal)
        } else if d < 0.0 {
            (format!("▼ {:.1} points since {since}", -d), Tone::Good)
        } else {
            (format!("▲ {d:.1} points since {since}"), Tone::Bad)
        }
    });
    let ch_delta = prev.map(|p| {
        let c = open_in(r, p);
        let before = (c[0] + c[1]) as u64;
        match crit_high.cmp(&before) {
            std::cmp::Ordering::Less => (format!("▼ {} fewer than before", before - crit_high), Tone::Good),
            std::cmp::Ordering::Greater => (format!("▲ {} more than before", crit_high - before), Tone::Bad),
            std::cmp::Ordering::Equal => ("same as before".into(), Tone::Normal),
        }
    });
    b.push(Block::Kpis(vec![
        Kpi { value: sm.grade.0.to_string(), label: "Posture grade".into(), tone: grade_tone(sm.grade.0), delta: None },
        Kpi {
            value: format!("{:.1}%", sm.exposure_percent),
            label: "of accounts and computers can reach Tier Zero".into(),
            tone: Tone::Normal,
            delta: exposure_delta,
        },
        Kpi {
            value: num(r.tier0.exposed_principals),
            label: format!("principals with an attack path, of {}", num(r.tier0.total_principals)),
            tone: Tone::Normal,
            delta: None,
        },
        Kpi {
            value: crit_high.to_string(),
            label: format!("critical and high findings open ({} critical)", sm.by_sev[0]),
            tone: if sm.by_sev[0] > 0 { Tone::Sev(Severity::Critical) } else if sm.by_sev[1] > 0 { Tone::Sev(Severity::High) } else { Tone::Good },
            delta: ch_delta,
        },
    ]));
    let verdict = match sm.grade.0 {
        '-' => format!("No grade: {}.", sm.grade.1),
        'A' => "No account or computer outside Tier Zero has an attack path to it.".to_string(),
        'B' => format!(
            "A small number of principals ({}) can reach Tier Zero; no critical or high finding is open.",
            num(r.tier0.exposed_principals)
        ),
        _ => {
            let mut s = format!("Grade {}: {}.", sm.grade.0, grade_reasons(sm.grade.0, sm.exposure_percent, sm.by_sev[0], sm.by_sev[1]).join(", and "));
            if r.tier0.exposed_principals > 0 {
                s.push_str(&format!(
                    " An attacker who takes over any one of {} accounts or computers can follow existing permissions to domain control.",
                    num(r.tier0.exposed_principals)
                ));
            }
            s
        }
    };
    b.push(Block::Para(vec![Span::plain(verdict)]));

    // What changed.
    if let Some(p) = prev {
        b.push(Block::Heading("Since the last assessment".into()));
        let since = p.created_at.chars().take(10).collect::<String>();
        let was = open_in(r, p);
        let mut s = vec![Span::plain(format!(
            "Compared with {since}: exposure {:.1}% → {:.1}%, principals with a path {}, critical findings {}, high findings {}.",
            p.exposure_percent,
            sm.exposure_percent,
            change(p.exposed_principals, r.tier0.exposed_principals),
            change(was[0] as u64, sm.by_sev[0] as u64),
            change(was[1] as u64, sm.by_sev[1] as u64),
        ))];
        let accepted: std::collections::BTreeSet<&str> = r.accepted.iter().map(|a| a.id.as_str()).collect();
        let had = |id: &str| p.finding_counts.get(id).is_some_and(|&n| n > 0);
        let new: Vec<&str> = r.findings.iter().filter(|f| !f.items.is_empty() && !had(f.def.id)).map(|f| f.def.title).collect();
        let open: std::collections::BTreeSet<&str> = r.findings.iter().filter(|f| !f.items.is_empty()).map(|f| f.def.id).collect();
        let catalog = crate::findings::CATALOG;
        let resolved: Vec<&str> = p
            .finding_counts
            .iter()
            .filter(|(id, &n)| n > 0 && !open.contains(id.as_str()) && !accepted.contains(id.as_str()))
            .filter_map(|(id, _)| catalog.iter().find(|d| d.id == id).map(|d| d.title))
            .collect();
        if !new.is_empty() {
            s.push(Span::bold(" New: "));
            s.push(Span::plain(format!("{}.", new.join("; "))));
        }
        if !resolved.is_empty() {
            s.push(Span::bold(" Resolved: "));
            s.push(Span::plain(format!("{}.", resolved.join("; "))));
        }
        b.push(Block::Para(s));
        let pts: Vec<(String, f64)> = r.posture.iter().map(|s| (s.created_at.chars().take(10).collect(), s.exposure_percent)).collect();
        if pts.len() >= 2 {
            b.push(Block::Line { points: pts, unit: "%".into() });
        }
    }

    // Biggest risks: critical and high first, then by measured impact.
    let mut risks: Vec<&FindingResult> = r.findings.iter().filter(|f| !f.items.is_empty()).collect();
    risks.sort_by(|a, b| {
        (a.def.severity as u8)
            .cmp(&(b.def.severity as u8))
            .then_with(|| b.exposure.as_ref().map_or(0, |e| e.principals_cut).cmp(&a.exposure.as_ref().map_or(0, |e| e.principals_cut)))
            .then_with(|| b.items.len().cmp(&a.items.len()))
    });
    b.push(Block::Heading("Biggest risks".into()));
    if risks.is_empty() {
        b.push(Block::Para(vec![Span::plain("No open findings.")]));
    } else {
        b.push(Block::Table(Table {
            cols: vec![Col::text("Severity"), Col::text("Risk"), Col::num("Affected"), Col::num("Fixing it removes")],
            rows: risks
                .iter()
                .take(5)
                .map(|f| {
                    vec![
                        Cell::sev(f.def.severity),
                        Cell::spans(vec![Span::bold(f.def.title), Span::muted(format!(" {}", f.def.impact))]),
                        Cell::text(format!("{}{}", num(f.items.len() as u64), if f.truncated { "+" } else { "" })),
                        match &f.exposure {
                            Some(e) if e.principals_cut > 0 => Cell::text(format!(
                                "{} principal{}{}",
                                num(e.principals_cut),
                                if e.principals_cut == 1 { "" } else { "s" },
                                if e.target == crate::findings::TIER0_LABEL { String::new() } else { format!(" (paths to {})", e.target) }
                            )),
                            _ => Cell::text("—"),
                        },
                    ]
                })
                .collect(),
        }));
        if risks.len() > 5 {
            b.push(Block::Para(vec![Span::muted(format!("{} more findings are in the full report.", risks.len() - 5))]));
        }
    }

    // First fixes: whole findings with the largest measured cut, then the
    // planner's smallest changes.
    b.push(Block::Heading("What to fix first".into()));
    let mut by_cut: Vec<&FindingResult> = r
        .findings
        .iter()
        .filter(|f| f.exposure.as_ref().is_some_and(|e| e.principals_cut > 0 && e.target == crate::findings::TIER0_LABEL))
        .collect();
    by_cut.sort_by_key(|f| std::cmp::Reverse(f.exposure.as_ref().map_or(0, |e| e.principals_cut)));
    if by_cut.is_empty() {
        // Only when it was measured (not in a report on one environment).
        if r.tier0.exposed_principals > 0 && r.findings.iter().any(|f| f.exposure.is_some()) {
            b.push(Block::Para(vec![Span::plain(
                "No single finding, fixed on its own, takes away every path for anyone: most principals have several routes to Tier Zero. Fix the critical findings together, and start with the changes below.",
            )]));
        }
    } else {
        b.push(Block::Para(vec![Span::bold("Findings whose fix removes the most attack paths:")]));
        let steps: Vec<Vec<Span>> = by_cut
            .iter()
            .take(3)
            .map(|f| {
                let e = f.exposure.as_ref().expect("filtered");
                let n = f.items.len() as u64;
                vec![
                    Span::bold(f.def.title),
                    Span::muted(format!(" ({}, {} item{})", sev_str(f.def.severity), num(n), if n == 1 { "" } else { "s" })),
                    Span::plain(format!(
                        ": fixing every item takes away every path to Tier Zero from {} principal{} ({:.1}% of those exposed).",
                        num(e.principals_cut),
                        if e.principals_cut == 1 { "" } else { "s" },
                        e.percent_of_exposed
                    )),
                ]
            })
            .collect();
        b.push(Block::Steps(steps));
    }
    // When single fixes cut little, which practice matters most.
    if by_cut.first().is_none_or(|f| f.exposure.as_ref().is_some_and(|e| e.percent_of_exposed < 25.0)) && r.tier0.exposed_principals > 0 {
        let targets = r.graph.nodes_with_flag(ch_model::flags::TIER0);
        let levers = match r.filter {
            Some(f) => crate::simulate::kind_levers_in(r.graph, f, &targets, 3),
            None => crate::simulate::kind_levers(r.graph, &targets, 3),
        };
        if !levers.is_empty() {
            b.push(Block::Para(vec![
                Span::bold("Biggest levers. "),
                Span::muted("Most principals have several routes, so the practices behind them matter more than single fixes. Share of exposed principals that would lose every path if no one held this kind of access:"),
            ]));
            b.push(Block::Steps(
                levers
                    .iter()
                    .map(|l| vec![Span::bold(lever_action(&l.kind)), Span::plain(format!(": {:.0}% ({} {} relationships).", l.percent, num(l.edges), l.kind))])
                    .collect(),
            ));
        }
    }
    match r.plan.filter(|p| !p.steps.is_empty()) {
        Some(p) => {
            b.push(Block::Para(vec![
                Span::bold("Smallest changes with the most effect. "),
                Span::muted("A stepping stone is an object many attack paths pass through; removing a few of its relationships (rights, memberships, sessions) cuts all of those paths. Percentages are running totals."),
            ]));
            let steps: Vec<Vec<Span>> = p
                .steps
                .iter()
                .take(5)
                .map(|s| {
                    let n = s.edges.len();
                    let mut v = vec![
                        Span::bold(format!(
                            "Remove {} relationship{} that make{} {} a stepping stone",
                            n,
                            if n == 1 { "" } else { "s" },
                            if n == 1 { "s" } else { "" },
                            g.name(s.node)
                        )),
                        Span::muted(format!(" ({})", g.kind_name(s.node))),
                        Span::plain(format!(
                            ": {} fewer principal{} can reach Tier Zero; {:.1}% of the exposure is gone after this step (running total).",
                            num(s.principals_cut),
                            if s.principals_cut == 1 { "" } else { "s" },
                            s.cumulative_reduction_percent
                        )),
                    ];
                    if s.needs_window {
                        v.push(Span::muted(" Needs a maintenance window."));
                    }
                    v
                })
                .collect();
            let done = p.steps[..p.steps.len().min(5)].last().expect("non-empty");
            b.push(Block::Steps(steps));
            b.push(Block::Para(vec![Span::plain(format!(
                "Together these {} changes take exposure from {} to {} principals.",
                p.steps.len().min(5),
                num(p.baseline),
                num(done.exposed_after)
            ))]));
        }
        None => b.push(Block::Para(vec![Span::plain(if r.tier0.exposed_principals == 0 {
            "Nothing to cut: no principal outside Tier Zero has a path to it."
        } else {
            match r.plan {
                Some(p) if p.truncated => "The remediation plan ran out of time before it found a change.",
                Some(_) => "The remediation plan found no object whose removable relationships alone cut attack paths.",
                None => "The remediation plan was not computed for this report.",
            }
        })])),
    }

    if !r.accepted.is_empty() {
        let soon = r.accepted.iter().filter(|a| a.expires_at.as_deref().is_some_and(|e| days_until(r.generated_at, e).is_some_and(|d| d <= 30))).count();
        let mut s = format!(
            "{} finding{} accepted as risk{} and left out above.",
            r.accepted.len(),
            if r.accepted.len() == 1 { " is" } else { "s are" },
            if r.accepted.len() == 1 { "" } else { "s" }
        );
        match (soon, r.accepted.len()) {
            (0, _) => {}
            (1, 1) => s.push_str(" The acceptance expires within 30 days."),
            (n, total) if n == total => s.push_str(" All of the acceptances expire within 30 days."),
            (1, _) => s.push_str(" One of the acceptances expires within 30 days."),
            (n, _) => s.push_str(&format!(" {n} of the acceptances expire within 30 days.")),
        }
        b.push(Block::Para(vec![Span::muted(s)]));
    }

    Doc {
        title: r.title.to_string(),
        subtitle: subtitle(r, "Executive summary · "),
        blocks: b,
        footnote: Some(
            "Exposure counts the users, computers and service principals outside Tier Zero that have an attack path to it. \
             Affected: objects a finding lists. Fixing it removes: principals that lose every path to Tier Zero (or to the \
             target named) when that finding alone is fixed (— when they still have other paths, or it was not measured). Counts are exact for the collected data; the full report lists \
             every finding, item and plan step."
                .into(),
        ),
    }
}

/// Whole days from `now` to `then` (both RFC 3339, dates compared).
fn days_until(now: &str, then: &str) -> Option<i64> {
    let day = |s: &str| -> Option<i64> {
        let y: i64 = s.get(0..4)?.parse().ok()?;
        let m: i64 = s.get(5..7)?.parse().ok()?;
        let d: i64 = s.get(8..10)?.parse().ok()?;
        // Days since 1970-01-01 (proleptic Gregorian).
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        Some(era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468)
    };
    Some(day(then)? - day(now)?)
}

/// Executive summary as `html`, `md` or `pdf`.
pub fn render_executive(r: &ReportInput, ext: &str) -> Vec<u8> {
    let d = executive_doc(r);
    match ext {
        "md" => crate::doc::to_markdown(&d).into_bytes(),
        "pdf" => crate::pdf::render(&d, r.generated_at),
        _ => crate::doc::to_html(&d).into_bytes(),
    }
}

/// The full report as PDF.
pub fn render_pdf(r: &ReportInput) -> Vec<u8> {
    crate::pdf::render(&full_doc(r), r.generated_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grades() {
        assert_eq!(grade(0.0, 0, 0).0, 'A');
        assert_eq!(grade(1.0, 0, 0).0, 'B');
        assert_eq!(grade(1.0, 0, 1).0, 'C');
        assert_eq!(grade(1.0, 1, 0).0, 'D');
        assert_eq!(grade(60.0, 0, 0).0, 'F');
        assert_eq!(grade_for(1, 0.0, 0, 0).0, 'A');
        assert_eq!(grade_for(0, 0.0, 0, 0).0, '-', "no Tier Zero in the data");
    }

    #[test]
    fn escaping() {
        assert_eq!(esc("<a href='x'>&</a>"), "&lt;a href=&#39;x&#39;&gt;&amp;&lt;/a&gt;");
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
        assert_eq!(num(1234567), "1,234,567");
    }
}
