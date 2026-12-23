//! Identity risk score: one number (0–100) per enabled identity (AD users and
//! computers, Entra users, service principals and devices), made of points
//! anyone can check.
//!
//! * **Privilege** (up to [`PRIVILEGE_MAX`]): what an attacker gets with the
//!   identity. The largest of: Tier Zero, a path to Tier Zero (fewer steps,
//!   more points), administering servers (Tier 1) or workstations (Tier 2).
//! * **Exposure** (up to [`EXPOSURE_MAX`]): how the identity can be attacked
//!   or misused. Every open finding it appears in adds points by severity
//!   (as an object, or either end of an edge), once per finding; accepted
//!   findings add nothing. An identity marked as owned gets the full amount.
//!
//! Only identities known to be enabled are scored. Exposure figures also count
//! accounts of unknown state (such as those of an uncollected trusted domain,
//! see [`ch_engine::is_entry`]): they can start an attack, but with nothing
//! collected about them there is no risk to rate or owner to act on it.
//!
//! The score is their sum. Identities scoring 0 are left out. The band
//! follows the score, except that Tier Zero, DCSync rights or any path to
//! Tier Zero is at least Medium: however long, the path ends in the domain.

use crate::findings::{FindingResult, Items, Severity};
use ch_engine::{is_principal, par_bfs, Dir, EdgeFilter};
use ch_model::flags;
use ch_store::Graph;
use serde::Serialize;
use std::borrow::Cow;

pub const PRIVILEGE_MAX: u32 = 50;
pub const EXPOSURE_MAX: u32 = 50;

/// Points per open finding the identity appears in.
pub fn finding_points(s: Severity) -> u32 {
    match s {
        Severity::Critical => 25,
        Severity::High => 15,
        Severity::Medium => 8,
        Severity::Low => 3,
    }
}

/// Points for a path to Tier Zero of `steps` edges (1 or more).
pub fn path_points(steps: u32) -> u32 {
    45u32.saturating_sub(5 * steps.saturating_sub(1)).max(20)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Band {
    Critical,
    High,
    Medium,
    Low,
}

impl Band {
    pub fn of(score: u32) -> Band {
        match score {
            80.. => Band::Critical,
            60.. => Band::High,
            40.. => Band::Medium,
            _ => Band::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    Privilege,
    Exposure,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Factor {
    pub part: Part,
    /// `tier0`, `path`, `tier1`, `tier2`, `owned`, or a finding id.
    pub id: &'static str,
    pub label: Cow<'static, str>,
    pub points: u32,
    /// For findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Points that count toward the score: only the largest privilege factor
    /// counts, and exposure stops at [`EXPOSURE_MAX`].
    pub counted: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IdentityRisk {
    pub node: u32,
    pub score: u32,
    pub band: Band,
    pub privilege: u32,
    pub exposure: u32,
    pub factors: Vec<Factor>,
}

/// Score every enabled identity. `accepted(finding id)` says whether a
/// finding is accepted. Sorted by score (highest first), then node id.
pub fn score_all(g: &Graph, f: &EdgeFilter, findings: &[FindingResult], accepted: &dyn Fn(&str) -> bool) -> Vec<IdentityRisk> {
    let n = g.node_count();
    let fl = g.flags_column();
    let identity = |i: u32| fl[i as usize] & flags::ENABLED != 0 && is_principal(g.kind(i));

    // Steps to the nearest Tier Zero object over traversable edges.
    let targets = g.nodes_with_flag(flags::TIER0);
    let dist = if targets.is_empty() {
        vec![u32::MAX; n]
    } else {
        par_bfs(g, &targets, Dir::Reverse, &|s, d, k| f.permits(g, s, d, k)).dist
    };

    let dcsync = g.edge_kind_id("DCSync");

    // Open findings per identity, once each: (node, finding index).
    let mut hits: Vec<(u32, u32)> = Vec::new();
    for (fi, r) in findings.iter().enumerate() {
        if accepted(r.def.id) {
            continue;
        }
        let fi = fi as u32;
        match &r.items {
            Items::Nodes(ns) => hits.extend(ns.iter().filter(|&&x| identity(x)).map(|&x| (x, fi))),
            Items::Edges(es) => {
                for &(s, d, _) in es {
                    if identity(s) {
                        hits.push((s, fi));
                    }
                    if identity(d) {
                        hits.push((d, fi));
                    }
                }
            }
        }
    }
    hits.sort_unstable();
    hits.dedup();

    let mut out = Vec::new();
    let mut h = 0usize;
    for i in 0..n as u32 {
        let start = h;
        while h < hits.len() && hits[h].0 == i {
            h += 1;
        }
        if !identity(i) {
            continue;
        }
        let x = fl[i as usize];
        let mut priv_f: Vec<(&'static str, Cow<'static, str>, u32)> = Vec::new();
        if x & flags::TIER0 != 0 {
            priv_f.push(("tier0", "Tier Zero".into(), PRIVILEGE_MAX));
        } else if dcsync.is_some_and(|k| g.out_edges(i).1.contains(&k)) {
            priv_f.push(("dcsync", "Can DCSync a domain: as good as Tier Zero".into(), PRIVILEGE_MAX));
        } else if dist[i as usize] != u32::MAX {
            let d = dist[i as usize];
            let label = if d == 1 { "Path to Tier Zero in 1 step".into() } else { format!("Path to Tier Zero in {d} steps").into() };
            priv_f.push(("path", label, path_points(d)));
        }
        let computer = g.kind(i) == ch_model::NodeKind::Computer;
        if x & flags::TIER1 != 0 {
            let label = if computer { "Is a server (Tier 1)" } else { "Administers servers (Tier 1)" };
            priv_f.push(("tier1", label.into(), 25));
        }
        if x & flags::TIER2 != 0 {
            let label = if computer { "Is a workstation (Tier 2)" } else { "Administers workstations (Tier 2)" };
            priv_f.push(("tier2", label.into(), 10));
        }
        // Largest first; only it counts.
        priv_f.sort_by_key(|p| std::cmp::Reverse(p.2));
        let privilege = priv_f.first().map_or(0, |p| p.2);
        let mut factors: Vec<Factor> = priv_f
            .into_iter()
            .enumerate()
            .map(|(k, (id, label, points))| Factor { part: Part::Privilege, id, label, points, severity: None, counted: if k == 0 { points } else { 0 } })
            .collect();

        let mut exp_f: Vec<Factor> = Vec::new();
        if x & flags::OWNED != 0 {
            exp_f.push(Factor { part: Part::Exposure, id: "owned", label: "Marked as owned".into(), points: EXPOSURE_MAX, severity: None, counted: 0 });
        }
        for &(_, fi) in &hits[start..h] {
            let d = findings[fi as usize].def;
            exp_f.push(Factor { part: Part::Exposure, id: d.id, label: Cow::Borrowed(d.title), points: finding_points(d.severity), severity: Some(d.severity), counted: 0 });
        }
        // Most points first (then finding order, which is by severity).
        exp_f.sort_by_key(|e| std::cmp::Reverse(e.points));
        let mut left = EXPOSURE_MAX;
        for e in &mut exp_f {
            e.counted = e.points.min(left);
            left -= e.counted;
        }
        let exposure = EXPOSURE_MAX - left;
        factors.extend(exp_f);
        let score = privilege + exposure;
        if score == 0 {
            continue;
        }
        let reaches_tier0 = factors.iter().any(|f| f.part == Part::Privilege && matches!(f.id, "tier0" | "dcsync" | "path"));
        let band = if reaches_tier0 { Band::of(score).min(Band::Medium) } else { Band::of(score) };
        out.push(IdentityRisk { node: i, score, band, privilege, exposure, factors });
    }
    out.sort_by(|a, b| b.score.cmp(&a.score).then(a.node.cmp(&b.node)));
    out
}

/// Identities per band.
#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Bands {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
}

pub fn bands<'a>(scores: impl IntoIterator<Item = &'a IdentityRisk>) -> Bands {
    let mut b = Bands::default();
    for s in scores {
        match s.band {
            Band::Critical => b.critical += 1,
            Band::High => b.high += 1,
            Band::Medium => b.medium += 1,
            Band::Low => b.low += 1,
        }
    }
    b
}

impl Band {
    pub fn severity(self) -> Severity {
        match self {
            Band::Critical => Severity::Critical,
            Band::High => Severity::High,
            Band::Medium => Severity::Medium,
            Band::Low => Severity::Low,
        }
    }
}

/// Identities listed in the report.
pub const REPORT_TOP: usize = 10;

/// Report section: identities per band and the riskiest ones. `None` when no
/// identity scores above 0.
pub fn section(g: &Graph, f: &EdgeFilter, findings: &[FindingResult], accepted: &[&str]) -> Option<Vec<crate::doc::Block>> {
    use crate::doc::{Block, Cell, Col, Kpi, Span, Table, Tone};
    let s = score_all(g, f, findings, &|id| accepted.contains(&id));
    if s.is_empty() {
        return None;
    }
    let b = bands(&s);
    let kpi = |n: u64, label: &str, sev: Severity| Kpi { value: n.to_string(), label: label.into(), tone: if n > 0 { Tone::Sev(sev) } else { Tone::Normal }, delta: None };
    let mut out = vec![
        Block::Kpis(vec![
            kpi(b.critical, "critical identities", Severity::Critical),
            kpi(b.high, "high", Severity::High),
            kpi(b.medium, "medium", Severity::Medium),
            kpi(b.low, "low", Severity::Low),
        ]),
        Block::Para(vec![Span::plain(
            "Each enabled account and computer scores up to 50 for privilege (Tier Zero, its distance from Tier Zero, or admin rights over \
             servers or workstations) plus up to 50 for exposure (25, 15, 8 or 3 per open critical, high, medium or low finding it is in). \
             Critical is 80 or more, high 60, medium 40.",
        )]),
    ];
    out.push(Block::Table(Table {
        cols: vec![Col::text("Identity"), Col::text("Kind"), Col::num("Score"), Col::text("Band"), Col::text("Main reasons")],
        rows: s
            .iter()
            .take(REPORT_TOP)
            .map(|r| {
                let why: Vec<&str> = r.factors.iter().filter(|f| f.counted > 0).take(3).map(|f| f.label.as_ref()).collect();
                vec![Cell::text(g.name(r.node)), Cell::text(g.kind_name(r.node)), Cell::text(r.score.to_string()), Cell::sev(r.band.severity()), Cell::text(why.join("; "))]
            })
            .collect(),
    }));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn points() {
        assert_eq!([1, 2, 3, 4, 5, 6, 9].map(path_points), [45, 40, 35, 30, 25, 20, 20]);
        assert_eq!([0, 39, 40, 59, 60, 79, 80, 100].map(Band::of), [
            Band::Low,
            Band::Low,
            Band::Medium,
            Band::Medium,
            Band::High,
            Band::High,
            Band::Critical,
            Band::Critical
        ]);
    }
}
