//! End-to-end build: ingest → CSR build → post-processing passes that need
//! the built graph (ADCS ESC edges, Azure role edges, hybrid identity links).
//! Shared by the CLI and the server so both produce identical graphs.

use crate::{ingest_with_progress, IngestOptions, IngestReport, Progress};
use anyhow::Result;
use ch_store::{BuildStats, Graph};
use serde::Serialize;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Default, Clone, Serialize)]
pub struct PostReport {
    /// Derived edges added per pass, e.g. `("adcs", 1234)`.
    pub passes: Vec<(String, u64)>,
    /// Nodes newly tagged Tier Zero by post-processing (hybrid rules).
    pub tier0_added: u64,
    /// Password audits: accounts matched, names not matched to exactly one
    /// account, and accounts left to a newer audit of their domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passwords: Option<PasswordReport>,
    /// SYSVOL exports (Group Policy content).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sysvol: Option<SysvolReport>,
    pub secs: f64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct PasswordReport {
    pub audits: u64,
    pub accounts: u64,
    pub unmatched: u64,
    pub superseded: u64,
    pub shared_password_edges: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct SysvolReport {
    pub gpos_matched: u64,
    pub gpos_unmatched: u64,
    pub local_group_edges: u64,
    pub members_unresolved: u64,
    pub items_skipped: u64,
    pub gpp_passwords: u64,
}

pub struct Built {
    pub graph: Graph,
    pub ingest: IngestReport,
    pub build: BuildStats,
    pub post: PostReport,
}

/// The `ingest` object stored in a graph's `meta.json`: merge policy, merge
/// counters and the source manifest.
pub fn ingest_meta(r: &IngestReport) -> serde_json::Value {
    serde_json::json!({
        "merge_policy": r.merge_policy,
        "superseded_objects": r.superseded_objects,
        "superseded_edges": r.superseded_edges,
        "sources": r.sources,
    })
}

pub fn build_graph(inputs: &[PathBuf], opts: &IngestOptions) -> Result<Built> {
    build_graph_with_progress(inputs, opts, &|_, _| {})
}

/// [`build_graph`] reporting progress up to ~85% (`building`, `post-processing`
/// after the ingest phases); callers add their own `writing` / `loading`.
pub fn build_graph_with_progress(inputs: &[PathBuf], opts: &IngestOptions, progress: Progress) -> Result<Built> {
    let (parts, ingest_report) = ingest_with_progress(inputs, opts, progress)?;
    progress("building", 62);
    let (mut graph, build) = Graph::build(parts)?;
    progress("post-processing", 75);
    let t = Instant::now();
    let mut post = PostReport::default();
    let mut ingest_report = ingest_report;
    // Group Policy local groups first: the passes, Tier Zero and tiers read
    // AdminTo.
    let exports = std::mem::take(&mut ingest_report.sysvol);
    if !exports.is_empty() {
        let a = crate::sysvol::apply(&graph, &exports);
        for &id in &a.gpp_password {
            graph.set_flag(id, crate::sysvol::FLAG, true);
        }
        post.passes.push(("sysvol".into(), a.edges.len() as u64));
        post.sysvol = Some(SysvolReport {
            gpos_matched: a.gpos_matched,
            gpos_unmatched: a.gpos_unmatched,
            local_group_edges: a.edges.len() as u64,
            members_unresolved: a.members_unresolved,
            items_skipped: a.items_skipped,
            gpp_passwords: a.gpp_password.len() as u64,
        });
        graph = graph.with_extra_edges(a.edges)?;
    }
    let mut extra = Vec::new();
    let pass_opts = crate::postprocess::PassOptions { esc15_unpatched_cas: opts.esc15_unpatched_cas, password_writeback: opts.password_writeback };
    for (name, pass) in crate::postprocess::PASSES {
        let edges = pass(&graph, &pass_opts);
        if *name == "repl" {
            ingest_report.dcsync_edges = edges.iter().filter(|e| e.kind == ch_model::ek::DCSYNC).count() as u64;
        }
        post.passes.push((name.to_string(), edges.len() as u64));
        extra.extend(edges);
    }
    let mut graph = graph.with_extra_edges(extra)?;
    graph.set_ingest_meta(ingest_meta(&ingest_report));
    for id in crate::postprocess::default_tier0_exceptions(&graph) {
        graph.set_flag(id, ch_model::flags::TIER0, false);
    }
    for id in crate::postprocess::tier0_nodes(&graph) {
        if !graph.has_flag(id, ch_model::flags::TIER0) {
            graph.set_flag(id, ch_model::flags::TIER0, true);
            post.tier0_added += 1;
        }
    }
    // Tier Zero that follows from Tier Zero (role holders, group members,
    // containers and linked GPOs), after every other rule.
    post.tier0_added += crate::postprocess::propagate_tier0(&mut graph, &|_| false);
    // Tier 1 / Tier 2 once Tier Zero is final.
    for (id, bits) in crate::postprocess::tiers(&graph) {
        for f in [ch_model::flags::TIER1, ch_model::flags::TIER2] {
            if bits & f != 0 {
                graph.set_flag(id, f, true);
            }
        }
    }
    // Password audits once Tier Zero is final (large shared-password groups
    // link every Tier Zero member directly).
    let audits = std::mem::take(&mut ingest_report.password_audits);
    if !audits.is_empty() {
        let times: Vec<Option<i64>> = audits
            .iter()
            .map(|a| {
                a.time.or_else(|| {
                    let s = ingest_report.sources.get(a.source as usize)?;
                    s.collected_at_unix.or_else(|| s.file_mtime.as_deref().and_then(crate::merge::parse_rfc3339))
                })
            })
            .collect();
        let r = crate::passwords::resolve(&graph, &audits, &times);
        for &(id, bits) in &r.flags {
            for f in [ch_model::flags::WEAK_PASSWORD, ch_model::flags::EMPTY_PASSWORD, ch_model::flags::LM_HASH, ch_model::flags::REVERSIBLE_PASSWORD] {
                if bits & f != 0 {
                    graph.set_flag(id, f, true);
                }
            }
        }
        post.passes.push(("passwords".into(), r.edges.len() as u64));
        post.passwords = Some(PasswordReport {
            audits: audits.len() as u64,
            accounts: r.matched,
            unmatched: r.unmatched,
            superseded: r.superseded,
            shared_password_edges: r.edges.len() as u64,
        });
        graph = graph.with_extra_edges(r.edges)?;
    }
    post.secs = t.elapsed().as_secs_f64();
    Ok(Built { graph, ingest: ingest_report, build, post })
}
