//! Replication-right composites: `DCSync` (GetChanges + GetChangesAll) and
//! `SyncLAPSPassword` (GetChanges + GetChangesInFilteredSet), membership-aware
//! like BloodHound CE (`PostDCSync`, `PostSyncLAPSPassword`,
//! `CalculateCrossProductNodeSets` in `packages/go/analysis/ad`).
//!
//! **Effective rights.** A principal holds a replication right on a domain if
//! it, or any group it belongs to through `MemberOf` (transitively), has the
//! right's edge to the domain. The rights are propagated *down* the membership
//! graph from their (few) holders, so the work is proportional to the holders'
//! transitive members, not to the graph.
//!
//! **Where the edge is emitted** ("first intersection", as in CE): from a node
//! whose effective rights complete the pair while none of its direct parent
//! groups' effective rights do. Members below that node reach it through
//! `MemberOf`, so per-member edges would only duplicate paths (CE's design
//! document gives the same rule: a user that holds both rights through one
//! group gets no edge of its own). A principal that holds both rights itself
//! always gets the edge. A group that completes the pair gets the edge even
//! when it has no members.
//!
//! **Authenticated Users / Everyone.** Every principal is implicitly a member,
//! though collectors do not record that membership. As in CE, a right held by
//! one of them (or by a group they are members of) counts as held by everyone:
//! direct holders of the other right of the pair complete it.
//!
//! **GenericAll / AllExtendedRights** on the domain include both replication
//! rights, but each is a traversable edge to the domain on its own, so it never
//! needs to complete a pair; they are not counted (as in CE).
//!
//! **SyncLAPSPassword** goes from each syncer to every computer of the domain
//! with `haslaps == true` (CE). Deviation: principals whose effective rights
//! also complete DCSync get no SyncLAPSPassword edges. DCSync already yields the
//! whole domain, and by default Administrators and the domain controller groups
//! hold all three rights, so CE's rule adds |holders| × |LAPS computers| edges
//! that only restate DCSync.

use super::ad::domain_of;
use ahash::{AHashMap, AHashSet};
use ch_model::{ek, NodeKind};
use ch_store::{Edge, Graph};
use rayon::prelude::*;

const GC: u8 = 1;
const GCA: u8 = 2;
const GCF: u8 = 4;
const DCSYNC_PAIR: u8 = GC | GCA;
const LAPS_PAIR: u8 = GC | GCF;

fn right_bit(k: u16) -> u8 {
    match k {
        ek::GET_CHANGES => GC,
        ek::GET_CHANGES_ALL => GCA,
        ek::GET_CHANGES_IN_FILTERED_SET => GCF,
        _ => 0,
    }
}

/// Authenticated Users (S-1-5-11) or Everyone (S-1-1-0); SharpHound prefixes
/// well-known SIDs with the domain name (`CORP.LOCAL-S-1-5-11`).
pub(crate) fn is_everyone(oid: &str) -> bool {
    ["S-1-5-11", "S-1-1-0"].iter().any(|s| oid == *s || oid.strip_suffix(s).is_some_and(|p| p.ends_with('-')))
}

#[inline]
fn complete(bits: u8, pair: u8) -> bool {
    bits & pair == pair
}

/// Replication rights on `d`: each holder's own, each principal's effective
/// ones (own rights spread down `MemberOf`), and those everyone holds through
/// Authenticated Users / Everyone. `skip` is an edge taken as absent.
type Rights = (AHashMap<u32, u8>, AHashMap<u32, u8>, u8);

fn rights(g: &Graph, d: u32, skip: Option<(u32, u32, u16)>) -> Rights {
    let mut own: AHashMap<u32, u8> = AHashMap::new();
    let (ss, ks) = g.in_edges(d);
    for (&s, &k) in ss.iter().zip(ks) {
        let b = right_bit(k);
        if b != 0 && skip != Some((s, d, k)) {
            *own.entry(s).or_default() |= b;
        }
    }

    // Propagate down the membership graph. Each node's bits only grow (three
    // bits), so it is re-queued at most three times; cycles are harmless.
    let mut eff = own.clone();
    let mut universal = 0u8;
    let mut stack: Vec<u32> = own.keys().copied().collect();
    while let Some(x) = stack.pop() {
        let bx = eff[&x];
        if g.kind(x) == NodeKind::Group && is_everyone(g.oid(x)) {
            universal |= bx;
        }
        let (ms, ks) = g.in_edges(x);
        for (&m, &k) in ms.iter().zip(ks) {
            if k == ek::MEMBER_OF && skip != Some((m, x, k)) {
                let e = eff.entry(m).or_default();
                if *e | bx != *e {
                    *e |= bx;
                    stack.push(m);
                }
            }
        }
    }
    (own, eff, universal)
}

/// Whether `s` could still DCSync domain `d` without the edge `skip` (a
/// membership or a replication right): through itself, any of its groups, or
/// Authenticated Users / Everyone.
pub fn dcsync_without(g: &Graph, s: u32, d: u32, skip: (u32, u32, u16)) -> bool {
    let (_, eff, universal) = rights(g, d, Some(skip));
    complete(eff.get(&s).copied().unwrap_or(0) | universal, DCSYNC_PAIR)
}

/// Groups of `w` (principals whose rights complete a pair) in a membership
/// cycle that nothing in `found` covers: the pair completes inside the cycle,
/// so every member has a completing parent (another member) and none of them
/// is a first one. Returns the members of each topmost such cycle.
fn uncovered_cycles(g: &Graph, w: &AHashSet<u32>, found: &[u32]) -> Vec<u32> {
    let members = |x: u32| {
        let (ms, ks) = g.in_edges(x);
        ms.iter().zip(ks).filter(|(m, k)| **k == ek::MEMBER_OF && w.contains(m)).map(|(&m, _)| m)
    };
    let parents = |x: u32| {
        let (ps, ks) = g.out_edges(x);
        ps.iter().zip(ks).filter(|(p, k)| **k == ek::MEMBER_OF && w.contains(p)).map(|(&p, _)| p)
    };
    let mut covered: AHashSet<u32> = found.iter().copied().collect();
    let cover = |covered: &mut AHashSet<u32>, mut stack: Vec<u32>| {
        while let Some(x) = stack.pop() {
            stack.extend(members(x).filter(|&m| covered.insert(m)));
        }
    };
    cover(&mut covered, found.to_vec());
    let mut rest: Vec<u32> = w.iter().copied().filter(|x| !covered.contains(x)).collect();
    if rest.is_empty() {
        return rest;
    }
    // Depth-first from groups to members: of the principals left, the one
    // finished last always sits in a topmost cycle (as in Kosaraju's SCCs).
    rest.sort_unstable();
    let mut finished = Vec::with_capacity(rest.len());
    let mut seen: AHashSet<u32> = AHashSet::new();
    for &r in &rest {
        if !seen.insert(r) {
            continue;
        }
        let mut stack = vec![(r, members(r).collect::<Vec<u32>>())];
        while let Some((x, todo)) = stack.last_mut() {
            match todo.pop() {
                Some(m) => {
                    if seen.insert(m) {
                        stack.push((m, members(m).collect()));
                    }
                }
                None => {
                    finished.push(*x);
                    stack.pop();
                }
            }
        }
    }
    let mut out = Vec::new();
    for &r in finished.iter().rev() {
        if covered.contains(&r) {
            continue;
        }
        // Nothing above the cycle is left, so everything above `r` is in it.
        let mut cycle: AHashSet<u32> = AHashSet::from_iter([r]);
        let mut stack = vec![r];
        while let Some(x) = stack.pop() {
            stack.extend(parents(x).filter(|&p| cycle.insert(p)));
        }
        let cycle: Vec<u32> = cycle.into_iter().collect();
        covered.extend(&cycle);
        cover(&mut covered, cycle.clone());
        out.extend(cycle);
    }
    out
}

/// Syncers of one domain: `(DCSync sources, SyncLAPSPassword sources)`.
fn syncers(g: &Graph, d: u32) -> (Vec<u32>, Vec<u32>) {
    let (own, eff, universal) = rights(g, d, None);
    if own.is_empty() {
        return Default::default();
    }

    let mut dcsync = Vec::new();
    let mut laps = Vec::new();
    let (mut all_dc, mut all_laps) = (AHashSet::new(), AHashSet::new());
    for (&x, &b) in &eff {
        let b = b | universal;
        let o = own.get(&x).copied().unwrap_or(0);
        let wants_dc = complete(b, DCSYNC_PAIR);
        let wants_laps = complete(b, LAPS_PAIR) && !wants_dc;
        if !wants_dc && !wants_laps {
            continue;
        }
        if wants_dc { &mut all_dc } else { &mut all_laps }.insert(x);
        // Does a direct parent group already complete the pair?
        let (mut parent_dc, mut parent_laps) = (false, false);
        let (ps, ks) = g.out_edges(x);
        for (&p, &k) in ps.iter().zip(ks) {
            if k == ek::MEMBER_OF {
                let pb = eff.get(&p).copied().unwrap_or(0) | universal;
                parent_dc |= complete(pb, DCSYNC_PAIR);
                parent_laps |= complete(pb, LAPS_PAIR);
            }
        }
        let first = |pair: u8, parent: bool| (o & pair != 0 && complete(o | universal, pair)) || !parent;
        if wants_dc && first(DCSYNC_PAIR, parent_dc) {
            dcsync.push(x);
        }
        if wants_laps && first(LAPS_PAIR, parent_laps) {
            laps.push(x);
        }
    }
    // When everyone completes the pair, the holders above cover it already.
    if !complete(universal, DCSYNC_PAIR) {
        dcsync.extend(uncovered_cycles(g, &all_dc, &dcsync));
    }
    if !complete(universal, LAPS_PAIR) {
        laps.extend(uncovered_cycles(g, &all_laps, &laps));
    }
    (dcsync, laps)
}

/// Computers with `haslaps == true`, by domain. Only called when a domain has
/// LAPS syncers.
fn laps_computers(g: &Graph) -> AHashMap<u32, Vec<u32>> {
    let found: Vec<(u32, u32)> = (0..g.node_count() as u32)
        .into_par_iter()
        .filter(|&i| g.kind(i) == NodeKind::Computer)
        .filter_map(|i| {
            let p = g.props(i);
            if !p.contains("haslaps") {
                return None;
            }
            let v: serde_json::Map<String, serde_json::Value> = serde_json::from_str(p).ok()?;
            (v.get("haslaps").and_then(|x| x.as_bool()) == Some(true)).then_some(())?;
            domain_of(g, i).map(|d| (d, i))
        })
        .collect();
    let mut m: AHashMap<u32, Vec<u32>> = AHashMap::new();
    for (d, c) in found {
        m.entry(d).or_default().push(c);
    }
    m
}

pub fn pass(g: &Graph) -> Vec<Edge> {
    let domains: Vec<u32> = (0..g.node_count() as u32).into_par_iter().filter(|&i| g.kind(i) == NodeKind::Domain).collect();
    let per_domain: Vec<(u32, Vec<u32>, Vec<u32>)> = domains
        .par_iter()
        .map(|&d| {
            let (dc, laps) = syncers(g, d);
            (d, dc, laps)
        })
        .filter(|(_, dc, laps)| !dc.is_empty() || !laps.is_empty())
        .collect();

    let mut out: Vec<Edge> = Vec::new();
    for (d, dc, _) in &per_domain {
        out.extend(dc.iter().filter(|&&s| s != *d).map(|&s| Edge::new(s, *d, ek::DCSYNC)));
    }
    if per_domain.iter().any(|(_, _, l)| !l.is_empty()) {
        let computers = laps_computers(g);
        let kind = ch_model::ek_of("SyncLAPSPassword");
        let mut seen = AHashSet::new();
        for (d, _, laps) in &per_domain {
            for &c in computers.get(d).into_iter().flatten() {
                for &s in laps {
                    if s != c && seen.insert((s, c)) {
                        out.push(Edge::new(s, c, kind));
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ch_model::{builtin_edge_kind, builtin_kind_tables};
    use ch_store::GraphParts;

    const D: &str = "S-1-5-21-1";

    /// Nodes: 0 = domain, then `(oid suffix, kind, props)`.
    fn graph(nodes: &[(&str, NodeKind, &str)], edges: &[(u32, u32, &str)]) -> Graph {
        let (edge_kinds, traversable) = builtin_kind_tables();
        let mut kinds = vec![NodeKind::Domain as u8];
        let mut oids = vec![D.to_string()];
        let mut props = vec![None];
        for (s, k, p) in nodes {
            kinds.push(*k as u8);
            oids.push(if s.starts_with("CORP") { s.to_string() } else { format!("{D}-{s}") });
            props.push((!p.is_empty()).then(|| p.to_string()));
        }
        let n = kinds.len();
        let parts = GraphParts { sessions: Vec::new(),
            kinds,
            flags: vec![0; n],
            names: vec![None; n],
            oids,
            props,
            edge_chunks: vec![edges.iter().map(|&(s, d, k)| Edge::new(s, d, builtin_edge_kind(k).unwrap())).collect()],
            edge_kinds,
            traversable,
            node_kinds: Vec::new(),
        };
        Graph::build(parts).unwrap().0
    }

    fn pairs(e: &[Edge], kind: &str) -> Vec<(u32, u32)> {
        let k = builtin_edge_kind(kind).unwrap();
        let mut v: Vec<(u32, u32)> = e.iter().filter(|x| x.kind == k).map(|x| (x.src, x.dst)).collect();
        v.sort();
        v
    }

    use NodeKind::{Computer as C, Group as G, User as U};

    #[test]
    fn dcsync_through_membership_first_intersection() {
        // 1 = group A (GetChanges), 2 = group B (GetChangesAll),
        // 3 = user in A and B (completes the pair itself),
        // 4 = group N in A and B, 5 = user in N (covered by N),
        // 6 = user holding both directly, also in A (direct holders always),
        // 7 = group C holding both, 8 = user in C (covered by C),
        // 9 = user only in A (no pair), 10 = user holding GetChanges, in B.
        let g = graph(
            &[("1", G, ""), ("2", G, ""), ("3", U, ""), ("4", G, ""), ("5", U, ""), ("6", U, ""), ("7", G, ""), ("8", U, ""), ("9", U, ""), ("10", U, "")],
            &[
                (1, 0, "GetChanges"),
                (2, 0, "GetChangesAll"),
                (3, 1, "MemberOf"),
                (3, 2, "MemberOf"),
                (4, 1, "MemberOf"),
                (4, 2, "MemberOf"),
                (5, 4, "MemberOf"),
                (6, 0, "GetChanges"),
                (6, 0, "GetChangesAll"),
                (6, 1, "MemberOf"),
                (7, 0, "GetChanges"),
                (7, 0, "GetChangesAll"),
                (8, 7, "MemberOf"),
                (9, 1, "MemberOf"),
                (10, 0, "GetChanges"),
                (10, 2, "MemberOf"),
            ],
        );
        let e = pass(&g);
        assert_eq!(pairs(&e, "DCSync"), vec![(3, 0), (4, 0), (6, 0), (7, 0), (10, 0)]);
        assert!(pairs(&e, "SyncLAPSPassword").is_empty());
    }

    #[test]
    fn dcsync_without_one_edge() {
        // 3 is in A (1, GetChanges), B (2, GetChangesAll) and C (4, GetChangesAll).
        let g = graph(
            &[("1", G, ""), ("2", G, ""), ("3", U, ""), ("4", G, "")],
            &[(1, 0, "GetChanges"), (2, 0, "GetChangesAll"), (4, 0, "GetChangesAll"), (3, 1, "MemberOf"), (3, 2, "MemberOf"), (3, 4, "MemberOf")],
        );
        let (m, gc, gca) = (ek::MEMBER_OF, ek::GET_CHANGES, ek::GET_CHANGES_ALL);
        // C still gives GetChangesAll when B goes, either way.
        assert!(dcsync_without(&g, 3, 0, (3, 2, m)));
        assert!(dcsync_without(&g, 3, 0, (2, 0, gca)));
        // A is the only GetChanges.
        assert!(!dcsync_without(&g, 3, 0, (3, 1, m)));
        assert!(!dcsync_without(&g, 3, 0, (1, 0, gc)));
        // An unrelated edge changes nothing.
        assert!(dcsync_without(&g, 3, 0, (4, 0, gc)));
    }

    #[test]
    fn nested_cycle_and_transitive() {
        // 1 (GetChanges) <- 2 <- 3 <- 4; 3 also in 5 (GetChangesAll); 1 and 2 form a cycle.
        let g = graph(
            &[("1", G, ""), ("2", G, ""), ("3", G, ""), ("4", U, ""), ("5", G, "")],
            &[
                (1, 0, "GetChanges"),
                (5, 0, "GetChangesAll"),
                (2, 1, "MemberOf"),
                (1, 2, "MemberOf"),
                (3, 2, "MemberOf"),
                (4, 3, "MemberOf"),
                (3, 5, "MemberOf"),
            ],
        );
        assert_eq!(pairs(&pass(&g), "DCSync"), vec![(3, 0)]);
    }

    #[test]
    fn pair_completed_inside_a_cycle() {
        // 1 (GetChanges) and 2 (GetChangesAll) are members of each other, 3 a
        // user in 1. 4 and 5 are a second cycle under 1: covered by it.
        // 6 and 7 are a cycle under 8, which holds both rights itself.
        let g = graph(
            &[("1", G, ""), ("2", G, ""), ("3", U, ""), ("4", G, ""), ("5", G, ""), ("6", G, ""), ("7", G, ""), ("8", G, "")],
            &[
                (1, 0, "GetChanges"),
                (2, 0, "GetChangesAll"),
                (1, 2, "MemberOf"),
                (2, 1, "MemberOf"),
                (3, 1, "MemberOf"),
                (4, 1, "MemberOf"),
                (4, 5, "MemberOf"),
                (5, 4, "MemberOf"),
                (8, 0, "GetChanges"),
                (8, 0, "GetChangesAll"),
                (6, 8, "MemberOf"),
                (6, 7, "MemberOf"),
                (7, 6, "MemberOf"),
            ],
        );
        assert_eq!(pairs(&pass(&g), "DCSync"), vec![(1, 0), (2, 0), (8, 0)]);
    }

    #[test]
    fn authenticated_users_shortcut() {
        // Authenticated Users holds GetChanges: every holder of GetChangesAll completes the pair.
        let g = graph(
            &[("CORP.LOCAL-S-1-5-11", G, ""), ("2", G, ""), ("3", U, "")],
            &[(1, 0, "GetChanges"), (2, 0, "GetChangesAll"), (3, 2, "MemberOf")],
        );
        assert_eq!(pairs(&pass(&g), "DCSync"), vec![(2, 0)]);
    }

    #[test]
    fn sync_laps_password() {
        let laps = r#"{"haslaps": true, "domainsid": "S-1-5-21-1"}"#;
        // 1 = group (GetChanges + GetChangesInFilteredSet), 2 = user in 1,
        // 3 = group with all three rights (DCSync only), 4/5 = LAPS / non-LAPS computers,
        // 6 = user with GetChangesInFilteredSet, member of group 7 with GetChanges.
        let g = graph(
            &[("1", G, ""), ("2", U, ""), ("3", G, ""), ("4", C, laps), ("5", C, r#"{"haslaps": false}"#), ("6", U, ""), ("7", G, "")],
            &[
                (1, 0, "GetChanges"),
                (1, 0, "GetChangesInFilteredSet"),
                (2, 1, "MemberOf"),
                (3, 0, "GetChanges"),
                (3, 0, "GetChangesAll"),
                (3, 0, "GetChangesInFilteredSet"),
                (6, 0, "GetChangesInFilteredSet"),
                (6, 7, "MemberOf"),
                (7, 0, "GetChanges"),
            ],
        );
        let e = pass(&g);
        assert_eq!(pairs(&e, "DCSync"), vec![(3, 0)]);
        assert_eq!(pairs(&e, "SyncLAPSPassword"), vec![(1, 4), (6, 4)]);
    }

    #[test]
    fn everyone_sid() {
        assert!(is_everyone("CORP.LOCAL-S-1-5-11") && is_everyone("S-1-1-0"));
        assert!(!is_everyone("S-1-5-21-1-2-3-1-5-11"));
        assert!(!is_everyone("CORP.LOCAL-S-1-5-111"));
    }
}
