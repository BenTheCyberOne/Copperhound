//! Posture snapshots and finding diffs between snapshots.

use crate::findings::FindingResult;
use ch_store::Graph;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Per-snapshot summary (persisted in posture history).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub snapshot_id: String,
    pub created_at: String,
    pub nodes: u64,
    pub edges: u64,
    pub tier0: u64,
    pub exposed_principals: u64,
    pub total_principals: u64,
    pub exposure_percent: f64,
    /// Finding counts by severity.
    pub findings: BTreeMap<String, u64>,
    /// Item count per finding id.
    pub finding_counts: BTreeMap<String, u64>,
    /// Hygiene and framework scores (`hygiene`, `cis`, `nist`, `anssi`; see
    /// [`crate::frameworks::scores`]). Empty in snapshots from before 1.0.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scores: BTreeMap<String, u8>,
    /// Collected objects per node kind ([`collected_kind_counts`]), to tell
    /// "fixed" from "no longer collected" between snapshots. Empty in
    /// snapshots from before 1.0.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kinds: BTreeMap<String, u64>,
}

/// Separates the kind from the domain in per-domain keys (`User|CORP.LOCAL`).
const DOMAIN_SEP: char = '|';

/// Domain (or tenant) of a node, from its name: `BOB@CORP.LOCAL`,
/// `WS01.CORP.LOCAL` (computers). `None` when the name carries none.
fn name_domain(g: &Graph, i: u32) -> Option<&str> {
    let n = g.name(i);
    match n.rsplit_once('@') {
        Some((_, d)) if !d.is_empty() => Some(d),
        _ if g.kind_name(i) == "Computer" => n.split_once('.').map(|(_, d)| d).filter(|d| !d.is_empty()),
        _ => None,
    }
}

/// Objects per node kind that a collector described (placeholders created
/// for objects only referenced by id carry no properties and don't count):
/// `User` for the whole graph, and `User|CORP.LOCAL` per domain, so one
/// domain's missing file shows even when another domain grew.
pub fn collected_kind_counts(g: &Graph) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for i in 0..g.node_count() as u32 {
        if g.props(i).len() > 2 {
            let kind = g.kind_name(i);
            *m.entry(kind.to_string()).or_default() += 1;
            if let Some(d) = name_domain(g, i) {
                *m.entry(format!("{kind}{DOMAIN_SEP}{}", d.to_ascii_uppercase())).or_default() += 1;
            }
        }
    }
    m
}

/// A node kind whose collected objects fell sharply between two snapshots,
/// in the whole graph or (`domain`) in one domain.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DataDrop {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub before: u64,
    pub after: u64,
}

impl DataDrop {
    /// "User data of CORP.LOCAL" / "GPO data".
    fn what(&self) -> String {
        match &self.domain {
            Some(d) => format!("{} data of {d}", self.kind),
            None => format!("{} data", self.kind),
        }
    }
}

/// Kinds that lost at least half their collected objects (and at least 5),
/// per domain and for the whole graph; a domain's drop is not repeated for
/// the whole graph. Empty when either side has no counts (snapshots from
/// before 1.0).
pub fn data_drops(from: &BTreeMap<String, u64>, to: &BTreeMap<String, u64>) -> Vec<DataDrop> {
    if from.is_empty() || to.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<DataDrop> = from
        .iter()
        .filter_map(|(k, &before)| {
            let after = to.get(k).copied().unwrap_or(0);
            let (kind, domain) = match k.split_once(DOMAIN_SEP) {
                Some((kind, d)) => (kind.to_string(), Some(d.to_string())),
                None => (k.clone(), None),
            };
            (before >= 5 && after * 2 <= before).then_some(DataDrop { kind, domain, before, after })
        })
        .collect();
    let per_domain: Vec<String> = out.iter().filter(|d| d.domain.is_some()).map(|d| d.kind.clone()).collect();
    out.retain(|d| d.domain.is_some() || !per_domain.contains(&d.kind));
    out
}

/// Finding items per snapshot, for diffs: finding id → (key → label).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotItems {
    pub findings: BTreeMap<String, BTreeMap<String, String>>,
    /// Findings with more than [`MAX_ITEMS_PER_FINDING`] items, of which those
    /// with the smallest keys are kept. `None` in snapshots from before 1.0.3,
    /// which kept the first ones in result order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<BTreeSet<String>>,
}

impl SnapshotItems {
    /// Whether an item with this key would be listed if the finding had it:
    /// false for keys past the cut of a finding with too many items. Only a key
    /// covered by the other snapshot can be called added or resolved.
    pub fn covers(&self, finding: &str, key: &str) -> bool {
        let Some(m) = self.findings.get(finding) else { return true };
        match &self.truncated {
            Some(t) => !t.contains(finding) || m.last_key_value().is_some_and(|(last, _)| key <= last.as_str()),
            None => m.len() < MAX_ITEMS_PER_FINDING,
        }
    }

    /// Whether every item of the finding is listed.
    fn complete(&self, finding: &str) -> bool {
        match &self.truncated {
            Some(t) => !t.contains(finding),
            None => self.findings.get(finding).is_none_or(|m| m.len() < MAX_ITEMS_PER_FINDING),
        }
    }
}

/// Items kept per finding for diffing (keeps snapshot files bounded).
pub const MAX_ITEMS_PER_FINDING: usize = 20_000;

pub fn snapshot_items(g: &Graph, results: &[FindingResult]) -> SnapshotItems {
    let mut findings = BTreeMap::new();
    let mut truncated = BTreeSet::new();
    for r in results {
        let mut items = r.item_labels(g);
        if items.len() > MAX_ITEMS_PER_FINDING {
            // By key, not result order: the next snapshot then keeps the same
            // ones, and what lies past the cut is known.
            items.select_nth_unstable(MAX_ITEMS_PER_FINDING - 1);
            items.truncate(MAX_ITEMS_PER_FINDING);
            truncated.insert(r.def.id.to_string());
        }
        findings.insert(r.def.id.to_string(), items.into_iter().collect());
    }
    SnapshotItems { findings, truncated: Some(truncated) }
}

#[derive(Debug, Clone, Serialize)]
pub struct ItemLabel {
    pub key: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingDiff {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub added: usize,
    pub removed: usize,
    pub added_items: Vec<ItemLabel>,
    pub removed_items: Vec<ItemLabel>,
    /// The finding has more items than a snapshot keeps: changes among the
    /// others are not counted.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Set when data the finding needs shrank between the snapshots: its
    /// removed items may be gone from the data rather than fixed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmeasurable: Option<String>,
}

/// Findings whose items changed between `from` and `to` (up to `sample` labels per side).
pub fn diff(from: &SnapshotItems, to: &SnapshotItems, sample: usize) -> Vec<FindingDiff> {
    diff_with_data(from, to, &[], sample)
}

/// [`diff`], marking findings that need a node kind listed in `drops` as
/// no longer measurable.
pub fn diff_with_data(from: &SnapshotItems, to: &SnapshotItems, drops: &[DataDrop], sample: usize) -> Vec<FindingDiff> {
    let mut ids: Vec<&String> = from.findings.keys().chain(to.findings.keys()).collect();
    ids.sort();
    ids.dedup();
    let empty = BTreeMap::new();
    let mut out = Vec::new();
    for id in ids {
        let def = crate::findings::CATALOG.iter().find(|d| d.id == id.as_str());
        let nodes = def.is_some_and(|d| d.kind == crate::findings::ItemKind::Nodes);
        let a = as_nodes(from.findings.get(id).unwrap_or(&empty), nodes);
        let b = as_nodes(to.findings.get(id).unwrap_or(&empty), nodes);
        let (a, b) = (a.as_ref(), b.as_ref());
        let added: Vec<(&String, &String)> = b.iter().filter(|(k, _)| !a.contains_key(*k) && from.covers(id, k)).collect();
        let removed: Vec<(&String, &String)> = a.iter().filter(|(k, _)| !b.contains_key(*k) && to.covers(id, k)).collect();
        if added.is_empty() && removed.is_empty() {
            continue;
        }
        let to_labels = |v: &[(&String, &String)]| {
            v.iter().take(sample).map(|(k, l)| ItemLabel { key: (*k).clone(), label: (*l).clone() }).collect()
        };
        out.push(FindingDiff {
            id: id.clone(),
            title: def.map(|d| d.title.to_string()).unwrap_or_else(|| id.clone()),
            severity: def
                .map(|d| serde_json::to_value(d.severity).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default())
                .unwrap_or_default(),
            added: added.len(),
            removed: removed.len(),
            added_items: to_labels(&added),
            removed_items: to_labels(&removed),
            truncated: !(from.complete(id) && to.complete(id)),
            unmeasurable: def.filter(|_| !removed.is_empty()).and_then(|d| dropped_need(d.query, drops, &removed)),
        });
    }
    out
}

/// Items of a finding that lists nodes, from a snapshot taken when it listed
/// edges (`coerce-to-tgt` before 1.0): each edge (`src|kind|dst`, labelled
/// `src -[kind]-> dst`) counts as its source node, so an upgrade alone shows
/// no change.
pub fn as_nodes(m: &BTreeMap<String, String>, nodes: bool) -> std::borrow::Cow<'_, BTreeMap<String, String>> {
    if !nodes || !m.keys().any(|k| k.contains('|')) {
        return std::borrow::Cow::Borrowed(m);
    }
    let mut out = BTreeMap::new();
    for (k, l) in m {
        let key = k.split('|').next().unwrap_or(k);
        let label = l.split(" -[").next().unwrap_or(l);
        out.entry(key.to_string()).or_insert_with(|| label.to_string());
    }
    std::borrow::Cow::Owned(out)
}

/// "GPO data shrank from 12 to 0 objects" when `query` needs a dropped kind
/// (for a domain's drop: and an item of that domain was removed).
fn dropped_need(query: &str, drops: &[DataDrop], removed: &[(&String, &String)]) -> Option<String> {
    if drops.is_empty() {
        return None;
    }
    let q = ch_query::parse(query).ok()?;
    let labels: Vec<String> = ch_query::needs(&q)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|n| if let ch_query::Need::Label(l) = n { Some(l) } else { None })
        .collect();
    let in_domain = |d: &str| {
        let (at, dot) = (format!("@{d}"), format!(".{d}"));
        removed.iter().any(|(_, l)| {
            let l = l.to_ascii_uppercase();
            l.contains(&at) || l.contains(&dot)
        })
    };
    let d = drops
        .iter()
        .find(|d| labels.iter().any(|l| l.eq_ignore_ascii_case(&d.kind)) && d.domain.as_deref().is_none_or(in_domain))?;
    Some(format!("{} shrank from {} to {} objects: these items may no longer be collected rather than fixed.", d.what(), d.before, d.after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_data_is_not_resolved() {
        let mut a = SnapshotItems::default();
        let b = SnapshotItems::default();
        a.findings.insert("gpo-control".into(), [("k1".into(), "BOB -GenericWrite-> GPO".into())].into());
        a.findings.insert("asrep-roastable".into(), [("u1".into(), "U1".into())].into());
        let before: BTreeMap<String, u64> = [("GPO".to_string(), 12), ("User".to_string(), 100)].into();
        let after: BTreeMap<String, u64> = [("User".to_string(), 99)].into();
        let drops = data_drops(&before, &after);
        assert_eq!(drops, [DataDrop { kind: "GPO".into(), domain: None, before: 12, after: 0 }]);
        let d = diff_with_data(&a, &b, &drops, 10);
        let gpo = d.iter().find(|x| x.id == "gpo-control").unwrap();
        assert!(gpo.unmeasurable.as_deref().is_some_and(|m| m.starts_with("GPO data shrank from 12 to 0")), "{gpo:?}");
        assert!(d.iter().find(|x| x.id == "asrep-roastable").unwrap().unmeasurable.is_none());
        assert!(data_drops(&BTreeMap::new(), &after).is_empty(), "old snapshots have no counts");
    }

    #[test]
    fn one_domain_losing_its_users_is_a_drop() {
        // Forest-wide the users barely change (CORP grew), but CHILD lost them all.
        let before: BTreeMap<String, u64> =
            [("User".to_string(), 100), ("User|CORP.LOCAL".to_string(), 60), ("User|CHILD.CORP.LOCAL".to_string(), 40)].into();
        let after: BTreeMap<String, u64> = [("User".to_string(), 90), ("User|CORP.LOCAL".to_string(), 90)].into();
        let drops = data_drops(&before, &after);
        assert_eq!(drops, [DataDrop { kind: "User".into(), domain: Some("CHILD.CORP.LOCAL".into()), before: 40, after: 0 }]);
        let mut a = SnapshotItems::default();
        a.findings.insert("asrep-roastable".into(), [("u1".into(), "SVC1@CHILD.CORP.LOCAL".into())].into());
        a.findings.insert("kerberoastable-privileged".into(), [("u2".into(), "SVC2@CORP.LOCAL".into())].into());
        let d = diff_with_data(&a, &SnapshotItems::default(), &drops, 10);
        let child = d.iter().find(|x| x.id == "asrep-roastable").unwrap();
        assert!(child.unmeasurable.as_deref().is_some_and(|m| m.starts_with("User data of CHILD.CORP.LOCAL shrank from 40 to 0")), "{child:?}");
        // An item of the other domain was really fixed.
        assert!(d.iter().find(|x| x.id == "kerberoastable-privileged").unwrap().unmeasurable.is_none());
    }

    /// Items past the cut of a truncated finding are unknown, not added or
    /// resolved.
    #[test]
    fn items_past_the_cut_are_not_changes() {
        let id = "asrep-roastable";
        let snap = |keys: &[&str], cut: bool| SnapshotItems {
            findings: [(id.to_string(), keys.iter().map(|k| (k.to_string(), k.to_string())).collect())].into(),
            truncated: Some(cut.then(|| id.to_string()).into_iter().collect()),
        };
        let changes = |a: &SnapshotItems, b: &SnapshotItems| -> (Vec<String>, Vec<String>) {
            let keys = |v: &[ItemLabel]| v.iter().map(|i| i.key.clone()).collect();
            diff(a, b, 10).iter().map(|d| (keys(&d.added_items), keys(&d.removed_items))).next().unwrap_or_default()
        };
        // b was fixed, so d moved into the kept part.
        assert_eq!(changes(&snap(&["a", "b", "c"], true), &snap(&["a", "c", "d"], true)), (vec![], vec!["b".to_string()]));
        // aa is new and pushed c out.
        assert_eq!(changes(&snap(&["a", "b", "c"], true), &snap(&["a", "aa", "b"], true)), (vec!["aa".to_string()], vec![]));
        // Now complete: everything missing was resolved.
        assert_eq!(changes(&snap(&["a", "b", "c"], true), &snap(&["a"], false)), (vec![], vec!["b".to_string(), "c".to_string()]));
        assert!(diff(&snap(&["a", "b"], true), &snap(&["a", "c"], true), 10)[0].truncated);
        // Snapshots from before the marker: a full list may have been cut anywhere.
        let mut old = SnapshotItems::default();
        old.findings.insert(id.into(), (0..MAX_ITEMS_PER_FINDING).map(|i| (format!("k{i:06}"), String::new())).collect());
        assert_eq!(changes(&old, &snap(&["k000001", "new"], false)).0, Vec::<String>::new());
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("truncated"));
        assert_eq!(serde_json::from_str::<SnapshotItems>(&json).unwrap().truncated, None);
    }

    #[test]
    fn snapshots_keep_the_smallest_keys() {
        let n = MAX_ITEMS_PER_FINDING as u32 + 5;
        let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
        let (g, _) = Graph::build(ch_store::GraphParts {
            sessions: Vec::new(),
            kinds: vec![1; n as usize],
            flags: vec![0; n as usize],
            names: vec![None; n as usize],
            oids: (0..n).map(|i| format!("S-{:06}", n - i)).collect(),
            props: vec![None; n as usize],
            edge_chunks: vec![],
            edge_kinds,
            traversable,
            node_kinds: Vec::new(),
        })
        .unwrap();
        let def = crate::findings::CATALOG.iter().find(|d| d.id == "asrep-roastable").unwrap();
        let result = |ids: std::ops::Range<u32>| {
            [FindingResult { def, items: crate::findings::Items::Nodes(ids.collect()), truncated: false, exposure: None }]
        };
        let s = snapshot_items(&g, &result(0..n));
        let m = &s.findings[def.id];
        assert_eq!((m.len(), m.keys().next().unwrap().as_str()), (MAX_ITEMS_PER_FINDING, "S-000001"));
        assert!(s.truncated.as_ref().unwrap().contains(def.id));
        assert!(s.covers(def.id, "S-000001") && !s.covers(def.id, &format!("S-{n:06}")));
        let s = snapshot_items(&g, &result(5..n));
        assert_eq!((s.findings[def.id].len(), s.truncated.unwrap().len()), (MAX_ITEMS_PER_FINDING, 0));
    }

    #[test]
    fn diff_reports_added_and_removed() {
        let mut a = SnapshotItems::default();
        let mut b = SnapshotItems::default();
        a.findings.insert("dcsync-non-tier0".into(), [("k1".into(), "A".into()), ("k2".into(), "B".into())].into());
        b.findings.insert("dcsync-non-tier0".into(), [("k2".into(), "B".into()), ("k3".into(), "C".into())].into());
        b.findings.insert("asrep-roastable".into(), [("u1".into(), "U1".into())].into());
        let d = diff(&a, &b, 10);
        assert_eq!(d.len(), 2);
        let dc = d.iter().find(|x| x.id == "dcsync-non-tier0").unwrap();
        assert_eq!((dc.added, dc.removed), (1, 1));
        assert_eq!(dc.severity, "critical");
        assert_eq!(dc.added_items[0].label, "C");
    }

    #[test]
    fn edge_items_of_a_node_finding_count_as_their_source() {
        // coerce-to-tgt listed edges before 1.0 (one per domain), now accounts.
        let mut a = SnapshotItems::default();
        let mut b = SnapshotItems::default();
        a.findings.insert(
            "coerce-to-tgt".into(),
            [
                ("S-1|CoerceToTGT|S-D1".into(), "WS1 -[CoerceToTGT]-> CORP".into()),
                ("S-1|CoerceToTGT|S-D2".into(), "WS1 -[CoerceToTGT]-> EU".into()),
                ("S-2|CoerceToTGT|S-D1".into(), "WS2 -[CoerceToTGT]-> CORP".into()),
            ]
            .into(),
        );
        b.findings.insert("coerce-to-tgt".into(), [("S-1".into(), "WS1".into()), ("S-3".into(), "WS3".into())].into());
        let d = diff(&a, &b, 10);
        let c = d.iter().find(|x| x.id == "coerce-to-tgt").unwrap();
        assert_eq!((c.added, c.removed), (1, 1), "{c:?}");
        assert_eq!((c.added_items[0].key.as_str(), c.removed_items[0].key.as_str()), ("S-3", "S-2"));
        assert_eq!(c.removed_items[0].label, "WS2");
        // Unchanged accounts: no diff at all.
        b.findings.insert("coerce-to-tgt".into(), [("S-1".into(), "WS1".into()), ("S-2".into(), "WS2".into())].into());
        assert!(diff(&a, &b, 10).is_empty());
        // Edge findings keep their edge keys.
        let mut e = SnapshotItems::default();
        e.findings.insert("dcsync-non-tier0".into(), [("S-1|DCSync|S-D1".into(), "A".into()), ("S-1|DCSync|S-D2".into(), "B".into())].into());
        let mut f = SnapshotItems::default();
        f.findings.insert("dcsync-non-tier0".into(), [("S-1|DCSync|S-D1".into(), "A".into())].into());
        assert_eq!(diff(&e, &f, 10)[0].removed, 1);
    }
}
