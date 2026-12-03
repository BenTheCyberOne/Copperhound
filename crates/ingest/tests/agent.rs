//! `copperhound-agent` output: local groups claim their category only when
//! enumerated, sessions accumulate with poll times, local / builtin / filtered
//! SIDs are never modelled, well-known principals are scoped to the domain.

use ch_ingest::{build_graph, IngestOptions};
use ch_model::ek;
use ch_store::{session_source as ss, Graph};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-7-7-7";
/// WS01's machine (local account) domain.
const M: &str = "S-1-5-21-99-99-99";
/// 2026-11-05T00:00:00Z, 2026-11-10T00:00:00Z.
const NOV5: i64 = 1_793_836_800;
const NOV10: i64 = 1_794_268_800;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-agent-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn sh(d: &Path, ty: &str, data: Value) {
    let body = json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}});
    fs::write(d.join(format!("20261101000000_{ty}.json")), body.to_string()).unwrap();
}

fn agent(d: &Path, file: &str, collected: &str, data: Value) {
    let body = json!({"meta": {"type": "copperhound-agent", "version": 1, "collected": collected}, "data": data});
    fs::write(d.join(file), body.to_string()).unwrap();
}

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

/// SharpHound collection of 2026-11-01: HELPDESK admin on WS01, BOB admin on WS02.
fn sharphound(d: &Path) {
    sh(d, "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}, "Aces": []}]));
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": name, "enabled": true, "domainsid": D}, "Aces": []});
    sh(d, "users", json!([user(1101, "ALICE@CORP.LOCAL"), user(1102, "BOB@CORP.LOCAL")]));
    let group = |rid: u32, name: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": name, "domainsid": D}, "Aces": [], "Members": []});
    sh(d, "groups", json!([group(512, "DOMAIN ADMINS@CORP.LOCAL"), group(1300, "HELPDESK@CORP.LOCAL")]));
    let comp = |rid: u32, name: &str, admins: Vec<(u32, &str)>| {
        json!({"ObjectIdentifier": sid(rid), "Properties": {"name": name, "enabled": true, "domainsid": D}, "Aces": [],
               "LocalGroups": [{"ObjectIdentifier": format!("{}-544", sid(rid)), "Name": format!("ADMINISTRATORS@{name}"), "Collected": true,
                                "Results": admins.iter().map(|(r, t)| json!({"ObjectIdentifier": sid(*r), "ObjectType": t})).collect::<Vec<_>>()}]})
    };
    sh(
        d,
        "computers",
        json!([
            comp(1201, "WS01.CORP.LOCAL", vec![(1300, "Group")]),
            comp(1202, "WS02.CORP.LOCAL", vec![(1102, "User")]),
            comp(1203, "WS03.CORP.LOCAL", vec![])
        ]),
    );
}

fn group(rid: u32, collected: bool, members: Value) -> Value {
    json!({"rid": rid, "collected": collected, "results": members})
}

fn first_poll(d: &Path) {
    agent(
        d,
        "agent-a.json",
        "2026-11-05T00:00:00Z",
        json!([
            {"computersid": sid(1201), "computer": "WS01.CORP.LOCAL", "domain": "corp.local", "time": "2026-11-05T00:00:00Z", "status": "ok",
             "sessions": {"collected": true, "results": [
                 {"user": sid(1101), "source": "session"},
                 {"user": sid(1102), "source": "privileged"},
                 {"user": "S-1-5-18", "source": "privileged"},
                 {"user": sid(9999), "source": "session"}]},
             "localgroups": [
                 group(544, true, json!([
                     {"sid": sid(512), "type": "Group"},
                     {"sid": sid(1101), "type": "User"},
                     {"sid": format!("{M}-500"), "type": "LocalUser"},
                     {"sid": "S-1-5-32-545", "type": "Group"},
                     {"sid": "S-1-5-80-123-456", "type": "Group"}])),
                 group(555, true, json!([{"sid": "S-1-5-11", "type": "Group"}])),
                 group(1000, true, json!([{"sid": sid(1102), "type": "User"}]))]},
            // Access denied on Administrators: older edges stay. RDP enumerated.
            {"computersid": sid(1202), "computer": "WS02.CORP.LOCAL", "domain": "CORP.LOCAL", "time": "2026-11-05T00:00:00Z", "status": "ok",
             "sessions": {"collected": false, "results": []},
             "localgroups": [group(544, false, json!([])), group(555, true, json!([{"sid": "S-1-5-11", "type": "Group"}]))]},
            {"computersid": sid(1203), "computer": "WS03.CORP.LOCAL", "time": "2026-11-05T00:00:00Z", "status": "unreachable"},
            // No SID: sessions match by DNS name, local groups cannot be placed.
            {"computer": "ws03.corp.local.", "time": "2026-11-05T00:00:00Z", "status": "ok",
             "sessions": {"collected": true, "results": [{"user": sid(1101)}]},
             "localgroups": [group(544, true, json!([{"sid": sid(1101), "type": "User"}]))]}
        ]),
    );
}

fn second_poll(d: &Path) {
    agent(
        d,
        "agent-b.json",
        "2026-11-10T00:00:00Z",
        json!([
            {"computersid": sid(1201), "computer": "WS01.CORP.LOCAL", "domain": "CORP.LOCAL", "time": "2026-11-10T00:00:00Z", "status": "ok",
             "sessions": {"collected": true, "results": [{"user": sid(1101), "source": "session"}]},
             "localgroups": [group(544, true, json!([{"sid": sid(512), "type": "Group"}])), group(555, true, json!([]))]}
        ]),
    );
}

fn has(g: &Graph, src: u32, dst: u32, kind: u16) -> bool {
    let (ds, ks) = g.out_edges(src);
    ds.iter().zip(ks).any(|(&x, &k)| x == dst && k == kind)
}

fn build(d: &Path) -> ch_ingest::pipeline::Built {
    let b = build_graph(std::slice::from_ref(&d.to_path_buf()), &IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    b
}

#[test]
fn one_poll_on_top_of_sharphound() {
    let d = dir("one");
    sharphound(&d);
    first_poll(&d);
    let b = build(&d);
    let g = &b.graph;
    let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
    let (ws1, ws2, ws3) = (id("WS01.CORP.LOCAL"), id("WS02.CORP.LOCAL"), id("WS03.CORP.LOCAL"));
    let (alice, bob, da, helpdesk) = (id("ALICE@CORP.LOCAL"), id("BOB@CORP.LOCAL"), id("DOMAIN ADMINS@CORP.LOCAL"), id("HELPDESK@CORP.LOCAL"));

    // WS01 Administrators enumerated on Nov 5: supersedes SharpHound's Nov 1 list.
    assert!(has(g, da, ws1, ek::ADMIN_TO));
    assert!(has(g, alice, ws1, ek::ADMIN_TO));
    assert!(!has(g, helpdesk, ws1, ek::ADMIN_TO), "removed since the older collection");
    // WS02 Administrators failed: SharpHound's edge stays.
    assert!(has(g, bob, ws2, ek::ADMIN_TO));
    // Well-known principal, scoped and named like SharpHound's.
    let au = id("CORP.LOCAL-S-1-5-11");
    assert_eq!(g.name(au), "AUTHENTICATED USERS@CORP.LOCAL");
    assert_eq!(g.kind(au), ch_model::NodeKind::Group);
    assert!(has(g, au, ws1, ek::CAN_RDP) && has(g, au, ws2, ek::CAN_RDP));
    // Never modelled: local account, builtin alias, service SID, unknown RID group.
    for oid in [format!("{M}-500"), "S-1-5-32-545".into(), "S-1-5-80-123-456".into(), "CORP.LOCAL-S-1-5-32-545".into()] {
        assert!(g.lookup(&oid).is_none(), "{oid} must not be a node");
    }
    assert!(!has(g, bob, ws1, ek::ADMIN_TO) && !has(g, bob, ws1, ek::CAN_RDP), "RID 1000 is not a modelled group");
    // The SID-less record placed no local-group edge.
    assert!(!has(g, alice, ws3, ek::ADMIN_TO));

    // Sessions: poll time, source bits; local system and unknown user dropped.
    let s = g.session(ws1, alice).expect("session");
    assert_eq!((s.first_seen, s.last_seen, s.sources), (NOV5, NOV5, ss::SESSIONS));
    assert_eq!(g.session(ws1, bob).unwrap().sources, ss::PRIVILEGED);
    assert!(has(g, ws1, alice, ek::HAS_SESSION) && has(g, ws1, bob, ek::HAS_SESSION));
    assert!(g.session(ws3, alice).is_some(), "matched by DNS name (trailing dot ignored)");
    assert!(g.lookup(&sid(9999)).is_none(), "no node invented for an unknown user");
    assert!(g.session(ws2, alice).is_none() && g.session(ws2, bob).is_none(), "sessions not collected");
    assert_eq!(g.sessions().len(), 3);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn newer_poll_supersedes_local_groups_and_extends_sessions() {
    let d = dir("two");
    sharphound(&d);
    // Written newest first: the merge orders by collection time, not file order.
    second_poll(&d);
    first_poll(&d);
    let b = build(&d);
    let g = &b.graph;
    let id = |q: &str| g.lookup(q).unwrap();
    let (ws1, ws2, alice, bob, da) = (id("WS01.CORP.LOCAL"), id("WS02.CORP.LOCAL"), id("ALICE@CORP.LOCAL"), id("BOB@CORP.LOCAL"), id("DOMAIN ADMINS@CORP.LOCAL"));
    let au = id("CORP.LOCAL-S-1-5-11");

    assert!(has(g, da, ws1, ek::ADMIN_TO));
    assert!(!has(g, alice, ws1, ek::ADMIN_TO), "dropped by the Nov 10 enumeration");
    assert!(!has(g, au, ws1, ek::CAN_RDP), "empty Remote Desktop Users on Nov 10");
    assert!(has(g, au, ws2, ek::CAN_RDP), "WS02 not polled on Nov 10: its Nov 5 result stays");
    assert!(has(g, bob, ws2, ek::ADMIN_TO));

    // Sessions accumulate: alice seen on both polls, bob only on the first.
    let s = g.session(ws1, alice).unwrap();
    assert_eq!((s.first_seen, s.last_seen), (NOV5, NOV10));
    let s = g.session(ws1, bob).unwrap();
    assert_eq!((s.first_seen, s.last_seen), (NOV5, NOV5));
    assert!(has(g, ws1, bob, ek::HAS_SESSION), "an old session is aged out by the max-age filter, not dropped");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn agent_only_data_needs_known_objects() {
    // Without directory data, only objects the agent data itself references
    // exist: WS01 (by SID) and ALICE (an enumerated local admin). Bob only
    // appears as a session user, so his session cannot be placed.
    let d = dir("alone");
    first_poll(&d);
    let b = build(&d);
    let g = &b.graph;
    let (ws1, alice) = (g.lookup(&sid(1201)).unwrap(), g.lookup(&sid(1101)).unwrap());
    assert!(g.session(ws1, alice).is_some());
    assert!(g.lookup(&sid(1102)).is_none(), "no node invented for a session-only user");
    assert_eq!(g.sessions().len(), 1);
    let _ = fs::remove_dir_all(&d);
}

// ------------------------------------------------------------ compaction

/// Deterministic pseudo-random numbers (no dev-dependency needed).
struct Lcg(std::cell::Cell<u64>);
impl Lcg {
    fn next(&self, n: u64) -> u64 {
        let x = self.0.get().wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0.set(x);
        (x >> 33) % n
    }
}

/// Edges as (src oid, dst oid, kind) and sessions as (computer, user, first, last, sources).
type Snapshot = (Vec<(String, String, u16)>, Vec<(String, String, i64, i64, u16)>);

fn snapshot(g: &Graph) -> Snapshot {
    let mut edges = Vec::new();
    for u in 0..g.node_count() as u32 {
        let (ds, ks) = g.out_edges(u);
        for (&v, &k) in ds.iter().zip(ks) {
            edges.push((g.oid(u).to_string(), g.oid(v).to_string(), k));
        }
    }
    edges.sort();
    let mut s: Vec<_> = g
        .sessions()
        .iter()
        .map(|m| (g.oid(m.computer).to_string(), g.oid(m.user).to_string(), m.first_seen, m.last_seen, m.sources))
        .collect();
    s.sort();
    (edges, s)
}

fn random_polls(seed: u64) -> Vec<ch_ingest::agent::File> {
    use ch_ingest::agent::{Block, File, LocalGroup, Member, Meta, Record, SessionRow};
    let r = Lcg(std::cell::Cell::new(seed));
    let n_files = 2 + r.next(5) as i64;
    (0..n_files)
        .map(|f| {
            let t = NOV5 + f * 3600 + r.next(1800) as i64;
            let data = (1201..1209)
                .filter(|_| r.next(4) != 0)
                .map(|c| {
                    let pt = t + r.next(60) as i64;
                    let sessions = match r.next(3) {
                        0 => None,
                        1 => Some(Block { collected: false, results: vec![] }),
                        _ => Some(Block {
                            collected: true,
                            results: (0..r.next(4))
                                .map(|_| SessionRow {
                                    user: Some(sid(1101 + r.next(3) as u32)),
                                    source: Some(if r.next(2) == 0 { "session" } else { "privileged" }.into()),
                                    ..Default::default()
                                })
                                .collect(),
                        }),
                    };
                    let localgroups = [544, 555, 562, 580]
                        .into_iter()
                        .filter(|_| r.next(3) != 0)
                        .map(|rid| {
                            let collected = r.next(4) != 0;
                            let members = if collected {
                                (0..r.next(3))
                                    .map(|_| match r.next(4) {
                                        0 => Member { sid: Some(sid(512)), ty: Some("Group".into()) },
                                        1 => Member { sid: Some("S-1-5-11".into()), ty: Some("Group".into()) },
                                        _ => Member { sid: Some(sid(1101 + r.next(3) as u32)), ty: Some("User".into()) },
                                    })
                                    .collect()
                            } else {
                                vec![]
                            };
                            LocalGroup { rid, collected, results: members }
                        })
                        .collect();
                    Record {
                        computersid: Some(sid(c)),
                        computer: Some(format!("WS{:02}.CORP.LOCAL", c - 1200)),
                        domain: Some("CORP.LOCAL".into()),
                        time: Some(ch_ingest::merge::rfc3339(pt)),
                        status: "ok".into(),
                        sessions,
                        localgroups,
                        ..Default::default()
                    }
                })
                .collect();
            File { meta: Meta { collected: ch_ingest::merge::rfc3339(t + 120), ..Meta::default() }, data }
        })
        .collect()
}

/// SharpHound data for the compaction tests: users 1101-1103, DA, WS01-WS08.
fn directory(d: &Path) {
    sh(d, "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}, "Aces": []}]));
    let user = |rid: u32| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": format!("U{rid}@CORP.LOCAL"), "enabled": true}, "Aces": []});
    sh(d, "users", json!([user(1101), user(1102), user(1103)]));
    sh(d, "groups", json!([{"ObjectIdentifier": sid(512), "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"}, "Aces": [], "Members": []}]));
    let comps: Vec<Value> = (1201..1209)
        .map(|c| {
            json!({"ObjectIdentifier": sid(c), "Properties": {"name": format!("WS{:02}.CORP.LOCAL", c - 1200), "enabled": true}, "Aces": [],
                   "LocalGroups": [{"ObjectIdentifier": format!("{}-544", sid(c)), "Collected": true, "Results": [{"ObjectIdentifier": sid(1103), "ObjectType": "User"}]}]})
        })
        .collect();
    sh(d, "computers", Value::Array(comps));
}

#[test]
fn compaction_ingests_identically() {
    let mut nontrivial = 0;
    for seed in 0..40 {
        let polls = random_polls(seed);
        let raw = dir(&format!("raw{seed}"));
        let packed = dir(&format!("packed{seed}"));
        directory(&raw);
        directory(&packed);
        for (i, f) in polls.iter().enumerate() {
            fs::write(raw.join(format!("agent-{i}.json")), serde_json::to_string(f).unwrap()).unwrap();
        }
        let c = ch_ingest::agent::compact(&polls);
        // Round trip through JSON, as the server stores it.
        let text = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<ch_ingest::agent::File>(&text).unwrap(), c);
        fs::write(packed.join("agent-day.json"), text).unwrap();
        let a = snapshot(&build(&raw).graph);
        let b = snapshot(&build(&packed).graph);
        assert_eq!(a, b, "seed {seed}");
        if !a.1.is_empty() && a.0.iter().any(|e| e.2 == ek::CAN_RDP || e.2 == ek::ADMIN_TO) {
            nontrivial += 1;
        }
        let _ = fs::remove_dir_all(&raw);
        let _ = fs::remove_dir_all(&packed);
    }
    assert!(nontrivial > 30, "the random polls must exercise sessions and local groups ({nontrivial})");
}

/// Compacting compacted files (the server merges late results into an
/// existing day file) gives the same graph as the raw polls.
#[test]
fn compaction_of_compacted_files_ingests_identically() {
    for seed in 100..120 {
        let polls = random_polls(seed);
        let mid = polls.len() / 2;
        let twice = ch_ingest::agent::compact(&[ch_ingest::agent::compact(&polls[..mid]), ch_ingest::agent::compact(&polls[mid..])]);
        let raw = dir(&format!("raw2-{seed}"));
        let packed = dir(&format!("packed2-{seed}"));
        directory(&raw);
        directory(&packed);
        for (i, f) in polls.iter().enumerate() {
            fs::write(raw.join(format!("agent-{i}.json")), serde_json::to_string(f).unwrap()).unwrap();
        }
        fs::write(packed.join("agent-day.json"), serde_json::to_string(&twice).unwrap()).unwrap();
        assert_eq!(snapshot(&build(&raw).graph), snapshot(&build(&packed).graph), "seed {seed}");
        let _ = fs::remove_dir_all(&raw);
        let _ = fs::remove_dir_all(&packed);
    }
}

#[test]
fn compaction_keeps_newest_successful_enumeration() {
    use ch_ingest::agent::{compact, File, LocalGroup, Member, Meta, Record};
    let rec = |t: &str, collected: bool, who: u32| Record {
        computersid: Some(sid(1201)),
        time: Some(t.into()),
        localgroups: vec![LocalGroup { rid: 544, collected, results: if collected { vec![Member { sid: Some(sid(who)), ty: None }] } else { vec![] } }],
        ..Default::default()
    };
    let file = |t: &str, r: Record| File { meta: Meta { collected: t.into(), ..Meta::default() }, data: vec![r] };
    let c = compact(&[
        file("2026-11-05T02:00:00Z", rec("2026-11-05T02:00:00Z", true, 1102)),
        file("2026-11-05T01:00:00Z", rec("2026-11-05T01:00:00Z", true, 1101)),
        file("2026-11-05T03:00:00Z", rec("2026-11-05T03:00:00Z", false, 0)),
    ]);
    assert_eq!(c.meta.collected, "2026-11-05T03:00:00Z");
    assert_eq!(c.data.len(), 1);
    let g = &c.data[0].localgroups[0];
    assert!(g.collected, "a later failure does not erase the last good result");
    assert_eq!(g.results[0].sid.as_deref(), Some(sid(1102).as_str()), "newest by poll time, not file order");
    assert_eq!(c.data[0].time.as_deref(), Some("2026-11-05T03:00:00Z"));
}

#[test]
fn compaction_keeps_newest_ca_keys() {
    use ch_ingest::agent::{compact, Block, CaKey, File, Meta, Record};
    let rec = |t: &str, collected: bool, provider: &str| Record {
        computersid: Some(sid(1201)),
        time: Some(t.into()),
        certsvc: Some(Block { collected, results: vec![CaKey { ca: "CORP-CA".into(), provider: provider.into() }] }),
        ..Default::default()
    };
    let file = |t: &str, r: Record| File { meta: Meta { collected: t.into(), ..Meta::default() }, data: vec![r] };
    let plain = |t: &str| Record { computersid: Some(sid(1201)), time: Some(t.into()), ..Default::default() };
    let c = compact(&[
        file("2026-11-05T02:00:00Z", rec("2026-11-05T02:00:00Z", true, "YubiHSM Key Storage Provider")),
        file("2026-11-05T01:00:00Z", rec("2026-11-05T01:00:00Z", true, "Microsoft Software Key Storage Provider")),
        file("2026-11-05T03:00:00Z", rec("2026-11-05T03:00:00Z", false, "")),
        // Polled without reading the CA keys: keeps the last result.
        file("2026-11-05T04:00:00Z", plain("2026-11-05T04:00:00Z")),
    ]);
    let b = c.data[0].certsvc.as_ref().expect("kept");
    assert!(b.collected, "a later failure does not erase the last good result");
    assert_eq!(b.results[0].provider, "YubiHSM Key Storage Provider", "newest by poll time, not file order");
    // A newer successful read replaces it.
    let c = compact(&[
        file("2026-11-05T02:00:00Z", rec("2026-11-05T02:00:00Z", true, "YubiHSM Key Storage Provider")),
        file("2026-11-05T05:00:00Z", rec("2026-11-05T05:00:00Z", true, "Microsoft Software Key Storage Provider")),
    ]);
    assert_eq!(c.data[0].certsvc.as_ref().unwrap().results[0].provider, "Microsoft Software Key Storage Provider");
    // Only failures: kept as failed.
    let c = compact(&[file("2026-11-05T03:00:00Z", rec("2026-11-05T03:00:00Z", false, ""))]);
    assert!(!c.data[0].certsvc.as_ref().unwrap().collected);
}
