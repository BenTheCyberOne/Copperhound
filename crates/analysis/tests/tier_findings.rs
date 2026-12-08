//! Tier 1 / Tier 2 flags from ingest and the tiering findings.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::CATALOG;
use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-7-7-7";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(d: &Path, file: &str, ty: &str, data: Value) {
    let body = json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}});
    fs::write(d.join(file), body.to_string()).unwrap();
}

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

fn principal(rid: u32, ty: &str) -> Value {
    json!({"ObjectIdentifier": sid(rid), "ObjectType": ty})
}

fn ace(rid: u32, ty: &str, right: &str) -> Value {
    json!({"PrincipalSID": sid(rid), "PrincipalType": ty, "RightName": right, "IsInherited": false})
}

/// Users: SRVADMIN (server admins), WSADMIN (workstation admins), BOTH (both
/// groups), OLDBOTH (both, disabled), DA (Domain Admins), PLAIN.
fn fixture(d: &Path, with_os: bool) {
    write(d, "t_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "TIER.LOCAL", "functionallevel": "2016"}, "Aces": []}]));
    let user = |rid: u32, name: &str, enabled: bool, aces: Value| {
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": aces,
               "Properties": {"name": format!("{name}@TIER.LOCAL"), "enabled": enabled, "domainsid": D}})
    };
    write(
        d,
        "t_users.json",
        "users",
        json!([
            user(1201, "SRVADMIN", true, json!([ace(1202, "User", "GenericWrite")])),
            user(1202, "WSADMIN", true, json!([])),
            user(1203, "BOTH", true, json!([])),
            user(1204, "OLDBOTH", false, json!([])),
            user(1205, "DA", true, json!([])),
            user(1206, "PLAIN", true, json!([])),
        ]),
    );
    let group = |rid: u32, name: &str, members: Vec<u32>| {
        json!({"ObjectIdentifier": sid(rid), "Aces": [], "Properties": {"name": format!("{name}@TIER.LOCAL"), "domainsid": D},
               "Members": members.into_iter().map(|m| principal(m, "User")).collect::<Vec<_>>()})
    };
    write(
        d,
        "t_groups.json",
        "groups",
        json!([
            group(512, "DOMAIN ADMINS", vec![1205]),
            json!({"ObjectIdentifier": sid(516), "Aces": [], "Properties": {"name": "DOMAIN CONTROLLERS@TIER.LOCAL", "domainsid": D},
                   "Members": [principal(1000, "Computer")]}),
            group(513, "DOMAIN USERS", vec![]),
            group(1301, "SERVER ADMINS", vec![1201, 1203, 1204]),
            group(1302, "WORKSTATION ADMINS", vec![1202, 1203, 1204]),
            // Domain Users nested in an admin group: still not a Tier 2 role for everyone.
            json!({"ObjectIdentifier": sid(1303), "Aces": [], "Properties": {"name": "WS HELPERS@TIER.LOCAL", "domainsid": D},
                   "Members": [principal(513, "Group")]}),
        ]),
    );
    let os = |s: &str| if with_os { json!(s) } else { Value::Null };
    let computer = |rid: u32, name: &str, os: Value, admins: Vec<(u32, &str)>, sessions: Vec<u32>, aces: Value, isdc: bool| {
        let mut props = json!({"name": format!("{name}.TIER.LOCAL"), "enabled": true, "domainsid": D, "isdc": isdc});
        if !os.is_null() {
            props["operatingsystem"] = os;
        }
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(515), "Aces": aces, "Properties": props,
               "LocalAdmins": {"Collected": true, "Results": admins.iter().map(|(r, t)| principal(*r, t)).collect::<Vec<_>>()},
               "Sessions": {"Collected": true, "Results": sessions.iter().map(|u| json!({"UserSID": sid(*u), "ComputerSID": sid(rid)})).collect::<Vec<_>>()}})
    };
    write(
        d,
        "t_computers.json",
        "computers",
        json!([
            computer(1000, "DC01", os("Windows Server 2022 Datacenter"), vec![(512, "Group")], vec![1205], json!([]), true),
            computer(1101, "SRV01", os("Windows Server 2019 Standard"), vec![(1301, "Group"), (512, "Group")], vec![1201], json!([]), false),
            // WS01's computer account controls SRV02.
            computer(1104, "SRV02", os("Windows Server 2016 Standard"), vec![(512, "Group")], vec![], json!([ace(1102, "Computer", "GenericAll")]), false),
            // Sessions of a server admin, a cross-tier admin and a Domain Admin.
            computer(1102, "WS01", os("Windows 11 Enterprise"), vec![(1302, "Group"), (512, "Group")], vec![1201, 1203, 1205], json!([]), false),
            // Domain Users are local admins: a broad grant, not a Tier 2 role for everyone.
            computer(1103, "WS02", os("Windows 10 Pro"), vec![(513, "Group"), (1303, "Group")], vec![1206], json!([]), false),
            computer(1105, "NOOS", Value::Null, vec![(1301, "Group")], vec![], json!([]), false),
        ]),
    );
}

fn run(g: &Graph, q: &str) -> Vec<String> {
    let r = ch_query::run_with(g, q, 1000, &ch_query::Cancel::new(None)).unwrap_or_else(|e| panic!("{q}: {}", e.message));
    let mut v: Vec<String> = r.edges.iter().map(|&(s, d, k)| format!("{} -{}-> {}", g.name(s), g.edge_kind_name(k), g.name(d))).collect();
    if r.edges.is_empty() {
        v.extend(r.nodes.iter().map(|&n| g.name(n).to_string()));
    }
    v.sort();
    v
}

fn hits(g: &Graph, id: &str) -> Vec<String> {
    run(g, CATALOG.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("no finding {id}")).query)
}

#[test]
fn tiers_and_tiering_findings() {
    let d = dir("tiers");
    fixture(&d, true);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    sound::assert_sound(&b.graph);
    let g = &b.graph;

    // Computers by operating system; the DC is Tier Zero, NOOS has no tier.
    assert_eq!(run(g, "MATCH (c:Computer) WHERE c.tier1 RETURN c"), ["SRV01.TIER.LOCAL", "SRV02.TIER.LOCAL"]);
    assert_eq!(run(g, "MATCH (c:Computer) WHERE c.tier2 RETURN c"), ["WS01.TIER.LOCAL", "WS02.TIER.LOCAL"]);
    // Accounts by where they are admins, through groups. Domain Admins stay
    // Tier Zero only; Domain Users' grant doesn't make PLAIN Tier 2.
    assert_eq!(run(g, "MATCH (u:User) WHERE u.tier1 RETURN u"), ["BOTH@TIER.LOCAL", "OLDBOTH@TIER.LOCAL", "SRVADMIN@TIER.LOCAL"]);
    assert_eq!(run(g, "MATCH (u:User) WHERE u.tier2 RETURN u"), ["BOTH@TIER.LOCAL", "OLDBOTH@TIER.LOCAL", "WSADMIN@TIER.LOCAL"]);
    assert_eq!(run(g, "MATCH (n:Group) WHERE n.tier1 OR n.tier2 RETURN n"), ["SERVER ADMINS@TIER.LOCAL", "WORKSTATION ADMINS@TIER.LOCAL", "WS HELPERS@TIER.LOCAL"]);
    assert_eq!(run(g, "MATCH (n) WHERE n.tier0 AND (n.tier1 OR n.tier2) RETURN n"), Vec::<String>::new());
    // RETURN reads the flags like WHERE does.
    let r = ch_query::run(g, "MATCH (c:Computer {name: 'SRV01.TIER.LOCAL'}) RETURN c.tier0, c.tier1, c.tier2", 10).unwrap();
    assert_eq!(r.rows, vec![vec![json!(false), json!(true), json!(false)]]);

    assert_eq!(hits(g, "tier-cross-admin"), ["BOTH@TIER.LOCAL"], "enabled only");
    assert_eq!(hits(g, "tier1-logon-tier2"), ["WS01.TIER.LOCAL -HasSession-> BOTH@TIER.LOCAL", "WS01.TIER.LOCAL -HasSession-> SRVADMIN@TIER.LOCAL"]);
    assert_eq!(
        hits(g, "tier2-controls-tier1"),
        ["WS01.TIER.LOCAL -GenericAll-> SRV02.TIER.LOCAL", "WSADMIN@TIER.LOCAL -GenericWrite-> SRVADMIN@TIER.LOCAL"]
    );
    // Nothing for tiers in the not-checked list.
    assert!(ch_analysis::coverage::gaps(g).iter().all(|gap| gap.source.id != "tiers"));
    let _ = fs::remove_dir_all(&d);
}

/// Without operating systems nothing gets a tier, and the findings say why
/// instead of reporting nothing.
#[test]
fn without_operating_systems() {
    let d = dir("tiers-noos");
    fixture(&d, false);
    let g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    sound::assert_sound(&g);
    assert_eq!(run(&g, "MATCH (n) WHERE n.tier1 OR n.tier2 RETURN n"), Vec::<String>::new());
    let gaps = ch_analysis::coverage::gaps(&g);
    let tiers = gaps.iter().find(|gap| gap.source.id == "tiers").expect("tiers reported");
    let mut ids: Vec<&str> = tiers.findings.iter().map(|f| f.id).collect();
    ids.sort();
    assert_eq!(ids, ["tier-cross-admin", "tier1-logon-tier2", "tier2-controls-tier1"]);
    let _ = fs::remove_dir_all(&d);
}
