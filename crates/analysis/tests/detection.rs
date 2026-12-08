//! Detection coverage of attack paths on a small fabricated domain.

use ch_analysis::detection::{analyse, navigator_layer, parse_coverage, test_plan, test_plan_csv, State};
use ch_engine::EdgeFilter;
use ch_ingest::{build_graph, IngestOptions};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;

const D: &str = "S-1-5-21-7-7-7";

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

fn write(d: &std::path::Path, file: &str, ty: &str, data: Value) {
    fs::write(d.join(file), json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string()).unwrap();
}

fn set(s: &str) -> BTreeSet<String> {
    if s.is_empty() {
        return BTreeSet::new();
    }
    parse_coverage(s).unwrap().into_iter().collect()
}

/// ALICE -AdminTo-> SRV01 -HasSession-> ADMIN1 -MemberOf-> DOMAIN ADMINS;
/// BOB -GenericAll-> DOMAIN ADMINS.
#[test]
fn silent_paths_and_plan() {
    let d = std::env::temp_dir().join(format!("ch-detect-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    write(&d, "domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "DET.LOCAL"}, "Aces": []}]));
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": [],
        "Properties": {"name": format!("{name}@DET.LOCAL"), "enabled": true, "domainsid": D}});
    write(&d, "users.json", "users", json!([user(1100, "ADMIN1"), user(1101, "ALICE"), user(1102, "BOB")]));
    write(&d, "groups.json", "groups", json!([
        {"ObjectIdentifier": sid(512), "Properties": {"name": "DOMAIN ADMINS@DET.LOCAL", "domainsid": D},
         "Members": [{"ObjectIdentifier": sid(1100), "ObjectType": "User"}],
         "Aces": [{"PrincipalSID": sid(1102), "PrincipalType": "User", "RightName": "GenericAll", "IsInherited": false}]},
    ]));
    write(&d, "computers.json", "computers", json!([{"ObjectIdentifier": sid(1300), "PrimaryGroupSID": sid(515), "Aces": [],
        "Properties": {"name": "SRV01.DET.LOCAL", "enabled": true, "domainsid": D, "operatingsystem": "Windows Server 2022 Standard"},
        "LocalAdmins": {"Collected": true, "Results": [{"ObjectIdentifier": sid(1101), "ObjectType": "User"}]},
        "Sessions": {"Collected": true, "Results": [{"UserSID": sid(1100), "ComputerSID": sid(1300)}]}}]));
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    let f = EdgeFilter::traversable(g);

    // No coverage: every exposed principal is silent.
    let r = analyse(g, &f, &set(""), 10);
    assert_eq!((r.exposed_principals, r.silent_principals), (3, 3), "ALICE, BOB, SRV01");
    let kinds: Vec<(&str, u64, State)> = r.kinds.iter().map(|k| (k.kind.as_str(), k.on_paths, k.state)).collect();
    assert_eq!(kinds, [("AdminTo", 1, State::Undetected), ("GenericAll", 1, State::Undetected), ("HasSession", 1, State::Undetected)]);

    // GenericAll detected: BOB is no longer silent.
    let r = analyse(g, &f, &set("T1098 T1222.001"), 10);
    assert_eq!((r.exposed_principals, r.silent_principals), (3, 2));
    // AdminTo too: ALICE's only path now crosses a detected step; SRV01's
    // session step is only partly covered (T1003.001, not T1134.001).
    let cov = set("T1098 T1222.001 T1021.002 T1569.002 T1047 T1053.005 T1003.001");
    let r = analyse(g, &f, &cov, 10);
    assert_eq!(r.silent_principals, 1);
    assert_eq!(r.kinds.iter().find(|k| k.kind == "HasSession").unwrap().state, State::Partly);
    let choke: Vec<String> = r.silent_choke.iter().map(|c| format!("{} {}", g.name(c.src), g.edge_kind_name(c.kind))).collect();
    assert_eq!(choke, ["SRV01.DET.LOCAL HasSession"]);

    // Plan: least detected first.
    let plan = test_plan(g, &f, &cov, 3);
    let order: Vec<(&str, &str, State)> = plan.iter().map(|c| (c.id.as_str(), c.kind.as_str(), c.state)).collect();
    assert_eq!(order, [("CH-001", "HasSession", State::Partly), ("CH-002", "AdminTo", State::Detected), ("CH-003", "GenericAll", State::Detected)]);
    assert_eq!(plan[1].examples, [("ALICE@DET.LOCAL".to_string(), "SRV01.DET.LOCAL".to_string())]);
    assert!(!plan[1].procedure.is_empty() && plan[1].expected.iter().any(|s| s.contains("7045")));
    let csv = test_plan_csv(&plan);
    assert_eq!(csv.lines().count(), 4);
    assert!(csv.lines().nth(2).unwrap().starts_with("CH-002,AdminTo,T1021.002 (covered); T1569.002 (covered); T1047 (covered); T1053.005 (covered),detected,1,ALICE@DET.LOCAL -[AdminTo]-> SRV01.DET.LOCAL,"), "{csv}");
    let layer = navigator_layer(&r, "test");
    let t: Vec<&str> = layer["techniques"].as_array().unwrap().iter().map(|t| t["techniqueID"].as_str().unwrap()).collect();
    assert_eq!(t, ["T1003.001", "T1021.002", "T1047", "T1053.005", "T1098", "T1134.001", "T1222.001", "T1569.002"]);
    assert_eq!(layer["domain"], "enterprise-attack");
    let _ = fs::remove_dir_all(&d);
}
