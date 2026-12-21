//! Tier Zero rules and finding definitions corrected after usability testing
//! with an AD owner and a pentester: Tier Zero containers and GPOs, Enterprise
//! Domain Controllers, Tier Zero re-derived when marks change, and the
//! findings that undercounted or overcounted.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::{principals_through, CATALOG};
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-8-8-8";
const DOM: &str = "P.LOCAL";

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

fn guid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn principal(id: &str, ty: &str) -> Value {
    json!({"ObjectIdentifier": id, "ObjectType": ty})
}

fn ace(id: &str, ty: &str, right: &str) -> Value {
    json!({"PrincipalSID": id, "PrincipalType": ty, "RightName": right, "IsInherited": false})
}

fn in_ou(n: u32) -> Value {
    json!({"ObjectIdentifier": guid(n), "ObjectType": "OU"})
}

fn fixture(d: &Path) {
    // GPOs: 11 linked to the domain, 12 to the DC OU, 13 to STAFF.
    write(
        d,
        "p_domains.json",
        "domains",
        json!([{"ObjectIdentifier": D, "Properties": {"name": DOM, "functionallevel": "2016"},
                "Links": [{"IsEnforced": false, "GUID": guid(11)}],
                "Aces": [ace(&sid(1301), "Group", "GetChanges"), ace(&sid(1302), "Group", "GetChangesAll"), ace(&sid(1105), "User", "WriteDacl")]}]),
    );
    let gpo = |n: u32, name: &str, aces: Value| json!({"ObjectIdentifier": guid(n), "Aces": aces, "Properties": {"name": format!("{name}@{DOM}"), "domainsid": D}});
    write(
        d,
        "p_gpos.json",
        "gpos",
        json!([gpo(11, "DEFAULT DOMAIN POLICY", json!([ace(&sid(1106), "User", "GenericWrite")])), gpo(12, "DC POLICY", json!([])), gpo(13, "STAFF POLICY", json!([]))]),
    );
    let ou = |n: u32, name: &str, link: u32| {
        json!({"ObjectIdentifier": guid(n), "Aces": [], "Properties": {"name": format!("{name}@{DOM}"), "domainsid": D},
               "ContainedBy": {"ObjectIdentifier": D, "ObjectType": "Domain"}, "Links": [{"IsEnforced": false, "GUID": guid(link)}]})
    };
    // OUs: 1 Domain Controllers, 2 ADMINS (holds a Domain Admin), 3 STAFF.
    write(d, "p_ous.json", "ous", json!([ou(1, "DOMAIN CONTROLLERS", 12), ou(2, "ADMINS", 0), ou(3, "STAFF", 13)]));
    let user = |rid: u32, name: &str, ou: u32, props: Value, aces: Value| {
        let mut p = json!({"name": format!("{name}@{DOM}"), "enabled": true, "domainsid": D});
        for (k, v) in props.as_object().unwrap() {
            p[k] = v.clone();
        }
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": aces, "Properties": p, "ContainedBy": in_ou(ou)})
    };
    write(
        d,
        "p_users.json",
        "users",
        json!([
            // A Domain Admin without adminCount (never protected by SDProp yet).
            user(1101, "ALICE", 2, json!({}), json!([])),
            // Kerberoastable, DCSync through two groups.
            user(1102, "SVC_BACKUP", 3, json!({"hasspn": true, "serviceprincipalnames": ["MSSQLSvc/db"]}), json!([])),
            // Kerberoastable and harmless.
            user(1103, "SVC_WEB", 3, json!({"hasspn": true}), json!([])),
            // gMSA: WS01 runs the service, HELPERS also read the password.
            user(1104, "GMSA_WEB$", 3, json!({"gmsa": true, "hasspn": true}), json!([ace(&sid(1201), "Computer", "ReadGMSAPassword"), ace(&sid(1303), "Group", "ReadGMSAPassword")])),
            user(1105, "PLAIN", 3, json!({}), json!([])),
            // Can edit the Default Domain Policy.
            user(1106, "BOB", 3, json!({}), json!([])),
        ]),
    );
    let group = |id: String, name: &str, members: Vec<Value>| json!({"ObjectIdentifier": id, "Aces": [], "Properties": {"name": format!("{name}@{DOM}"), "domainsid": D}, "Members": members});
    write(
        d,
        "p_groups.json",
        "groups",
        json!([
            group(sid(512), "DOMAIN ADMINS", vec![principal(&sid(1101), "User")]),
            group(sid(516), "DOMAIN CONTROLLERS", vec![principal(&sid(1000), "Computer")]),
            group(sid(513), "DOMAIN USERS", vec![]),
            group(format!("{DOM}-S-1-5-9"), "ENTERPRISE DOMAIN CONTROLLERS", vec![principal(&sid(1000), "Computer")]),
            group(sid(1301), "REPL CHANGES", vec![principal(&sid(1102), "User")]),
            group(sid(1302), "REPL ALL", vec![principal(&sid(1102), "User")]),
            group(sid(1303), "HELPERS", vec![principal(&sid(1105), "User")]),
        ]),
    );
    let computer = |rid: u32, name: &str, ou: u32, os: &str, props: Value, sessions: Vec<u32>| {
        let mut p = json!({"name": format!("{name}.{DOM}"), "enabled": true, "domainsid": D, "operatingsystem": os});
        for (k, v) in props.as_object().unwrap() {
            p[k] = v.clone();
        }
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(515), "Aces": [], "Properties": p, "ContainedBy": in_ou(ou),
               "LocalAdmins": {"Collected": true, "Results": []},
               "Sessions": {"Collected": true, "Results": sessions.iter().map(|u| json!({"UserSID": sid(*u), "ComputerSID": sid(rid)})).collect::<Vec<_>>()}})
    };
    write(
        d,
        "p_computers.json",
        "computers",
        json!([
            computer(1000, "DC01", 1, "Windows Server 2022 Datacenter", json!({"isdc": true, "unconstraineddelegation": true}), vec![]),
            computer(1201, "WS01", 3, "Windows 10 Enterprise", json!({}), vec![1101]),
            computer(1202, "WS02", 3, "Windows 11 Enterprise", json!({"haslaps": true}), vec![]),
            computer(1203, "LNX01", 3, "Ubuntu 22.04", json!({}), vec![]),
            computer(1204, "APP01", 3, "Windows Server 2019 Standard", json!({"unconstraineddelegation": true, "haslaps": true}), vec![]),
        ]),
    );
}

fn names(g: &Graph, q: &str) -> Vec<String> {
    let r = ch_query::run_with(g, q, 1000, &ch_query::Cancel::new(None)).unwrap_or_else(|e| panic!("{q}: {}", e.message));
    let mut v: Vec<String> = r.edges.iter().map(|&(s, d, k)| format!("{} -{}-> {}", g.name(s), g.edge_kind_name(k), g.name(d))).collect();
    if r.edges.is_empty() {
        v.extend(r.nodes.iter().map(|&n| g.name(n).to_string()));
    }
    v.sort();
    v.dedup();
    v
}

fn hits(g: &Graph, id: &str) -> Vec<String> {
    names(g, CATALOG.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("no finding {id}")).query)
}

fn id(g: &Graph, name: &str) -> u32 {
    (0..g.node_count() as u32).find(|&i| g.name(i) == name).unwrap_or_else(|| panic!("no node {name}"))
}

fn t0(g: &Graph, name: &str) -> bool {
    g.has_flag(id(g, name), flags::TIER0)
}

#[test]
fn tier_zero_containers_gpos_and_well_known() {
    let d = dir("persona-t0");
    fixture(&d);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    sound::assert_sound(&b.graph);
    let g = &b.graph;

    assert!(t0(g, "ENTERPRISE DOMAIN CONTROLLERS@P.LOCAL"), "S-1-5-9 is Tier Zero");
    // Containers that hold Tier Zero objects, and GPOs linked where Tier Zero lives.
    assert!(t0(g, "DOMAIN CONTROLLERS@P.LOCAL") && t0(g, "ADMINS@P.LOCAL"));
    assert!(!t0(g, "STAFF@P.LOCAL"));
    assert!(t0(g, "DEFAULT DOMAIN POLICY@P.LOCAL") && t0(g, "DC POLICY@P.LOCAL"));
    assert!(!t0(g, "STAFF POLICY@P.LOCAL"));
    assert!(t0(g, "ALICE@P.LOCAL"), "member of Domain Admins");

    // Each comes with a reason.
    let reason = |n: &str| ch_ingest::postprocess::tier0_reason(g, id(g, n)).unwrap_or_default();
    assert_eq!(reason("DEFAULT DOMAIN POLICY@P.LOCAL"), "Linked to P.LOCAL: whoever edits this GPO runs code on the Tier Zero objects there.");
    assert!(reason("ADMINS@P.LOCAL").starts_with("Contains the Tier Zero object ALICE@P.LOCAL"), "{}", reason("ADMINS@P.LOCAL"));
    assert_eq!(reason("ALICE@P.LOCAL"), "Member of the Tier Zero group DOMAIN ADMINS@P.LOCAL.");
    assert_eq!(reason("DOMAIN ADMINS@P.LOCAL"), "Built-in Tier Zero group (Domain Admins).");
    assert_eq!(reason("DC01.P.LOCAL"), "Domain controller.");
    assert!(ch_ingest::postprocess::tier0_reason(g, id(g, "PLAIN@P.LOCAL")).is_none());

    // BOB's write on the Default Domain Policy is control of Tier Zero now, not a GPO finding.
    assert!(hits(g, "tier0-control").contains(&"BOB@P.LOCAL -GenericWrite-> DEFAULT DOMAIN POLICY@P.LOCAL".to_string()));
    assert!(!hits(g, "gpo-control").iter().any(|h| h.contains("DEFAULT DOMAIN POLICY")));
    // PLAIN may change the permissions of the domain object: its own finding
    // (no DCSync edge is derived from it, and tier0-control leaves domains out).
    assert_eq!(hits(g, "domain-control"), [format!("PLAIN@P.LOCAL -WriteDacl-> {DOM}")]);
    assert!(!hits(g, "tier0-control").iter().any(|h| h.contains("PLAIN@")));
}

#[test]
fn tier_zero_follows_marks() {
    let d = dir("persona-marks");
    fixture(&d);
    let mut g = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap().graph;
    let da = id(&g, "DOMAIN ADMINS@P.LOCAL");
    // An operator unmarks Domain Admins: its member and the OU holding it follow.
    g.set_flag(da, flags::TIER0, false);
    ch_ingest::postprocess::repropagate_tier0(&mut g, &|_| false, &|i| i == da);
    assert!(!t0(&g, "DOMAIN ADMINS@P.LOCAL") && !t0(&g, "ALICE@P.LOCAL") && !t0(&g, "ADMINS@P.LOCAL"));
    assert!(t0(&g, "DOMAIN CONTROLLERS@P.LOCAL"), "rule-based Tier Zero stays");
    // Marked again: back as before.
    g.set_flag(da, flags::TIER0, true);
    ch_ingest::postprocess::repropagate_tier0(&mut g, &|i| i == da, &|_| false);
    assert!(t0(&g, "ALICE@P.LOCAL") && t0(&g, "ADMINS@P.LOCAL"));
}

#[test]
fn corrected_findings() {
    let d = dir("persona-findings");
    fixture(&d);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;

    // Kerberoastable with DCSync through its groups; the gMSA and the harmless SPN are not listed.
    assert_eq!(hits(g, "kerberoastable-privileged"), ["SVC_BACKUP@P.LOCAL"]);
    // A Domain Admin without adminCount on a workstation.
    assert_eq!(hits(g, "privileged-sessions"), ["WS01.P.LOCAL -HasSession-> ALICE@P.LOCAL"]);
    // Unconstrained delegation: one item per computer.
    assert_eq!(hits(g, "coerce-to-tgt"), ["APP01.P.LOCAL"]);
    // Windows 10 is out of support; Windows 11 without a build number is not judged.
    assert_eq!(hits(g, "legacy-os"), ["WS01.P.LOCAL"]);
    // LAPS: Windows only.
    assert_eq!(hits(g, "no-laps"), ["WS01.P.LOCAL"]);
    // The host running the gMSA is expected to read its password; HELPERS is not.
    assert_eq!(hits(g, "credential-readers"), ["HELPERS@P.LOCAL -ReadGMSAPassword-> GMSA_WEB$@P.LOCAL"]);
    // Linux joined to AD counts as a server.
    assert!(g.has_flag(id(g, "LNX01.P.LOCAL"), flags::TIER1));

    // Principals whose paths use an edge: BOB, and PLAIN does not reach it.
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let gw = ch_model::ek_of("GenericWrite");
    let e = (id(g, "BOB@P.LOCAL"), id(g, "DEFAULT DOMAIN POLICY@P.LOCAL"), gw);
    assert_eq!(principals_through(g, &tier0, &[e]), 1);
}


