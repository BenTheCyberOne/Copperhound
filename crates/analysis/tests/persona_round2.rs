//! Corrections from the second round of usability testing: broad groups
//! nested into Tier Zero groups count as exposure. All names and ids are
//! made up.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::{evaluate, FindingResult, Items};
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-6-6-6";
const DOM: &str = "Q.LOCAL";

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

fn member(id: &str, ty: &str) -> Value {
    json!({"ObjectIdentifier": id, "ObjectType": ty})
}

fn items(g: &Graph, res: &[FindingResult], id: &str) -> Vec<String> {
    let Some(f) = res.iter().find(|f| f.def.id == id) else { return Vec::new() };
    let mut v: Vec<String> = match &f.items {
        Items::Edges(es) => es.iter().map(|&(s, d, k)| format!("{} -{}-> {}", g.name(s), g.edge_kind_name(k), g.name(d))).collect(),
        Items::Nodes(ns) => ns.iter().map(|&n| g.name(n).to_string()).collect(),
    };
    v.sort();
    v
}

/// Authenticated Users in HELPDESK, HELPDESK in Domain Admins. ALICE and
/// WS01 are enabled, OLD is disabled.
fn broad_nesting() -> (PathBuf, Graph) {
    let d = dir("r2-broad");
    let au = format!("{DOM}-S-1-5-11");
    write(&d, "domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": DOM}, "Aces": []}]));
    let user = |rid: u32, name: &str, enabled: bool| {
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": [],
               "Properties": {"name": format!("{name}@{DOM}"), "enabled": enabled, "domainsid": D}})
    };
    write(&d, "users.json", "users", json!([user(1101, "ALICE", true), user(1102, "OLD", false)]));
    write(
        &d,
        "computers.json",
        "computers",
        json!([{"ObjectIdentifier": sid(2001), "PrimaryGroupSID": sid(515), "Aces": [],
                "Properties": {"name": format!("WS01.{DOM}"), "enabled": true, "domainsid": D}}]),
    );
    let group = |id: &str, name: &str, members: Value| json!({"ObjectIdentifier": id, "Properties": {"name": format!("{name}@{DOM}")}, "Members": members, "Aces": []});
    write(
        &d,
        "groups.json",
        "groups",
        json!([
            group(&sid(512), "DOMAIN ADMINS", json!([member(&sid(1300), "Group")])),
            group(&sid(1300), "HELPDESK", json!([member(&au, "Group")])),
            group(&au, "AUTHENTICATED USERS", json!([])),
            group(&format!("{DOM}-S-1-1-0"), "EVERYONE", json!([]))
        ]),
    );
    let built = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(built.ingest.parse_errors, 0, "{:?}", built.ingest.first_error);
    (d, built.graph)
}

#[test]
fn broad_group_nested_into_tier0_is_exposure() {
    let (d, g) = broad_nesting();
    sound::assert_sound(&g);
    let id = |n: &str| g.lookup(n).unwrap_or_else(|| panic!("{n}"));
    let edge = |s: &str, t: &str, k: &str| {
        let kind = g.edge_kind_id(k).unwrap();
        let (ds, ks) = g.out_edges(id(s));
        ds.iter().zip(ks).any(|(&x, &kk)| x == id(t) && kk == kind)
    };
    let au = format!("AUTHENTICATED USERS@{DOM}");
    // Enabled accounts are in Authenticated Users, which is in Everyone; disabled ones are not.
    assert!(edge(&format!("ALICE@{DOM}"), &au, "ClaimSpecialIdentity"));
    assert!(edge(&format!("WS01.{DOM}"), &au, "ClaimSpecialIdentity"));
    assert!(!edge(&format!("OLD@{DOM}"), &au, "ClaimSpecialIdentity"));
    assert!(edge(&au, &format!("EVERYONE@{DOM}"), "ClaimSpecialIdentity"));
    // The broad group does not become Tier Zero, and neither do its implicit members.
    assert!(g.has_flag(id(&format!("HELPDESK@{DOM}")), flags::TIER0));
    assert!(!g.has_flag(id(&au), flags::TIER0) && !g.has_flag(id(&format!("ALICE@{DOM}")), flags::TIER0));

    let tier0 = g.nodes_with_flag(flags::TIER0);
    let res = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});
    assert_eq!(items(&g, &res, "broad-group-in-tier0"), [format!("{au} -MemberOf-> HELPDESK@{DOM}")]);
    let f = res.iter().find(|f| f.def.id == "broad-group-in-tier0").unwrap();
    let ex = f.exposure.as_ref().expect("measured");
    // ALICE and WS01 lose their only path; OLD never had one.
    assert_eq!(ex.principals_cut, 2, "{ex:?}");
    let _ = fs::remove_dir_all(&d);
}

/// Partner forests referenced only by a trust are not Tier Zero, domains of
/// the collected forest are even when not collected; templates no CA
/// publishes are not Tier Zero.
#[test]
fn default_tier_zero_exceptions() {
    let d = dir("r2-defaults");
    let trust = |sid: &str, name: &str, ty: &str| {
        json!({"TargetDomainSid": sid, "TargetDomainName": name, "IsTransitive": true, "SidFilteringEnabled": true,
               "TGTDelegationEnabled": false, "TrustDirection": "Bidirectional", "TrustType": ty})
    };
    write(
        &d,
        "domains.json",
        "domains",
        json!([{"ObjectIdentifier": D, "Properties": {"name": DOM}, "Aces": [],
                "Trusts": [trust("S-1-5-21-5-5-5", "PARTNER.TEST", "External"), trust("S-1-5-21-4-4-4", "CHILD.Q.LOCAL", "ParentChild")]}]),
    );
    let tpl = |n: u32, name: &str| json!({"ObjectIdentifier": format!("00000000-0000-4000-8000-{n:012}"), "Aces": [], "Properties": {"name": format!("{name}@{DOM}"), "domainsid": D}});
    write(&d, "certtemplates.json", "certtemplates", json!([tpl(1, "PUBLISHED"), tpl(2, "UNPUBLISHED")]));
    write(
        &d,
        "enterprisecas.json",
        "enterprisecas",
        json!([{"ObjectIdentifier": "00000000-0000-4000-8000-000000000009", "Aces": [], "Properties": {"name": format!("CA@{DOM}"), "domainsid": D},
                "EnabledCertTemplates": [{"ObjectIdentifier": "00000000-0000-4000-8000-000000000001", "ObjectType": "CertTemplate"}]}]),
    );
    let built = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &built.graph;
    let t0 = |n: &str| g.has_flag(g.lookup(n).unwrap_or_else(|| panic!("{n}")), flags::TIER0);
    assert!(t0(D), "collected domain");
    assert!(t0("S-1-5-21-4-4-4"), "same forest, not collected");
    assert!(!t0("S-1-5-21-5-5-5"), "partner forest, only referenced by a trust");
    assert!(t0(&format!("PUBLISHED@{DOM}")) && !t0(&format!("UNPUBLISHED@{DOM}")));
    assert_eq!(ch_ingest::postprocess::tier0_reason(g, g.lookup(&format!("PUBLISHED@{DOM}")).unwrap()).unwrap(), "Certificate template published to an enterprise CA: write access lets anyone make it issue logon certificates for any user (ESC4).");
    let _ = fs::remove_dir_all(&d);
}
