//! Identity risk scores on a small fabricated domain.

use ch_analysis::findings::evaluate;
use ch_analysis::identity::{bands, score_all, Band, Part};
use ch_engine::EdgeFilter;
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use ch_query::Cancel;
use serde_json::{json, Value};
use std::fs;

const D: &str = "S-1-5-21-6-6-6";

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

fn ace(rid: u32, right: &str) -> Value {
    json!({"PrincipalSID": sid(rid), "PrincipalType": "User", "RightName": right, "IsInherited": false})
}

fn write(d: &std::path::Path, file: &str, ty: &str, data: Value) {
    fs::write(d.join(file), json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}}).to_string()).unwrap();
}

#[test]
fn scores() {
    let d = std::env::temp_dir().join(format!("ch-identity-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    write(&d, "domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "RISK.LOCAL"},
        "Aces": [ace(1105, "GetChanges"), ace(1105, "GetChangesAll")]}]));
    let user = |rid: u32, name: &str, props: Value| {
        let mut p = json!({"name": format!("{name}@RISK.LOCAL"), "enabled": true, "domainsid": D});
        p.as_object_mut().unwrap().extend(props.as_object().unwrap().clone());
        json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": [], "Properties": p})
    };
    write(&d, "users.json", "users", json!([
        user(1100, "ADMIN1", json!({"hasspn": true, "admincount": true, "pwdneverexpires": true})),
        user(1101, "BOB", json!({})),
        user(1102, "CAROL", json!({})),
        user(1103, "DAVE", json!({"enabled": false})),
        user(1104, "EVE", json!({"dontreqpreauth": true})),
        user(1105, "FRANK", json!({"dontreqpreauth": true})),
    ]));
    write(&d, "groups.json", "groups", json!([
        {"ObjectIdentifier": sid(512), "Properties": {"name": "DOMAIN ADMINS@RISK.LOCAL", "domainsid": D},
         "Members": [{"ObjectIdentifier": sid(1100), "ObjectType": "User"}],
         "Aces": [ace(1101, "GenericAll"), ace(1103, "GenericAll"), ace(1105, "GenericAll")]},
        {"ObjectIdentifier": sid(513), "Properties": {"name": "DOMAIN USERS@RISK.LOCAL", "domainsid": D}, "Members": [], "Aces": []},
    ]));
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let findings = evaluate(g, &tier0, &Cancel::new(None), &|_, _| {});
    let f = EdgeFilter::traversable(g);
    let name = |i: u32| g.name(i).trim_end_matches("@RISK.LOCAL").to_string();

    let s = score_all(g, &f, &findings, &|_| false);
    let summary: Vec<(String, u32, u32, u32, Band)> = s.iter().map(|r| (name(r.node), r.score, r.privilege, r.exposure, r.band)).collect();
    assert_eq!(
        summary,
        [
            // Can DCSync: as good as Tier Zero (50) + DCSync and Tier Zero
            // control (25 + 25) + AS-REP (15), capped at 50.
            ("FRANK".into(), 100, 50, 50, Band::Critical),
            // Tier Zero (50) + Kerberoastable privileged (15) + never expires (8).
            ("ADMIN1".into(), 73, 50, 23, Band::High),
            ("BOB".into(), 70, 45, 25, Band::High),
            ("EVE".into(), 15, 0, 15, Band::Low),
        ],
        "CAROL scores 0, DAVE is disabled"
    );
    let frank = &s[0];
    // Ties keep the findings' order (severity, then exposure removed).
    let ids: Vec<(&str, u32, u32)> = frank.factors.iter().map(|x| (x.id, x.points, x.counted)).collect();
    assert_eq!(ids, [("dcsync", 50, 50), ("tier0-control", 25, 25), ("dcsync-non-tier0", 25, 25), ("asrep-roastable", 15, 0)]);
    assert_eq!(frank.factors[0].label, "Can DCSync a domain: as good as Tier Zero");
    for r in &s {
        let counted: u32 = r.factors.iter().map(|x| x.counted).sum();
        assert_eq!(counted, r.score, "{r:?}");
        assert_eq!(r.factors.iter().filter(|x| x.part == Part::Privilege).map(|x| x.counted).sum::<u32>(), r.privilege);
    }
    assert_eq!({ let b = bands(&s); (b.critical, b.high, b.medium, b.low) }, (1, 2, 0, 1));

    // Accepted findings add nothing.
    let s = score_all(g, &f, &findings, &|id| id == "tier0-control");
    let bob = s.iter().find(|r| name(r.node) == "BOB").unwrap();
    assert_eq!((bob.score, bob.band), (45, Band::Medium));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_long_path_to_tier_zero_is_never_low() {
    // U1 -> U2 -> ... -> U6 -> Domain Admins: U1 is six steps away (20 points, a "low" score).
    let d = std::env::temp_dir().join(format!("ch-identity-chain-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    write(&d, "domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "RISK.LOCAL"}, "Aces": []}]));
    let user = |rid: u32| {
        let aces = if rid > 1201 { json!([ace(rid - 1, "GenericAll")]) } else { json!([]) };
        json!({"ObjectIdentifier": sid(rid), "Aces": aces, "Properties": {"name": format!("U{}@RISK.LOCAL", rid - 1200), "enabled": true, "domainsid": D}})
    };
    write(&d, "users.json", "users", json!((1201..=1206).map(user).collect::<Vec<_>>()));
    write(&d, "groups.json", "groups", json!([{"ObjectIdentifier": sid(512), "Properties": {"name": "DOMAIN ADMINS@RISK.LOCAL", "domainsid": D},
        "Members": [], "Aces": [ace(1206, "GenericAll")]}]));
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let findings = evaluate(g, &tier0, &Cancel::new(None), &|_, _| {});
    let s = score_all(g, &EdgeFilter::traversable(g), &findings, &|_| false);
    let u1 = s.iter().find(|r| g.name(r.node) == "U1@RISK.LOCAL").expect("scored");
    assert_eq!((u1.score, u1.band), (20, Band::Medium), "{u1:?}");
    let _ = fs::remove_dir_all(&d);
}
