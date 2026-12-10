//! ADCSESC5 (rogue CA trust through control of a root CA object and the NTAuth
//! store) and ADCSESC15 (EKUwu, version 1 templates with a supplied subject,
//! drawn only when CAs are assumed unpatched). Each rule has matching objects
//! and objects that miss exactly one condition.

use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-9-9-9";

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

fn has(g: &Graph, from: u32, to: u32, kind: &str) -> bool {
    let (ds, ks) = g.out_edges(from);
    ds.iter().zip(ks).any(|(&x, &k)| x == to && g.edge_kind_name(k) == kind)
}

fn count(g: &Graph, kind: &str) -> usize {
    let Some(k) = g.edge_kind_id(kind) else { return 0 };
    (0..g.node_count() as u32).map(|s| g.out_edges(s).1.iter().filter(|&&x| x == k).count()).sum()
}

fn ace(rid: &str, ty: &str, right: &str) -> Value {
    let sid = if rid.starts_with("S-") || rid.contains('.') { rid.to_string() } else { format!("{D}-{rid}") };
    json!({"PrincipalSID": sid, "PrincipalType": ty, "RightName": right, "IsInherited": false})
}

/// `enroller`: RID of the only principal with Enroll, so each template's edges stay apart.
fn template(id: &str, name: &str, enroller: &str, schema: u32, ess: bool, rma: bool, auth: bool) -> Value {
    let ekus = if auth { json!(["1.3.6.1.5.5.7.3.2"]) } else { json!(["1.3.6.1.5.5.7.3.1"]) };
    json!({"ObjectIdentifier": id, "Properties": {"name": name, "domainsid": D, "schemaversion": schema, "authorizedsignatures": 0,
           "requiresmanagerapproval": rma, "authenticationenabled": auth, "enrolleesuppliessubject": ess, "nosecurityextension": false,
           "subjectaltrequiredns": false, "subjectaltrequiredomaindns": false, "effectiveekus": ekus},
           "Aces": [ace(enroller, "User", "Enroll")]})
}

/// The enterprise CA: absent, trusted for NTAuth (certificate logon in use),
/// or present but missing from the NTAuth store.
#[derive(Clone, Copy, PartialEq)]
enum Ca {
    None,
    Trusted,
    NotInNtAuth,
}

fn fixture(d: &Path, ca: Ca) {
    write(d, "t_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "PKI.LOCAL", "functionallevel": "2016"}, "Aces": []}]));
    let member = |rid: u32, ty: &str| json!({"ObjectIdentifier": format!("{D}-{rid}"), "ObjectType": ty});
    write(
        d,
        "t_groups.json",
        "groups",
        json!([
            {"ObjectIdentifier": format!("{D}-513"), "Properties": {"name": "DOMAIN USERS@PKI.LOCAL"},
             "Members": [member(1101, "User"), member(1102, "User"), member(1103, "User"), member(1104, "User")], "Aces": []},
            {"ObjectIdentifier": format!("{D}-1200"), "Properties": {"name": "PKI HELPERS@PKI.LOCAL"}, "Members": [member(1101, "User")], "Aces": []},
            {"ObjectIdentifier": format!("{D}-1201"), "Properties": {"name": "WEB ENROLLERS@PKI.LOCAL"}, "Members": [], "Aces": []},
            {"ObjectIdentifier": "PKI.LOCAL-S-1-5-11", "Properties": {"name": "AUTHENTICATED USERS@PKI.LOCAL"}, "Members": [], "Aces": []}
        ]),
    );
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": format!("{D}-{rid}"), "Properties": {"name": name, "enabled": true, "domainsid": D}, "Aces": []});
    write(
        d,
        "t_users.json",
        "users",
        json!([user(1101, "ALICE@PKI.LOCAL"), user(1102, "BOB@PKI.LOCAL"), user(1103, "CAROL@PKI.LOCAL"), user(1104, "ERIN@PKI.LOCAL"),
               user(1110, "WEB1@PKI.LOCAL"), user(1111, "WEB2@PKI.LOCAL"), user(1112, "WEB3@PKI.LOCAL"), user(1113, "WEB4@PKI.LOCAL"),
               user(1114, "WEB5@PKI.LOCAL")]),
    );
    write(
        d,
        "t_computers.json",
        "computers",
        json!([{"ObjectIdentifier": format!("{D}-1105"), "Properties": {"name": "CA01.PKI.LOCAL", "enabled": true, "domainsid": D},
                "PrimaryGroupSID": format!("{D}-515"), "Aces": []}]),
    );
    // ALICE controls the root CA through PKI HELPERS and the store directly; ERIN
    // has GenericWrite on both; BOB only the root CA; CAROL only the store.
    write(
        d,
        "t_rootcas.json",
        "rootcas",
        json!([{"ObjectIdentifier": "R-0001", "DomainSID": D,
                "Properties": {"name": "PKI-ROOT@PKI.LOCAL", "certthumbprint": "AA", "certchain": ["AA"], "domainsid": D},
                "Aces": [ace("1200", "Group", "GenericAll"), ace("1104", "User", "GenericWrite"), ace("1102", "User", "WriteDacl")]}]),
    );
    write(
        d,
        "t_ntauthstores.json",
        "ntauthstores",
        json!([{"ObjectIdentifier": "N-0001", "DomainSID": D,
                "Properties": {"name": "NTAUTHCERTIFICATES@PKI.LOCAL", "certthumbprints": [if ca == Ca::NotInNtAuth { "CC" } else { "BB" }], "domainsid": D},
                "Aces": [ace("1101", "User", "WriteDacl"), ace("1104", "User", "GenericWrite"), ace("1103", "User", "Owns")]}]),
    );
    if ca == Ca::None {
        return;
    }
    let reg = json!({
        "CASecurity": {"Collected": true, "Data": [ace("PKI.LOCAL-S-1-5-11", "Group", "Enroll")]},
        "IsUserSpecifiesSanEnabled": {"Collected": true, "Value": false},
        "EnrollmentAgentRestrictions": {"Collected": true, "Restrictions": []}
    });
    let tpl = |id: &str| json!({"ObjectIdentifier": id, "ObjectType": "CertTemplate"});
    write(
        d,
        "t_enterprisecas.json",
        "enterprisecas",
        json!([{"ObjectIdentifier": "E-0001", "HostingComputer": format!("{D}-1105"),
                "Properties": {"name": "PKI-CA@PKI.LOCAL", "certthumbprint": "BB", "certchain": ["BB", "AA"], "domainsid": D,
                               "isuserspecifiessanenabledcollected": true},
                "EnabledCertTemplates": [tpl("T-0001"), tpl("T-0002"), tpl("T-0003"), tpl("T-0004"), tpl("T-0005")],
                "CARegistryData": reg, "Aces": []}]),
    );
    write(
        d,
        "t_certtemplates.json",
        "certtemplates",
        json!([
            // Version 1, supplied subject, no approval, no authentication EKU: ESC15.
            template("T-0001", "WEBSERVER@PKI.LOCAL", "1110", 1, true, false, false),
            // Version 2: application policies come from the template.
            template("T-0002", "WEBSERVERV2@PKI.LOCAL", "1111", 2, true, false, false),
            // Subject built from AD.
            template("T-0003", "LEGACYSERVER@PKI.LOCAL", "1112", 1, false, false, false),
            // Manager approval.
            template("T-0004", "APPROVED@PKI.LOCAL", "1113", 1, true, true, false),
            // Already authenticates: ESC1, not ESC15.
            template("T-0005", "LEGACYAUTH@PKI.LOCAL", "1114", 1, true, false, true),
        ]),
    );
}

fn build(d: &Path, esc15: bool) -> Graph {
    let opts = IngestOptions { esc15_unpatched_cas: esc15, ..Default::default() };
    let b = build_graph(&[d.to_path_buf()], &opts).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let bad = ch_ingest::postprocess::explain::check_all(&b.graph);
    assert!(bad.is_empty(), "incomplete compositions: {bad:#?}");
    b.graph
}

#[test]
fn esc5_needs_control_of_root_ca_and_ntauth_store() {
    let d = dir("esc5");
    fixture(&d, Ca::Trusted);
    let g = build(&d, false);
    let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
    let dom = id(D);
    assert!(has(&g, id("ALICE@PKI.LOCAL"), dom, "ADCSESC5"), "group right on the root + direct right on the store");
    assert!(has(&g, id("ERIN@PKI.LOCAL"), dom, "ADCSESC5"), "GenericWrite on both");
    assert!(!has(&g, id("BOB@PKI.LOCAL"), dom, "ADCSESC5"), "root CA only");
    assert!(!has(&g, id("CAROL@PKI.LOCAL"), dom, "ADCSESC5"), "NTAuth store only");
    assert!(!has(&g, id(&format!("{D}-1200")), dom, "ADCSESC5"), "the group lacks the store right");
    assert_eq!(count(&g, "ADCSESC5"), 2);
    assert!(g.is_traversable(g.edge_kind_id("ADCSESC5").unwrap()));

    // The explanation names the root CA, the store and the CA chain.
    let k = g.edge_kind_id("ADCSESC5").unwrap();
    let c = ch_ingest::postprocess::explain::compose(&g, id("ALICE@PKI.LOCAL"), dom, k).unwrap();
    assert!(c.complete, "{:?}", c.notes);
    for n in ["R-0001", "N-0001", "E-0001", &format!("{D}-1200")] {
        assert!(c.nodes.contains(&id(n)) || c.edges.iter().any(|&(s, t, _)| s == id(n) || t == id(n)), "{n} in composition");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn esc5_needs_certificate_logon() {
    // No enterprise CA trusted for NTAuth: the domain does not use certificate logon.
    for (name, ca) in [("esc5-noca", Ca::None), ("esc5-untrusted", Ca::NotInNtAuth)] {
        let d = dir(name);
        fixture(&d, ca);
        let g = build(&d, true);
        assert_eq!(count(&g, "ADCSESC5"), 0, "{name}");
        let _ = fs::remove_dir_all(&d);
    }
}

#[test]
fn esc15_only_when_cas_are_assumed_unpatched() {
    let d = dir("esc15");
    fixture(&d, Ca::Trusted);
    let off = build(&d, false);
    assert_eq!(count(&off, "ADCSESC15"), 0, "patched CAs are the default assumption");

    let g = build(&d, true);
    let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
    let dom = id(D);
    let users = id("WEB1@PKI.LOCAL");
    assert!(has(&g, users, dom, "ADCSESC15"));
    assert_eq!(count(&g, "ADCSESC15"), 1, "only WEBSERVER qualifies");
    for n in 2..=5 {
        assert!(!has(&g, id(&format!("WEB{n}@PKI.LOCAL")), dom, "ADCSESC15"), "WEB{n}");
    }
    // The authentication template is ESC1 with or without the setting.
    assert!(has(&g, id("WEB5@PKI.LOCAL"), dom, "ADCSESC1"));
    assert!(has(&off, off.lookup("WEB5@PKI.LOCAL").unwrap(), off.lookup(D).unwrap(), "ADCSESC1"));

    let k = g.edge_kind_id("ADCSESC15").unwrap();
    let c = ch_ingest::postprocess::explain::compose(&g, users, dom, k).unwrap();
    assert!(c.complete, "{:?}", c.notes);
    assert!(c.edges.iter().any(|&(s, t, _)| s == id("T-0001") && t == id("E-0001")), "names the template");
    assert!(c.notes.iter().any(|n| n.contains("CVE-2024-49019")));
    let _ = fs::remove_dir_all(&d);
}

/// ESC13: a template carrying an issuance policy linked to a group. Active
/// Directory links policies only to empty universal groups and refuses
/// members while linked, so a linked group with members gets no edge.
#[test]
fn esc13_needs_an_empty_linked_group() {
    let d = dir("esc13");
    fixture(&d, Ca::Trusted);
    let mut t6 = template("T-0006", "POLICYEMPTY@PKI.LOCAL", "1102", 2, false, false, true);
    t6["Properties"]["certificatepolicy"] = json!(["1.2.3.5"]);
    let mut t7 = template("T-0007", "POLICYMEMBERS@PKI.LOCAL", "1103", 2, false, false, true);
    t7["Properties"]["certificatepolicy"] = json!(["1.2.3.6"]);
    write(&d, "u_certtemplates.json", "certtemplates", json!([t6, t7]));
    let reg = json!({
        "CASecurity": {"Collected": true, "Data": [ace("PKI.LOCAL-S-1-5-11", "Group", "Enroll")]},
        "IsUserSpecifiesSanEnabled": {"Collected": true, "Value": false},
        "EnrollmentAgentRestrictions": {"Collected": true, "Restrictions": []}
    });
    let tpl = |id: &str| json!({"ObjectIdentifier": id, "ObjectType": "CertTemplate"});
    write(
        &d,
        "u_enterprisecas.json",
        "enterprisecas",
        json!([{"ObjectIdentifier": "E-0002", "HostingComputer": format!("{D}-1105"),
                "Properties": {"name": "PKI-CA2@PKI.LOCAL", "certthumbprint": "BB", "certchain": ["BB", "AA"], "domainsid": D,
                               "isuserspecifiessanenabledcollected": true},
                "EnabledCertTemplates": [tpl("T-0006"), tpl("T-0007")], "CARegistryData": reg, "Aces": []}]),
    );
    let policy = |id: &str, oid: &str, group: u32| {
        json!({"ObjectIdentifier": id, "GroupLink": {"ObjectIdentifier": format!("{D}-{group}"), "ObjectType": "Group"}, "Aces": [],
               "Properties": {"name": format!("{oid}@PKI.LOCAL"), "certtemplateoid": oid, "domainsid": D}})
    };
    // 1201 has no members, 1200 has ALICE.
    write(&d, "u_issuancepolicies.json", "issuancepolicies", json!([policy("I-0001", "1.2.3.5", 1201), policy("I-0002", "1.2.3.6", 1200)]));
    let g = build(&d, false);
    let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
    assert!(has(&g, id("BOB@PKI.LOCAL"), id(&format!("{D}-1201")), "ADCSESC13"), "empty linked group");
    assert!(!has(&g, id("CAROL@PKI.LOCAL"), id(&format!("{D}-1200")), "ADCSESC13"), "linked group with members");
    assert_eq!(count(&g, "ADCSESC13"), 1);
    let _ = fs::remove_dir_all(&d);
}
