//! ESC7: CA managers. A ManageCA holder (no role separation) or a
//! ManageCertificates holder with Enroll on the CA reaches the domain when a
//! template takes the subject from the request. Each principal and fixture
//! variant misses exactly one condition.

use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-7-7-8";
const OTHER: &str = "S-1-5-21-9-9-9";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-esc7-{name}-{}", std::process::id()));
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

fn ace(rid: u32, ty: &str, right: &str) -> Value {
    json!({"PrincipalSID": format!("{D}-{rid}"), "PrincipalType": ty, "RightName": right, "IsInherited": false})
}

/// Fixture knobs.
#[derive(Clone, Copy)]
struct V {
    /// `RoleSeparationEnabled` (None: not collected).
    role_separation: Option<bool>,
    /// SUBJECT (supplied subject, logon, manager approval) published on the CA.
    publish_subject: bool,
    /// Domain SID of the unpublished SUBCA template.
    subca_domain: &'static str,
    /// SUBJECT needs one authorized signature (schema version 2).
    subject_signed: bool,
    /// SUBJECT certificates allow logon.
    subject_auth: bool,
}

const BASE: V = V { role_separation: Some(false), publish_subject: true, subca_domain: D, subject_signed: false, subject_auth: true };

fn template(id: &str, name: &str, domain: &str, ess: bool, schema: u32, sigs: u32, auth: bool) -> Value {
    json!({"ObjectIdentifier": id, "Properties": {"name": name, "domainsid": domain, "schemaversion": schema, "authorizedsignatures": sigs,
          "requiresmanagerapproval": true, "authenticationenabled": auth, "enrolleesuppliessubject": ess, "nosecurityextension": false,
          "effectiveekus": ["1.3.6.1.5.5.7.3.2"]}, "Aces": []})
}

fn fixture(d: &Path, v: V) {
    write(d, "t_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "EXAMPLE.TEST", "functionallevel": "2016"}, "Aces": []}]));
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": format!("{D}-{rid}"), "Properties": {"name": name, "enabled": true, "domainsid": D}, "Aces": []});
    write(
        d,
        "t_users.json",
        "users",
        json!([
            user(1101, "CA_ADMIN@EXAMPLE.TEST"),
            user(1102, "OFFICER@EXAMPLE.TEST"),
            user(1103, "OFFICER_NO_ENROLL@EXAMPLE.TEST"),
            user(1104, "PKI_OPERATOR@EXAMPLE.TEST"),
            user(1105, "BOTH_ROLES@EXAMPLE.TEST"),
            user(1106, "ENROLL_ONLY@EXAMPLE.TEST")
        ]),
    );
    write(
        d,
        "t_groups.json",
        "groups",
        json!([{"ObjectIdentifier": format!("{D}-1200"), "Properties": {"name": "PKI OPERATORS@EXAMPLE.TEST", "domainsid": D},
                "Members": [{"ObjectIdentifier": format!("{D}-1104"), "ObjectType": "User"}], "Aces": []}]),
    );
    write(
        d,
        "t_computers.json",
        "computers",
        json!([{"ObjectIdentifier": format!("{D}-1000"), "Properties": {"name": "CA1.EXAMPLE.TEST", "enabled": true, "domainsid": D}, "Aces": []}]),
    );
    write(d, "t_rootcas.json", "rootcas", json!([{"ObjectIdentifier": "R-0001", "DomainSID": D,
        "Properties": {"name": "EXAMPLE-ROOT@EXAMPLE.TEST", "certthumbprint": "AA", "certchain": ["AA"], "domainsid": D}, "Aces": []}]));
    write(d, "t_ntauthstores.json", "ntauthstores", json!([{"ObjectIdentifier": "N-0001", "DomainSID": D,
        "Properties": {"name": "NTAUTHCERTIFICATES@EXAMPLE.TEST", "certthumbprints": ["BB"], "domainsid": D}, "Aces": []}]));
    let mut reg = json!({
        "CASecurity": {"Collected": true, "Data": [
            ace(1101, "User", "ManageCA"),
            ace(1102, "User", "ManageCertificates"), ace(1102, "User", "Enroll"),
            ace(1103, "User", "ManageCertificates"),
            ace(1200, "Group", "ManageCertificates"), ace(1200, "Group", "Enroll"),
            ace(1105, "User", "ManageCA"), ace(1105, "User", "ManageCertificates"), ace(1105, "User", "Enroll"),
            ace(1106, "User", "Enroll")
        ]},
        "IsUserSpecifiesSanEnabled": {"Collected": true, "Value": false},
        "EnrollmentAgentRestrictions": {"Collected": true, "Restrictions": []}
    });
    if let Some(rs) = v.role_separation {
        reg["RoleSeparationEnabled"] = json!({"Collected": true, "Value": rs});
    }
    let mut enabled = vec![json!({"ObjectIdentifier": "T-USER", "ObjectType": "CertTemplate"})];
    if v.publish_subject {
        enabled.push(json!({"ObjectIdentifier": "T-SUBJECT", "ObjectType": "CertTemplate"}));
    }
    write(d, "t_enterprisecas.json", "enterprisecas", json!([{"ObjectIdentifier": "E-0001", "HostingComputer": format!("{D}-1000"),
        "Properties": {"name": "EXAMPLE-CA@EXAMPLE.TEST", "certthumbprint": "BB", "certchain": ["BB", "AA"], "domainsid": D},
        "EnabledCertTemplates": enabled, "CARegistryData": reg, "Aces": []}]));
    let (schema, sigs) = if v.subject_signed { (2, 1) } else { (2, 0) };
    write(
        d,
        "t_certtemplates.json",
        "certtemplates",
        json!([
            // Published, the subject is built from AD: no ESC7.
            template("T-USER", "USER@EXAMPLE.TEST", D, false, 2, 0, true),
            // Manager approval and nobody may enroll: only an officer issues it.
            template("T-SUBJECT", "SUBJECT@EXAMPLE.TEST", D, true, schema, sigs, v.subject_auth),
            // Not published; a CA administrator can publish it.
            template("T-SUBCA", "SUBCA@EXAMPLE.TEST", v.subca_domain, true, 1, 0, true)
        ]),
    );
}

fn build(d: &Path) -> Graph {
    let b = build_graph(&[d.to_path_buf()], &IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let bad = ch_ingest::postprocess::explain::check_all(&b.graph);
    assert!(bad.is_empty(), "incomplete compositions: {bad:#?}");
    b.graph
}

#[test]
fn ca_managers_and_officers() {
    // (name, variant, [CA_ADMIN, OFFICER, OFFICER_NO_ENROLL, PKI OPERATORS, PKI_OPERATOR, BOTH_ROLES, ENROLL_ONLY])
    let cases: [(&str, V, [bool; 7]); 9] = [
        ("base", BASE, [true, true, false, true, false, true, false]),
        // One account may not hold both roles: the admin cannot become an officer.
        ("role-separation", V { role_separation: Some(true), ..BASE }, [false, true, false, true, false, false, false]),
        // Unknown: the manager rule is not guessed.
        ("role-separation-unknown", V { role_separation: None, ..BASE }, [false, true, false, true, false, true, false]),
        // Officers only issue templates the CA publishes; the admin publishes SUBCA.
        ("unpublished", V { publish_subject: false, ..BASE }, [true, false, false, false, false, true, false]),
        // SUBCA belongs to another forest, but SUBJECT is in this one: the admin publishes it.
        ("unpublished-other-domain", V { publish_subject: false, subca_domain: OTHER, ..BASE }, [true, false, false, false, false, true, false]),
        // A signature requirement stops the officer; the admin still has SUBCA.
        ("signed", V { subject_signed: true, ..BASE }, [true, false, false, false, false, true, false]),
        // No usable template in this forest.
        ("signed-other-domain", V { subject_signed: true, subca_domain: OTHER, ..BASE }, [false; 7]),
        // Certificates that cannot log on are no use, wherever the subject comes from.
        ("no-logon", V { subject_auth: false, ..BASE }, [true, false, false, false, false, true, false]),
        ("no-logon-other-domain", V { subject_auth: false, subca_domain: OTHER, ..BASE }, [false; 7]),
    ];
    let names = [
        "CA_ADMIN@EXAMPLE.TEST",
        "OFFICER@EXAMPLE.TEST",
        "OFFICER_NO_ENROLL@EXAMPLE.TEST",
        "PKI OPERATORS@EXAMPLE.TEST",
        "PKI_OPERATOR@EXAMPLE.TEST",
        "BOTH_ROLES@EXAMPLE.TEST",
        "ENROLL_ONLY@EXAMPLE.TEST",
    ];
    for (case, v, want) in cases {
        let d = dir(case);
        fixture(&d, v);
        let g = build(&d);
        let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
        let dom = id(D);
        let got: Vec<bool> = names.iter().map(|n| has(&g, id(n), dom, "ADCSESC7")).collect();
        assert_eq!(got, want, "{case}");
        // ManageCertificates with manager approval is not ESC1.
        assert!(!names.iter().any(|n| has(&g, id(n), dom, "ADCSESC1")), "{case}: ESC1");
        let _ = fs::remove_dir_all(&d);
    }
}

#[test]
fn explanation_names_the_path() {
    let d = dir("explain");
    fixture(&d, V { publish_subject: false, ..BASE });
    let g = build(&d);
    let id = |q: &str| g.lookup(q).unwrap();
    let k = g.edge_kind_id("ADCSESC7").unwrap();
    let c = ch_ingest::postprocess::explain::compose(&g, id("CA_ADMIN@EXAMPLE.TEST"), id(D), k).expect("composite");
    let text = c.notes.join("
");
    for want in ["roleseparationenabled = false", "SUBCA@EXAMPLE.TEST is not published", "issues requests the CA denied"] {
        assert!(text.contains(want), "missing {want:?} in {text}");
    }
    assert!(c.complete, "{:?}", c.notes);
    let _ = fs::remove_dir_all(&d);
}
