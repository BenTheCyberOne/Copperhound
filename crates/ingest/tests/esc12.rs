//! ESC12: shell access to a CA host whose CA key is on a YubiHSM. The key
//! storage provider comes from `copperhound-agent` (`certsvc`) and is added to
//! the computer's SharpHound properties without replacing them.

use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-7-7-9";
const YUBI: &str = "YubiHSM Key Storage Provider";
const SOFT: &str = "Microsoft Software Key Storage Provider";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-esc12-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn sh(d: &Path, ty: &str, data: Value) {
    let body = json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}});
    fs::write(d.join(format!("20261101000000_{ty}.json")), body.to_string()).unwrap();
}

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

fn has(g: &Graph, from: u32, to: u32, kind: &str) -> bool {
    let (ds, ks) = g.out_edges(from);
    ds.iter().zip(ks).any(|(&x, &k)| x == to && g.edge_kind_name(k) == kind)
}

fn local_group(computer: u32, rid: u32, member: u32) -> Value {
    json!({"ObjectIdentifier": format!("{}-{rid}", sid(computer)), "Name": format!("G{rid}"), "Collected": true,
           "Results": [{"ObjectIdentifier": sid(member), "ObjectType": "User"}]})
}

/// SharpHound of 2026-11-01. CA1 hosts EXAMPLE-CA: ADMIN is a local
/// administrator, RDP_USER / PS_USER / DCOM_USER have one shell right each.
/// WS1 hosts no CA; PLAIN may log on to it.
fn sharphound(d: &Path) {
    sh(d, "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "EXAMPLE.TEST", "functionallevel": "2016"}, "Aces": []}]));
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": name, "enabled": true, "domainsid": D}, "Aces": []});
    sh(
        d,
        "users",
        json!([
            user(1101, "ADMIN@EXAMPLE.TEST"),
            user(1102, "RDP_USER@EXAMPLE.TEST"),
            user(1103, "PS_USER@EXAMPLE.TEST"),
            user(1104, "DCOM_USER@EXAMPLE.TEST"),
            user(1105, "PLAIN@EXAMPLE.TEST")
        ]),
    );
    sh(
        d,
        "computers",
        json!([
            {"ObjectIdentifier": sid(1000), "Properties": {"name": "CA1.EXAMPLE.TEST", "enabled": true, "domainsid": D, "operatingsystem": "Windows Server 2022"},
             "Aces": [], "LocalGroups": [local_group(1000, 544, 1101), local_group(1000, 555, 1102), local_group(1000, 580, 1103), local_group(1000, 562, 1104)]},
            {"ObjectIdentifier": sid(1001), "Properties": {"name": "WS1.EXAMPLE.TEST", "enabled": true, "domainsid": D},
             "Aces": [], "LocalGroups": [local_group(1001, 555, 1105)]}
        ]),
    );
    sh(d, "rootcas", json!([{"ObjectIdentifier": "R-0001", "DomainSID": D,
        "Properties": {"name": "EXAMPLE-ROOT@EXAMPLE.TEST", "certthumbprint": "AA", "certchain": ["AA"], "domainsid": D}, "Aces": []}]));
    sh(d, "ntauthstores", json!([{"ObjectIdentifier": "N-0001", "DomainSID": D,
        "Properties": {"name": "NTAUTHCERTIFICATES@EXAMPLE.TEST", "certthumbprints": ["BB"], "domainsid": D}, "Aces": []}]));
    sh(d, "enterprisecas", json!([{"ObjectIdentifier": "E-0001", "HostingComputer": sid(1000),
        "Properties": {"name": "EXAMPLE-CA@EXAMPLE.TEST", "certthumbprint": "BB", "certchain": ["BB", "AA"], "domainsid": D},
        "EnabledCertTemplates": [], "CARegistryData": {}, "Aces": []}]));
}

/// Agent poll of CA1 (and WS1) at `when` with the given CA key block.
fn agent(d: &Path, when: &str, certsvc: Value) {
    let rec = |rid: u32, name: &str| {
        json!({"computersid": sid(rid), "computer": name, "domain": "EXAMPLE.TEST", "time": when, "status": "ok", "certsvc": certsvc.clone()})
    };
    let body = json!({"meta": {"type": "copperhound-agent", "version": 1, "collected": when},
                      "data": [rec(1000, "CA1.EXAMPLE.TEST"), rec(1001, "WS1.EXAMPLE.TEST")]});
    fs::write(d.join("agent-1.json"), body.to_string()).unwrap();
}

fn keys(providers: &[&str]) -> Value {
    json!({"collected": true, "results": providers.iter().enumerate().map(|(i, p)| json!({"ca": format!("CA{i}"), "provider": p})).collect::<Vec<_>>()})
}

fn build(d: &Path) -> Graph {
    let b = build_graph(&[d.to_path_buf()], &IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let bad = ch_ingest::postprocess::explain::check_all(&b.graph);
    assert!(bad.is_empty(), "incomplete compositions: {bad:#?}");
    b.graph
}

#[test]
fn shell_users_of_a_yubihsm_ca_host() {
    let newer = "2026-11-05T00:00:00Z";
    let older = "2026-10-01T00:00:00Z";
    // (name, agent poll, [ADMIN, RDP_USER, PS_USER, DCOM_USER, PLAIN])
    type Case<'a> = (&'a str, Option<(&'a str, Value)>, [bool; 5]);
    let cases: Vec<Case> = vec![
        ("yubihsm", Some((newer, keys(&[YUBI]))), [false, true, true, true, false]),
        ("yubihsm-older-poll", Some((older, keys(&[YUBI]))), [false, true, true, true, false]),
        ("two-cas-one-yubihsm", Some((newer, keys(&[SOFT, YUBI]))), [false, true, true, true, false]),
        ("software", Some((newer, keys(&[SOFT]))), [false; 5]),
        ("read-failed", Some((newer, json!({"collected": false, "results": [{"ca": "X", "provider": YUBI}]}))), [false; 5]),
        ("no-agent", None, [false; 5]),
    ];
    let names = ["ADMIN@EXAMPLE.TEST", "RDP_USER@EXAMPLE.TEST", "PS_USER@EXAMPLE.TEST", "DCOM_USER@EXAMPLE.TEST", "PLAIN@EXAMPLE.TEST"];
    for (case, poll, want) in cases {
        let d = dir(case);
        sharphound(&d);
        if let Some((when, block)) = &poll {
            agent(&d, when, block.clone());
        }
        let g = build(&d);
        let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("{case}: missing {q}"));
        let dom = id(D);
        let got: Vec<bool> = names.iter().map(|n| has(&g, id(n), dom, "ADCSESC12")).collect();
        assert_eq!(got, want, "{case}");
        // The agent only adds a property: the computer stays enabled (so it
        // still qualifies as the CA host) and keeps SharpHound's properties.
        let ca1 = id(&sid(1000));
        assert!(g.has_flag(ca1, flags::ENABLED), "{case}: enabled");
        assert!(has(&g, ca1, dom, "GoldenCert"), "{case}: GoldenCert");
        let props: Value = serde_json::from_str(g.props(ca1)).unwrap();
        assert_eq!(props["operatingsystem"], "Windows Server 2022", "{case}: {props}");
        assert_eq!(props["name"], "CA1.EXAMPLE.TEST", "{case}");
        let _ = fs::remove_dir_all(&d);
    }
}

#[test]
fn explanation_and_property() {
    let d = dir("explain");
    sharphound(&d);
    agent(&d, "2026-11-05T00:00:00Z", keys(&[YUBI, YUBI]));
    let g = build(&d);
    let id = |q: &str| g.lookup(q).unwrap();
    let props: Value = serde_json::from_str(g.props(id(&sid(1000)))).unwrap();
    assert_eq!(props["cakeyproviders"], json!([YUBI]), "deduplicated: {props}");
    // WS1 also reported a YubiHSM, but hosts no CA.
    assert!(!has(&g, id("PLAIN@EXAMPLE.TEST"), id(D), "ADCSESC12"));
    let k = g.edge_kind_id("ADCSESC12").unwrap();
    let c = ch_ingest::postprocess::explain::compose(&g, id("PS_USER@EXAMPLE.TEST"), id(D), k).expect("composite");
    assert!(c.complete, "{:?}", c.notes);
    let text = c.notes.join("\n");
    assert!(text.contains("keeps the CA key on a YubiHSM"), "{text}");
    let names: Vec<&str> = c.edges.iter().map(|e| g.edge_kind_name(e.2)).collect();
    assert!(names.contains(&"CanPSRemote") && names.contains(&"HostsCAService"), "{names:?}");
    let _ = fs::remove_dir_all(&d);
}
