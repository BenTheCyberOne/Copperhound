//! Password audits (DSInternals Test-PasswordQuality): matching to accounts,
//! flags, SharedPassword edges, newest audit per domain, and the findings.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::CATALOG;
use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-5-5-5";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-pw-{name}-{}", std::process::id()));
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

const USERS: &[(u32, &str, bool)] = &[
    (1101, "ADMIN", true),
    (1102, "APRIL", true),
    (1103, "BOB", true),
    (1104, "CAROL", false),
    (1105, "DAVE", true),
    (1106, "ERIN", true),
    (1107, "FRANK", true),
    (1108, "GUEST", true),
    (1109, "HANK", true),
];

/// CORP.LOCAL (NetBIOS name CORP from the DNS name): ADMIN is a Domain
/// Admin; OLDPC is a computer; `extra` adds users 1200.. named U00...
fn fixture(d: &Path, extra: u32) {
    write(d, "c_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}, "Aces": []}]));
    let mut users: Vec<Value> = USERS
        .iter()
        .map(|(rid, name, enabled)| {
            json!({"ObjectIdentifier": sid(*rid), "PrimaryGroupSID": sid(513), "Aces": [],
                   "Properties": {"name": format!("{name}@CORP.LOCAL"), "samaccountname": name.to_lowercase(), "enabled": enabled, "domainsid": D}})
        })
        .collect();
    for i in 0..extra {
        users.push(json!({"ObjectIdentifier": sid(1200 + i), "PrimaryGroupSID": sid(513), "Aces": [],
                          "Properties": {"name": format!("U{i:02}@CORP.LOCAL"), "enabled": true, "domainsid": D}}));
    }
    write(d, "c_users.json", "users", json!(users));
    write(
        d,
        "c_groups.json",
        "groups",
        json!([{"ObjectIdentifier": sid(512), "Aces": [], "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL", "domainsid": D},
                "Members": [{"ObjectIdentifier": sid(1101), "ObjectType": "User"}]}]),
    );
    write(
        d,
        "c_computers.json",
        "computers",
        json!([{"ObjectIdentifier": sid(1300), "PrimaryGroupSID": sid(515), "Aces": [],
                "Properties": {"name": "OLDPC.CORP.LOCAL", "enabled": true, "domainsid": D}}]),
    );
}

/// The text report as DSInternals prints it (PowerShell 5.1 `Out-File`
/// writes UTF-16 LE).
const REPORT: &str = "Active Directory Password Quality Report
----------------------------------------

Passwords of these accounts are stored using reversible encryption:
  CORP\\april

LM hashes of passwords of these accounts are present:

These accounts have no password set:
  CORP\\guest

Passwords of these accounts have been found in the dictionary:
  CORP\\admin
  CORP\\bob
  CORP\\carol
  CORP\\nobody
  OTHER\\someone

These groups of accounts have the same passwords:
  Group 1:
    CORP\\bob
    CORP\\dave
  Group 2:
    CORP\\admin
    CORP\\erin

These user accounts have the SamAccountName as password:
  CORP\\hank

These computer accounts have default passwords:
  CORP\\OLDPC$

Kerberos AES keys are missing from these accounts:
  CORP\\frank

";

fn utf16(s: &str) -> Vec<u8> {
    let mut b = vec![0xFF, 0xFE];
    b.extend(s.replace('\n', "\r\n").encode_utf16().flat_map(u16::to_le_bytes));
    b
}

fn run(g: &Graph, q: &str) -> Vec<String> {
    let r = ch_query::run_with(g, q, 10_000, &ch_query::Cancel::new(None)).unwrap_or_else(|e| panic!("{q}: {}", e.message));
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

fn short(v: Vec<String>) -> Vec<String> {
    v.into_iter().map(|s| s.replace("@CORP.LOCAL", "").replace(".CORP.LOCAL", "")).collect()
}

const PASSWORD_FINDINGS: &[&str] = &[
    "computer-default-password",
    "lm-hashes",
    "reversible-passwords",
    "shared-password-privileged",
    "shared-passwords",
    "weak-password-privileged",
    "weak-passwords",
];

#[test]
fn text_report_flags_edges_and_findings() {
    let d = dir("text");
    fixture(&d, 0);
    fs::write(d.join("pwquality.txt"), utf16(REPORT)).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    sound::assert_sound(g);

    let p = b.post.passwords.as_ref().expect("password report");
    assert_eq!((p.audits, p.accounts, p.unmatched, p.superseded), (1, 9, 2, 0), "{p:?}");
    let src = b.ingest.sources.iter().find(|s| s.file == "pwquality.txt").unwrap();
    assert_eq!(src.format, ch_analysis::coverage::PASSWORD_AUDIT_FORMAT);
    assert_eq!(ch_ingest::passwords::FORMAT, ch_analysis::coverage::PASSWORD_AUDIT_FORMAT);

    assert_eq!(short(run(g, "MATCH (n) WHERE n.weakpassword RETURN n")), ["ADMIN", "BOB", "CAROL", "HANK", "OLDPC"]);
    assert_eq!(short(run(g, "MATCH (n) WHERE n.emptypassword RETURN n")), ["GUEST"]);
    assert_eq!(short(run(g, "MATCH (n) WHERE n.reversiblepassword RETURN n")), ["APRIL"]);
    assert!(run(g, "MATCH (n) WHERE n.lmhash RETURN n").is_empty());
    // AES keys and other directory checks are not taken from the report.
    assert!(run(g, "MATCH (n {name: 'FRANK@CORP.LOCAL'}) WHERE n.weakpassword OR n.emptypassword RETURN n").is_empty());
    assert_eq!(
        short(run(g, "MATCH (a)-[r:SharedPassword]->(b) RETURN r")),
        ["ADMIN -SharedPassword-> ERIN", "BOB -SharedPassword-> DAVE", "DAVE -SharedPassword-> BOB", "ERIN -SharedPassword-> ADMIN"]
    );

    assert_eq!(short(hits(g, "weak-password-privileged")), ["ADMIN"]);
    assert_eq!(short(hits(g, "weak-passwords")), ["BOB", "GUEST", "HANK"], "CAROL is disabled");
    assert_eq!(short(hits(g, "computer-default-password")), ["OLDPC"]);
    assert_eq!(short(hits(g, "shared-password-privileged")), ["ERIN -SharedPassword-> ADMIN"]);
    assert_eq!(short(hits(g, "shared-passwords")), ["BOB", "DAVE"]);
    assert_eq!(short(hits(g, "reversible-passwords")), ["APRIL"]);
    assert!(hits(g, "lm-hashes").is_empty());
    assert!(ch_analysis::coverage::gaps(g).iter().all(|gap| gap.source.id != "passwords"), "audited");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn without_an_audit_the_findings_are_not_checked() {
    let d = dir("none");
    fixture(&d, 0);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert!(b.post.passwords.is_none());
    let gaps = ch_analysis::coverage::gaps(&b.graph);
    let gap = gaps.iter().find(|gap| gap.source.id == "passwords").expect("passwords reported");
    let mut ids: Vec<&str> = gap.findings.iter().map(|f| f.id).collect();
    ids.sort();
    assert_eq!(ids, PASSWORD_FINDINGS);
    let _ = fs::remove_dir_all(&d);
}

/// A clean audit flags nothing, yet counts as checked.
#[test]
fn clean_audit_is_checked() {
    let d = dir("clean");
    fixture(&d, 0);
    let clean = json!({"ClearTextPassword": [], "LMHash": [], "EmptyPassword": [], "WeakPassword": [], "DuplicatePasswordGroups": []});
    fs::write(d.join("clean.json"), clean.to_string()).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(b.post.passwords.as_ref().unwrap().accounts, 0);
    assert!(ch_analysis::coverage::gaps(&b.graph).iter().all(|gap| gap.source.id != "passwords"));
    sound::assert_sound(&b.graph);
    let _ = fs::remove_dir_all(&d);
}

/// JSON with SIDs from the export script; of two audits of a domain the newer
/// one decides, whatever the file order.
#[test]
fn sids_and_newest_audit() {
    let d = dir("json");
    fixture(&d, 0);
    // Matched by SID although the name is not the account's.
    let old = json!({
        "ClearTextPassword": [], "LMHash": ["CORP\\renamed"], "EmptyPassword": [], "WeakPassword": ["CORP\\dave", "CORP\\bob"],
        "DuplicatePasswordGroups": [["CORP\\bob", "CORP\\dave"]],
        "CopperHound": {"Version": 1, "Collected": "2026-01-10T00:00:00Z", "Sids": {"CORP\\renamed": sid(1107)}, "Domains": {"CORP": D}}
    });
    let new = json!({
        "ClearTextPassword": [], "LMHash": ["CORP\\renamed"], "EmptyPassword": [], "WeakPassword": ["CORP\\bob"],
        "DuplicatePasswordGroups": [],
        "CopperHound": {"Version": 1, "Collected": "2026-06-10T00:00:00Z", "Sids": {"CORP\\renamed": sid(1107)}, "Domains": {"CORP": D}}
    });
    // The older audit sorts last by name.
    fs::write(d.join("a-new.json"), new.to_string()).unwrap();
    fs::write(d.join("b-old.json"), old.to_string()).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    let p = b.post.passwords.as_ref().unwrap();
    assert_eq!((p.audits, p.accounts, p.unmatched, p.superseded), (2, 2, 0, 1), "{p:?}");
    assert_eq!(short(run(g, "MATCH (n) WHERE n.weakpassword RETURN n")), ["BOB"], "DAVE's password was changed since");
    assert_eq!(short(run(g, "MATCH (n) WHERE n.lmhash RETURN n")), ["FRANK"]);
    assert!(run(g, "MATCH ()-[r:SharedPassword]->() RETURN r").is_empty());
    sound::assert_sound(g);
    let _ = fs::remove_dir_all(&d);
}

/// An audit without domain information covers the domains its names use,
/// matched or not: a newer one that only lists a departed account still
/// clears an older finding.
#[test]
fn newest_audit_without_domains() {
    let d = dir("nodomains");
    fixture(&d, 0);
    let audit = |weak: &str| json!({"ClearTextPassword": [], "LMHash": [], "EmptyPassword": [], "WeakPassword": [weak], "DuplicatePasswordGroups": []});
    fs::write(d.join("a-new.json"), audit("CORP\\gone").to_string()).unwrap();
    fs::write(d.join("b-old.json"), audit("CORP\\bob").to_string()).unwrap();
    let t = std::time::SystemTime::now();
    fs::File::options().write(true).open(d.join("b-old.json")).unwrap().set_modified(t - std::time::Duration::from_secs(86_400 * 30)).unwrap();
    fs::File::options().write(true).open(d.join("a-new.json")).unwrap().set_modified(t).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let p = b.post.passwords.as_ref().unwrap();
    assert_eq!((p.audits, p.unmatched, p.superseded), (2, 1, 1), "{p:?}");
    assert!(run(&b.graph, "MATCH (n) WHERE n.weakpassword RETURN n").is_empty(), "BOB was fixed since");
    let _ = fs::remove_dir_all(&d);
}

/// Large groups: a hub outside Tier Zero, plus direct edges for Tier Zero.
#[test]
fn large_shared_group() {
    let d = dir("large");
    fixture(&d, 20);
    let mut group: Vec<String> = (0..20).map(|i| format!("CORP\\U{i:02}")).collect();
    group.push("CORP\\admin".into());
    let audit = json!({"ClearTextPassword": [], "WeakPassword": [], "EmptyPassword": [], "DuplicatePasswordGroups": [group]});
    fs::write(d.join("audit.json"), audit.to_string()).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    let edges = run(g, "MATCH ()-[r:SharedPassword]->() RETURN r");
    // 21 members: hub <-> 20 others, ADMIN <-> 20 others, shared pair once.
    assert_eq!(edges.len(), 2 * 20 + 2 * 20 - 2, "{edges:?}");
    assert_eq!(hits(g, "shared-password-privileged").len(), 20, "every member is one hop from ADMIN");
    assert_eq!(hits(g, "shared-passwords").len(), 20, "every non-Tier Zero member");
    // Every member reaches every other within two hops.
    let r = run(g, "MATCH (a {name: 'U05@CORP.LOCAL'})-[:SharedPassword*1..2]->(b) WHERE b <> a RETURN DISTINCT b");
    assert_eq!(r.len(), 20);
    let _ = fs::remove_dir_all(&d);
}

/// Two domains with the same first DNS label: names cannot be told apart
/// without a NetBIOS property or SIDs, so they are dropped, not guessed.
#[test]
fn ambiguous_netbios_names_are_dropped() {
    let d = dir("ambig");
    fixture(&d, 0);
    write(
        &d,
        "e_domains.json",
        "domains",
        json!([{"ObjectIdentifier": "S-1-5-21-9-9-9", "Properties": {"name": "CORP.EXAMPLE"}, "Aces": []}]),
    );
    fs::write(d.join("pw.txt"), REPORT).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let p = b.post.passwords.as_ref().unwrap();
    assert_eq!((p.accounts, p.unmatched), (0, 11), "{p:?}");
    assert!(run(&b.graph, "MATCH (n) WHERE n.weakpassword RETURN n").is_empty());

    // A NetBIOS property on the domain settles it.
    write(
        &d,
        "c_domains.json",
        "domains",
        json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL", "netbios": "CORP"}, "Aces": []}]),
    );
    write(
        &d,
        "e_domains.json",
        "domains",
        json!([{"ObjectIdentifier": "S-1-5-21-9-9-9", "Properties": {"name": "CORP.EXAMPLE", "netbios": "EXAMPLE"}, "Aces": []}]),
    );
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(b.post.passwords.as_ref().unwrap().accounts, 9);
    let _ = fs::remove_dir_all(&d);
}
