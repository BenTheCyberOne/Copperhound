//! Raw directory dumps (LDIF, AD Explorer snapshots) against the SharpHound
//! JSON of the same directory. Fixture: `tests/fixtures/corp` (see
//! `tests/fixtures/gen_corp.py`).

use ch_ingest::ldap::{self, adexplorer, A, NEED_ALL};
use ch_ingest::{build_graph, scan, Built, IngestOptions};
use ch_model::{flags, NodeKind};
use ch_store::Graph;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-1000-2000-3000";

fn fixture(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/corp").join(sub)
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-ldap-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn build(p: &Path) -> Built {
    let b = build_graph(&[p.to_path_buf()], &IngestOptions::default()).unwrap();
    let bad = ch_ingest::postprocess::explain::check_all(&b.graph);
    assert!(bad.is_empty(), "incomplete compositions: {bad:#?}");
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    b
}

const FLAG_MASK: u32 =
    flags::ENABLED | flags::DISABLED | flags::ADMINCOUNT | flags::UNCONSTRAINED_DELEGATION | flags::DONT_REQ_PREAUTH | flags::HAS_SPN | flags::TIER0;

type Nodes = BTreeMap<String, (NodeKind, String, u32)>;
type Edges = BTreeSet<(String, String, String)>;

fn sets(g: &Graph) -> (Nodes, Edges) {
    let mut nodes = BTreeMap::new();
    let mut edges = BTreeSet::new();
    for i in 0..g.node_count() as u32 {
        nodes.insert(g.oid(i).to_string(), (g.kind(i), g.name(i).to_string(), g.flags(i) & FLAG_MASK));
        let (ds, ks) = g.out_edges(i);
        for (&d, &k) in ds.iter().zip(ks) {
            edges.insert((g.oid(i).to_string(), g.oid(d).to_string(), g.edge_kind_name(k).to_string()));
        }
    }
    (nodes, edges)
}

fn diff<T: Ord + std::fmt::Debug + Clone>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> String {
    let only_a: Vec<_> = a.difference(b).cloned().collect();
    let only_b: Vec<_> = b.difference(a).cloned().collect();
    format!("only in left: {only_a:#?}\nonly in right: {only_b:#?}")
}

fn assert_same(left: &Graph, right: &Graph) {
    let (na, ea) = sets(left);
    let (nb, eb) = sets(right);
    let na_set: BTreeSet<_> = na.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let nb_set: BTreeSet<_> = nb.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert!(na_set == nb_set, "node sets differ:\n{}", diff(&na_set, &nb_set));
    assert!(ea == eb, "edge sets differ:\n{}", diff(&ea, &eb));
}

/// The LDIF dump (ldapsearch + ldifde + gzip schema) and the SharpHound JSON
/// of the same directory produce identical node and edge sets, including the
/// derived DCSync / Tier Zero / ADCS (ESC1, ESC4, ESC13, GoldenCert, …) edges.
#[test]
fn ldif_equals_sharphound() {
    let l = build(&fixture("ldif"));
    let s = build(&fixture("sharphound"));
    assert_eq!(l.ingest.files, 3);
    assert_same(&l.graph, &s.graph);
    // The equivalence is not vacuous.
    let (n, e) = sets(&l.graph);
    assert!(n.len() > 40 && e.len() > 80, "{} nodes, {} edges", n.len(), e.len());
    let adcs = l.post.passes.iter().find(|p| p.0 == "adcs").unwrap().1;
    assert!(adcs > 0);
    if std::env::var_os("CH_DUMP").is_some() {
        for (k, v) in &n {
            eprintln!("N {k} {v:?}");
        }
        for x in &e {
            eprintln!("E {x:?}");
        }
    }
}

fn edges_between(g: &Graph, a: &str, b: &str) -> Vec<String> {
    let (ia, ib) = (g.lookup(a).unwrap_or_else(|| panic!("{a}")), g.lookup(b).unwrap_or_else(|| panic!("{b}")));
    let (ds, ks) = g.out_edges(ia);
    let mut v: Vec<String> =
        ds.iter().zip(ks).filter(|(d, _)| **d == ib).map(|(_, k)| g.edge_kind_name(*k).to_string()).collect();
    v.sort();
    v
}

#[test]
fn ldif_details() {
    let b = build(&fixture("ldif"));
    let g = &b.graph;
    let u = |r: u32| format!("{D}-{r}");
    // objectSid / objectGUID decoding, names, kinds.
    let alice = g.lookup(&u(1104)).unwrap();
    assert_eq!(g.name(alice), "ALICE@CORP.LOCAL");
    assert_eq!(g.kind(alice), NodeKind::User);
    assert_eq!(g.kind(g.lookup(&u(1109)).unwrap()), NodeKind::User); // gMSA
    assert_eq!(g.kind(g.lookup("00000002-0000-4000-8000-000000000002").unwrap()), NodeKind::Ou);
    assert_eq!(g.name(g.lookup("CORP.LOCAL-S-1-5-11").unwrap()), "AUTHENTICATED USERS@CORP.LOCAL");
    // ACL edges decoded from nTSecurityDescriptor.
    assert_eq!(edges_between(g, &u(1106), &u(1108)), vec!["GenericAll"]);
    assert_eq!(edges_between(g, "CORP.LOCAL-S-1-5-32-544", D), vec!["WriteDacl", "WriteOwner"]);
    assert_eq!(edges_between(g, &u(1105), &u(1106)), vec!["AddMember"]);
    assert_eq!(edges_between(g, &u(1104), &u(1106)), vec!["AddSelf", "MemberOf"]);
    assert_eq!(edges_between(g, &u(1105), &u(1104)), vec!["ForceChangePassword"]);
    // Inherited ACE for the group class does not apply to a user; the one for users does.
    assert_eq!(edges_between(g, &u(1106), &u(1104)), vec!["WriteSPN"]);
    assert_eq!(edges_between(g, &u(1110), D), vec!["DCSync", "GetChanges", "GetChangesAll"]);
    // Replication rights split over two groups: the member completes DCSync;
    // the group with GetChanges + GetChangesInFilteredSet syncs LAPS passwords.
    assert_eq!(edges_between(g, &u(1111), D), vec!["GetChanges", "GetChangesInFilteredSet"]);
    assert_eq!(edges_between(g, &u(1112), D), vec!["GetChangesAll"]);
    assert_eq!(edges_between(g, &u(1113), D), vec!["DCSync"]);
    assert_eq!(edges_between(g, &u(1111), &u(1107)), vec!["SyncLAPSPassword"]);
    assert!(edges_between(g, &u(1113), &u(1107)).is_empty(), "DCSync holders get no SyncLAPSPassword");
    assert_eq!(edges_between(g, &u(1106), &u(1107)), vec!["ReadLAPSPassword"]);
    assert_eq!(edges_between(g, &u(1108), &u(1107)), vec!["AllowedToAct"]);
    assert_eq!(edges_between(g, &u(1108), &u(1109)), vec!["ReadGMSAPassword"]);
    assert_eq!(edges_between(g, &u(1105), &u(1107)), vec!["AllowedToDelegate"]);
    assert_eq!(edges_between(g, &u(1105), "S-1-5-21-9-9-9-1500"), vec!["HasSIDHistory"]);
    assert_eq!(edges_between(g, D, "S-1-5-21-9-9-9"), vec!["CrossForestTrust", "TrustedBy"]);
    // ADCS: chain + publication + composite edges fire from LDAP data alone.
    let eca = "00000032-0000-4000-8000-000000000032";
    assert_eq!(edges_between(g, &u(1000), eca), vec!["HostsCAService"]);
    assert_eq!(edges_between(g, "00000031-0000-4000-8000-000000000031", eca), vec!["PublishedTo"]);
    assert!(edges_between(g, &u(513), D).contains(&"ADCSESC1".to_string()));
    // HELPDESK is linked to an issuance policy but has members: AD refuses
    // members in a linked group, so the link is not in force (no ADCSESC13).
    assert!(!edges_between(g, &u(513), &u(1106)).contains(&"ADCSESC13".to_string()));
    // Properties.
    let p: serde_json::Value = serde_json::from_str(g.props(alice)).unwrap();
    assert_eq!(p["distinguishedname"], "CN=ALICE SMITH,OU=STAFF,DC=CORP,DC=LOCAL");
    assert_eq!(p["pwdlastset"], 1_705_526_400);
    assert_eq!(p["whencreated"], 1_704_164_645);
    assert!(p["description"].as_str().unwrap().ends_with("folds the line"));
    let p: serde_json::Value = serde_json::from_str(g.props(g.lookup(eca).unwrap())).unwrap();
    assert_eq!(p["unresolvedpublishedtemplates"], serde_json::json!(["Missing"]));
    assert_eq!(p["certchain"].as_array().unwrap().len(), 2);
    let t: serde_json::Value =
        serde_json::from_str(g.props(g.lookup("00000031-0000-4000-8000-000000000031").unwrap())).unwrap();
    assert_eq!(t["validityperiod"], "1 year");
    assert_eq!(t["enrolleesuppliessubject"], true);
    // The unresolvable member DN is counted, not invented.
    assert!(b.ingest.dn_edges_unresolved >= 1);
}

/// Read every entry of every fixture file back through the LDIF reader and
/// write them as one AD Explorer snapshot; the snapshot must produce the same
/// graph as the LDIF.
#[test]
fn adexplorer_snapshot_equals_ldif() {
    let dir = tmp("adx");
    let mut objects: Vec<adexplorer::testing::Object> = Vec::new();
    for f in fs::read_dir(fixture("ldif")).unwrap() {
        let p = f.unwrap().path();
        let kind = scan::detect(&p).unwrap();
        let input = ldap::open(&p, kind, &dir).unwrap().unwrap();
        for c in 0..input.chunks() {
            input.read(c, NEED_ALL, &mut |r| {
                let e = r.unwrap();
                let mut attrs: Vec<(String, Vec<Vec<u8>>)> = Vec::new();
                for (a, v) in &e.vals {
                    let name = A::name(*a).to_string();
                    match attrs.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, vs)) => vs.push(v.to_vec()),
                        None => attrs.push((name, vec![v.to_vec()])),
                    }
                }
                objects.push((e.dn.into_owned(), attrs));
            });
        }
    }
    assert!(objects.len() > 40);
    let snap_dir = dir.join("snap");
    fs::create_dir_all(&snap_dir).unwrap();
    let snap = snap_dir.join("corp.dat");
    adexplorer::testing::write(&snap, "dc01.corp.local", &objects).unwrap();
    assert_eq!(scan::detect(&snap), Some(scan::InputKind::AdExplorer));

    let a = build(&snap_dir);
    let l = build(&fixture("ldif"));
    assert_eq!(a.ingest.records, objects.len() as u64);
    assert_same(&a.graph, &l.graph);
    // Snapshot values are converted to LDAP text: properties match too.
    let alice = a.graph.lookup(&format!("{D}-1104")).unwrap();
    let la = l.graph.lookup(&format!("{D}-1104")).unwrap();
    assert_eq!(a.graph.props(alice), l.graph.props(la));
    drop(a);
    let _ = fs::remove_dir_all(&dir);
}

/// LDIF inside a zip (as uploaded to the server) is detected and ingested.
#[test]
fn ldif_inside_zip() {
    let dir = tmp("zip");
    let z = dir.join("dump.zip");
    {
        let f = fs::File::create(&z).unwrap();
        let mut w = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for name in ["corp-domain.ldif", "corp-config.ldf", "corp-schema.ldif.gz"] {
            w.start_file(format!("nested/{name}"), opts).unwrap();
            std::io::Write::write_all(&mut w, &fs::read(fixture("ldif").join(name)).unwrap()).unwrap();
        }
        w.finish().unwrap();
    }
    let zb = build(&z);
    let l = build(&fixture("ldif"));
    assert_eq!(zb.ingest.zip_entries, 3);
    assert_same(&zb.graph, &l.graph);
    drop(zb);
    let _ = fs::remove_dir_all(&dir);
}

/// Raw LDAP: an sMSA installed on a computer (`msDS-HostServiceAccount`) and
/// a SQL Server service account (`MSSQLSvc` SPN) give DumpSMSAPassword and
/// SQLAdmin, matching SharpHound's `DumpSMSAPassword` / `SPNTargets`.
#[test]
fn ldif_smsa_and_sql_admin() {
    let ldif = "version: 1

dn: DC=corp5,DC=local
objectClass: top
objectClass: domain
objectClass: domainDNS
distinguishedName: DC=corp5,DC=local
objectSid:: AQQAAAAAAAUVAAAABQAAAAUAAAAFAAAA
name: corp5

dn: CN=SRV01,DC=corp5,DC=local
objectClass: top
objectClass: computer
distinguishedName: CN=SRV01,DC=corp5,DC=local
objectSid:: AQUAAAAAAAUVAAAABQAAAAUAAAAFAAAAUQQAAA==
sAMAccountName: SRV01$
dNSHostName: srv01.corp5.local
userAccountControl: 4096
msDS-HostServiceAccount: CN=SMSA,DC=corp5,DC=local
copperhound-smbSigning: FALSE
copperhound-ntlmAssumedAllowed: TRUE

dn: CN=SMSA,DC=corp5,DC=local
objectClass: top
objectClass: msDS-ManagedServiceAccount
distinguishedName: CN=SMSA,DC=corp5,DC=local
objectSid:: AQUAAAAAAAUVAAAABQAAAAUAAAAFAAAAFAUAAA==
sAMAccountName: SMSA$
userAccountControl: 4096

dn: CN=svc_sql,DC=corp5,DC=local
objectClass: top
objectClass: person
objectClass: user
distinguishedName: CN=svc_sql,DC=corp5,DC=local
objectSid:: AQUAAAAAAAUVAAAABQAAAAUAAAAFAAAAFQUAAA==
sAMAccountName: svc_sql
userAccountControl: 512
servicePrincipalName: MSSQLSvc/srv01.corp5.local:1433
servicePrincipalName: HTTP/web.corp5.local
";
    let d = tmp("ldif-smsa");
    std::fs::write(d.join("corp5.ldif"), ldif).unwrap();
    let b = build(&d);
    let g = &b.graph;
    let srv = "S-1-5-21-5-5-5-1105";
    assert_eq!(edges_between(g, srv, "S-1-5-21-5-5-5-1300"), vec!["DumpSMSAPassword"]);
    assert_eq!(edges_between(g, "S-1-5-21-5-5-5-1301", srv), vec!["SQLAdmin"]);
    // Collector probe results become properties.
    let p: serde_json::Value = serde_json::from_str(g.props(g.lookup(srv).unwrap())).unwrap();
    assert_eq!(p["smbsigning"], false);
    assert_eq!(p["restrictoutboundntlm"], false);
    assert_eq!(p["restrictoutboundntlmassumed"], true);
    assert!(p.get("ldapsigning").is_none());
    let _ = std::fs::remove_dir_all(&d);
}

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    std::iter::once(0xFEFF)
        .chain(text.encode_utf16())
        .flat_map(|u: u16| if big_endian { u.to_be_bytes() } else { u.to_le_bytes() })
        .collect()
}

/// UTF-16 LDIF (`ldifde -u`, PowerShell 5.1 redirection) in either byte order,
/// plain, gzip-compressed and in a zip gives the graph of the UTF-8 files.
#[test]
fn utf16_ldif() {
    let l = build(&fixture("ldif"));
    let text = |f: &str| fs::read_to_string(fixture("ldif").join(f)).unwrap();
    let mut schema = String::new();
    let gz = fs::File::open(fixture("ldif").join("corp-schema.ldif.gz")).unwrap();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(gz), &mut schema).unwrap();
    let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut w, &utf16(&schema, false)).unwrap();
    let files = [
        ("corp-domain.ldif", utf16(&text("corp-domain.ldif"), false)),
        ("corp-config.ldf", utf16(&text("corp-config.ldf"), true)),
        ("corp-schema.ldif.gz", w.finish().unwrap()),
    ];

    let dir = tmp("utf16");
    let (plain, work) = (dir.join("plain"), dir.join("work"));
    fs::create_dir_all(&plain).unwrap();
    fs::create_dir_all(&work).unwrap();
    for (f, b) in &files {
        fs::write(plain.join(f), b).unwrap();
    }
    assert_eq!(scan::detect(&plain.join("corp-domain.ldif")), Some(scan::InputKind::LdifUtf16));
    let opts = IngestOptions { temp_dir: Some(work.clone()), ..Default::default() };
    let b = build_graph(std::slice::from_ref(&plain), &opts).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    assert_eq!(b.ingest.files, 3);
    assert_same(&b.graph, &l.graph);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0, "converted files are removed");

    let z = dir.join("dump.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    for (f, b) in &files {
        w.start_file(*f, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, b).unwrap();
    }
    w.finish().unwrap();
    assert_same(&build(&z).graph, &l.graph);
    let _ = fs::remove_dir_all(&dir);
}

/// UTF-16 collector JSON (PowerShell 5.1 redirection), plain and in a zip.
#[test]
fn utf16_json() {
    let s = build(&fixture("sharphound"));
    let dir = tmp("utf16-json");
    let (plain, work) = (dir.join("plain"), dir.join("work"));
    fs::create_dir_all(&plain).unwrap();
    fs::create_dir_all(&work).unwrap();
    let z = dir.join("dump.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    for (i, f) in fs::read_dir(fixture("sharphound")).unwrap().enumerate() {
        let f = f.unwrap();
        let name = f.file_name().into_string().unwrap();
        let b = utf16(&fs::read_to_string(f.path()).unwrap(), i % 2 == 0);
        fs::write(plain.join(&name), &b).unwrap();
        w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, &b).unwrap();
    }
    w.finish().unwrap();
    let opts = IngestOptions { temp_dir: Some(work.clone()), ..Default::default() };
    let b = build_graph(std::slice::from_ref(&plain), &opts).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    assert_eq!(b.ingest.files, s.ingest.files);
    assert_same(&b.graph, &s.graph);
    assert_eq!(fs::read_dir(&work).unwrap().count(), 0, "converted files are removed");
    assert_same(&build(&z).graph, &s.graph);
    let _ = fs::remove_dir_all(&dir);
}

/// Entry names that are not valid file names on Windows are still read.
#[test]
fn zip_entry_names_windows_rejects() {
    let dir = tmp("zip-names");
    let z = dir.join("dump.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    for (name, f) in [
        ("nested/corp: domain?.ldif", "corp-domain.ldif"),
        ("nested/<corp>|\"config\"*.ldf", "corp-config.ldf"),
        ("corp:schema.ldif.gz", "corp-schema.ldif.gz"),
    ] {
        w.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        std::io::Write::write_all(&mut w, &fs::read(fixture("ldif").join(f)).unwrap()).unwrap();
    }
    w.finish().unwrap();
    let b = build(&z);
    assert_eq!(b.ingest.zip_entries, 3);
    assert!(b.ingest.sources.iter().any(|s| s.entry.as_deref() == Some("nested/corp: domain?.ldif")), "reported under its own name");
    assert_same(&b.graph, &build(&fixture("ldif")).graph);
    let _ = fs::remove_dir_all(&dir);
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |a, (i, &x)| a | (x as u32) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

fn ldif_entry(dn: &str, classes: &[&str], sid: &str, attrs: &str) -> String {
    let classes: String = classes.iter().map(|c| format!("objectClass: {c}\n")).collect();
    let sid = b64(&ldap::sd::sid_bytes(sid).unwrap());
    format!("dn: {dn}\n{classes}objectSid:: {sid}\n{attrs}\n")
}

/// The host of a delegation SPN is matched by its full name; a short name
/// means the account's own domain, else the only computer called so.
#[test]
fn delegation_to_a_same_named_host_elsewhere() {
    let (c, e) = ("S-1-5-21-6-6-6", "S-1-5-21-7-7-7");
    let computer = |d: &str, sid: String, name: &str| {
        let dn = format!("CN={name},DC={d},DC=local");
        ldif_entry(&dn, &["top", "computer"], &sid, &format!("sAMAccountName: {name}$\ndNSHostName: {name}.{d}.local\n"))
    };
    let user = |d: &str, sid: String, name: &str, attrs: &str| {
        let dn = format!("CN={name},DC={d},DC=local");
        ldif_entry(&dn, &["top", "user"], &sid, &format!("sAMAccountName: {name}\n{attrs}"))
    };
    let ldif = [
        ldif_entry("DC=corp6,DC=local", &["top", "domainDNS"], c, ""),
        computer("corp6", format!("{c}-1001"), "FS01"),
        computer("corp6", format!("{c}-1002"), "ONLY6"),
        ldif_entry("DC=corp7,DC=local", &["top", "domainDNS"], e, ""),
        computer("corp7", format!("{e}-1001"), "FS01"),
        user("corp6", format!("{c}-1101"), "svc_other", "msDS-AllowedToDelegateTo: cifs/fs01.other.local\nservicePrincipalName: MSSQLSvc/fs01.other.local:1433\n"),
        user("corp7", format!("{e}-1101"), "svc_short", "msDS-AllowedToDelegateTo: cifs/fs01\nservicePrincipalName: MSSQLSvc/fs01:1433\n"),
        user("corp7", format!("{e}-1102"), "svc_full", "msDS-AllowedToDelegateTo: cifs/fs01.corp6.local\nmsDS-AllowedToDelegateTo: cifs/only6\n"),
        user("corp8", "S-1-5-21-8-8-8-1101".into(), "svc_ambiguous", "msDS-AllowedToDelegateTo: cifs/fs01\n"),
    ]
    .concat();
    let d = tmp("ldif-delegation");
    fs::write(d.join("two.ldif"), ldif).unwrap();
    let b = build(&d);
    let mut got: Vec<_> = sets(&b.graph)
        .1
        .into_iter()
        .filter(|x| x.2 == "AllowedToDelegate" || x.2 == "SQLAdmin")
        .map(|(s, t, k)| format!("{s} {k} {t}"))
        .collect();
    got.sort();
    let mut want = vec![
        format!("{e}-1101 AllowedToDelegate {e}-1001"),
        format!("{e}-1101 SQLAdmin {e}-1001"),
        format!("{e}-1102 AllowedToDelegate {c}-1001"),
        format!("{e}-1102 AllowedToDelegate {c}-1002"),
    ];
    want.sort();
    assert_eq!(got, want);
    let _ = fs::remove_dir_all(&d);
}

/// Synced Entra users without an on-premises SID are matched by the immutable
/// id, the base64 of the raw objectGUID, for LDIF and ldapdomaindump data.
#[test]
fn immutable_id_matches_the_object_guid() {
    let s = "S-1-5-21-6-6-6";
    // 9F3A3E6C-1B7D-4C4E-9A0B-3F1D2E4C5B6A as stored, and as the immutable id.
    let anchor = "bD46n30bTkyaCz8dLkxbag==";
    let ldif = [
        ldif_entry("DC=corp6,DC=local", &["top", "domainDNS"], s, ""),
        ldif_entry("CN=bob,DC=corp6,DC=local", &["top", "user"], &format!("{s}-1105"), &format!("sAMAccountName: bob\nobjectGUID:: {anchor}\n")),
    ]
    .concat();
    let dump = r#"[{"attributes":{"objectSid":["S-1-5-21-6-6-6-1106"],"objectGUID":["{00112233-4455-6677-8899-aabbccddeeff}"],
        "distinguishedName":["CN=eve,DC=corp6,DC=local"],"sAMAccountName":["eve"],"objectClass":["top","user"]},"dn":"CN=eve,DC=corp6,DC=local"}]"#;
    let az_user = |id: &str, anchor: &str| {
        serde_json::json!({"kind": "AZUser", "data": {"id": id, "userPrincipalName": format!("{id}@corp6.com"), "tenantId": "t-6", "tenantName": "CORP6",
            "onPremisesImmutableId": anchor, "onPremisesSyncEnabled": true}})
    };
    let azure = serde_json::json!({"data": [
        {"kind": "AZTenant", "data": {"tenantId": "t-6", "displayName": "CORP6"}},
        az_user("az-bob", anchor), az_user("az-eve", "MyIRAFVEd2aImaq7zN3u/w=="),
        // The GUID's text order instead of its byte order: nobody.
        az_user("az-nobody", "nzo+bBt9TE6aCz8dLkxbag==")
    ], "meta": {"type": "azure", "version": 5}});
    let d = tmp("ldif-anchor");
    fs::write(d.join("corp6.ldif"), ldif).unwrap();
    fs::write(d.join("domain_users.json"), dump).unwrap();
    fs::write(d.join("azurehound.json"), azure.to_string()).unwrap();
    let b = build(&d);
    let g = &b.graph;
    let bob = g.lookup(&format!("{s}-1105")).unwrap();
    let p: serde_json::Value = serde_json::from_str(g.props(bob)).unwrap();
    assert_eq!(p["objectguid"], "9F3A3E6C-1B7D-4C4E-9A0B-3F1D2E4C5B6A");
    let synced: Vec<_> = sets(g).1.into_iter().filter(|e| e.2 == "SyncedToEntraUser").map(|e| (e.0, e.1)).collect();
    assert_eq!(synced, [(format!("{s}-1105"), "AZ-BOB".to_string()), (format!("{s}-1106"), "AZ-EVE".to_string())]);
    let _ = fs::remove_dir_all(&d);
}
