//! Group Policy local groups (SharpHound `GPOChanges` and SYSVOL exports) and
//! stored GPP passwords.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::CATALOG;
use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-4-4-4";
const SRV_OU: &str = "0000AAAA-0000-4000-8000-000000000001";
const WS_OU: &str = "0000AAAA-0000-4000-8000-000000000002";
const KIOSK_OU: &str = "0000AAAA-0000-4000-8000-000000000003";
const SRV_GPO: &str = "0000BBBB-0000-4000-8000-000000000001";
const WS_GPO: &str = "0000BBBB-0000-4000-8000-000000000002";
const WS_FOLDER: &str = "{6AC1786C-016F-11D2-945F-00C04FB984F9}";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-gpo-{name}-{}", std::process::id()));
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

fn r(id: &str, ty: &str) -> Value {
    json!({"ObjectIdentifier": id, "ObjectType": ty})
}

/// SERVERS (SRV01) and WORKSTATIONS (WS01, and KIOSK below it with WS02).
/// SharpHound reports the server GPO's local admins in `GPOChanges`; the
/// workstation GPO's settings come from SYSVOL.
fn fixture(d: &Path) {
    write(d, "g_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}, "Aces": [],
        "ChildObjects": [r(SRV_OU, "OU"), r(WS_OU, "OU")]}]));
    let user = |rid: u32, name: &str| json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(513), "Aces": [],
        "Properties": {"name": format!("{name}@CORP.LOCAL"), "enabled": true, "domainsid": D}});
    write(d, "g_users.json", "users", json!([user(1101, "SUPPORT"), user(1102, "TECH"), user(1103, "PLAIN")]));
    let group = |id: String, name: &str, members: Vec<u32>| json!({"ObjectIdentifier": id, "Aces": [],
        "Properties": {"name": format!("{name}@CORP.LOCAL"), "domainsid": D},
        "Members": members.into_iter().map(|m| r(&sid(m), "User")).collect::<Vec<_>>()});
    write(d, "g_groups.json", "groups", json!([
        group(sid(1201), "HELPDESK", vec![1102]),
        group(sid(513), "DOMAIN USERS", vec![]),
        group("CORP.LOCAL-S-1-5-11".into(), "AUTHENTICATED USERS", vec![]),
    ]));
    let computer = |rid: u32, name: &str, os: &str| json!({"ObjectIdentifier": sid(rid), "PrimaryGroupSID": sid(515), "Aces": [],
        "Properties": {"name": format!("{name}.CORP.LOCAL"), "enabled": true, "domainsid": D, "operatingsystem": os}});
    write(d, "g_computers.json", "computers", json!([
        computer(1301, "SRV01", "Windows Server 2022 Standard"),
        computer(1302, "WS01", "Windows 11 Enterprise"),
        computer(1303, "WS02", "Windows 11 Enterprise"),
    ]));
    let empty = json!({"LocalAdmins": [], "RemoteDesktopUsers": [], "DcomUsers": [], "PSRemoteUsers": [], "AffectedComputers": []});
    write(d, "g_ous.json", "ous", json!([
        {"ObjectIdentifier": SRV_OU, "Properties": {"name": "SERVERS@CORP.LOCAL", "domainsid": D}, "Aces": [],
         "ChildObjects": [r(&sid(1301), "Computer")], "Links": [{"GUID": SRV_GPO, "IsEnforced": false}],
         "GPOChanges": {"LocalAdmins": [r(&sid(1201), "Group")], "RemoteDesktopUsers": [], "DcomUsers": [], "PSRemoteUsers": [],
                        "AffectedComputers": [r(&sid(1301), "Computer")]}},
        {"ObjectIdentifier": WS_OU, "Properties": {"name": "WORKSTATIONS@CORP.LOCAL", "domainsid": D}, "Aces": [],
         "ChildObjects": [r(&sid(1302), "Computer"), r(KIOSK_OU, "OU")], "Links": [{"GUID": WS_GPO, "IsEnforced": false}], "GPOChanges": empty},
        {"ObjectIdentifier": KIOSK_OU, "Properties": {"name": "KIOSK@CORP.LOCAL", "domainsid": D}, "Aces": [],
         "ChildObjects": [r(&sid(1303), "Computer")], "Links": []},
    ]));
    write(d, "g_gpos.json", "gpos", json!([
        {"ObjectIdentifier": SRV_GPO, "Properties": {"name": "SERVER ADMINS@CORP.LOCAL", "domain": "CORP.LOCAL", "domainsid": D,
            "gpcpath": "\\\\CORP.LOCAL\\SYSVOL\\CORP.LOCAL\\POLICIES\\{11111111-2222-3333-4444-555555555555}"}, "Aces": []},
        {"ObjectIdentifier": WS_GPO, "Properties": {"name": "WORKSTATION SETTINGS@CORP.LOCAL", "domain": "CORP.LOCAL", "domainsid": D,
            "gpcpath": format!("\\\\CORP.LOCAL\\SYSVOL\\CORP.LOCAL\\POLICIES\\{WS_FOLDER}")}, "Aces": []},
    ]));
}

fn sysvol(d: &Path) {
    sysvol_for(d, Some("corp.local"));
}

/// The export, with `meta.domain` set or left out.
fn sysvol_for(d: &Path, domain: Option<&str>) {
    let groups = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{{3125E937-EB16-4b4c-9934-544FC6D24D26}}">
  <Group clsid="{{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}}" name="Remote Desktop Users (built-in)" uid="{{A}}">
    <Properties action="U" groupSid="S-1-5-32-555" groupName="Remote Desktop Users (built-in)">
      <Members><Member name="CORP\SUPPORT" action="ADD" sid="{}"/><Member name="CORP\GONE" action="ADD" sid="{D}-9999"/></Members>
    </Properties>
  </Group>
  <User clsid="{{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}}" name="kioskadmin" uid="{{B}}">
    <Properties action="U" userName="kioskadmin" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/>
  </User>
</Groups>"#,
        sid(1101)
    );
    let inf = "[Unicode]\r\nUnicode=yes\r\n[Group Membership]\r\n*S-1-5-32-544__Members = *S-1-5-11\r\n";
    let mut body = json!({"meta": {"type": "copperhound-sysvol", "version": 1, "collected": "2026-11-20T00:00:00Z"}, "data": [
        {"gpo": WS_FOLDER, "path": "Machine/Preferences/Groups/Groups.xml", "content": groups},
        {"gpo": WS_FOLDER, "path": "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", "content": inf},
        {"gpo": "{99999999-0000-0000-0000-000000000000}", "path": "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", "content": "[Group Membership]\r\n"},
    ]});
    if let Some(dom) = domain {
        body["meta"]["domain"] = json!(dom);
    }
    fs::write(d.join("sysvol.json"), body.to_string()).unwrap();
}

fn run(g: &Graph, q: &str) -> Vec<String> {
    let r = ch_query::run_with(g, q, 1000, &ch_query::Cancel::new(None)).unwrap_or_else(|e| panic!("{q}: {}", e.message));
    let mut v: Vec<String> = r.edges.iter().map(|&(s, d, k)| format!("{} -{}-> {}", g.name(s), g.edge_kind_name(k), g.name(d))).collect();
    if r.edges.is_empty() {
        v.extend(r.nodes.iter().map(|&n| g.name(n).to_string()));
    }
    v.sort();
    v.into_iter().map(|s| s.replace("@CORP.LOCAL", "").replace(".CORP.LOCAL", "")).collect()
}

fn hits(g: &Graph, id: &str) -> Vec<String> {
    run(g, CATALOG.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("no finding {id}")).query)
}

#[test]
fn gpo_changes_and_sysvol() {
    let d = dir("both");
    fixture(&d);
    sysvol(&d);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    sound::assert_sound(g);

    assert_eq!(
        run(g, "MATCH (p)-[r:AdminTo|CanRDP|ExecuteDCOM|CanPSRemote]->(c) RETURN r"),
        [
            "AUTHENTICATED USERS -AdminTo-> WS01",
            "AUTHENTICATED USERS -AdminTo-> WS02",
            "HELPDESK -AdminTo-> SRV01",
            "SUPPORT -CanRDP-> WS01",
            "SUPPORT -CanRDP-> WS02",
        ]
    );
    let s = b.post.sysvol.as_ref().expect("sysvol report");
    assert_eq!((s.gpos_matched, s.gpos_unmatched, s.local_group_edges, s.members_unresolved, s.gpp_passwords), (1, 1, 4, 1, 1), "{s:?}");
    assert_eq!(b.ingest.sources.iter().find(|x| x.file == "sysvol.json").unwrap().format, ch_analysis::coverage::SYSVOL_FORMAT);
    assert_eq!(ch_ingest::sysvol::FORMAT, ch_analysis::coverage::SYSVOL_FORMAT);

    // GPO rights feed tiers (they run after): HELPDESK administers a server.
    assert_eq!(run(g, "MATCH (n) WHERE n.tier1 AND NOT n:Computer RETURN n"), ["HELPDESK", "TECH"]);
    assert_eq!(hits(g, "gpp-passwords"), ["WORKSTATION SETTINGS"]);
    assert_eq!(hits(g, "broad-group-rights"), ["AUTHENTICATED USERS -AdminTo-> WS01", "AUTHENTICATED USERS -AdminTo-> WS02"]);
    assert!(ch_analysis::coverage::gaps(g).iter().all(|gap| gap.source.id != "sysvol"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn without_sysvol() {
    let d = dir("none");
    fixture(&d);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    let g = &b.graph;
    assert!(b.post.sysvol.is_none());
    assert_eq!(run(g, "MATCH (p)-[r:AdminTo|CanRDP]->(c) RETURN r"), ["HELPDESK -AdminTo-> SRV01"], "GPOChanges alone");
    let gaps = ch_analysis::coverage::gaps(g);
    let gap = gaps.iter().find(|gap| gap.source.id == "sysvol").expect("sysvol reported");
    assert_eq!(gap.findings.iter().map(|f| f.id).collect::<Vec<_>>(), ["gpp-passwords"]);
    sound::assert_sound(g);
    let _ = fs::remove_dir_all(&d);
}

/// GPOChanges edges are not owned by the OU's record (it is not an endpoint):
/// a newer collection of the OU does not remove them; removing the older file
/// does. (Owning them by the computer would let a newer collection of one OU
/// drop edges that a parent OU's GPOs still give.)
#[test]
fn gpo_changes_stay_until_their_file_goes() {
    let d = dir("newer");
    fixture(&d);
    let newer = json!({"data": [{"ObjectIdentifier": SRV_OU, "Properties": {"name": "SERVERS@CORP.LOCAL", "domainsid": D}, "Aces": [],
        "ChildObjects": [r(&sid(1301), "Computer")], "Links": [],
        "GPOChanges": {"LocalAdmins": [], "RemoteDesktopUsers": [], "DcomUsers": [], "PSRemoteUsers": [], "AffectedComputers": [r(&sid(1301), "Computer")]}}],
        "meta": {"type": "ous", "count": 1, "version": 6, "collected": "2026-12-01T00:00:00Z"}});
    fs::write(d.join("20261201000000_ous.json"), newer.to_string()).unwrap();
    // The fixture's OU file carries no time; give it an older one.
    fs::rename(d.join("g_ous.json"), d.join("20261101000000_ous.json")).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(run(&b.graph, "MATCH (p)-[r:AdminTo]->(c) RETURN r"), ["HELPDESK -AdminTo-> SRV01"]);
    fs::remove_file(d.join("20261101000000_ous.json")).unwrap();
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert!(run(&b.graph, "MATCH (p)-[r:AdminTo]->(c) RETURN r").is_empty());
    let _ = fs::remove_dir_all(&d);
}

/// The default GPOs use the same folder name in every domain: an export
/// applies to its own domain's GPO only, and one without a domain to none of
/// them.
#[test]
fn sysvol_matches_by_domain() {
    let other = |d: &Path| {
        write(d, "g_other.json", "gpos", json!([{"ObjectIdentifier": "0000CCCC-0000-4000-8000-000000000001",
            "Properties": {"name": "WORKSTATION SETTINGS@OTHER.LOCAL", "domain": "OTHER.LOCAL", "domainsid": "S-1-5-21-5-5-5",
                "gpcpath": format!("//OTHER.LOCAL/SYSVOL/OTHER.LOCAL/POLICIES/{WS_FOLDER}")}, "Aces": []}]));
    };
    let d = dir("domains");
    fixture(&d);
    other(&d);
    sysvol(&d);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(hits(&b.graph, "gpp-passwords"), ["WORKSTATION SETTINGS"], "not OTHER.LOCAL's GPO");
    assert_eq!(b.post.sysvol.as_ref().unwrap().gpos_matched, 1);
    let total: u64 = fs::read_dir(&d).unwrap().flatten().map(|e| e.metadata().unwrap().len()).sum();
    assert_eq!(b.ingest.bytes, total, "every input file counts, the SYSVOL export included");
    let _ = fs::remove_dir_all(&d);

    let d = dir("nodomain");
    fixture(&d);
    other(&d);
    sysvol_for(&d, None);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert!(hits(&b.graph, "gpp-passwords").is_empty());
    let s = b.post.sysvol.as_ref().unwrap();
    assert_eq!((s.gpos_matched, s.gpos_unmatched, s.local_group_edges), (0, 2, 0), "{s:?}");
    let _ = fs::remove_dir_all(&d);
}
