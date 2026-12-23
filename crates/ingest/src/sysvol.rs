//! Group Policy content from SYSVOL: local group membership and stored
//! passwords.
//!
//! `scripts/Export-CopperHoundSysvol.ps1` packs the relevant files of
//! `\\<domain>\SYSVOL\<domain>\Policies` into one JSON file:
//! `{"meta": {"type": "copperhound-sysvol", "version": 1, "collected": "<RFC 3339>"},
//! "data": [{"gpo": "{31B2F340-…}", "path": "Machine/Preferences/Groups/Groups.xml", "content": "…"}]}`.
//!
//! What is read:
//!
//! * **Local groups** (`Machine/Preferences/Groups/Groups.xml`, Group Policy
//!   Preferences, and `Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`,
//!   Restricted Groups): principals added to the computers' Administrators,
//!   Remote Desktop Users, Distributed COM Users or Remote Management Users
//!   become `AdminTo`, `CanRDP`, `ExecuteDCOM` or `CanPSRemote` edges to every
//!   computer under the containers the GPO is linked to. This is the rule
//!   SharpHound uses for its `GPOChanges`: block inheritance, security
//!   filtering, WMI filters and loopback are not evaluated. Preference items
//!   that are disabled, delete the group, or use item-level targeting are left
//!   out (targeting may limit them to some computers). Members are matched by
//!   SID; names without a SID are counted and dropped.
//! * **Stored passwords**: any Preferences XML (users, services, scheduled
//!   tasks, drive maps, data sources) with a non-empty `cpassword`. The key is
//!   public (MS14-025), so every authenticated user can decrypt it. The GPO
//!   gets the `gpppassword` flag; the password itself is never read or kept.
//!
//! Files are matched to GPO nodes by the folder name in the GPO's `gpcpath`
//! property (the GPO's `cn`, not its object GUID).

use crate::ldap::ldif::{utf16_bom, utf16_text};
use ahash::{AHashMap, AHashSet};
use ch_model::{ek, flags, NodeKind};
use ch_store::{Edge, Graph};
use serde::Deserialize;

pub const META_TYPE: &str = "copperhound-sysvol";
/// Source format name in the ingest manifest.
pub const FORMAT: &str = "sysvol";
/// Largest export read.
pub const MAX_BYTES: u64 = 512 << 20;

/// Local groups that give rights, by well-known SID, with their edge kind.
const LOCAL_GROUPS: &[(&str, &str, u16)] = &[
    ("S-1-5-32-544", "administrators", ek::ADMIN_TO),
    ("S-1-5-32-555", "remote desktop users", ek::CAN_RDP),
    ("S-1-5-32-562", "distributed com users", ek::EXECUTE_DCOM),
    ("S-1-5-32-580", "remote management users", ek::CAN_PSREMOTE),
];

fn group_by_sid(sid: &str) -> Option<u16> {
    LOCAL_GROUPS.iter().find(|g| g.0.eq_ignore_ascii_case(sid.trim())).map(|g| g.2)
}

fn group_by_name(name: &str) -> Option<u16> {
    let n = name.trim().to_ascii_lowercase();
    let n = n.strip_suffix(" (built-in)").unwrap_or(&n).trim();
    LOCAL_GROUPS.iter().find(|g| g.1 == n).map(|g| g.2)
}

#[derive(Deserialize)]
struct File {
    data: Vec<Entry>,
    #[serde(default)]
    meta: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Entry {
    gpo: String,
    path: String,
    content: String,
}

/// What one GPO's files say.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct GpoContent {
    /// `(member SID, edge kind)`.
    pub members: Vec<(String, u16)>,
    /// Members named without a SID.
    pub unresolved: u64,
    /// Preference items left out: disabled, deleting, or targeted.
    pub skipped: u64,
    /// A non-empty `cpassword` in any Preferences file.
    pub cpassword: bool,
}

/// One export: GPO folder name (`{GUID}`, upper case) → content.
#[derive(Debug, Default, Clone)]
pub struct Export {
    pub source: u32,
    /// The exported domain (`meta.domain`, DNS name, upper case). The default
    /// GPOs have the same folder name in every domain, so files are matched
    /// to GPOs of this domain only.
    pub domain: Option<String>,
    /// When it was exported (`meta.collected`, ISO 8601 UTC; sorts as text).
    pub collected: Option<String>,
    pub gpos: AHashMap<String, GpoContent>,
    pub errors: Vec<String>,
}

/// Whether the start of a JSON file is a SYSVOL export.
pub fn sniff(head: &[u8]) -> bool {
    // Only the top-level `meta` object is looked at: a collector file may hold
    // the words in a description. The export script writes it first.
    let h = &head[..head.len().min(4096)];
    let h = String::from_utf8_lossy(h.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(h));
    let after = |s: &str, t: &str| s.trim_start().strip_prefix(t).map(str::to_string);
    let Some(meta) = after(&h, "{").and_then(|s| after(&s, "\"meta\"")).and_then(|s| after(&s, ":")).and_then(|s| after(&s, "{")) else { return false };
    meta.split('}').next().is_some_and(|m| m.contains(META_TYPE))
}

/// Whether the end of a JSON file is a SYSVOL export's: `meta` comes last in a
/// file that another tool sorted or rewrote.
fn sniff_tail(tail: &[u8]) -> bool {
    let t = String::from_utf8_lossy(tail);
    let Some(at) = t.rfind("\"meta\"") else { return false };
    // Inside a string the quotes would be escaped.
    if t[..at].ends_with('\\') {
        return false;
    }
    let Some(meta) = t[at + 6..].trim_start().strip_prefix(':').and_then(|s| s.trim_start().strip_prefix('{')) else { return false };
    let Some((meta, rest)) = meta.split_once('}') else { return false };
    rest.trim() == "}" && meta.contains(META_TYPE)
}

pub fn sniff_file(path: &std::path::Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return false };
    let mut head = Vec::with_capacity(4096);
    if (&mut f).take(4096).read_to_end(&mut head).is_err() {
        return false;
    }
    let utf16 = utf16_bom(&head).is_some();
    if sniff(&if utf16 { utf16_text(&head) } else { head.clone() }) {
        return true;
    }
    let Ok(len) = f.metadata().map(|m| m.len()) else { return false };
    let mut tail = Vec::with_capacity(4096);
    if utf16 {
        tail.extend_from_slice(&head[..2]); // the byte order
    }
    // At a whole UTF-16 unit.
    let read = f.seek(SeekFrom::Start(len.saturating_sub(4096) & !1)).is_ok() && f.take(4096).read_to_end(&mut tail).is_ok();
    read && sniff_tail(&if utf16 { utf16_text(&tail) } else { tail })
}

pub fn read(path: &std::path::Path) -> Result<Export, String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > MAX_BYTES {
        return Err(format!("SYSVOL export larger than {MAX_BYTES} bytes"));
    }
    parse(&std::fs::read(path).map_err(|e| e.to_string())?)
}

pub fn parse(bytes: &[u8]) -> Result<Export, String> {
    let utf8 = utf16_bom(bytes).map(|_| utf16_text(bytes));
    let bytes = utf8.as_deref().unwrap_or(bytes);
    let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let f: File = serde_json::from_slice(b).map_err(|e| e.to_string())?;
    let ty = f.meta.as_ref().and_then(|m| m.get("type")).and_then(|t| t.as_str()).unwrap_or("");
    if !ty.eq_ignore_ascii_case(META_TYPE) {
        return Err(format!("meta.type must be '{META_TYPE}'"));
    }
    let domain = f
        .meta
        .as_ref()
        .and_then(|m| m.get("domain"))
        .and_then(|d| d.as_str())
        .map(|d| d.trim().trim_end_matches('.').to_ascii_uppercase())
        .filter(|d| !d.is_empty());
    let collected = f.meta.as_ref().and_then(|m| m.get("collected")).and_then(|c| c.as_str()).map(str::to_string);
    let mut out = Export { domain, collected, ..Export::default() };
    for e in &f.data {
        let gpo = e.gpo.trim().to_ascii_uppercase();
        let path = e.path.replace('\\', "/").to_ascii_lowercase();
        let c = out.gpos.entry(gpo.clone()).or_default();
        let res = if path.ends_with("machine/microsoft/windows nt/secedit/gpttmpl.inf") {
            gpttmpl(&e.content, c);
            Ok(())
        } else if path.contains("/preferences/") && path.ends_with(".xml") {
            preferences(&e.content, path.starts_with("machine/preferences/groups/"), c)
        } else {
            Ok(())
        };
        if let Err(err) = res {
            out.errors.push(format!("{gpo} {}: {err}", e.path));
        }
    }
    for c in out.gpos.values_mut() {
        c.members.sort();
        c.members.dedup();
    }
    Ok(out)
}

/// `*S-1-5-…` → SID; a bare name → `None`.
fn inf_sid(s: &str) -> Option<String> {
    s.trim().strip_prefix('*').map(|x| x.trim().to_ascii_uppercase()).filter(|x| x.starts_with("S-1-"))
}

/// `[Group Membership]` of a security template: `<group>__Members = a,b`
/// (members of a local group) and `<principal>__Memberof = g1,g2` (groups a
/// principal is added to).
fn gpttmpl(text: &str, c: &mut GpoContent) {
    let mut in_section = false;
    for line in text.lines() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.starts_with('[') {
            in_section = l.eq_ignore_ascii_case("[Group Membership]");
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((left, right)) = l.split_once('=') else { continue };
        let left = left.trim();
        let items = right.split(',').map(str::trim).filter(|x| !x.is_empty());
        if let Some(group) = left.strip_suffix("__Members").or_else(|| left.strip_suffix("__members")) {
            let Some(kind) = inf_sid(group).and_then(|s| group_by_sid(&s)) else { continue };
            for m in items {
                match inf_sid(m) {
                    Some(sid) => c.members.push((sid, kind)),
                    None => c.unresolved += 1,
                }
            }
        } else if let Some(member) = left.strip_suffix("__Memberof").or_else(|| left.strip_suffix("__memberof")) {
            let kinds: Vec<u16> = items.filter_map(|g| inf_sid(g).and_then(|s| group_by_sid(&s))).collect();
            if kinds.is_empty() {
                continue;
            }
            match inf_sid(member) {
                Some(sid) => c.members.extend(kinds.into_iter().map(|k| (sid.clone(), k))),
                None => c.unresolved += 1,
            }
        }
    }
}

/// A Preferences XML file: `cpassword` anywhere; for the machine's
/// `Groups.xml`, local group members.
fn preferences(text: &str, groups: bool, c: &mut GpoContent) -> Result<(), String> {
    let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    if doc.descendants().any(|n| n.attribute("cpassword").is_some_and(|p| !p.trim().is_empty())) {
        c.cpassword = true;
    }
    if !groups {
        return Ok(());
    }
    for g in doc.descendants().filter(|n| n.has_tag_name("Group")) {
        let Some(p) = g.children().find(|n| n.has_tag_name("Properties")) else { continue };
        let kind = p
            .attribute("groupSid")
            .filter(|s| !s.trim().is_empty())
            .and_then(group_by_sid)
            .or_else(|| p.attribute("groupName").and_then(group_by_name))
            .or_else(|| g.attribute("name").and_then(group_by_name));
        let Some(kind) = kind else { continue };
        let disabled = g.attribute("disabled") == Some("1");
        let deletes = p.attribute("action").is_some_and(|a| a.eq_ignore_ascii_case("D"));
        let targeted = g.children().any(|n| n.has_tag_name("Filters") && n.children().any(|f| f.is_element()));
        let members: Vec<roxmltree::Node> = p
            .descendants()
            .filter(|n| n.has_tag_name("Member") && n.attribute("action").is_none_or(|a| a.eq_ignore_ascii_case("ADD")))
            .collect();
        if disabled || deletes || targeted {
            c.skipped += 1;
            continue;
        }
        for m in members {
            match m.attribute("sid").map(str::trim).filter(|s| s.starts_with("S-1-")) {
                Some(sid) => c.members.push((sid.to_ascii_uppercase(), kind)),
                None => c.unresolved += 1,
            }
        }
    }
    Ok(())
}

/// What the exports added to a graph.
#[derive(Debug, Default)]
pub struct Applied {
    pub edges: Vec<Edge>,
    /// GPO nodes with a stored password.
    pub gpp_password: Vec<u32>,
    /// GPOs in the exports matched to GPO nodes, and not matched.
    pub gpos_matched: u64,
    pub gpos_unmatched: u64,
    /// Member SIDs with no node, plus members named without a SID.
    pub members_unresolved: u64,
    pub items_skipped: u64,
}

/// SYSVOL folder name of a GPO node, from `gpcpath`.
fn folder(g: &Graph, id: u32) -> Option<String> {
    match g.node_value(id, "gpcpath") {
        ch_store::filter::Val::Str(p) => p.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().map(|f| f.to_ascii_uppercase()).filter(|f| f.starts_with('{')),
        _ => None,
    }
}

/// A member SID as a node: the SID itself, else (well-known SIDs) as
/// SharpHound names them, `<DOMAIN>-S-1-5-11`.
fn member(g: &Graph, sid: &str, domain: Option<&str>) -> Option<u32> {
    let ok = |i: u32| matches!(g.kind(i), NodeKind::User | NodeKind::Group | NodeKind::Computer);
    g.lookup(sid).filter(|&i| ok(i)).or_else(|| domain.and_then(|d| g.lookup(&format!("{d}-{sid}"))).filter(|&i| ok(i)))
}

/// Computers under the containers a GPO is linked to (through `Contains`).
fn affected(g: &Graph, gpo: u32) -> Vec<u32> {
    let mut seen: AHashSet<u32> = AHashSet::new();
    let mut stack: Vec<u32> = Vec::new();
    let (ds, ks) = g.out_edges(gpo);
    for (&d, &k) in ds.iter().zip(ks) {
        if k == ek::GP_LINK && seen.insert(d) {
            stack.push(d);
        }
    }
    let mut out = Vec::new();
    while let Some(x) = stack.pop() {
        if g.kind(x) == NodeKind::Computer {
            out.push(x);
        }
        let (ds, ks) = g.out_edges(x);
        for (&d, &k) in ds.iter().zip(ks) {
            if k == ek::CONTAINS && seen.insert(d) {
                stack.push(d);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Match the exports to GPO nodes (by domain and folder) and derive edges. A
/// domain in several exports takes the newest one. An export without a domain only matches folder names
/// that a single domain uses.
pub fn apply(g: &Graph, exports: &[Export]) -> Applied {
    let mut r = Applied::default();
    let mut by_folder: AHashMap<String, Vec<u32>> = AHashMap::new();
    for i in (0..g.node_count() as u32).filter(|&i| g.kind(i) == NodeKind::Gpo) {
        if let Some(f) = folder(g, i) {
            by_folder.entry(f).or_default().push(i);
        }
    }
    let gpo_domain = |i: u32| match g.node_value(i, "domain") {
        ch_store::filter::Val::Str(d) => Some(d.trim().trim_end_matches('.').to_ascii_uppercase()),
        _ => None,
    };
    // An export lists only GPOs with files, so the newest export of a domain
    // stands for the whole domain: a GPO it leaves out has no files any more.
    let mut newest: AHashMap<&str, usize> = AHashMap::new();
    for (i, e) in exports.iter().enumerate() {
        if let Some(d) = e.domain.as_deref() {
            let at = newest.entry(d).or_insert(i);
            if e.collected >= exports[*at].collected {
                *at = i;
            }
        }
    }
    // (domain, folder) -> content. Without a domain a later export replaces an
    // earlier one GPO by GPO.
    let mut content: AHashMap<(Option<&str>, &str), &GpoContent> = AHashMap::new();
    for (i, e) in exports.iter().enumerate() {
        if e.domain.as_deref().is_some_and(|d| newest[d] != i) {
            continue;
        }
        for (k, c) in &e.gpos {
            content.insert((e.domain.as_deref(), k.as_str()), c);
        }
    }
    let mut keys: Vec<&(Option<&str>, &str)> = content.keys().collect();
    keys.sort();
    let mut edges: AHashSet<(u32, u32, u16)> = AHashSet::new();
    for key in keys {
        let c = content[key];
        let (dom, folder) = *key;
        let all = by_folder.get(folder).map(Vec::as_slice).unwrap_or_default();
        let gpos: Vec<u32> = match dom {
            Some(d) => all.iter().copied().filter(|&i| gpo_domain(i).as_deref() == Some(d)).collect(),
            // No domain in the export: only a folder name used in one domain.
            None => {
                let mut ds: Vec<Option<String>> = all.iter().map(|&i| gpo_domain(i)).collect();
                ds.sort();
                ds.dedup();
                if ds.len() == 1 { all.to_vec() } else { Vec::new() }
            }
        };
        if gpos.is_empty() {
            r.gpos_unmatched += 1;
            continue;
        }
        r.gpos_matched += 1;
        r.items_skipped += c.skipped;
        r.members_unresolved += c.unresolved;
        for gpo in gpos {
            if c.cpassword {
                r.gpp_password.push(gpo);
            }
            let domain = gpo_domain(gpo);
            let computers = affected(g, gpo);
            for (sid, kind) in &c.members {
                let Some(m) = member(g, sid, domain.as_deref()) else {
                    r.members_unresolved += 1;
                    continue;
                };
                for &comp in &computers {
                    if comp != m {
                        edges.insert((m, comp, *kind));
                    }
                }
            }
        }
    }
    let mut v: Vec<(u32, u32, u16)> = edges.into_iter().collect();
    v.sort_unstable();
    r.edges = v.into_iter().map(|(s, d, k)| Edge::new(s, d, k)).collect();
    r.gpp_password.sort_unstable();
    r.gpp_password.dedup();
    r
}

/// The flag set on GPOs with stored passwords.
pub const FLAG: u32 = flags::GPP_PASSWORD;

#[cfg(test)]
mod tests {
    use super::*;

    const GROUPS: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Administrators (built-in)" uid="{A}">
    <Properties action="U" newName="" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0" groupSid="S-1-5-32-544" groupName="Administrators (built-in)">
      <Members>
        <Member name="CORP\Helpdesk" action="ADD" sid="S-1-5-21-1-2-3-1201"/>
        <Member name="CORP\Old" action="REMOVE" sid="S-1-5-21-1-2-3-1202"/>
        <Member name="CORP\NoSid" action="ADD" sid=""/>
      </Members>
    </Properties>
  </Group>
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Remote Desktop Users (built-in)" uid="{B}">
    <Properties action="U" groupName="Remote Desktop Users (built-in)">
      <Members><Member name="CORP\Support" action="ADD" sid="S-1-5-21-1-2-3-1203"/></Members>
    </Properties>
    <Filters><FilterComputer bool="AND" not="0" type="NETBIOS" name="WS01"/></Filters>
  </Group>
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Distributed COM Users (built-in)" disabled="1" uid="{C}">
    <Properties action="U" groupSid="S-1-5-32-562"><Members><Member name="x" action="ADD" sid="S-1-5-21-1-2-3-1204"/></Members></Properties>
  </Group>
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="localadmin" uid="{D}">
    <Properties action="U" userName="localadmin" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"/>
  </User>
</Groups>"#;

    const INF: &str = "[Unicode]\r\nUnicode=yes\r\n[Group Membership]\r\n*S-1-5-32-544__Memberof =\r\n*S-1-5-32-544__Members = *S-1-5-21-1-2-3-512,*S-1-5-21-1-2-3-1205,CORP\\byname\r\n*S-1-5-21-1-2-3-1206__Memberof = *S-1-5-32-580,*S-1-5-21-1-2-3-999\r\n*S-1-5-21-1-2-3-1207__Members = *S-1-5-21-1-2-3-1208\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-21-1-2-3-1209\r\n";

    #[test]
    fn groups_xml_and_gpttmpl() {
        let body = serde_json::json!({"meta": {"type": META_TYPE, "version": 1}, "data": [
            {"gpo": "{aaaa}", "path": "Machine\\Preferences\\Groups\\Groups.xml", "content": GROUPS},
            {"gpo": "{AAAA}", "path": "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", "content": INF},
            {"gpo": "{BBBB}", "path": "User/Preferences/Drives/Drives.xml", "content": "<Drives><Drive><Properties cpassword=\"\" userName=\"\"/></Drive></Drives>"},
            {"gpo": "{CCCC}", "path": "Machine/Preferences/Groups/Groups.xml", "content": "<!DOCTYPE x [<!ENTITY a \"b\">]><Groups/>"}
        ]});
        let e = parse(body.to_string().as_bytes()).unwrap();
        let a = &e.gpos["{AAAA}"];
        assert_eq!(
            a.members,
            [
                ("S-1-5-21-1-2-3-1201".to_string(), ek::ADMIN_TO),
                ("S-1-5-21-1-2-3-1205".to_string(), ek::ADMIN_TO),
                ("S-1-5-21-1-2-3-1206".to_string(), ek::CAN_PSREMOTE),
                ("S-1-5-21-1-2-3-512".to_string(), ek::ADMIN_TO),
            ]
        );
        // NoSid in Groups.xml, CORP\byname in the template.
        assert_eq!(a.unresolved, 2);
        // The targeted RDP item and the disabled DCOM item.
        assert_eq!(a.skipped, 2);
        assert!(a.cpassword);
        assert!(!e.gpos["{BBBB}"].cpassword, "empty cpassword");
        assert_eq!(e.errors.len(), 1, "DTDs are refused: {:?}", e.errors);
        assert!(parse(br#"{"meta":{"type":"users"},"data":[]}"#).is_err());
        assert!(sniff(br#"{"meta":{"type":"copperhound-sysvol"}"#));
        assert!(sniff(b"\xEF\xBB\xBF{\r\n  \"meta\": {\r\n \"version\": 1, \"type\": \"copperhound-sysvol\","));
        assert!(!sniff(br#"{"data":[{"Properties":{"description":"runs copperhound-sysvol"}}],"meta":{"type":"users"}}"#));
        assert!(!sniff(br#"{"meta":{"type":"users"},"data":[{"description":"copperhound-sysvol"}]}"#));
        // `meta` last.
        assert!(sniff_tail(b"\"}],\"meta\": {\"type\": \"copperhound-sysvol\", \"version\": 1}\n}\n"));
        assert!(!sniff_tail(br#"{"data":[{"description":"copperhound-sysvol"}],"meta":{"type":"users"}}"#));
        assert!(!sniff_tail(br#"{"data":[{"meta":{"type":"copperhound-sysvol"}}]}"#), "not the top-level object");
        assert!(!sniff_tail(br#"{"description":"\"meta\":{copperhound-sysvol}}"#));
    }

    /// UTF-16 exports are recognised by a `meta` at either end, and read.
    #[test]
    fn utf16_export() {
        let meta = r#""meta":{"type":"copperhound-sysvol","domain":"corp.local"}"#;
        let data = format!(r#""data":[{{"gpo":"{{A}}","path":"machine/x.txt","content":"{}"}}]"#, "\u{e9}".repeat(9001));
        let p = std::env::temp_dir().join(format!("ch-sysvol-utf16-{}.json", std::process::id()));
        for text in [format!("{{{meta},{data}}}"), format!("{{{data},{meta}}}")] {
            for be in [false, true] {
                let bytes: Vec<u8> = std::iter::once(0xFEFF)
                    .chain(text.encode_utf16())
                    .flat_map(|u: u16| if be { u.to_be_bytes() } else { u.to_le_bytes() })
                    .collect();
                std::fs::write(&p, bytes).unwrap();
                assert!(sniff_file(&p));
                let e = read(&p).unwrap();
                assert_eq!((e.domain.as_deref(), e.gpos.len()), (Some("CORP.LOCAL"), 1));
            }
        }
        let _ = std::fs::remove_file(&p);
    }
}
