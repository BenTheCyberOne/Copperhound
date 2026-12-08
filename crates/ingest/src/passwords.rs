//! Password audit results from DSInternals `Test-PasswordQuality`.
//!
//! Two forms are read, both as DSInternals writes them:
//!
//! * the text report (`Test-PasswordQuality ... | Out-File report.txt`,
//!   UTF-8 or UTF-16), headed `Active Directory Password Quality Report`;
//! * the result object as JSON (`... | ConvertTo-Json -Depth 3`): an object
//!   with `ClearTextPassword`, `LMHash`, `EmptyPassword`, `WeakPassword`,
//!   `SamAccountNameAsPassword`, `DefaultComputerPassword` and
//!   `DuplicatePasswordGroups` (plus checks CopperHound reads from the
//!   directory itself, which are ignored).
//!
//! Accounts are named `NETBIOS\samAccountName`. The JSON may carry a
//! `CopperHound` object written by `scripts/Export-CopperHoundPasswords.ps1`
//! with the SID of every listed account (`Sids`), the audited domains
//! (`Domains`: NetBIOS name → domain SID) and the audit time (`Collected`);
//! with it accounts are matched by SID. Otherwise an account is matched by its
//! domain's NetBIOS name (the domain's `netbios` property, else the first label
//! of its DNS name) and `samaccountname`, and only when exactly one account
//! matches. Unmatched names are counted and dropped.
//!
//! Nothing secret is read or kept: the reports hold account names only, never
//! hashes or passwords. Matched accounts get flags ([`ch_model::flags`]
//! `WEAK_PASSWORD`, `EMPTY_PASSWORD`, `LM_HASH`, `REVERSIBLE_PASSWORD`) and
//! accounts with the same password get `SharedPassword` edges both ways.
//!
//! When several audits cover the same domain, the newest one decides for that
//! domain (time from `CopperHound.Collected`, else the file's modification
//! time), so a fixed password does not stay flagged from an older audit.

use ahash::{AHashMap, AHashSet};
use ch_model::{flags, NodeKind};
use ch_store::{Edge, Graph};
use serde_json::Value;

/// Groups of at most this many accounts get an edge between every pair;
/// larger groups are linked through one member outside Tier Zero (the hub)
/// plus direct edges between each Tier Zero member and every other member,
/// so every pair with a Tier Zero account is still one hop.
pub const FULL_GROUP: usize = 16;

/// Source format name in the ingest manifest.
pub const FORMAT: &str = "password-audit";

/// Largest audit file read (a report lists account names only).
pub const MAX_BYTES: u64 = 256 << 20;

/// One audit file.
#[derive(Debug, Default, Clone)]
pub struct Audit {
    /// Ingest source id.
    pub source: u32,
    /// Audit time (unix seconds), when known.
    pub time: Option<i64>,
    /// `NETBIOS\sam` names (upper case) per list.
    pub weak: Vec<String>,
    pub empty: Vec<String>,
    pub lm: Vec<String>,
    pub reversible: Vec<String>,
    pub shared: Vec<Vec<String>>,
    /// Name (upper case) → SID, from the `CopperHound` block.
    pub sids: AHashMap<String, String>,
    /// Audited domains: NetBIOS name (upper case) → domain SID.
    pub domains: Vec<(String, String)>,
}

impl Audit {
    fn names(&self) -> impl Iterator<Item = &String> {
        self.weak.iter().chain(&self.empty).chain(&self.lm).chain(&self.reversible).chain(self.shared.iter().flatten())
    }
}

/// UTF-8 or UTF-16 (with BOM) text; `None` when it is not text.
pub fn decode(b: &[u8]) -> Option<String> {
    if let Some(r) = b.strip_prefix(&[0xFF, 0xFE]) {
        return String::from_utf16(&r.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect::<Vec<_>>()).ok();
    }
    if let Some(r) = b.strip_prefix(&[0xFE, 0xFF]) {
        return String::from_utf16(&r.as_chunks::<2>().0.iter().map(|&c| u16::from_be_bytes(c)).collect::<Vec<_>>()).ok();
    }
    let r = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    std::str::from_utf8(r).ok().map(str::to_string)
}

const REPORT_TITLE: &str = "Active Directory Password Quality Report";
const JSON_KEYS: &[&str] = &["\"WeakPassword\"", "\"DuplicatePasswordGroups\"", "\"EmptyPassword\"", "\"LMHash\""];

/// Whether the start of a file (up to 64 KiB) is a DSInternals password
/// quality report or result.
pub fn sniff(head: &[u8]) -> bool {
    // A truncated UTF-16 head may end mid code unit.
    let head = if head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]) { &head[..head.len() & !1] } else { head };
    let text = match decode(head) {
        Some(t) => t,
        // Cut inside a UTF-8 sequence: keep the valid prefix.
        None => match std::str::from_utf8(head.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(head)) {
            Ok(t) => t.to_string(),
            Err(e) => String::from_utf8_lossy(&head[..e.valid_up_to()]).into_owned(),
        },
    };
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with(REPORT_TITLE) {
        return true;
    }
    // `ClearTextPassword` is the result's first field and DSInternals' own
    // name; otherwise two of its other list names.
    t.starts_with('{') && (t.contains("\"ClearTextPassword\"") || JSON_KEYS.iter().filter(|k| t.contains(*k)).count() >= 2)
}

/// [`sniff`] on the first 64 KiB of a file.
pub fn sniff_file(path: &std::path::Path) -> bool {
    use std::io::Read;
    let Ok(f) = std::fs::File::open(path) else { return false };
    let mut head = Vec::with_capacity(1 << 16);
    f.take(1 << 16).read_to_end(&mut head).is_ok() && sniff(&head)
}

/// Read and parse an audit file.
pub fn read(path: &std::path::Path) -> Result<Audit, String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > MAX_BYTES {
        return Err(format!("password audit larger than {MAX_BYTES} bytes"));
    }
    parse(&std::fs::read(path).map_err(|e| e.to_string())?)
}

/// Parse a report or JSON result.
pub fn parse(bytes: &[u8]) -> Result<Audit, String> {
    let text = decode(bytes).ok_or("not UTF-8 or UTF-16 text")?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).map_err(|e| e.to_string())?;
        parse_json(&v)
    } else if t.starts_with(REPORT_TITLE) {
        Ok(parse_text(t))
    } else {
        Err("not a DSInternals password quality report".into())
    }
}

fn norm(name: &str) -> Option<String> {
    let n = name.trim();
    (n.contains('\\') && !n.ends_with('\\')).then(|| n.to_uppercase())
}

/// Which list a report heading (or JSON key) feeds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum List {
    Weak,
    Empty,
    Lm,
    Reversible,
    Shared,
}

fn heading_list(h: &str) -> Option<List> {
    let h = h.to_ascii_lowercase();
    Some(if h.contains("reversible encryption") {
        List::Reversible
    } else if h.contains("lm hashes") {
        List::Lm
    } else if h.contains("no password set") {
        List::Empty
    } else if h.contains("found in the dictionary") || h.contains("samaccountname as password") || h.contains("default passwords") {
        List::Weak
    } else if h.contains("same passwords") {
        List::Shared
    } else {
        return None;
    })
}

fn push(a: &mut Audit, l: List, name: String) {
    match l {
        List::Weak => a.weak.push(name),
        List::Empty => a.empty.push(name),
        List::Lm => a.lm.push(name),
        List::Reversible => a.reversible.push(name),
        List::Shared => {}
    }
}

/// The text report: a heading line per check (no indent, ends with `:`), then
/// accounts indented by two spaces; duplicate groups are `Group n:` lines with
/// their accounts indented further.
fn parse_text(t: &str) -> Audit {
    let mut a = Audit::default();
    let mut cur: Option<List> = None;
    for line in t.lines() {
        let indented = line.starts_with(' ') || line.starts_with('\t');
        let s = line.trim();
        if s.is_empty() || s.starts_with("---") || s == REPORT_TITLE {
            continue;
        }
        if !indented {
            cur = if s.ends_with(':') { heading_list(s) } else { None };
            continue;
        }
        match cur {
            Some(List::Shared) => {
                if s.to_ascii_lowercase().starts_with("group ") && s.ends_with(':') {
                    a.shared.push(Vec::new());
                } else if let (Some(n), Some(g)) = (norm(s), a.shared.last_mut()) {
                    g.push(n);
                }
            }
            Some(l) => {
                if let Some(n) = norm(s) {
                    push(&mut a, l, n);
                }
            }
            None => {}
        }
    }
    a
}

/// Strings of a JSON list; PowerShell 5.1 sometimes wraps arrays as
/// `{"value": [...], "Count": n}`.
fn strings(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::Array(xs) => xs
            .iter()
            .filter_map(|x| match x {
                Value::String(s) if s.starts_with("System.Collections") => Some(Err(format!("a list was cut off as \"{s}\": export with ConvertTo-Json -Depth 3"))),
                Value::String(s) => norm(s).map(Ok),
                _ => None,
            })
            .collect(),
        Value::Object(m) => m.iter().find(|(k, _)| k.eq_ignore_ascii_case("value")).map(|(_, x)| strings(x)).unwrap_or(Ok(Vec::new())),
        Value::String(s) if s.starts_with("System.Collections") => Err(format!("a list was cut off as \"{s}\": export with ConvertTo-Json -Depth 3")),
        Value::String(s) => Ok(norm(s).into_iter().collect()),
        _ => Ok(Vec::new()),
    }
}

fn parse_json(v: &Value) -> Result<Audit, String> {
    let m = v.as_object().ok_or("expected a JSON object")?;
    let get = |k: &str| m.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, x)| x);
    let mut a = Audit::default();
    for (key, l) in [
        ("ClearTextPassword", List::Reversible),
        ("LMHash", List::Lm),
        ("EmptyPassword", List::Empty),
        ("WeakPassword", List::Weak),
        ("SamAccountNameAsPassword", List::Weak),
        ("DefaultComputerPassword", List::Weak),
    ] {
        if let Some(x) = get(key) {
            for n in strings(x)? {
                push(&mut a, l, n);
            }
        }
    }
    if let Some(groups) = get("DuplicatePasswordGroups") {
        let list = match groups {
            Value::Object(o) => o.iter().find(|(k, _)| k.eq_ignore_ascii_case("value")).map(|(_, x)| x.clone()).unwrap_or(Value::Null),
            x => x.clone(),
        };
        if let Value::Array(gs) = list {
            for g in &gs {
                a.shared.push(strings(g)?);
            }
        }
    }
    if let Some(Value::Object(ch)) = get("CopperHound") {
        let cg = |k: &str| ch.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, x)| x);
        a.time = cg("Collected").and_then(Value::as_str).and_then(crate::merge::parse_rfc3339);
        if let Some(Value::Object(s)) = cg("Sids") {
            for (name, sid) in s {
                if let (Some(n), Some(sid)) = (norm(name), sid.as_str()) {
                    a.sids.insert(n, sid.trim().to_ascii_uppercase());
                }
            }
        }
        if let Some(Value::Object(d)) = cg("Domains") {
            for (nb, sid) in d {
                if let Some(sid) = sid.as_str() {
                    a.domains.push((nb.trim().to_uppercase(), sid.trim().to_ascii_uppercase()));
                }
            }
        }
    }
    Ok(a)
}

/// What the audits added to a graph.
#[derive(Debug, Default)]
pub struct Resolved {
    /// `(node, flag bits)` to set.
    pub flags: Vec<(u32, u32)>,
    pub edges: Vec<Edge>,
    /// Distinct accounts matched.
    pub matched: u64,
    /// Distinct names not matched to exactly one account.
    pub unmatched: u64,
    /// Accounts left out because a newer audit covers their domain.
    pub superseded: u64,
}

/// Upper-case `samaccountname` of a user or computer: the property, else the
/// name before `@` (users) or the first DNS label plus `$` (computers).
fn sam(g: &Graph, id: u32) -> String {
    if let ch_store::filter::Val::Str(s) = g.node_value(id, "samaccountname") {
        if !s.is_empty() {
            return s.to_uppercase();
        }
    }
    let n = g.name(id);
    match g.kind(id) {
        NodeKind::Computer => format!("{}$", n.split('.').next().unwrap_or(n)).to_uppercase(),
        _ => n.split('@').next().unwrap_or(n).to_uppercase(),
    }
}

/// Match the audits to the graph. `times[i]` is the time of `audits[i]`
/// (its own, else the file time); later index wins a tie.
pub fn resolve(g: &Graph, audits: &[Audit], times: &[Option<i64>]) -> Resolved {
    let mut r = Resolved::default();
    if audits.is_empty() {
        return r;
    }
    // Domains by NetBIOS name.
    let domains: Vec<u32> = (0..g.node_count() as u32).filter(|&i| g.kind(i) == NodeKind::Domain).collect();
    let mut by_netbios: AHashMap<String, Vec<u32>> = AHashMap::new();
    for &d in &domains {
        if let Some(nb) = crate::postprocess::netbios_name(g, d) {
            by_netbios.entry(nb.to_uppercase()).or_default().push(d);
        }
    }
    // Names wanted per domain, so only those domains' accounts are read.
    let mut wanted: AHashSet<u32> = AHashSet::new();
    let domain_of_name = |a: &Audit, nb: &str| -> Option<u32> {
        if let Some((_, sid)) = a.domains.iter().find(|(n, _)| n == nb) {
            return g.lookup(sid).filter(|&d| g.kind(d) == NodeKind::Domain);
        }
        match by_netbios.get(nb).map(Vec::as_slice) {
            Some([d]) => Some(*d),
            _ => None,
        }
    };
    for a in audits {
        for n in a.names() {
            if let Some((nb, _)) = n.split_once('\\') {
                if let Some(d) = domain_of_name(a, nb) {
                    wanted.insert(d);
                }
            }
        }
    }
    let mut by_sam: AHashMap<(u32, String), Vec<u32>> = AHashMap::new();
    if !wanted.is_empty() {
        for i in 0..g.node_count() as u32 {
            if !matches!(g.kind(i), NodeKind::User | NodeKind::Computer) {
                continue;
            }
            if let Some(d) = crate::postprocess::domain_of(g, i).filter(|d| wanted.contains(d)) {
                by_sam.entry((d, sam(g, i))).or_default().push(i);
            }
        }
    }
    let account = |a: &Audit, name: &str| -> Option<u32> {
        if let Some(sid) = a.sids.get(name) {
            return g.lookup(sid).filter(|&i| matches!(g.kind(i), NodeKind::User | NodeKind::Computer));
        }
        let (nb, s) = name.split_once('\\')?;
        let d = domain_of_name(a, nb)?;
        match by_sam.get(&(d, s.to_string())).map(Vec::as_slice) {
            Some([i]) => Some(*i),
            _ => None,
        }
    };

    // Resolve each audit, and the domains it covers.
    struct Res {
        names: AHashMap<String, u32>,
        covers: AHashSet<u32>,
    }
    let mut unmatched: AHashSet<&str> = AHashSet::new();
    let res: Vec<Res> = audits
        .iter()
        .map(|a| {
            let mut names = AHashMap::new();
            let mut covers: AHashSet<u32> = a.domains.iter().filter_map(|(_, sid)| g.lookup(sid)).filter(|&d| g.kind(d) == NodeKind::Domain).collect();
            for n in a.names() {
                match account(a, n) {
                    Some(i) => {
                        if let Some(d) = crate::postprocess::domain_of(g, i) {
                            covers.insert(d);
                        }
                        names.insert(n.clone(), i);
                    }
                    None => {
                        // Still an account of that domain: the audit covers it.
                        if let Some(d) = n.split_once('\\').and_then(|(nb, _)| domain_of_name(a, nb)) {
                            covers.insert(d);
                        }
                        unmatched.insert(n.as_str());
                    }
                }
            }
            Res { names, covers }
        })
        .collect();
    r.unmatched = unmatched.len() as u64;

    // The newest audit per domain.
    let mut newest: AHashMap<u32, usize> = AHashMap::new();
    for (i, x) in res.iter().enumerate() {
        for &d in &x.covers {
            let e = newest.entry(d).or_insert(i);
            if (times[i], i) >= (times[*e], *e) {
                *e = i;
            }
        }
    }
    let mut superseded: AHashSet<u32> = AHashSet::new();
    let mut kept: AHashSet<u32> = AHashSet::new();
    let mut fl: AHashMap<u32, u32> = AHashMap::new();
    let mut pairs: AHashSet<(u32, u32)> = AHashSet::new();
    for (i, (a, x)) in audits.iter().zip(&res).enumerate() {
        let keep = |id: u32| crate::postprocess::domain_of(g, id).is_none_or(|d| newest.get(&d) == Some(&i));
        let mut take = |n: &String| -> Option<u32> {
            let id = *x.names.get(n)?;
            if keep(id) {
                kept.insert(id);
                Some(id)
            } else {
                superseded.insert(id);
                None
            }
        };
        for (list, f) in [(&a.weak, flags::WEAK_PASSWORD), (&a.empty, flags::EMPTY_PASSWORD), (&a.lm, flags::LM_HASH), (&a.reversible, flags::REVERSIBLE_PASSWORD)] {
            for n in list {
                if let Some(id) = take(n) {
                    *fl.entry(id).or_default() |= f;
                }
            }
        }
        for group in &a.shared {
            let mut m: Vec<u32> = group.iter().filter_map(&mut take).collect();
            m.sort_unstable();
            m.dedup();
            if m.len() < 2 {
                continue;
            }
            if m.len() <= FULL_GROUP {
                for &p in &m {
                    for &q in &m {
                        if p != q {
                            pairs.insert((p, q));
                        }
                    }
                }
            } else {
                // A hub outside Tier Zero, so every other member outside it
                // shares an edge with one too.
                let hub = m.iter().copied().find(|&x| !g.has_flag(x, flags::TIER0)).unwrap_or(m[0]);
                for &p in m.iter().filter(|&&p| p != hub) {
                    pairs.insert((hub, p));
                    pairs.insert((p, hub));
                }
                for &t in m.iter().filter(|&&t| g.has_flag(t, flags::TIER0)) {
                    for &p in &m {
                        if p != t {
                            pairs.insert((t, p));
                            pairs.insert((p, t));
                        }
                    }
                }
            }
        }
    }
    r.matched = kept.len() as u64;
    r.superseded = superseded.difference(&kept).count() as u64;
    let k = ch_model::builtin_edge_kind("SharedPassword").expect("built-in edge kind");
    let mut pairs: Vec<(u32, u32)> = pairs.into_iter().collect();
    pairs.sort_unstable();
    r.edges = pairs.into_iter().map(|(p, q)| Edge::new(p, q, k)).collect();
    let mut flv: Vec<(u32, u32)> = fl.into_iter().collect();
    flv.sort_unstable();
    r.flags = flv;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = "Active Directory Password Quality Report\r\n----------------------------------------\r\n\r\nPasswords of these accounts are stored using reversible encryption:\r\n  CORP\\april\r\n\r\nLM hashes of passwords of these accounts are present:\r\n\r\nThese accounts have no password set:\r\n  CORP\\guest\r\n\r\nPasswords of these accounts have been found in the dictionary:\r\n  CORP\\bob\r\n  CORP\\carol\r\n\r\nThese groups of accounts have the same passwords:\r\n  Group 1:\r\n    CORP\\bob\r\n    CORP\\dave\r\n  Group 2:\r\n    CORP\\erin\r\n    CORP\\frank\r\n    CORP\\gina\r\n\r\nThese user accounts have the SamAccountName as password:\r\n  CORP\\hank\r\n\r\nThese computer accounts have default passwords:\r\n  CORP\\OLDPC$\r\n\r\nKerberos AES keys are missing from these accounts:\r\n  CORP\\ivan\r\n\r\nPasswords of these accounts will never expire:\r\n  CORP\\bob\r\n";

    #[test]
    fn text_report() {
        let a = parse(REPORT.as_bytes()).unwrap();
        assert_eq!(a.reversible, ["CORP\\APRIL"]);
        assert!(a.lm.is_empty());
        assert_eq!(a.empty, ["CORP\\GUEST"]);
        assert_eq!(a.weak, ["CORP\\BOB", "CORP\\CAROL", "CORP\\HANK", "CORP\\OLDPC$"]);
        assert_eq!(a.shared, vec![vec!["CORP\\BOB", "CORP\\DAVE"], vec!["CORP\\ERIN", "CORP\\FRANK", "CORP\\GINA"]]);
        assert!(sniff(REPORT.as_bytes()));
        // PowerShell 5.1 `Out-File` writes UTF-16 LE with a BOM.
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(REPORT.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(sniff(&utf16[..301]));
        assert_eq!(parse(&utf16).unwrap().weak, a.weak);
    }

    #[test]
    fn json_result() {
        let j = r#"{"ClearTextPassword":[],"LMHash":["CORP\\old"],"EmptyPassword":[],"WeakPassword":{"value":["CORP\\bob"],"Count":1},
            "SamAccountNameAsPassword":[],"DefaultComputerPassword":["CORP\\PC1$"],"AESKeysMissing":["CORP\\x"],
            "DuplicatePasswordGroups":[["CORP\\a","CORP\\b"]],
            "CopperHound":{"Collected":"2026-11-01T00:00:00Z","Sids":{"CORP\\bob":"s-1-5-21-1-2-3-1105"},"Domains":{"CORP":"S-1-5-21-1-2-3"}}}"#;
        assert!(sniff(j.as_bytes()));
        // `ConvertTo-Json | Out-File` on PowerShell 5.1: UTF-16 LE.
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(j.encode_utf16().flat_map(u16::to_le_bytes));
        assert!(sniff(&utf16));
        assert_eq!(parse(&utf16).unwrap().weak, ["CORP\\BOB", "CORP\\PC1$"]);
        let a = parse(j.as_bytes()).unwrap();
        assert_eq!(a.lm, ["CORP\\OLD"]);
        assert_eq!(a.weak, ["CORP\\BOB", "CORP\\PC1$"]);
        assert_eq!(a.shared, vec![vec!["CORP\\A", "CORP\\B"]]);
        assert_eq!(a.sids["CORP\\BOB"], "S-1-5-21-1-2-3-1105");
        assert_eq!(a.domains, [("CORP".to_string(), "S-1-5-21-1-2-3".to_string())]);
        assert_eq!(a.time, Some(1_793_491_200));
        // Default ConvertTo-Json depth cuts the groups off.
        let cut = r#"{"WeakPassword":[],"EmptyPassword":[],"DuplicatePasswordGroups":["System.Collections.Generic.SortedSet`1[System.String]"]}"#;
        assert!(parse(cut.as_bytes()).unwrap_err().contains("-Depth 3"));
        assert!(!sniff(br#"{"data":[],"meta":{"type":"users"}}"#));
    }
}
