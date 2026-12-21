//! Output of `copperhound-agent`, the session and local-group collector:
//!
//! ```json
//! {"meta": {"type": "copperhound-agent", "version": 1, "collected": "<RFC 3339>"},
//!  "data": [{
//!    "computersid": "S-1-5-21-…-1104", "computer": "WS01.CORP.LOCAL", "domain": "CORP.LOCAL",
//!    "time": "<RFC 3339>", "status": "ok",
//!    "sessions": {"collected": true, "results": [{"user": "S-1-5-21-…-1105", "source": "session"}]},
//!    "localgroups": [{"rid": 544, "collected": true, "results": [{"sid": "S-1-5-21-…-512", "type": "Group"}]}],
//!    "certsvc": {"collected": true, "results": [{"ca": "CORP-CA", "provider": "Microsoft Software Key Storage Provider"}]}
//!  }]}
//! ```
//!
//! * **Sessions** accumulate like logon data: each observation carries the
//!   time the computer was polled (or `first` / `last` after
//!   [`compact`]), so repeated runs extend first / last seen and old
//!   sessions age out (`session_max_age_days`) instead of vanishing on the
//!   next poll. Only domain accounts the collected data knows are kept.
//! * **Local groups** (Administrators -544, Remote Desktop Users -555,
//!   Distributed COM Users -562, Remote Management Users -580) behave like
//!   SharpHound's: a group whose enumeration succeeded (`collected: true`)
//!   claims its edge category, so members removed since an older collection
//!   disappear. A failed or skipped enumeration claims nothing and leaves older
//!   edges alone. Local accounts are not modelled; well-known principals
//!   (Authenticated Users, Everyone, …) are scoped to the computer's domain as
//!   SharpHound does (`CORP.LOCAL-S-1-5-11`).
//! * **CA key storage** (`certsvc`, CA hosts only): the key storage provider
//!   of each CA the computer runs, from the registry
//!   (`CertSvc\Configuration\<CA>\CSP\Provider`). It becomes the computer's
//!   `cakeyproviders` property, added to the other collectors' properties
//!   (ESC12: a YubiHSM key storage provider).

use crate::emit::{upper, Emitter, ObsRef, SessionObs};
use crate::ldap::sd;
use crate::merge::{cat, parse_rfc3339, rfc3339};
use ch_model::{ek, NodeKind};
use ch_store::session_source as ss;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const META_TYPE: &str = "copperhound-agent";
pub const VERSION: u32 = 1;

/// A whole agent output file.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct File {
    pub meta: Meta,
    pub data: Vec<Record>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct Meta {
    #[serde(rename = "type")]
    pub ty: String,
    pub version: u32,
    /// RFC 3339; the collection time used to order claims.
    pub collected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Hosts polled, reachable, and with at least one failed call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<Stats>,
}

impl Default for Meta {
    fn default() -> Self {
        Self { ty: META_TYPE.into(), version: VERSION, collected: String::new(), agent: None, stats: None }
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(default)]
pub struct Stats {
    pub targets: u64,
    pub reachable: u64,
    pub failed_calls: u64,
    pub sessions: u64,
    pub seconds: u64,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct Record {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computersid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub computer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// RFC 3339 poll time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    /// `ok`, `unreachable` (SMB port closed) or `error`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    /// Per-call failures (`"NetSessionEnum: access denied"`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions: Option<Block<SessionRow>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub localgroups: Vec<LocalGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certsvc: Option<Block<CaKey>>,
}

/// One CA service of a CA host.
#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct CaKey {
    /// CA name (the subkey of `CertSvc\Configuration`).
    pub ca: String,
    /// `CSP\Provider`: the key storage provider holding the CA's private key.
    pub provider: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct Block<T> {
    pub collected: bool,
    pub results: Vec<T>,
}

impl<T> Default for Block<T> {
    fn default() -> Self {
        Self { collected: false, results: Vec::new() }
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct SessionRow {
    pub user: Option<String>,
    /// `session` (NetSessionEnum) or `privileged` (NetWkstaUserEnum).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// RFC 3339; default: the record's `time` (set by [`compact`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct LocalGroup {
    pub rid: u32,
    pub collected: bool,
    pub results: Vec<Member>,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct Member {
    pub sid: Option<String>,
    /// `User`, `Group`, `Computer`; `LocalUser` / `LocalGroup` are skipped.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
}

/// Edge kind and claim category for a local group by its alias RID.
pub fn local_group(rid: u32) -> Option<(u16, u8)> {
    Some(match rid {
        544 => (ek::ADMIN_TO, cat::LOCAL_ADMINS),
        555 => (ek::CAN_RDP, cat::LOCAL_RDP),
        562 => (ek::EXECUTE_DCOM, cat::LOCAL_DCOM),
        580 => (ek::CAN_PSREMOTE, cat::LOCAL_PSREMOTE),
        _ => return None,
    })
}

/// The local groups the agent enumerates.
pub const LOCAL_GROUP_RIDS: [u32; 4] = [544, 555, 562, 580];

fn domain_sid(s: &str) -> bool {
    s.len() > 9 && s.as_bytes()[..9].eq_ignore_ascii_case(b"S-1-5-21-")
}

/// Graph id of a local group member, or `None` when it is not modelled.
fn member(m: &Member, domain: Option<&str>, em: &mut Emitter) -> Option<u32> {
    let sid = m.sid.as_deref()?.trim();
    let ty = m.ty.as_deref().unwrap_or("");
    if ty.eq_ignore_ascii_case("LocalUser") || ty.eq_ignore_ascii_case("LocalGroup") {
        return None;
    }
    if domain_sid(sid) {
        return em.hint_str(sid, Some(ty).filter(|t| !t.is_empty()));
    }
    // Builtin aliases nested in a local group are local; filtered SIDs
    // (service accounts, NT SERVICE\…) are never principals.
    if sid.starts_with("S-1-5-32-") || sd::sid_filtered(sid) {
        return None;
    }
    let (name, kind) = sd::well_known(sid)?;
    let dom = domain.map(str::trim).filter(|d| !d.is_empty())?;
    let dom = upper(dom);
    em.hint_named(&format!("{dom}-{sid}"), kind, Some(&format!("{name}@{dom}")))
}

fn time(s: Option<&str>) -> Option<i64> {
    s.and_then(parse_rfc3339)
}

pub fn extract(r: Record, em: &mut Emitter) {
    let sid = r.computersid.as_deref().map(str::trim).filter(|s| domain_sid(s));
    let me = sid.and_then(|s| em.hint(s, Some(NodeKind::Computer)));
    let polled = time(r.time.as_deref()).unwrap_or(0);

    if let Some(b) = r.sessions.as_ref().filter(|b| b.collected) {
        let computer = match (me, r.computer.as_deref().map(str::trim).filter(|c| !c.is_empty())) {
            (Some(id), _) => Some(ObsRef::Id(id)),
            (None, Some(name)) => Some(ObsRef::Name(upper(name.trim_end_matches('.')).into())),
            (None, None) => None,
        };
        if let Some(c) = computer {
            for s in &b.results {
                let Some(user) = s.user.as_deref().map(str::trim).filter(|u| domain_sid(u)) else { continue };
                let source = match s.source.as_deref() {
                    Some(x) if x.eq_ignore_ascii_case("privileged") => ss::PRIVILEGED,
                    _ => ss::SESSIONS,
                };
                let first = time(s.first.as_deref()).unwrap_or(polled);
                let last = time(s.last.as_deref()).unwrap_or(polled);
                let (first, last) = (first.min(last), first.max(last));
                if last > 0 {
                    em.note_changed(last);
                }
                em.session(SessionObs {
                    computer: c.clone(),
                    user: ObsRef::Oid(upper(user).into()),
                    first,
                    last,
                    sources: source,
                    logon_types: 0,
                    add_edge: true,
                });
            }
        }
    }

    let Some(me) = me else { return };
    if let Some(b) = r.certsvc.as_ref().filter(|b| b.collected) {
        let mut providers: Vec<&str> = b.results.iter().map(|k| k.provider.trim()).filter(|p| !p.is_empty()).collect();
        providers.sort_unstable();
        providers.dedup();
        let props = serde_json::json!({ "cakeyproviders": providers }).to_string();
        em.overlay(me, NodeKind::Computer, props.into_boxed_str());
    }
    for g in &r.localgroups {
        let Some((kind, c)) = local_group(g.rid) else { continue };
        em.scope(me, c, g.collected);
        if !g.collected {
            continue;
        }
        if polled > 0 {
            em.note_changed(polled);
        }
        for m in &g.results {
            if let Some(x) = member(m, r.domain.as_deref(), em) {
                em.edge(x, me, kind);
            }
        }
    }
}

/// Key of a record's computer: its SID, else its DNS name (both upper-cased).
fn computer_key(r: &Record) -> Option<String> {
    let sid = r.computersid.as_deref().map(str::trim).filter(|s| domain_sid(s));
    match sid {
        Some(s) => Some(format!("S:{}", s.to_ascii_uppercase())),
        None => r
            .computer
            .as_deref()
            .map(|c| c.trim().trim_end_matches('.').to_ascii_uppercase())
            .filter(|c| !c.is_empty())
            .map(|c| format!("N:{c}")),
    }
}

/// Merge several agent files into one that ingests to the same sessions and
/// local-group edges, as long as no other source collected the same
/// computers between the merged files' times:
///
/// * sessions: one row per computer, user and source, with the earliest first
///   and latest last seen;
/// * local groups: per computer and RID, the newest successful enumeration
///   (by poll time, then file order); `collected: false` only if none
///   succeeded;
/// * computer fields and status: from the newest record.
///
/// The result's collection time is the newest input's. Records without a
/// computer key are dropped (they cannot be ingested either).
pub fn compact(files: &[File]) -> File {
    struct Acc {
        newest: (i64, usize),
        rec: Record,
        sessions: Option<bool>,
        rows: BTreeMap<(String, String), (i64, i64)>,
        groups: BTreeMap<u32, ((i64, usize), LocalGroup)>,
        certsvc: Option<((i64, usize), Block<CaKey>)>,
    }
    let mut by: BTreeMap<String, Acc> = BTreeMap::new();
    let mut collected = i64::MIN;
    let mut stats: Option<Stats> = None;
    let mut agent = None;
    let mut order = 0usize;
    for f in files {
        if let Some(t) = time(Some(&f.meta.collected)) {
            if t >= collected {
                collected = t;
                agent = f.meta.agent.clone().or(agent);
            }
        }
        if let Some(s) = f.meta.stats {
            let a = stats.get_or_insert_with(Stats::default);
            a.targets += s.targets;
            a.reachable += s.reachable;
            a.failed_calls += s.failed_calls;
            a.sessions += s.sessions;
            a.seconds += s.seconds;
        }
        let file_time = time(Some(&f.meta.collected)).unwrap_or(0);
        for r in &f.data {
            order += 1;
            let Some(key) = computer_key(r) else { continue };
            let t = time(r.time.as_deref()).unwrap_or(file_time);
            let stamp = (t, order);
            let acc = by.entry(key).or_insert_with(|| Acc {
                newest: (i64::MIN, 0),
                rec: Record::default(),
                sessions: None,
                rows: BTreeMap::new(),
                groups: BTreeMap::new(),
                certsvc: None,
            });
            if stamp >= acc.newest {
                acc.newest = stamp;
                acc.rec = Record { sessions: None, localgroups: Vec::new(), certsvc: None, ..r.clone() };
            }
            if let Some(b) = &r.certsvc {
                match &acc.certsvc {
                    // A successful read is never replaced by a failed one.
                    Some((_, old)) if old.collected && !b.collected => {}
                    Some((s, old)) if old.collected == b.collected && *s > stamp => {}
                    _ => acc.certsvc = Some((stamp, b.clone())),
                }
            }
            if let Some(b) = &r.sessions {
                acc.sessions = Some(acc.sessions.unwrap_or(false) || b.collected);
                if b.collected {
                    for s in &b.results {
                        let Some(u) = s.user.as_deref().map(|u| u.trim().to_ascii_uppercase()) else { continue };
                        let src = if s.source.as_deref().is_some_and(|x| x.eq_ignore_ascii_case("privileged")) { "privileged" } else { "session" };
                        let f = time(s.first.as_deref()).unwrap_or(t);
                        let l = time(s.last.as_deref()).unwrap_or(t);
                        let e = acc.rows.entry((u, src.to_string())).or_insert((i64::MAX, i64::MIN));
                        e.0 = e.0.min(f.min(l));
                        e.1 = e.1.max(f.max(l));
                    }
                }
            }
            for g in &r.localgroups {
                match acc.groups.get(&g.rid) {
                    // A successful enumeration is never replaced by a failed one.
                    Some((_, old)) if old.collected && !g.collected => {}
                    Some((s, old)) if old.collected == g.collected && *s > stamp => {}
                    _ => {
                        acc.groups.insert(g.rid, (stamp, g.clone()));
                    }
                }
            }
        }
    }
    let data = by
        .into_values()
        .map(|a| {
            let mut r = a.rec;
            r.sessions = a.sessions.map(|collected| Block {
                collected,
                results: a
                    .rows
                    .into_iter()
                    .map(|((user, src), (f, l))| SessionRow {
                        user: Some(user),
                        source: Some(src),
                        first: Some(rfc3339(f)),
                        last: Some(rfc3339(l)),
                    })
                    .collect(),
            });
            r.localgroups = a.groups.into_values().map(|(_, g)| g).collect();
            r.certsvc = a.certsvc.map(|(_, b)| b);
            r
        })
        .collect();
    File {
        meta: Meta {
            collected: if collected == i64::MIN { String::new() } else { rfc3339(collected) },
            agent,
            stats,
            ..Meta::default()
        },
        data,
    }
}
