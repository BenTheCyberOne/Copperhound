//! `copperhound-agent`: polls domain computers for sessions
//! (NetSessionEnum, NetWkstaUserEnum) and local group members
//! (Administrators, Remote Desktop Users, Distributed COM Users, Remote
//! Management Users) and uploads the result to a CopperHound server. On CA
//! hosts it also reads which key storage provider holds each CA's key (ESC12).
//!
//! The collection logic here is platform-neutral and works against the
//! [`Probe`] trait; [`win`] implements it with the Win32 network APIs. The
//! output is the `copperhound-agent` format of [`ch_ingest::agent`].

pub use ch_ingest::agent::CaKey;
use ch_ingest::agent::{Block, File, LocalGroup, Member, Meta, Record, SessionRow, Stats, LOCAL_GROUP_RIDS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

pub mod client;
pub mod outbox;
#[cfg(windows)]
pub mod win;

/// A computer to poll (from the server's `/agent/targets`, or a file).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Domain SID of the computer account (`S-1-5-21-…`), if known.
    #[serde(default)]
    pub sid: Option<String>,
    /// DNS host name.
    pub name: String,
    /// DNS domain name (`CORP.LOCAL`).
    #[serde(default)]
    pub domain: Option<String>,
    /// Runs an enterprise CA: read its key storage provider.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ca: bool,
}

impl Target {
    /// NetBIOS-style short name (first DNS label, at most 15 characters),
    /// upper-cased: the "domain" of the computer's local accounts.
    pub fn netbios(&self) -> String {
        let first = self.name.split('.').next().unwrap_or("");
        first.chars().take(15).collect::<String>().to_ascii_uppercase()
    }
}

/// Why a remote call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    AccessDenied,
    /// Win32 / NET_API_STATUS code and text.
    Other(u32, String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::AccessDenied => f.write_str("access denied"),
            CallError::Other(code, msg) if msg.is_empty() => write!(f, "error {code}"),
            CallError::Other(code, msg) => write!(f, "error {code}: {msg}"),
        }
    }
}

/// Account type as reported by LSA (`SID_NAME_USE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidType {
    User,
    Group,
    Alias,
    WellKnownGroup,
    Computer,
    Other,
}

impl SidType {
    pub fn from_sid_name_use(v: i32) -> Self {
        match v {
            1 => SidType::User,
            2 => SidType::Group,
            4 => SidType::Alias,
            5 => SidType::WellKnownGroup,
            9 => SidType::Computer,
            _ => SidType::Other,
        }
    }
}

/// NetSessionEnum row: who is connected to the target, from where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSession {
    /// `\\10.0.0.5`, `\\[fe80::1]` or `\\WS01`.
    pub client: String,
    pub user: String,
}

/// NetWkstaUserEnum row: who is logged on at the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLogon {
    pub user: String,
    /// NetBIOS logon domain.
    pub domain: String,
}

/// NetLocalGroupGetMembers row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMember {
    pub sid: String,
    pub sid_type: SidType,
    /// `DOMAIN\name`.
    pub name: String,
}

/// Remote calls the collector needs. Implementations must be thread-safe.
pub trait Probe: Sync {
    /// Is the SMB port open?
    fn reachable(&self, host: &str) -> bool;
    fn net_sessions(&self, host: &str) -> Result<Vec<RawSession>, CallError>;
    fn logged_on(&self, host: &str) -> Result<Vec<RawLogon>, CallError>;
    fn local_group(&self, host: &str, rid: u32) -> Result<Vec<RawMember>, CallError>;
    /// SID and type of `account` (`DOMAIN\user` or `user@dns.domain`).
    fn account_sid(&self, account: &str) -> Option<(String, SidType)>;
    /// Reverse DNS for a session's client address.
    fn host_of_ip(&self, ip: IpAddr) -> Option<String>;
    /// The CAs `host` runs and the key storage provider of each (empty when
    /// it runs none).
    fn ca_keys(&self, _host: &str) -> Result<Vec<CaKey>, CallError> {
        Err(CallError::Other(50, "not supported".into()))
    }
}

/// Collection settings.
#[derive(Debug, Clone)]
pub struct Options {
    pub threads: usize,
    /// Sessions of this account (the agent's own) are skipped: polling a
    /// computer creates one. Compared case-insensitively, without domain.
    pub own_account: Option<String>,
    pub sessions: bool,
    pub local_groups: bool,
    /// Read the key storage provider on targets marked as CA hosts.
    pub ca_keys: bool,
    pub agent_name: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Options { threads: 32, own_account: None, sessions: true, local_groups: true, ca_keys: true, agent_name: None }
    }
}

/// Targets indexed by DNS name and (unique) short name, for session clients.
struct Directory<'a> {
    by_dns: HashMap<String, &'a Target>,
    by_short: HashMap<String, Option<&'a Target>>,
}

impl<'a> Directory<'a> {
    fn new(targets: &'a [Target]) -> Self {
        let mut by_dns = HashMap::new();
        let mut by_short: HashMap<String, Option<&Target>> = HashMap::new();
        for t in targets {
            by_dns.insert(t.name.trim_end_matches('.').to_ascii_uppercase(), t);
            by_short
                .entry(t.netbios())
                .and_modify(|e| *e = None)
                .or_insert(Some(t));
        }
        Directory { by_dns, by_short }
    }

    fn find(&self, name: &str) -> Option<&'a Target> {
        let n = name.trim().trim_end_matches('.').to_ascii_uppercase();
        if let Some(t) = self.by_dns.get(&n) {
            return Some(t);
        }
        if n.contains('.') {
            return None;
        }
        self.by_short.get(&n).copied().flatten()
    }
}

/// Session client text → address or host name.
enum Client {
    Ip(IpAddr),
    Name(String),
}

fn parse_client(c: &str) -> Option<Client> {
    let c = c.trim().trim_start_matches('\\').trim();
    if c.is_empty() {
        return None;
    }
    let unbracketed = c.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Some(Client::Ip(ip));
    }
    Some(Client::Name(c.to_string()))
}

/// User names that are never sessions worth recording.
fn ignored_user(user: &str, own: Option<&str>) -> bool {
    let u = user.trim();
    u.is_empty()
        || u.ends_with('$')
        || u.eq_ignore_ascii_case("ANONYMOUS LOGON")
        || own.is_some_and(|o| u.eq_ignore_ascii_case(o.rsplit(['\\', '/']).next().unwrap_or(o)))
}

/// Shared caches across worker threads.
struct Ctx<'a, P: Probe> {
    probe: &'a P,
    dir: Directory<'a>,
    opts: &'a Options,
    accounts: Mutex<HashMap<String, Option<(String, SidType)>>>,
    ips: Mutex<HashMap<IpAddr, Option<String>>>,
    failed_calls: AtomicU64,
}

impl<P: Probe> Ctx<'_, P> {
    fn account(&self, key: &str) -> Option<(String, SidType)> {
        let k = key.to_ascii_uppercase();
        if let Some(v) = self.accounts.lock().unwrap().get(&k) {
            return v.clone();
        }
        let v = self.probe.account_sid(key);
        self.accounts.lock().unwrap().insert(k, v.clone());
        v
    }

    fn user_sid(&self, account: &str) -> Option<String> {
        match self.account(account) {
            Some((sid, SidType::User)) if sid.to_ascii_uppercase().starts_with("S-1-5-21-") => Some(sid.to_ascii_uppercase()),
            _ => None,
        }
    }

    fn host(&self, ip: IpAddr) -> Option<String> {
        if let Some(v) = self.ips.lock().unwrap().get(&ip) {
            return v.clone();
        }
        let v = self.probe.host_of_ip(ip);
        self.ips.lock().unwrap().insert(ip, v.clone());
        v
    }

    /// The computer a NetSessionEnum client refers to.
    fn client_target<'t>(&'t self, client: &str, target: &'t Target) -> Option<&'t Target> {
        match parse_client(client)? {
            Client::Ip(ip) if ip.is_loopback() => Some(target),
            Client::Ip(ip) => self.dir.find(&self.host(ip)?),
            Client::Name(n) => self.dir.find(&n),
        }
    }

    fn fail(&self, errors: &mut Vec<String>, call: &str, e: &CallError) {
        self.failed_calls.fetch_add(1, Ordering::Relaxed);
        errors.push(format!("{call}: {e}"));
    }

    fn poll(&self, t: &Target, now: &str) -> Vec<Record> {
        let host = t.name.trim_end_matches('.');
        let mut rec = Record {
            computersid: t.sid.clone(),
            computer: Some(host.to_ascii_uppercase()),
            domain: t.domain.clone(),
            time: Some(now.to_string()),
            ..Default::default()
        };
        if !self.probe.reachable(host) {
            rec.status = "unreachable".into();
            return vec![rec];
        }
        let own = self.opts.own_account.as_deref();
        let mut ok = false;
        // Sessions seen on other computers (NetSessionEnum clients), by computer.
        let mut remote: BTreeMap<String, (&Target, BTreeSet<String>)> = BTreeMap::new();
        if self.opts.sessions {
            let mut rows: BTreeSet<(String, &'static str)> = BTreeSet::new();
            let mut collected = false;
            match self.probe.logged_on(host) {
                Ok(list) => {
                    ok = true;
                    collected = true;
                    let local = t.netbios();
                    for l in list {
                        if ignored_user(&l.user, own) || l.domain.trim().eq_ignore_ascii_case(&local) || l.domain.trim().is_empty() {
                            continue;
                        }
                        if let Some(sid) = self.user_sid(&format!("{}\\{}", l.domain.trim(), l.user.trim())) {
                            rows.insert((sid, "privileged"));
                        }
                    }
                }
                Err(e) => self.fail(&mut rec.errors, "NetWkstaUserEnum", &e),
            }
            match self.probe.net_sessions(host) {
                Ok(list) => {
                    ok = true;
                    collected = true;
                    for s in list {
                        if ignored_user(&s.user, own) {
                            continue;
                        }
                        let Some(at) = self.client_target(&s.client, t) else { continue };
                        // NetSessionEnum gives a bare user name: resolve it in
                        // the domain of the computer the session sits on.
                        let user = s.user.trim();
                        let sid = match at.domain.as_deref().or(t.domain.as_deref()) {
                            Some(d) => self.user_sid(&format!("{user}@{d}")),
                            None => self.user_sid(user),
                        };
                        let Some(sid) = sid else { continue };
                        if std::ptr::eq(at, t) {
                            rows.insert((sid, "session"));
                        } else {
                            remote
                                .entry(at.name.to_ascii_uppercase())
                                .or_insert_with(|| (at, BTreeSet::new()))
                                .1
                                .insert(sid);
                        }
                    }
                }
                Err(e) => self.fail(&mut rec.errors, "NetSessionEnum", &e),
            }
            rec.sessions = Some(Block {
                collected,
                results: rows
                    .into_iter()
                    .map(|(user, src)| SessionRow { user: Some(user), source: Some(src.into()), ..Default::default() })
                    .collect(),
            });
        }
        if self.opts.local_groups {
            let local = t.netbios();
            for rid in LOCAL_GROUP_RIDS {
                match self.probe.local_group(host, rid) {
                    Ok(members) => {
                        ok = true;
                        let mut results: Vec<Member> = members.iter().filter_map(|m| member(m, &local)).collect();
                        results.sort();
                        results.dedup();
                        rec.localgroups.push(LocalGroup { rid, collected: true, results });
                    }
                    Err(e) => {
                        self.fail(&mut rec.errors, &format!("NetLocalGroupGetMembers({rid})"), &e);
                        rec.localgroups.push(LocalGroup { rid, collected: false, results: Vec::new() });
                    }
                }
            }
        }
        if self.opts.ca_keys && t.ca {
            match self.probe.ca_keys(host) {
                Ok(mut keys) => {
                    ok = true;
                    keys.sort();
                    keys.dedup();
                    rec.certsvc = Some(Block { collected: true, results: keys });
                }
                Err(e) => {
                    self.fail(&mut rec.errors, "CertSvc registry", &e);
                    rec.certsvc = Some(Block { collected: false, results: Vec::new() });
                }
            }
        }
        rec.status = if ok { "ok" } else { "error" }.into();
        let mut out = vec![rec];
        // A NetSessionEnum session from WS02 seen on FS01 means the user's
        // credentials are on WS02: record it there (it adds, never claims).
        for (_, (at, users)) in remote {
            out.push(Record {
                computersid: at.sid.clone(),
                computer: Some(at.name.trim_end_matches('.').to_ascii_uppercase()),
                domain: at.domain.clone(),
                time: Some(now.to_string()),
                status: "ok".into(),
                sessions: Some(Block {
                    collected: true,
                    results: users.into_iter().map(|u| SessionRow { user: Some(u), source: Some("session".into()), ..Default::default() }).collect(),
                }),
                ..Default::default()
            });
        }
        out
    }
}

/// A local group member as the agent reports it.
fn member(m: &RawMember, local_domain: &str) -> Option<Member> {
    let sid = m.sid.trim().to_ascii_uppercase();
    if !sid.starts_with("S-1-") {
        return None;
    }
    let dom = m.name.split_once('\\').map(|(d, _)| d.trim()).unwrap_or("");
    let local = !dom.is_empty() && dom.eq_ignore_ascii_case(local_domain);
    let name_is_machine = m.name.trim_end().ends_with('$');
    let ty = match (m.sid_type, local) {
        (SidType::User, true) => "LocalUser",
        (SidType::Group | SidType::Alias, true) => "LocalGroup",
        (SidType::User, false) if name_is_machine => "Computer",
        (SidType::User, false) => "User",
        (SidType::Computer, _) => "Computer",
        (SidType::Group | SidType::Alias | SidType::WellKnownGroup, _) => "Group",
        (SidType::Other, _) => return None,
    };
    Some(Member { sid: Some(sid), ty: Some(ty.into()) })
}

/// Poll every target with `opts.threads` workers. Records come out in target
/// order, followed by sessions attributed to other computers; `now` is the
/// RFC 3339 poll time written into every record.
pub fn collect<P: Probe>(probe: &P, targets: &[Target], opts: &Options, now: &str) -> File {
    let started = std::time::Instant::now();
    let ctx = Ctx {
        probe,
        dir: Directory::new(targets),
        opts,
        accounts: Mutex::new(HashMap::new()),
        ips: Mutex::new(HashMap::new()),
        failed_calls: AtomicU64::new(0),
    };
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Vec<Record>>> = targets.iter().map(|_| Mutex::new(Vec::new())).collect();
    std::thread::scope(|s| {
        for _ in 0..opts.threads.clamp(1, 512).min(targets.len().max(1)) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(t) = targets.get(i) else { break };
                *slots[i].lock().unwrap() = ctx.poll(t, now);
            });
        }
    });
    let mut own = Vec::with_capacity(targets.len());
    let mut remote = Vec::new();
    for slot in slots {
        let mut v = slot.into_inner().unwrap().into_iter();
        if let Some(r) = v.next() {
            own.push(r);
        }
        remote.extend(v);
    }
    let reachable = own.iter().filter(|r| r.status != "unreachable").count() as u64;
    let sessions = own
        .iter()
        .chain(&remote)
        .filter_map(|r| r.sessions.as_ref())
        .map(|b| b.results.len() as u64)
        .sum();
    own.extend(remote);
    File {
        meta: Meta {
            collected: now.to_string(),
            agent: opts.agent_name.clone(),
            stats: Some(Stats {
                targets: targets.len() as u64,
                reachable,
                failed_calls: ctx.failed_calls.load(Ordering::Relaxed),
                sessions,
                seconds: started.elapsed().as_secs(),
            }),
            ..Meta::default()
        },
        data: own,
    }
}

/// Current time as RFC 3339 (UTC, seconds).
pub fn now_rfc3339() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    ch_ingest::merge::rfc3339(t)
}

/// Targets from a text file: one DNS name per line, optionally followed by
/// whitespace and the computer SID, and `ca` for a CA host; `#` comments.
pub fn parse_target_file(text: &str, domain: Option<&str>) -> Vec<Target> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next().unwrap_or("").to_string();
            let rest: Vec<&str> = it.collect();
            let sid = rest.iter().find(|s| s.to_ascii_uppercase().starts_with("S-1-5-21-")).map(|s| s.to_ascii_uppercase());
            let ca = rest.iter().any(|s| s.eq_ignore_ascii_case("ca"));
            let domain = domain
                .map(str::to_string)
                .or_else(|| name.split_once('.').map(|(_, d)| d.to_ascii_uppercase()));
            Target { sid, name, domain, ca }
        })
        .collect()
}
