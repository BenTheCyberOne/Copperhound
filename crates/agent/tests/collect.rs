//! Collection logic against a scripted network, and the agent's output
//! ingested by `ch_ingest` next to SharpHound data.

use ch_agent::{collect, parse_target_file, CaKey, CallError, Options, Probe, RawLogon, RawMember, RawSession, SidType, Target};
use ch_ingest::agent::File;
use serde_json::json;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const D: &str = "S-1-5-21-1-2-3";
const OTHER: &str = "S-1-5-21-4-5-6";

fn sid(rid: u32) -> String {
    format!("{D}-{rid}")
}

#[derive(Default)]
struct Host {
    up: bool,
    sessions: Option<Vec<(&'static str, &'static str)>>,
    logons: Option<Vec<(&'static str, &'static str)>>,
    groups: HashMap<u32, Option<Vec<RawMember>>>,
    /// CertSvc registry: `None` is access denied.
    ca_keys: Option<Vec<(&'static str, &'static str)>>,
}

#[derive(Default)]
struct Net {
    hosts: HashMap<&'static str, Host>,
    accounts: HashMap<String, (String, SidType)>,
    ptr: HashMap<IpAddr, &'static str>,
    account_lookups: AtomicUsize,
    calls: Mutex<Vec<String>>,
}

impl Net {
    fn host(&self, h: &str) -> &Host {
        self.hosts.get(h.to_ascii_uppercase().as_str()).unwrap_or_else(|| panic!("unexpected host {h}"))
    }
}

impl Probe for Net {
    fn reachable(&self, host: &str) -> bool {
        self.calls.lock().unwrap().push(format!("reach {host}"));
        self.host(host).up
    }
    fn net_sessions(&self, host: &str) -> Result<Vec<RawSession>, CallError> {
        self.calls.lock().unwrap().push(format!("sess {host}"));
        self.host(host)
            .sessions
            .clone()
            .map(|v| v.into_iter().map(|(c, u)| RawSession { client: c.into(), user: u.into() }).collect())
            .ok_or(CallError::AccessDenied)
    }
    fn logged_on(&self, host: &str) -> Result<Vec<RawLogon>, CallError> {
        self.host(host)
            .logons
            .clone()
            .map(|v| v.into_iter().map(|(d, u)| RawLogon { domain: d.into(), user: u.into() }).collect())
            .ok_or(CallError::Other(1722, "RPC server unavailable".into()))
    }
    fn local_group(&self, host: &str, rid: u32) -> Result<Vec<RawMember>, CallError> {
        match self.host(host).groups.get(&rid) {
            Some(Some(m)) => Ok(m.clone()),
            Some(None) => Err(CallError::AccessDenied),
            None => Ok(vec![]),
        }
    }
    fn account_sid(&self, account: &str) -> Option<(String, SidType)> {
        self.account_lookups.fetch_add(1, Ordering::Relaxed);
        self.accounts.get(&account.to_ascii_uppercase()).cloned()
    }
    fn host_of_ip(&self, ip: IpAddr) -> Option<String> {
        self.ptr.get(&ip).map(|s| s.to_string())
    }
    fn ca_keys(&self, host: &str) -> Result<Vec<CaKey>, CallError> {
        self.calls.lock().unwrap().push(format!("ca {host}"));
        self.host(host)
            .ca_keys
            .clone()
            .map(|v| v.into_iter().map(|(ca, p)| CaKey { ca: ca.into(), provider: p.into() }).collect())
            .ok_or(CallError::AccessDenied)
    }
}

fn m(sid: &str, ty: SidType, name: &str) -> RawMember {
    RawMember { sid: sid.into(), sid_type: ty, name: name.into() }
}

fn target(rid: u32, name: &str) -> Target {
    Target { sid: Some(sid(rid)), name: name.into(), domain: Some("CORP.LOCAL".into()), ca: false }
}

/// FS01 (file server, sessions from WS01 by IP and WS02 by name), WS01, WS02
/// (admin calls denied), WS03 (offline), DC01 (other domain account logged on).
fn net() -> Net {
    let mut n = Net::default();
    let acct = |n: &mut Net, k: &str, s: String, t: SidType| {
        n.accounts.insert(k.to_ascii_uppercase(), (s, t));
    };
    acct(&mut n, "alice@CORP.LOCAL", sid(1101), SidType::User);
    acct(&mut n, "bob@CORP.LOCAL", sid(1102), SidType::User);
    acct(&mut n, "CORP\\alice", sid(1101), SidType::User);
    acct(&mut n, "CORP\\svc-agent", sid(1199), SidType::User);
    acct(&mut n, "PARTNER\\carol", format!("{OTHER}-1500"), SidType::User);
    acct(&mut n, "grp@CORP.LOCAL", sid(1300), SidType::Group);
    // Resolvable, but a local account of WS01: never a domain session.
    acct(&mut n, "WS01\\localadmin", "S-1-5-21-9-9-9-1000".into(), SidType::User);
    n.ptr.insert("10.0.0.11".parse().unwrap(), "ws01.corp.local");
    n.ptr.insert("10.0.0.99".parse().unwrap(), "laptop.home.lan");
    n.hosts.insert(
        "FS01.CORP.LOCAL",
        Host {
            up: true,
            sessions: Some(vec![
                ("\\\\10.0.0.11", "alice"),
                ("\\\\WS02", "bob"),
                ("\\\\[::1]", "bob"),
                ("\\\\10.0.0.99", "alice"),  // unknown computer: dropped
                ("\\\\10.0.0.12", "alice"),  // no PTR: dropped
                ("\\\\WS01", "WS01$"),       // computer account
                ("\\\\WS01", "svc-agent"),   // the agent itself
                ("\\\\WS01", ""),            // anonymous
                ("\\\\WS01", "grp"),         // not a user
                ("\\\\WS01", "nobody"),      // unknown account
                ("\\\\WS05", "alice"),       // two WS05 computers: ambiguous, dropped
            ]),
            logons: Some(vec![]),
            groups: HashMap::from([(
                544,
                Some(vec![
                    m(&sid(512), SidType::Group, "CORP\\Domain Admins"),
                    m(&sid(1300), SidType::Group, "CORP\\Helpdesk"),
                    m("S-1-5-21-9-9-9-500", SidType::User, "FS01\\Administrator"),
                    m(&sid(1201), SidType::User, "CORP\\WS01$"),
                    m("S-1-5-11", SidType::WellKnownGroup, "NT AUTHORITY\\Authenticated Users"),
                    m("S-1-5-21-9-9-9-1001", SidType::Alias, "FS01\\LocalOps"),
                    m("S-1-5-21-1-2-3-999", SidType::Other, "CORP\\deleted"),
                    m(&sid(512), SidType::Group, "CORP\\Domain Admins"),
                ]),
            )]),
            ..Default::default()
        },
    );
    n.hosts.insert(
        "WS01.CORP.LOCAL",
        Host {
            up: true,
            sessions: Some(vec![]),
            logons: Some(vec![("CORP", "alice"), ("CORP", "svc-agent"), ("WS01", "localadmin"), ("CORP", "WS01$"), ("", "DWM-1")]),
            ..Default::default()
        },
    );
    n.hosts.insert(
        "WS02.CORP.LOCAL",
        Host {
            up: true,
            sessions: None,
            logons: None,
            groups: HashMap::from([(544, None), (555, Some(vec![m(&sid(1102), SidType::User, "CORP\\bob")]))]),
            ..Default::default()
        },
    );
    n.hosts.insert("WS03.CORP.LOCAL", Host { up: false, ..Default::default() });
    n.hosts.insert("WS05.CORP.LOCAL", Host { up: false, ..Default::default() });
    n.hosts.insert("WS05.LAB.LOCAL", Host { up: false, ..Default::default() });
    n.hosts.insert(
        "DC01.CORP.LOCAL",
        Host { up: true, sessions: Some(vec![]), logons: Some(vec![("PARTNER", "carol")]), ..Default::default() },
    );
    n
}

fn targets() -> Vec<Target> {
    vec![
        target(1250, "fs01.corp.local"),
        target(1201, "ws01.corp.local"),
        target(1202, "ws02.corp.local"),
        target(1203, "ws03.corp.local"),
        target(1000, "dc01.corp.local."),
        target(1205, "ws05.corp.local"),
        Target { sid: Some("S-1-5-21-7-7-7-1205".into()), name: "ws05.lab.local".into(), domain: Some("LAB.LOCAL".into()), ca: false },
    ]
}

fn opts() -> Options {
    Options { threads: 4, own_account: Some("CORP\\svc-agent".into()), ..Options::default() }
}

fn rec<'a>(f: &'a File, name: &str) -> Vec<&'a ch_ingest::agent::Record> {
    f.data.iter().filter(|r| r.computer.as_deref() == Some(name)).collect()
}

fn users(r: &ch_ingest::agent::Record) -> Vec<(String, String)> {
    r.sessions.as_ref().map_or(vec![], |b| b.results.iter().map(|s| (s.user.clone().unwrap(), s.source.clone().unwrap())).collect())
}

#[test]
fn polls_and_attributes_sessions() {
    let n = net();
    let f = collect(&n, &targets(), &opts(), "2026-12-01T10:00:00Z");
    assert_eq!(f.meta.ty, "copperhound-agent");
    let st = f.meta.stats.unwrap();
    assert_eq!((st.targets, st.reachable), (7, 4));
    // WS02: NetSessionEnum denied, NetWkstaUserEnum RPC failure, Administrators denied.
    assert_eq!(st.failed_calls, 3);

    // The first seven records are the targets, in order; then two records for
    // sessions FS01 saw from WS01 and WS02.
    let names: Vec<_> = f.data.iter().map(|r| r.computer.clone().unwrap()).collect();
    assert_eq!(
        names,
        ["FS01.CORP.LOCAL", "WS01.CORP.LOCAL", "WS02.CORP.LOCAL", "WS03.CORP.LOCAL", "DC01.CORP.LOCAL", "WS05.CORP.LOCAL", "WS05.LAB.LOCAL", "WS01.CORP.LOCAL", "WS02.CORP.LOCAL"]
    );
    assert!(f.data.iter().all(|r| r.time.as_deref() == Some("2026-12-01T10:00:00Z")));

    // FS01: only bob's loopback session is on FS01 itself.
    let fs = rec(&f, "FS01.CORP.LOCAL");
    assert_eq!(users(fs[0]), [(sid(1102), "session".into())]);
    // Sessions from WS01 (by reverse DNS) and WS02 (by NetBIOS name) are
    // recorded on those computers, with their SIDs.
    let ws1: Vec<_> = rec(&f, "WS01.CORP.LOCAL");
    assert_eq!(ws1.len(), 2, "WS01's own record and the FS01 session");
    assert_eq!(users(ws1[1]), [(sid(1101), "session".into())]);
    assert_eq!(ws1[1].computersid.as_deref(), Some(sid(1201).as_str()));
    let ws2 = rec(&f, "WS02.CORP.LOCAL");
    assert_eq!(users(ws2[1]), [(sid(1102), "session".into())]);

    // WS01 logged-on users: domain alice only (agent, local, machine and
    // window-manager accounts dropped).
    assert_eq!(users(ws1[0]), [(sid(1101), "privileged".into())]);
    // DC01: a user from another domain resolves through its NetBIOS domain.
    assert_eq!(users(rec(&f, "DC01.CORP.LOCAL")[0]), [(format!("{OTHER}-1500"), "privileged".into())]);

    // FS01 Administrators: typed, deduplicated, sorted; local and unknown
    // types kept / dropped as documented.
    let g = &fs[0].localgroups;
    assert_eq!(g.iter().map(|g| g.rid).collect::<Vec<_>>(), [544, 555, 562, 580]);
    let admins: Vec<(String, String)> = g[0].results.iter().map(|m| (m.sid.clone().unwrap(), m.ty.clone().unwrap())).collect();
    let mut want = vec![
        (sid(512), "Group".to_string()),
        (sid(1300), "Group".into()),
        ("S-1-5-21-9-9-9-500".into(), "LocalUser".into()),
        (sid(1201), "Computer".into()),
        ("S-1-5-11".into(), "Group".into()),
        ("S-1-5-21-9-9-9-1001".into(), "LocalGroup".into()),
    ];
    want.sort();
    assert_eq!(admins, want);

    // WS02: everything failed except RDP users; status ok, errors listed.
    let w2 = ws2[0];
    assert_eq!(w2.status, "ok");
    assert!(!w2.sessions.as_ref().unwrap().collected);
    assert!(!w2.localgroups[0].collected && w2.localgroups[1].collected);
    assert_eq!(w2.errors.len(), 3, "{:?}", w2.errors);
    assert!(w2.errors.iter().any(|e| e == "NetSessionEnum: access denied"));
    assert!(w2.errors.iter().any(|e| e.contains("1722")));

    // WS03 offline: nothing claimed.
    let w3 = rec(&f, "WS03.CORP.LOCAL")[0];
    assert_eq!(w3.status, "unreachable");
    assert!(w3.sessions.is_none() && w3.localgroups.is_empty());
}

#[test]
fn caches_lookups_and_is_deterministic_across_thread_counts() {
    let n = net();
    let a = collect(&n, &targets(), &Options { threads: 1, ..opts() }, "2026-12-01T10:00:00Z");
    let lookups = n.account_lookups.load(Ordering::Relaxed);
    let n2 = net();
    let mut b = collect(&n2, &targets(), &Options { threads: 16, ..opts() }, "2026-12-01T10:00:00Z");
    let mut a = a;
    a.meta.stats.as_mut().unwrap().seconds = 0;
    b.meta.stats.as_mut().unwrap().seconds = 0;
    assert_eq!(a, b);
    // alice@CORP.LOCAL is asked once despite appearing three times.
    assert!(lookups <= 9, "{lookups} lookups");
}

#[test]
fn switches_turn_calls_off() {
    let n = net();
    let f = collect(&n, &targets(), &Options { sessions: false, ..opts() }, "2026-12-01T10:00:00Z");
    assert!(f.data.iter().all(|r| r.sessions.is_none()));
    assert!(!n.calls.lock().unwrap().iter().any(|c| c.starts_with("sess")));
    let f = collect(&net(), &targets(), &Options { local_groups: false, ..opts() }, "2026-12-01T10:00:00Z");
    assert!(f.data.iter().all(|r| r.localgroups.is_empty()));
}

#[test]
fn target_files() {
    let t = parse_target_file("# servers\nfs01.corp.local  S-1-5-21-1-2-3-1250\n\nws9.lab.local # lab\nca1.corp.local CA\nca2.corp.local ca S-1-5-21-1-2-3-1251\n", None);
    assert_eq!(t[0], Target { sid: Some(sid(1250)), name: "fs01.corp.local".into(), domain: Some("CORP.LOCAL".into()), ca: false });
    assert_eq!(t[1], Target { sid: None, name: "ws9.lab.local".into(), domain: Some("LAB.LOCAL".into()), ca: false });
    assert_eq!(t[2], Target { sid: None, name: "ca1.corp.local".into(), domain: Some("CORP.LOCAL".into()), ca: true });
    assert_eq!(t[3], Target { sid: Some(sid(1251)), name: "ca2.corp.local".into(), domain: Some("CORP.LOCAL".into()), ca: true });
    assert_eq!(t.len(), 4);
}

#[test]
fn output_ingests_next_to_sharphound() {
    let d = std::env::temp_dir().join(format!("ch-agent-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let w = |file: &str, ty: &str, data: serde_json::Value| {
        let body = json!({"data": data, "meta": {"type": ty, "count": 1, "version": 6}});
        std::fs::write(d.join(file), body.to_string()).unwrap();
    };
    w("20261101000000_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "CORP.LOCAL"}, "Aces": []}]));
    let user = |rid: u32, n: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": n, "enabled": true}, "Aces": []});
    w("20261101000000_users.json", "users", json!([user(1101, "ALICE@CORP.LOCAL"), user(1102, "BOB@CORP.LOCAL")]));
    let grp = |rid: u32, n: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": n}, "Aces": [], "Members": []});
    w("20261101000000_groups.json", "groups", json!([grp(512, "DOMAIN ADMINS@CORP.LOCAL"), grp(1300, "HELPDESK@CORP.LOCAL")]));
    let comp = |rid: u32, n: &str| json!({"ObjectIdentifier": sid(rid), "Properties": {"name": n, "enabled": true}, "Aces": []});
    w(
        "20261101000000_computers.json",
        "computers",
        json!([comp(1250, "FS01.CORP.LOCAL"), comp(1201, "WS01.CORP.LOCAL"), comp(1202, "WS02.CORP.LOCAL"), comp(1203, "WS03.CORP.LOCAL")]),
    );
    let f = collect(&net(), &targets(), &opts(), "2026-12-01T10:00:00Z");
    std::fs::write(d.join("agent.json"), serde_json::to_vec(&f).unwrap()).unwrap();

    let b = ch_ingest::build_graph(std::slice::from_ref(&d), &ch_ingest::IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let g = &b.graph;
    let id = |q: &str| g.lookup(q).unwrap_or_else(|| panic!("missing {q}"));
    let has = |s: u32, t: u32, k: u16| {
        let (ds, ks) = g.out_edges(s);
        ds.iter().zip(ks).any(|(&x, &kk)| x == t && kk == k)
    };
    use ch_model::ek;
    let (fs, ws1, ws2) = (id("FS01.CORP.LOCAL"), id("WS01.CORP.LOCAL"), id("WS02.CORP.LOCAL"));
    let (alice, bob) = (id("ALICE@CORP.LOCAL"), id("BOB@CORP.LOCAL"));
    assert!(has(id("DOMAIN ADMINS@CORP.LOCAL"), fs, ek::ADMIN_TO));
    assert!(has(id("HELPDESK@CORP.LOCAL"), fs, ek::ADMIN_TO));
    assert!(has(ws1, fs, ek::ADMIN_TO), "computer account as admin");
    assert!(has(id("CORP.LOCAL-S-1-5-11"), fs, ek::ADMIN_TO));
    assert!(has(bob, ws2, ek::CAN_RDP));
    assert!(has(ws1, alice, ek::HAS_SESSION) && has(ws2, bob, ek::HAS_SESSION) && has(fs, bob, ek::HAS_SESSION));
    assert!(!has(fs, alice, ek::HAS_SESSION), "alice's FS01 session is from WS01");
    let s = g.session(ws1, alice).unwrap();
    assert_eq!(s.sources, ch_store::session_source::SESSIONS | ch_store::session_source::PRIVILEGED);
    assert_eq!(s.last_seen, 1_796_119_200, "2026-12-01T10:00:00Z");
    assert!(g.lookup("S-1-5-21-9-9-9-500").is_none() && g.lookup("S-1-5-21-9-9-9-1001").is_none(), "local accounts");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn ca_hosts_report_key_storage() {
    let mut n = net();
    n.hosts.insert(
        "CA1.CORP.LOCAL",
        Host { up: true, sessions: Some(vec![]), logons: Some(vec![]), ca_keys: Some(vec![("CORP-CA", "YubiHSM Key Storage Provider"), ("CORP-CA", "YubiHSM Key Storage Provider")]), ..Default::default() },
    );
    n.hosts.insert("CA2.CORP.LOCAL", Host { up: true, sessions: Some(vec![]), logons: Some(vec![]), ca_keys: None, ..Default::default() });
    let mut ts = vec![target(1201, "ws01.corp.local"), target(1260, "ca1.corp.local"), target(1261, "ca2.corp.local")];
    ts[1].ca = true;
    ts[2].ca = true;
    let f = collect(&n, &ts, &opts(), "2026-12-01T10:00:00Z");
    let calls = n.calls.lock().unwrap().clone();
    assert!(!calls.iter().any(|c| c == "ca ws01.corp.local"), "only CA hosts are read: {calls:?}");
    let ca1 = rec(&f, "CA1.CORP.LOCAL")[0];
    let b = ca1.certsvc.as_ref().unwrap();
    assert!(b.collected);
    assert_eq!(b.results, vec![CaKey { ca: "CORP-CA".into(), provider: "YubiHSM Key Storage Provider".into() }], "deduplicated");
    let ca2 = rec(&f, "CA2.CORP.LOCAL")[0];
    assert!(!ca2.certsvc.as_ref().unwrap().collected);
    assert!(ca2.errors.iter().any(|e| e.contains("CertSvc registry: access denied")), "{:?}", ca2.errors);
    assert!(rec(&f, "WS01.CORP.LOCAL")[0].certsvc.is_none());
    // Switched off: no registry call.
    let mut n2 = net();
    n2.hosts.insert("CA1.CORP.LOCAL", Host { up: true, sessions: Some(vec![]), logons: Some(vec![]), ca_keys: Some(vec![]), ..Default::default() });
    let f = collect(&n2, &ts[..2], &Options { ca_keys: false, ..opts() }, "2026-12-01T10:00:00Z");
    assert!(f.data.iter().all(|r| r.certsvc.is_none()));
    assert!(!n2.calls.lock().unwrap().iter().any(|c| c.starts_with("ca ")));
    // The target list from the server carries the flag; files may set it.
    let t: Target = serde_json::from_value(json!({"sid": null, "name": "ca1.corp.local", "ca": true})).unwrap();
    assert!(t.ca);
    let t: Target = serde_json::from_value(json!({"name": "ws01.corp.local"})).unwrap();
    assert!(!t.ca);
}
