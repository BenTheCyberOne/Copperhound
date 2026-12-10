//! SCCM and MSSQL support (docs/SCCM_MSSQL.md): OpenGraph data in the shape
//! SCCM and SQL Server collectors emit, the built-in edge kinds'
//! traversability, and the findings. All names and ids are made up.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::{evaluate, FindingResult, Items, CATALOG};
use ch_ingest::{build_graph, IngestOptions};
use ch_model::flags;
use ch_store::Graph;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const D: &str = "S-1-5-21-7-8-9";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-{name}-{}", std::process::id()));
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

/// AD: BOB in HELPDESK; DC1 (Tier Zero), SITE1 (site server), SQL1, WKS1;
/// service and SCCM accounts.
fn ad(d: &Path) {
    let (bob, svc_sql, push, naa, low) = (sid(1101), sid(1102), sid(1103), sid(1104), sid(1105));
    let (helpdesk, du, dcs) = (sid(1201), sid(513), sid(516));
    let (dc1, site1, sql1, wks1) = (sid(2001), sid(2002), sid(2003), sid(2004));
    write(d, "a_domains.json", "domains", json!([{"ObjectIdentifier": D, "Properties": {"name": "EXAMPLE.TEST"}, "Aces": []}]));
    let user = |id: &str, name: &str, extra: Value| {
        let mut p = json!({"name": name, "enabled": true, "domainsid": D});
        p.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        json!({"ObjectIdentifier": id, "Properties": p, "PrimaryGroupSID": du, "Aces": []})
    };
    write(
        d,
        "a_users.json",
        "users",
        json!([
            user(&bob, "BOB@EXAMPLE.TEST", json!({})),
            user(&svc_sql, "SVC_SQL@EXAMPLE.TEST", json!({"hasspn": true, "serviceprincipalnames": ["MSSQLSvc/sql1.example.test:1433"]})),
            user(&push, "SVC_PUSH@EXAMPLE.TEST", json!({"admincount": true})),
            user(&naa, "SVC_NAA@EXAMPLE.TEST", json!({})),
            user(&low, "SVC_JOIN@EXAMPLE.TEST", json!({})),
            user(&sid(1106), "GMSA_SQL$@EXAMPLE.TEST", json!({"hasspn": true, "gmsa": true})),
            user(&sid(1107), "SVC_NOSPN@EXAMPLE.TEST", json!({}))
        ]),
    );
    let group = |id: &str, name: &str, members: &[(&str, &str)]| {
        json!({"ObjectIdentifier": id, "Properties": {"name": name},
               "Members": members.iter().map(|(m, t)| json!({"ObjectIdentifier": m, "ObjectType": t})).collect::<Vec<_>>(), "Aces": []})
    };
    write(
        d,
        "a_groups.json",
        "groups",
        json!([
            group(&helpdesk, "HELPDESK@EXAMPLE.TEST", &[(&bob, "User")]),
            group(&du, "DOMAIN USERS@EXAMPLE.TEST", &[]),
            group(&dcs, "DOMAIN CONTROLLERS@EXAMPLE.TEST", &[(&dc1, "Computer")])
        ]),
    );
    let computer = |id: &str, name: &str, pg: &str| {
        json!({"ObjectIdentifier": id, "Properties": {"name": name, "enabled": true, "domainsid": D, "isdc": pg == dcs},
               "PrimaryGroupSID": pg, "Aces": []})
    };
    write(
        d,
        "a_computers.json",
        "computers",
        json!([
            computer(&dc1, "DC1.EXAMPLE.TEST", &dcs),
            computer(&site1, "SITE1.EXAMPLE.TEST", &sid(515)),
            computer(&sql1, "SQL1.EXAMPLE.TEST", &sid(515)),
            computer(&wks1, "WKS1.EXAMPLE.TEST", &sid(515))
        ]),
    );
}

fn e(kind: &str, s: &str, t: &str) -> Value {
    json!({"kind": kind, "start": {"value": s}, "end": {"value": t}})
}

/// The SCCM / MSSQL collector's OpenGraph output.
fn sccm(d: &Path) {
    let auth_users = "EXAMPLE.TEST-S-1-5-11";
    let (helpdesk, appauthors) = (sid(1201), sid(1202));
    let (dc1, site1, sql1, wks1) = (sid(2001), sid(2002), sid(2003), sid(2004));
    let (srv1, srv2, login, db) = (format!("{sql1}:1433"), format!("{dc1}:1433"), format!("EXAMPLE\\SITE1$@{sql1}:1433"), format!("{sql1}:1433\\CM_PS1"));
    let node = |id: &str, kind: &str, name: &str| json!({"id": id, "kinds": [kind], "properties": {"name": name}});
    let sccm = json!({"metadata": {"source_kind": "SCCM"}, "graph": {
        "nodes": [
            node("PS1", "SCCM_Site", "PS1"),
            node("EXAMPLE\\HELPDESK@PS1", "SCCM_AdminUser", "EXAMPLE\\HELPDESK@PS1"),
            node("EXAMPLE\\APPAUTHORS@PS1", "SCCM_AdminUser", "EXAMPLE\\APPAUTHORS@PS1"),
            node("GUID:DC1", "SCCM_ClientDevice", "DC1@PS1"),
            node("GUID:WKS1", "SCCM_ClientDevice", "WKS1@PS1"),
            node("SMS00001@PS1", "SCCM_Collection", "All Systems@PS1")
        ],
        "edges": [
            e("SCCM_IsMappedTo", &helpdesk, "EXAMPLE\\HELPDESK@PS1"),
            e("SCCM_IsMappedTo", &appauthors, "EXAMPLE\\APPAUTHORS@PS1"),
            e("SCCM_FullAdministrator", "EXAMPLE\\HELPDESK@PS1", "GUID:DC1"),
            e("SCCM_FullAdministrator", "EXAMPLE\\HELPDESK@PS1", "GUID:WKS1"),
            e("SCCM_ApplicationAuthor", "EXAMPLE\\APPAUTHORS@PS1", "GUID:DC1"),
            e("SCCM_IsAssigned", "EXAMPLE\\HELPDESK@PS1", "SMS00001@PS1"),
            e("SCCM_HasClient", "PS1", "GUID:DC1"),
            e("SCCM_HasClient", "PS1", "GUID:WKS1"),
            e("SCCM_SameHostAs", "GUID:DC1", &dc1),
            e("SCCM_SameHostAs", &dc1, "GUID:DC1"),
            e("SCCM_SameHostAs", "GUID:WKS1", &wks1),
            e("SCCM_SameHostAs", &wks1, "GUID:WKS1"),
            e("SCCM_CoerceAndRelayToAdminService", auth_users, "PS1"),
            e("SCCM_HasNetworkAccessAccount", "PS1", &sid(1104)),
            e("SCCM_HasStoredAccount", "PS1", &sid(1103)),
            e("SCCM_HasStoredAccount", "PS1", &sid(1105)),
            e("SCCM_AssignAllPermissions", &site1, "PS1")
        ]}});
    fs::write(d.join("sccm_nodes.json"), sccm.to_string()).unwrap();
    let mssql = json!({"metadata": {"source_kind": "MSSQL"}, "graph": {
        "nodes": [
            node(&srv1, "MSSQL_Server", "SQL1.EXAMPLE.TEST"),
            node(&srv2, "MSSQL_Server", "DC1.EXAMPLE.TEST"),
            node(&login, "MSSQL_Login", "EXAMPLE\\SITE1$"),
            node(&db, "MSSQL_Database", "CM_PS1"),
            node("sysadmin@srv1", "MSSQL_ServerRole", "sysadmin")
        ],
        "edges": [
            e("MSSQL_HostFor", &sql1, &srv1),
            e("MSSQL_ExecuteOnHost", &srv1, &sql1),
            e("MSSQL_HostFor", &dc1, &srv2),
            e("MSSQL_ExecuteOnHost", &srv2, &dc1),
            e("MSSQL_Contains", &srv1, &db),
            e("MSSQL_Contains", &srv1, &login),
            e("MSSQL_HasLogin", &site1, &login),
            e("MSSQL_MemberOf", &login, "sysadmin@srv1"),
            e("MSSQL_ControlServer", "sysadmin@srv1", &srv1),
            e("MSSQL_CoerceAndRelayToMSSQL", auth_users, &login),
            e("MSSQL_GetAdminTGS", &sid(1102), &srv1),
            // A gMSA and an account without an SPN: not password-guessable service accounts.
            e("MSSQL_GetAdminTGS", &sid(1106), &srv2),
            e("MSSQL_GetAdminTGS", &sid(1107), &srv2),
            e("MSSQL_ServiceAccountFor", &sid(1102), &srv1),
            e("MSSQL_LinkedAsAdmin", &srv1, &srv2),
            e("MSSQL_LinkedTo", &srv2, &srv1),
            e("MSSQL_ExecuteAsOwner", &db, &srv1),
            e("SCCM_AssignAllPermissions", &db, "PS1")
        ]}});
    fs::write(d.join("mssql_nodes.json"), mssql.to_string()).unwrap();
    // The AD payload's extra group (Authenticated Users), as the collector writes it.
    let adx = json!({"graph": {"nodes": [{"id": auth_users, "kinds": ["Group"], "properties": {"name": "AUTHENTICATED USERS@EXAMPLE.TEST"}},
                                         {"id": appauthors, "kinds": ["Group"], "properties": {"name": "APPAUTHORS@EXAMPLE.TEST"}}], "edges": []}});
    fs::write(d.join("ad_nodes.json"), adx.to_string()).unwrap();
}

fn graph(name: &str, with_sccm: bool) -> (PathBuf, Graph) {
    let d = dir(name);
    ad(&d);
    if with_sccm {
        sccm(&d);
    }
    let built = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();
    assert_eq!(built.ingest.parse_errors, 0, "{:?}", built.ingest.first_error);
    (d, built.graph)
}

fn find<'a>(res: &'a [FindingResult], id: &str) -> Option<&'a FindingResult> {
    res.iter().find(|f| f.def.id == id)
}

fn items(g: &Graph, f: Option<&FindingResult>) -> Vec<String> {
    let Some(f) = f else { return Vec::new() };
    let mut v: Vec<String> = match &f.items {
        Items::Edges(es) => es.iter().map(|&(s, d, k)| format!("{} -{}-> {}", g.name(s), g.edge_kind_name(k), g.name(d))).collect(),
        Items::Nodes(ns) => ns.iter().map(|&n| g.name(n).to_string()).collect(),
    };
    v.sort();
    v
}

#[test]
fn sccm_and_mssql_findings() {
    let (d, g) = graph("sccm-findings", true);
    let dc1 = g.lookup(&sid(2001)).unwrap();
    assert!(g.has_flag(dc1, flags::TIER0), "fixture: DC1 is Tier Zero");
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let res = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});

    sound::assert_sound(&g);

    // The Application Author role cannot deploy: not an item.
    let deploy = find(&res, "sccm-tier0-deploy");
    assert_eq!(items(&g, deploy), ["EXAMPLE\\HELPDESK@PS1 -SCCM_FullAdministrator-> DC1@PS1"]);
    // Exposed users and computers: BOB (HELPDESK, SCCM admin), SVC_SQL
    // (silver ticket, the link as admin, SQL on DC1), GMSA_SQL$ and
    // SVC_NOSPN (tickets to the SQL on DC1), SITE1 (SMS Provider) and SQL1
    // (hosts the site database). Every enabled account is also in
    // Authenticated Users, which can relay to the AdminService (sccm-relay):
    // so even BOB keeps a path without this edge.
    let ex = deploy.unwrap().exposure.as_ref().expect("measured");
    assert_eq!((ex.principals_cut, ex.principals_through), (0, 1), "{ex:?}");

    assert_eq!(items(&g, find(&res, "sccm-relay")), ["AUTHENTICATED USERS@EXAMPLE.TEST -SCCM_CoerceAndRelayToAdminService-> PS1"]);
    assert_eq!(items(&g, find(&res, "sccm-tier0-clients")), ["DC1.EXAMPLE.TEST"]);
    assert_eq!(items(&g, find(&res, "sccm-network-access-account")), ["PS1 -SCCM_HasNetworkAccessAccount-> SVC_NAA@EXAMPLE.TEST"]);
    // SVC_JOIN is stored too but not privileged.
    assert_eq!(items(&g, find(&res, "sccm-privileged-stored-accounts")), ["PS1 -SCCM_HasStoredAccount-> SVC_PUSH@EXAMPLE.TEST"]);

    assert_eq!(items(&g, find(&res, "mssql-tier0-host")), ["DC1.EXAMPLE.TEST -MSSQL_ExecuteOnHost-> DC1.EXAMPLE.TEST"]);
    assert_eq!(items(&g, find(&res, "mssql-relay")), ["AUTHENTICATED USERS@EXAMPLE.TEST -MSSQL_CoerceAndRelayToMSSQL-> EXAMPLE\\SITE1$"]);
    // MSSQL_LinkedTo (not admin) is not an item.
    assert_eq!(items(&g, find(&res, "mssql-linked-as-admin")), ["SQL1.EXAMPLE.TEST -MSSQL_LinkedAsAdmin-> DC1.EXAMPLE.TEST"]);
    assert_eq!(items(&g, find(&res, "mssql-trustworthy-owner")), ["CM_PS1 -MSSQL_ExecuteAsOwner-> SQL1.EXAMPLE.TEST"]);
    assert_eq!(items(&g, find(&res, "mssql-service-account-tickets")), ["SVC_SQL@EXAMPLE.TEST -MSSQL_GetAdminTGS-> SQL1.EXAMPLE.TEST"]);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn traversability_of_collector_kinds() {
    let (d, g) = graph("sccm-traversal", true);
    let t = |k: &str| g.is_traversable(g.edge_kind_id(k).unwrap_or_else(|| panic!("{k} in graph")));
    for k in ["SCCM_FullAdministrator", "SCCM_IsMappedTo", "SCCM_SameHostAs", "SCCM_CoerceAndRelayToAdminService", "MSSQL_ExecuteOnHost", "MSSQL_GetAdminTGS", "MSSQL_LinkedAsAdmin"] {
        assert!(t(k), "{k} traversable");
    }
    for k in ["SCCM_ApplicationAuthor", "SCCM_IsAssigned", "MSSQL_ServiceAccountFor", "MSSQL_LinkedTo"] {
        assert!(!t(k), "{k} not traversable");
    }
    assert_eq!(ch_model::edge_category("SCCM_FullAdministrator"), "SCCM");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn no_sccm_or_mssql_findings_without_their_data() {
    let (d, g) = graph("sccm-none", false);
    let tier0 = g.nodes_with_flag(flags::TIER0);
    let res = evaluate(&g, &tier0, &ch_query::Cancel::never(), &|_, _| {});

    sound::assert_sound(&g);
    let hits: Vec<&str> = res.iter().filter(|f| matches!(f.def.category, "SCCM" | "MSSQL")).map(|f| f.def.id).collect();
    assert!(hits.is_empty(), "{hits:?}");
    assert_eq!(CATALOG.iter().filter(|d| matches!(d.category, "SCCM" | "MSSQL")).count(), 10);
    let _ = fs::remove_dir_all(&d);
}
