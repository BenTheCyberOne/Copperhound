//! Conditional Access policies and OAuth2 grants (`copperhound-entra`) over
//! AzureHound data: targets, `AZMFAEnforced` coverage (users, All, nested
//! groups, active and eligible roles, guests, exclusions), policies that do
//! not enforce, grants, newest-collection supersession and explanations.

use ch_ingest::{build_graph, IngestOptions};
use ch_store::Graph;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const T: &str = "11111111-2222-3333-4444-555555555555";
const GA: &str = "62e90394-69f5-4237-9190-012177145e10";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-entra-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn azurehound(d: &Path) {
    let user = |id: &str, ty: &str| json!({"kind": "AZUser", "data": {"id": id, "userPrincipalName": if id.contains("guest") || id == "u-extmember" { format!("{id}_partner.com#EXT#@contoso.com") } else { format!("{id}@contoso.com") }, "accountEnabled": true, "userType": ty, "tenantId": T, "tenantName": "CONTOSO"}});
    let group = |id: &str| json!({"kind": "AZGroup", "data": {"id": id, "displayName": id, "isAssignableToRole": id == "g-admins", "tenantId": T, "tenantName": "CONTOSO"}});
    let members = |g: &str, ms: &[(&str, &str)]| {
        json!({"kind": "AZGroupMember", "data": {"groupId": g, "members": ms.iter().map(|(ty, id)| json!({"groupId": g, "member": {"@odata.type": format!("#microsoft.graph.{ty}"), "id": id}})).collect::<Vec<_>>()}})
    };
    let sp = |id: &str, app: &str, name: &str| json!({"kind": "AZServicePrincipal", "data": {"id": id, "appId": app, "displayName": name, "tenantId": T, "tenantName": "CONTOSO"}});
    let items = json!([
        {"kind": "AZTenant", "data": {"tenantId": T, "displayName": "CONTOSO"}},
        user("u-ga", "Member"),
        user("u-elig", "Member"),
        user("u-grp", "Member"),
        user("u-admgrp", "Member"),
        user("u-guest", "Guest"),
        user("u-plain", "Member"),
        user("u-break", "Member"),
        user("u-ex", "Member"),
        group("g-outer"),
        group("g-inner"),
        group("g-ex"),
        group("g-admins"),
        members("g-outer", &[("group", "g-inner")]),
        members("g-inner", &[("user", "u-grp")]),
        members("g-ex", &[("user", "u-ex")]),
        members("g-admins", &[("user", "u-admgrp")]),
        {"kind": "AZRole", "data": {"id": GA, "templateId": GA, "displayName": "Global Administrator", "tenantId": T, "tenantName": "CONTOSO"}},
        {"kind": "AZRoleAssignment", "data": {"roleDefinitionId": GA, "tenantId": T, "roleAssignments": [
            {"principalId": "u-ga", "roleDefinitionId": GA, "directoryScopeId": "/"},
            {"principalId": "g-admins", "roleDefinitionId": GA, "directoryScopeId": "/"}]}},
        {"kind": "AZRoleEligibilityScheduleInstance", "data": {"roleDefinitionId": GA, "tenantId": T, "principalId": "u-elig", "directoryScopeId": "/"}},
        sp("sp-app", "app-1", "Expense tool"),
        sp("sp-graph", "00000003-0000-0000-c000-000000000000", "Microsoft Graph")
    ]);
    fs::write(d.join("20261101000000_azurehound.json"), json!({"data": items, "meta": {"type": "azure", "version": 5}}).to_string()).unwrap();
}

fn policy(id: &str, state: &str, users: Value, controls: Value, extra: Value) -> Value {
    let mut conditions = json!({"applications": {"includeApplications": ["All"], "excludeApplications": []}, "clientAppTypes": ["all"], "users": users});
    for (k, v) in extra.as_object().unwrap() {
        conditions[k] = v.clone();
    }
    json!({"kind": "ConditionalAccessPolicy", "tenantId": T, "data": {"id": id, "displayName": id, "state": state, "conditions": conditions, "grantControls": controls}})
}

fn mfa() -> Value {
    json!({"operator": "OR", "builtInControls": ["mfa"]})
}

fn entra(d: &Path, file: &str, collected: &str, break_glass_excluded: bool) {
    let mut excl = vec!["u-break"];
    if !break_glass_excluded {
        excl.clear();
    }
    let data = json!([
        policy("p-all", "enabled", json!({"includeUsers": ["All"], "excludeUsers": excl, "excludeGroups": ["g-ex"]}), mfa(), json!({})),
        policy("p-report", "enabledForReportingButNotEnforced", json!({"includeRoles": [GA]}), mfa(), json!({})),
        policy("p-admins", "enabled", json!({"includeRoles": [GA], "includeGroups": ["g-outer"]}), json!({"operator": "OR", "builtInControls": ["block"]}), json!({})),
        policy("p-office", "enabled", json!({"includeUsers": ["u-plain"]}), mfa(), json!({"locations": {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}})),
        policy("p-guests", "enabled", json!({"includeGuestsOrExternalUsers": {"guestOrExternalUserTypes": "b2bCollaborationGuest"}}), mfa(), json!({})),
        {"kind": "OAuth2PermissionGrant", "tenantId": T, "clientName": "Expense tool", "resourceName": "Microsoft Graph",
         "data": {"id": "grant-org", "clientId": "sp-app", "consentType": "AllPrincipals", "principalId": null, "resourceId": "sp-graph", "scope": "User.Read Directory.ReadWrite.All Mail.Read"}},
        {"kind": "OAuth2PermissionGrant", "tenantId": T,
         "data": {"id": "grant-user", "clientId": "sp-app", "consentType": "Principal", "principalId": "u-plain", "resourceId": "sp-graph", "scope": "Files.ReadWrite.All openid"}},
        // A user grant without its user: skipped.
        {"kind": "OAuth2PermissionGrant", "tenantId": T, "data": {"id": "grant-broken", "clientId": "sp-app", "consentType": "Principal", "resourceId": "sp-graph", "scope": "User.Read"}},
        // No tenant: skipped.
        {"kind": "ConditionalAccessPolicy", "data": {"id": "p-orphan", "state": "enabled"}}
    ]);
    let body = json!({"meta": {"type": "copperhound-entra", "version": 1, "collected": collected}, "data": data});
    fs::write(d.join(file), body.to_string()).unwrap();
}

fn build(d: &Path) -> ch_ingest::pipeline::Built {
    let b = build_graph(std::slice::from_ref(&d.to_path_buf()), &IngestOptions::default()).unwrap();
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let bad = ch_ingest::postprocess::explain::check_all(&b.graph);
    assert!(bad.is_empty(), "incomplete explanations: {bad:#?}");
    b
}

fn out(g: &Graph, from: &str, kind: &str) -> BTreeSet<String> {
    let f = g.lookup(from).unwrap_or_else(|| panic!("missing {from}"));
    let k = g.edge_kind_id(kind).unwrap();
    let (ds, ks) = g.out_edges(f);
    ds.iter().zip(ks).filter(|(_, &kk)| kk == k).map(|(&d, _)| g.oid(d).to_ascii_lowercase()).collect()
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn props(g: &Graph, oid: &str) -> Value {
    serde_json::from_str(g.props(g.lookup(oid).unwrap())).unwrap()
}

#[test]
fn coverage_targets_and_grants() {
    let d = dir("one");
    azurehound(&d);
    entra(&d, "entra.json", "2026-11-05T00:00:00Z", true);
    let b = build(&d);
    let g = &b.graph;

    // Policy nodes and their targets.
    let pol = g.lookup("p-all").unwrap();
    assert_eq!(g.kind(pol), ch_model::NodeKind::AzCaPolicy);
    assert_eq!(g.name(pol), format!("P-ALL@{}", T.to_ascii_uppercase()));
    assert_eq!(out(g, "p-all", "AZCAIncludes"), set(&[T]));
    assert_eq!(out(g, "p-all", "AZCAExcludes"), set(&["u-break", "g-ex"]));
    assert_eq!(out(g, "p-admins", "AZCAIncludes"), set(&[&format!("{GA}@{T}"), "g-outer"]));
    assert!(g.lookup("p-orphan").is_none());

    // Coverage.
    let everyone = ["u-ga", "u-elig", "u-grp", "u-admgrp", "u-guest", "u-plain"];
    assert_eq!(out(g, "p-all", "AZMFAEnforced"), set(&everyone), "All minus u-break and g-ex's member");
    assert_eq!(out(g, "p-admins", "AZMFAEnforced"), set(&["u-ga", "u-elig", "u-admgrp", "u-grp"]), "role holders (active, eligible, via group) and nested group members");
    assert_eq!(out(g, "p-guests", "AZMFAEnforced"), set(&["u-guest"]));
    assert!(out(g, "p-report", "AZMFAEnforced").is_empty(), "report-only enforces nothing");
    assert!(out(g, "p-office", "AZMFAEnforced").is_empty(), "trusted locations are exempt");
    let p = props(g, "p-report");
    assert_eq!((p["reportonly"].as_bool(), p["enforcesmfa"].as_bool()), (Some(true), Some(false)));
    assert_eq!(props(g, "p-office")["unconditional"], json!(false));
    assert_eq!(props(g, "p-admins")["blocks"], json!(true));

    // Grants.
    assert_eq!(out(g, "sp-app", "AZDelegatedGrant"), set(&["grant-org", "grant-user"]));
    assert_eq!(out(g, "grant-org", "AZGrantTo"), set(&["sp-graph"]));
    assert_eq!(out(g, "grant-org", "AZConsentFor"), set(&[T]));
    assert_eq!(out(g, "grant-user", "AZConsentFor"), set(&["u-plain"]));
    assert_eq!(g.name(g.lookup("grant-org").unwrap()), "EXPENSE TOOL → MICROSOFT GRAPH (ALL USERS)");
    let p = props(g, "grant-org");
    assert_eq!(p["privilegedscopes"], json!(["Directory.ReadWrite.All"]));
    assert_eq!(p["datascopes"], json!(["Mail.Read"]));
    assert_eq!((p["privileged"].as_bool(), p["adminconsent"].as_bool()), (Some(true), Some(true)));
    let p = props(g, "grant-user");
    assert_eq!((p["privileged"].as_bool(), p["broaddata"].as_bool(), p["adminconsent"].as_bool()), (Some(false), Some(true), Some(false)));
    assert!(g.lookup("grant-broken").is_none());

    // None of it is traversable: no path from the policy or grant anywhere.
    for k in ["AZCAIncludes", "AZCAExcludes", "AZMFAEnforced", "AZDelegatedGrant", "AZGrantTo", "AZConsentFor"] {
        assert!(!g.is_traversable(g.edge_kind_id(k).unwrap()), "{k}");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn newer_collection_replaces_policy_targets() {
    let d = dir("two");
    azurehound(&d);
    entra(&d, "entra-new.json", "2026-11-10T00:00:00Z", false);
    entra(&d, "entra-old.json", "2026-11-05T00:00:00Z", true);
    let b = build(&d);
    let g = &b.graph;
    assert_eq!(out(g, "p-all", "AZCAExcludes"), set(&["g-ex"]), "the break-glass exclusion was removed on Nov 10");
    assert!(out(g, "p-all", "AZMFAEnforced").contains("u-break"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn explanations_show_the_inclusion() {
    let d = dir("explain");
    azurehound(&d);
    entra(&d, "entra.json", "2026-11-05T00:00:00Z", true);
    let b = build(&d);
    let g = &b.graph;
    let k = g.edge_kind_id("AZMFAEnforced").unwrap();
    let pa = g.lookup("p-admins").unwrap();
    let c = ch_ingest::postprocess::explain::compose(g, pa, g.lookup("u-grp").unwrap(), k).unwrap();
    let kinds: BTreeSet<&str> = c.edges.iter().map(|e| g.edge_kind_name(e.2)).collect();
    assert_eq!(kinds, BTreeSet::from(["AZCAIncludes", "AZMemberOf"]), "policy → g-outer ← g-inner ← u-grp");
    assert_eq!(c.edges.len(), 3);
    let c = ch_ingest::postprocess::explain::compose(g, pa, g.lookup("u-elig").unwrap(), k).unwrap();
    assert!(c.notes.iter().any(|n| n.contains("eligible")), "{:?}", c.notes);
    let c = ch_ingest::postprocess::explain::compose(g, g.lookup("p-guests").unwrap(), g.lookup("u-guest").unwrap(), k).unwrap();
    assert!(c.complete && c.notes.iter().any(|n| n.contains("guest")), "{:?}", c.notes);
    let _ = fs::remove_dir_all(&d);
}

/// Guest conditions name kinds of external users and, optionally, single
/// tenants: a user is covered only when that is certain.
#[test]
fn guest_conditions_are_read() {
    let d = dir("guests");
    azurehound(&d);
    let user = |id: &str, ty: &str, upn: &str| json!({"kind": "AZUser", "data": {"id": id, "userPrincipalName": upn, "accountEnabled": true, "userType": ty, "tenantId": T, "tenantName": "CONTOSO"}});
    let more = json!([user("u-extmember", "Member", "x_partner.com#EXT#@contoso.com"), user("u-internal", "Guest", "temp@contoso.com")]);
    fs::write(d.join("20261101000001_azurehound.json"), json!({"data": more, "meta": {"type": "azure", "version": 5}}).to_string()).unwrap();
    let guests = |types: &str, tenants: Value| json!({"guestOrExternalUserTypes": types, "externalTenants": tenants});
    let all = json!({"membershipKind": "all"});
    let one = json!({"membershipKind": "enumerated", "members": ["22222222-2222-3333-4444-555555555555"]});
    let inc = |g: Value| json!({"includeGuestsOrExternalUsers": g});
    let exc = |g: Value| json!({"includeUsers": ["All"], "excludeGuestsOrExternalUsers": g});
    let data = json!([
        policy("p-sp", "enabled", inc(guests("serviceProvider", all.clone())), mfa(), json!({})),
        policy("p-b2b", "enabled", inc(guests("internalGuest,b2bCollaborationGuest", all.clone())), mfa(), json!({})),
        policy("p-member", "enabled", inc(guests("b2bCollaborationMember", all.clone())), mfa(), json!({})),
        policy("p-tenant", "enabled", inc(guests("b2bCollaborationGuest", one.clone())), mfa(), json!({})),
        policy("x-member", "enabled", exc(guests("b2bCollaborationMember", all)), mfa(), json!({})),
        policy("x-tenant", "enabled", exc(guests("b2bCollaborationGuest", one)), mfa(), json!({})),
        policy("x-sp", "enabled", exc(guests("serviceProvider", Value::Null)), mfa(), json!({}))
    ]);
    fs::write(d.join("entra.json"), json!({"meta": {"type": "copperhound-entra", "version": 1, "collected": "2026-11-05T00:00:00Z"}, "data": data}).to_string()).unwrap();
    let b = build(&d);
    let g = &b.graph;
    let covered = |p: &str| ["u-guest", "u-internal", "u-extmember", "u-plain"].into_iter().filter(|u| out(g, p, "AZMFAEnforced").contains(*u)).collect::<Vec<_>>();
    assert!(covered("p-sp").is_empty(), "service providers are not guests of the directory");
    assert_eq!(covered("p-b2b"), ["u-guest", "u-internal"]);
    assert_eq!(covered("p-member"), ["u-extmember"]);
    assert!(covered("p-tenant").is_empty(), "guests of one tenant");
    assert_eq!(covered("x-member"), ["u-guest", "u-internal", "u-plain"]);
    assert_eq!(covered("x-tenant"), ["u-extmember", "u-plain"]);
    assert_eq!(covered("x-sp"), ["u-guest", "u-internal", "u-extmember", "u-plain"]);
    let _ = fs::remove_dir_all(&d);
}
