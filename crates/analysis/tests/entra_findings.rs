//! Conditional Access and consent findings: each flags exactly the expected
//! items, and the CA findings stay silent for tenants without CA data.

#[path = "support/sound.rs"]
mod sound;
use ch_analysis::findings::CATALOG;
use ch_ingest::{build_graph, IngestOptions};
use ch_query::{run_capped, Cancel};
use ch_store::Graph;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const T: &str = "11111111-2222-3333-4444-555555555555";
/// A second tenant with no Conditional Access data.
const T2: &str = "99999999-2222-3333-4444-555555555555";
const GA: &str = "62e90394-69f5-4237-9190-012177145e10";
/// Reports Reader: not Tier Zero.
const RR: &str = "4a5d8f65-41da-4de4-8968-e035b65339cf";

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("ch-entra-f-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn fixture(d: &Path, with_policies: bool) {
    let user = |id: &str, t: &str, enabled: bool| json!({"kind": "AZUser", "data": {"id": id, "userPrincipalName": format!("{id}@x.com"), "accountEnabled": enabled, "userType": "Member", "tenantId": t}});
    let group = |id: &str| json!({"kind": "AZGroup", "data": {"id": id, "displayName": id, "isAssignableToRole": true, "tenantId": T}});
    let members = |g: &str, ms: &[&str]| json!({"kind": "AZGroupMember", "data": {"groupId": g, "members": ms.iter().map(|id| json!({"groupId": g, "member": {"@odata.type": "#microsoft.graph.user", "id": id}})).collect::<Vec<_>>()}});
    let role = |id: &str, t: &str, name: &str| json!({"kind": "AZRole", "data": {"id": id, "templateId": id, "displayName": name, "tenantId": t}});
    let assign = |rd: &str, t: &str, ps: &[&str]| json!({"kind": "AZRoleAssignment", "data": {"roleDefinitionId": rd, "tenantId": t, "roleAssignments": ps.iter().map(|p| json!({"principalId": p, "roleDefinitionId": rd, "directoryScopeId": "/"})).collect::<Vec<_>>()}});
    let items = json!([
        {"kind": "AZTenant", "data": {"tenantId": T, "displayName": "CONTOSO"}},
        {"kind": "AZTenant", "data": {"tenantId": T2, "displayName": "FABRIKAM"}},
        user("a-covered", T, true),
        user("a-break", T, true),
        user("a-grp", T, true),
        user("a-eligible", T, true),
        user("reader", T, true),
        user("plain", T, true),
        user("disabled-admin", T, false),
        user("other-admin", T2, true),
        // State not collected.
        {"kind": "AZUser", "data": {"id": "no-state", "userPrincipalName": "no-state@x.com", "tenantId": T}},
        group("g-admins"),
        members("g-admins", &["a-grp"]),
        role(GA, T, "Global Administrator"),
        role(RR, T, "Reports Reader"),
        role(GA, T2, "Global Administrator"),
        assign(GA, T, &["a-covered", "a-break", "g-admins", "disabled-admin"]),
        assign(RR, T, &["reader", "no-state"]),
        assign(GA, T2, &["other-admin"]),
        {"kind": "AZRoleEligibilityScheduleInstance", "data": {"roleDefinitionId": GA, "tenantId": T, "principalId": "a-eligible", "directoryScopeId": "/"}},
        {"kind": "AZServicePrincipal", "data": {"id": "sp-app", "appId": "app-1", "displayName": "Tool", "tenantId": T}},
        {"kind": "AZServicePrincipal", "data": {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "tenantId": T}}
    ]);
    fs::write(d.join("azurehound.json"), json!({"data": items, "meta": {"type": "azure", "version": 5}}).to_string()).unwrap();
    if !with_policies {
        return;
    }
    let pol = |id: &str, state: &str, users: Value, extra: Value| {
        let mut c = json!({"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "users": users});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        json!({"kind": "ConditionalAccessPolicy", "tenantId": T, "data": {"id": id, "displayName": id, "state": state, "conditions": c, "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}})
    };
    let grant = |id: &str, consent: &str, principal: Option<&str>, scope: &str| {
        json!({"kind": "OAuth2PermissionGrant", "tenantId": T, "data": {"id": id, "clientId": "sp-app", "consentType": consent, "principalId": principal, "resourceId": "sp-graph", "scope": scope}})
    };
    let data = json!([
        // Admins only: a-covered (direct). a-break excluded, g-admins (a-grp) excluded.
        pol("p-admins", "enabled", json!({"includeRoles": [GA], "excludeUsers": ["a-break", "disabled-admin"], "excludeGroups": ["g-admins"]}), json!({})),
        // Covers everyone but only off trusted networks: no enforcement.
        pol("p-all-offsite", "enabled", json!({"includeUsers": ["All"]}), json!({"locations": {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}})),
        // Report-only: its exclusion of an admin is not flagged.
        pol("p-trial", "enabledForReportingButNotEnforced", json!({"includeUsers": ["All"], "excludeUsers": ["a-covered"]}), json!({})),
        // Report-only without MFA or block: not flagged.
        {"kind": "ConditionalAccessPolicy", "tenantId": T, "data": {"id": "p-trial-device", "state": "enabledForReportingButNotEnforced",
         "conditions": {"applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"], "users": {"includeUsers": ["All"]}},
         "grantControls": {"operator": "OR", "builtInControls": ["compliantDevice"]}}},
        // An exclusion of a non-privileged user on an enforcing policy: not flagged.
        pol("p-readers", "enabled", json!({"includeUsers": ["reader", "plain"], "excludeUsers": ["plain"]}), json!({})),
        grant("g-priv", "Principal", Some("a-covered"), "Directory.AccessAsUser.All"),
        grant("g-mail-org", "AllPrincipals", None, "Mail.Read User.Read"),
        grant("g-mail-one", "Principal", Some("plain"), "Mail.Read"),
        grant("g-basic-org", "AllPrincipals", None, "User.Read openid profile")
    ]);
    fs::write(d.join("entra.json"), json!({"meta": {"type": "copperhound-entra", "version": 1, "collected": "2026-11-05T00:00:00Z"}, "data": data}).to_string()).unwrap();
}

fn run(g: &Graph, id: &str) -> BTreeSet<String> {
    let def = CATALOG.iter().find(|d| d.id == id).unwrap_or_else(|| panic!("no finding {id}"));
    let r = run_capped(g, def.query, 10_000, 10_000, &Cancel::never()).unwrap_or_else(|e| panic!("{id}: {e}"));
    match def.kind {
        ch_analysis::findings::ItemKind::Nodes => r.nodes.iter().map(|&n| g.oid(n).to_ascii_lowercase()).collect(),
        ch_analysis::findings::ItemKind::Edges => r.edges.iter().map(|e| format!("{}>{}", g.oid(e.0).to_ascii_lowercase(), g.oid(e.1).to_ascii_lowercase())).collect(),
    }
}

fn set(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn ca_and_consent_findings() {
    let d = dir("all");
    fixture(&d, true);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();

    sound::assert_sound(&b.graph);
    assert_eq!(b.ingest.parse_errors, 0, "{:?}", b.ingest.first_error);
    let g = &b.graph;

    // T2 has no CA data: other-admin is never flagged. disabled-admin is excluded but disabled: skipped.
    // a-eligible is covered by the role-targeted policy once it activates GA.
    // An account of unknown state is not a disabled one.
    assert_eq!(run(g, "az-disabled-with-roles"), set(&[&format!("disabled-admin>{GA}@{T}")]));
    assert_eq!(run(g, "entra-privileged-no-mfa"), set(&["a-break", "a-grp"]));
    assert_eq!(run(g, "entra-ca-excludes-privileged"), set(&["p-admins>a-break", "p-admins>disabled-admin", "p-admins>g-admins"]));
    assert_eq!(run(g, "entra-ca-report-only"), set(&["p-trial"]));
    assert_eq!(run(g, "entra-privileged-consent"), set(&["sp-app>g-priv"]));
    assert_eq!(run(g, "entra-data-consent-all"), set(&["sp-app>g-mail-org"]));
    assert_eq!(run(g, "entra-users-no-mfa"), set(&["a-break", "a-grp", "plain"]));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn silent_without_ca_data() {
    let d = dir("none");
    fixture(&d, false);
    let b = build_graph(std::slice::from_ref(&d), &IngestOptions::default()).unwrap();

    sound::assert_sound(&b.graph);
    for id in ["entra-privileged-no-mfa", "entra-ca-excludes-privileged", "entra-ca-report-only", "entra-privileged-consent", "entra-data-consent-all", "entra-users-no-mfa"] {
        assert!(run(&b.graph, id).is_empty(), "{id}");
    }
    let _ = fs::remove_dir_all(&d);
}
