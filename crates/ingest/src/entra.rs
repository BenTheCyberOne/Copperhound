//! Entra ID data AzureHound does not collect: Conditional Access policies and
//! delegated permission (OAuth2) grants, as written by the server's Entra
//! collector or assembled from Microsoft Graph exports:
//!
//! ```json
//! {"meta": {"type": "copperhound-entra", "version": 1, "collected": "<RFC 3339>"},
//!  "data": [
//!    {"kind": "ConditionalAccessPolicy", "tenantId": "<tenant>", "data": { …Graph conditionalAccessPolicy… }},
//!    {"kind": "OAuth2PermissionGrant", "tenantId": "<tenant>",
//!     "clientName"?: "…", "resourceName"?: "…", "data": { …Graph oAuth2PermissionGrant… }}
//!  ]}
//! ```
//!
//! * A policy becomes an `AZConditionalAccessPolicy` node (its Graph object
//!   as properties, plus `tenantid`, `enforcesmfa` and a few summary
//!   fields) with `AZCAIncludes` / `AZCAExcludes` edges to the users,
//!   groups, roles (`<template id>@<tenant>`, as AzureHound names role
//!   nodes) and, for "All" users, the tenant. Post-processing derives
//!   `AZMFAEnforced` from them (see `postprocess::ca`).
//! * A grant becomes an `AZOAuth2PermissionGrant` node: client service
//!   principal `-AZDelegatedGrant->` grant `-AZGrantTo->` resource, and
//!   `-AZConsentFor->` the consenting user or (admin consent) the tenant.
//!   `scopes`, `privilegedscopes` and `datascopes` are properties.
//!
//! All these edges are informational (not traversable). Each record owns its
//! node and edges, so a newer collection replaces what a policy targets.

use crate::emit::Emitter;
use crate::merge::cat;
use ch_model::{ek_of, NodeKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const META_TYPE: &str = "copperhound-entra";
pub const VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq)]
#[serde(default)]
pub struct Record {
    pub kind: String,
    #[serde(rename = "tenantId")]
    pub tenant_id: Option<String>,
    #[serde(rename = "clientName", skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(rename = "resourceName", skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    pub data: Value,
}

/// Delegated scopes that control the directory: admin consent to these plus
/// one administrator signing in gives the application's owner the tenant.
pub const PRIVILEGED_SCOPES: &[&str] = &[
    "Directory.ReadWrite.All",
    "Directory.AccessAsUser.All",
    "RoleManagement.ReadWrite.Directory",
    "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "GroupMember.ReadWrite.All",
    "Policy.ReadWrite.ConditionalAccess",
    "Policy.ReadWrite.AuthenticationMethod",
    "UserAuthenticationMethod.ReadWrite.All",
    "PrivilegedAccess.ReadWrite.AzureAD",
    "RoleAssignmentSchedule.ReadWrite.Directory",
    "RoleEligibilitySchedule.ReadWrite.Directory",
];

/// Delegated scopes that read or change a user's mail, files or chats broadly.
pub const DATA_SCOPES: &[&str] = &[
    "Mail.Read",
    "Mail.ReadWrite",
    "Mail.Send",
    "MailboxSettings.ReadWrite",
    "Files.Read.All",
    "Files.ReadWrite.All",
    "Sites.Read.All",
    "Sites.ReadWrite.All",
    "Sites.Manage.All",
    "Sites.FullControl.All",
    "Notes.ReadWrite.All",
    "Chat.ReadWrite",
    "Chat.ReadWrite.All",
    "full_access_as_user",
    "EWS.AccessAsUser.All",
    "EAS.AccessAsUser.All",
];

fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for k in path {
        cur = cur.as_object()?.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, x)| x)?;
    }
    cur.as_str().map(str::trim).filter(|x| !x.is_empty())
}

/// String list at `path` (missing or null → empty).
pub fn list<'a>(v: &'a Value, path: &[&str]) -> Vec<&'a str> {
    let mut cur = v;
    for k in path {
        match cur.as_object().and_then(|o| o.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k))) {
            Some((_, x)) => cur = x,
            None => return Vec::new(),
        }
    }
    cur.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::trim).filter(|x| !x.is_empty()).collect()).unwrap_or_default()
}

fn has(list: &[&str], x: &str) -> bool {
    list.iter().any(|v| v.eq_ignore_ascii_case(x))
}

fn obj<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur.as_object()?.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, x)| x)?;
    }
    (!cur.is_null()).then_some(cur)
}

/// What a Conditional Access policy enforces, for findings and
/// `AZMFAEnforced`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PolicyEffect {
    /// `state` is `enabled`.
    pub enabled: bool,
    /// `enabledForReportingButNotEnforced`.
    pub report_only: bool,
    /// Grant controls force MFA (or an authentication strength) or block.
    pub strict_control: bool,
    pub blocks: bool,
    /// Every cloud app, every client app type, no other condition.
    pub unconditional: bool,
}

impl PolicyEffect {
    /// Enabled, strict and unconditional: a password alone never signs a
    /// covered user in.
    pub fn enforces(&self) -> bool {
        self.enabled && self.strict_control && self.unconditional
    }
}

/// Client app types that together cover every sign-in.
const ALL_CLIENT_APPS: &[&str] = &["browser", "mobileAppsAndDesktopClients", "exchangeActiveSync", "other"];

pub fn policy_effect(p: &Value) -> PolicyEffect {
    let state = s(p, &["state"]).unwrap_or("");
    let controls = list(p, &["grantControls", "builtInControls"]);
    let strength = obj(p, &["grantControls", "authenticationStrength"]).is_some();
    let blocks = has(&controls, "block");
    let mfa = has(&controls, "mfa") || strength;
    // With OR, another control (a compliant device, an approved app…) can
    // satisfy the policy without MFA.
    let others = controls.iter().filter(|c| !c.eq_ignore_ascii_case("mfa") && !c.eq_ignore_ascii_case("block")).count();
    let or = s(p, &["grantControls", "operator"]).is_none_or(|o| o.eq_ignore_ascii_case("OR"));
    let strict_control = blocks || (mfa && (others == 0 || !or));

    let c = obj(p, &["conditions"]).cloned().unwrap_or(Value::Null);
    let apps_all = has(&list(&c, &["applications", "includeApplications"]), "All")
        && list(&c, &["applications", "excludeApplications"]).is_empty()
        && obj(&c, &["applications", "applicationFilter"]).is_none();
    let client_apps = list(&c, &["clientAppTypes"]);
    let clients_all = client_apps.is_empty() || has(&client_apps, "all") || ALL_CLIENT_APPS.iter().all(|t| has(&client_apps, t));
    let locations_any = match obj(&c, &["locations"]) {
        None => true,
        Some(l) => has(&list(l, &["includeLocations"]), "All") && list(l, &["excludeLocations"]).is_empty(),
    };
    let platforms_any = match obj(&c, &["platforms"]) {
        None => true,
        Some(pl) => has(&list(pl, &["includePlatforms"]), "all") && list(pl, &["excludePlatforms"]).is_empty(),
    };
    let no_risk = ["signInRiskLevels", "userRiskLevels", "servicePrincipalRiskLevels"].iter().all(|k| list(&c, &[k]).is_empty())
        && obj(&c, &["insiderRiskLevels"]).is_none();
    let no_device = obj(&c, &["devices"]).is_none_or(|d| obj(d, &["deviceFilter"]).is_none());
    let no_flows = obj(&c, &["authenticationFlows"]).is_none();
    PolicyEffect {
        enabled: state.eq_ignore_ascii_case("enabled"),
        report_only: state.eq_ignore_ascii_case("enabledForReportingButNotEnforced"),
        strict_control,
        blocks,
        unconditional: apps_all && clients_all && locations_any && platforms_any && no_risk && no_device && no_flows,
    }
}

fn props_with(data: &Value, extra: &[(&str, Value)]) -> Option<Box<str>> {
    let mut m: Map<String, Value> = data.as_object().cloned().unwrap_or_default();
    for (k, v) in extra {
        m.insert((*k).to_string(), v.clone());
    }
    Some(Value::Object(m).to_string().into_boxed_str())
}

fn policy(r: &Record, tenant: &str, em: &mut Emitter) {
    let d = &r.data;
    let Some(id) = s(d, &["id"]) else { return };
    let name = s(d, &["displayName"]).unwrap_or(id);
    let fx = policy_effect(d);
    let props = props_with(
        d,
        &[
            ("tenantid", Value::from(tenant)),
            ("enforcesmfa", Value::from(fx.enforces())),
            ("reportonly", Value::from(fx.report_only)),
            ("strictcontrol", Value::from(fx.strict_control)),
            ("unconditional", Value::from(fx.unconditional)),
            ("blocks", Value::from(fx.blocks)),
        ],
    );
    let Some(me) = em.own(id, Some(NodeKind::AzCaPolicy), Some(&format!("{name}@{tenant}")), 0, props) else { return };
    em.scope(me, cat::AZ_CA, true);
    let users = obj(d, &["conditions", "users"]).cloned().unwrap_or(Value::Null);
    for (dir, edge) in [("include", "AZCAIncludes"), ("exclude", "AZCAExcludes")] {
        let k = ek_of(edge);
        for u in list(&users, &[&format!("{dir}Users")]) {
            if u.eq_ignore_ascii_case("All") {
                if let Some(t) = em.hint(tenant, Some(NodeKind::AzTenant)) {
                    em.edge(me, t, k);
                }
            } else if u.eq_ignore_ascii_case("None") || u.eq_ignore_ascii_case("GuestsOrExternalUsers") {
                // `None` targets nobody; guests are a property of the policy.
            } else if let Some(x) = em.hint(u, Some(NodeKind::AzUser)) {
                em.edge(me, x, k);
            }
        }
        for g in list(&users, &[&format!("{dir}Groups")]) {
            if let Some(x) = em.hint(g, Some(NodeKind::AzGroup)) {
                em.edge(me, x, k);
            }
        }
        for role in list(&users, &[&format!("{dir}Roles")]) {
            if let Some(x) = em.hint(&format!("{role}@{tenant}"), Some(NodeKind::AzRole)) {
                em.edge(me, x, k);
            }
        }
    }
}

/// Space-separated scope string → (all, privileged, data) scopes.
pub fn classify_scopes(scope: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut all: Vec<String> = scope.split_whitespace().map(str::to_string).collect();
    all.sort_by_key(|x| x.to_ascii_lowercase());
    all.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    let pick = |set: &[&str]| all.iter().filter(|x| set.iter().any(|p| p.eq_ignore_ascii_case(x))).cloned().collect::<Vec<_>>();
    let (p, d) = (pick(PRIVILEGED_SCOPES), pick(DATA_SCOPES));
    (all, p, d)
}

fn grant(r: &Record, tenant: &str, em: &mut Emitter) {
    let d = &r.data;
    let (Some(id), Some(client), Some(resource)) = (s(d, &["id"]), s(d, &["clientId"]), s(d, &["resourceId"])) else { return };
    let all_principals = s(d, &["consentType"]).is_some_and(|c| c.eq_ignore_ascii_case("AllPrincipals"));
    let principal = s(d, &["principalId"]);
    if !all_principals && principal.is_none() {
        return;
    }
    let (scopes, privileged, data) = classify_scopes(s(d, &["scope"]).unwrap_or(""));
    let who = if all_principals { "all users" } else { "one user" };
    let name = format!(
        "{} → {} ({who})",
        r.client_name.as_deref().unwrap_or(client),
        r.resource_name.as_deref().unwrap_or(resource)
    );
    let props = props_with(
        d,
        &[
            ("tenantid", Value::from(tenant)),
            ("scopes", Value::from(scopes)),
            ("privilegedscopes", Value::from(privileged.clone())),
            ("datascopes", Value::from(data.clone())),
            ("privileged", Value::from(!privileged.is_empty())),
            ("broaddata", Value::from(!data.is_empty())),
            ("adminconsent", Value::from(all_principals)),
        ],
    );
    let Some(me) = em.own(id, Some(NodeKind::AzOAuth2Grant), Some(&name), 0, props) else { return };
    em.scope(me, cat::AZ_GRANT, true);
    if let Some(c) = em.hint(client, Some(NodeKind::AzServicePrincipal)) {
        em.edge(c, me, ek_of("AZDelegatedGrant"));
    }
    if let Some(x) = em.hint(resource, Some(NodeKind::AzServicePrincipal)) {
        em.edge(me, x, ek_of("AZGrantTo"));
    }
    let target = if all_principals { em.hint(tenant, Some(NodeKind::AzTenant)) } else { principal.and_then(|p| em.hint(p, Some(NodeKind::AzUser))) };
    if let Some(t) = target {
        em.edge(me, t, ek_of("AZConsentFor"));
    }
}

pub fn extract(r: Record, em: &mut Emitter) {
    let Some(tenant) = r.tenant_id.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string) else { return };
    match r.kind.to_ascii_lowercase().as_str() {
        "conditionalaccesspolicy" => policy(&r, &tenant, em),
        "oauth2permissiongrant" => grant(&r, &tenant, em),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(v: Value) -> PolicyEffect {
        policy_effect(&v)
    }

    fn base() -> Value {
        json!({
            "state": "enabled",
            "conditions": {"applications": {"includeApplications": ["All"], "excludeApplications": []}, "clientAppTypes": ["all"],
                           "users": {"includeUsers": ["All"]}, "locations": null, "platforms": null, "signInRiskLevels": [], "userRiskLevels": []},
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}
        })
    }

    fn with(mut v: Value, path: &[&str], x: Value) -> Value {
        let mut cur = &mut v;
        for k in &path[..path.len() - 1] {
            cur = cur.as_object_mut().unwrap().entry(k.to_string()).or_insert(json!({}));
        }
        cur[path[path.len() - 1]] = x;
        v
    }

    #[test]
    fn effects() {
        assert!(p(base()).enforces());
        assert!(!p(with(base(), &["state"], json!("disabled"))).enforces());
        let ro = p(with(base(), &["state"], json!("enabledForReportingButNotEnforced")));
        assert!(ro.report_only && !ro.enforces());
        // Controls.
        assert!(p(with(base(), &["grantControls", "builtInControls"], json!(["block"]))).enforces());
        assert!(!p(with(base(), &["grantControls", "builtInControls"], json!(["mfa", "compliantDevice"]))).enforces(), "OR: a compliant device suffices");
        let and = with(with(base(), &["grantControls", "builtInControls"], json!(["mfa", "compliantDevice"])), &["grantControls", "operator"], json!("AND"));
        assert!(p(and).enforces());
        assert!(!p(with(base(), &["grantControls", "builtInControls"], json!(["compliantDevice"]))).enforces());
        let strength = with(with(base(), &["grantControls", "builtInControls"], json!([])), &["grantControls", "authenticationStrength"], json!({"id": "x"}));
        assert!(p(strength).enforces());
        // Conditions.
        assert!(!p(with(base(), &["conditions", "applications", "includeApplications"], json!(["00000003-0000-0ff1-ce00-000000000000"]))).enforces());
        assert!(!p(with(base(), &["conditions", "applications", "excludeApplications"], json!(["x"]))).enforces());
        assert!(!p(with(base(), &["conditions", "clientAppTypes"], json!(["browser", "mobileAppsAndDesktopClients"]))).enforces(), "legacy clients uncovered");
        assert!(p(with(base(), &["conditions", "clientAppTypes"], json!(["browser", "mobileAppsAndDesktopClients", "exchangeActiveSync", "other"]))).enforces());
        assert!(!p(with(base(), &["conditions", "locations"], json!({"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]}))).enforces());
        assert!(p(with(base(), &["conditions", "locations"], json!({"includeLocations": ["All"], "excludeLocations": []}))).enforces());
        assert!(!p(with(base(), &["conditions", "platforms"], json!({"includePlatforms": ["android"]}))).enforces());
        assert!(!p(with(base(), &["conditions", "signInRiskLevels"], json!(["high"]))).enforces());
        assert!(!p(with(base(), &["conditions", "devices"], json!({"deviceFilter": {"mode": "exclude", "rule": "x"}}))).enforces());
    }

    #[test]
    fn scopes() {
        let (all, p, d) = classify_scopes(" User.Read  directory.readwrite.all Mail.Read User.Read openid ");
        assert_eq!(all, ["directory.readwrite.all", "Mail.Read", "openid", "User.Read"]);
        assert_eq!(p, ["directory.readwrite.all"]);
        assert_eq!(d, ["Mail.Read"]);
    }
}
