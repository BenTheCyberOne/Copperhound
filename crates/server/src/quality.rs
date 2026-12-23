//! Data quality: how complete and how fresh the collected data is, per AD
//! domain and Entra tenant, so that "no attack path" can be told apart from
//! "not collected".
//!
//! * **AD** (objects grouped by their domain SID): enabled computers with
//!   session data (`HasSession`), with local group data (any inbound
//!   `AdminTo` / `CanRDP` / `CanPSRemote` / `ExecuteDCOM`), and objects with
//!   ACL data (an `isaclprotected` property, which SharpHound and the LDIF /
//!   AD Explorer readers set whenever they read the security descriptor;
//!   when no object has it, e.g. older collectors or generated data, objects
//!   with an ACE-derived edge in (an owner, GenericAll, WriteDacl, ...): a
//!   lower bound, so it raises no warning).
//! * **Entra** (objects a tenant `AZContains`): role assignments, group
//!   memberships, application ownership and devices.
//! * **Freshness**: the newest collection time of the sources naming the
//!   domain / tenant.
//!
//! Warnings flag coverage below the thresholds below; `not_checked` lists the
//! findings the data cannot support at all. GET /quality, cached per graph
//! generation.

use crate::api::{ApiError, St};
use crate::state::AppState;
use ahash::AHashMap;
use axum::extract::State;
use axum::Json;
use parking_lot::Mutex;
use ch_model::{flags, NodeKind};
use ch_store::Graph;
use serde_json::{json, Value};
use std::sync::Arc;

const SESSION_MIN: f64 = 0.10;
const LOCAL_GROUP_MIN: f64 = 0.10;
const ACL_MIN: f64 = 0.90;
const STALE_DAYS: i64 = 30;

/// How to fix each warning, keyed by the codes in `warning_codes`. The UI shows
/// each once, with the domains / tenants it applies to.
const ADVICE: &[(&str, &str)] = &[
    ("sessions", "User-on-computer paths (HasSession) are mostly missing. Collect sessions (SharpHound -c Session,LoggedOn, ideally looped), or upload logon data: scripts/Export-CopperHoundLogons.ps1 (Security event 4624) or a Defender XDR DeviceLogonEvents export."),
    ("local_groups", "Local admin / RDP rights are mostly missing. Collect LocalGroup (needs admin or remote SAM access)."),
    ("acl", "The collector could not read some security descriptors, so control edges are incomplete."),
    ("stale", "Collect again: paths that were removed or added since are not reflected."),
    ("az_roles", "AzureHound could not read role members, so role-based paths are missing."),
    ("az_members", "Group-based Entra paths are missing."),
    ("az_owners", "Owner-based application paths are missing."),
    ("az_subscriptions", "Azure RBAC (resource) paths are not covered: collect with an identity that can read subscriptions."),
    ("unknown", "Objects referenced by SID or id that no collected record describes: principals of domains or forests not collected, deleted objects, or well-known SIDs. Their paths are real, but their kind is unknown."),
];

#[derive(Default)]
struct Ad {
    users: u64,
    users_enabled: u64,
    groups: u64,
    computers: u64,
    computers_enabled: u64,
    with_sessions: u64,
    with_local_groups: u64,
    objects: u64,
    with_acl: u64,
    /// Objects with an ACE-derived edge in: their security descriptor was read.
    with_owner: u64,
}

#[derive(Default)]
struct Az {
    users: u64,
    groups: u64,
    apps: u64,
    service_principals: u64,
    devices: u64,
    roles: u64,
    role_assignments: u64,
    memberships: u64,
    app_owners: u64,
    devices_with_owner: u64,
    subscriptions: u64,
}

fn pct(a: u64, b: u64) -> Option<f64> {
    (b > 0).then(|| (a as f64 / b as f64 * 1000.0).round() / 10.0)
}

pub fn compute(g: &Graph, sources: &[Value]) -> Value {
    let k = |n: &str| g.edge_kind_id(n);
    let has_session = k("HasSession");
    let local: Vec<u16> = ["AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM"].iter().filter_map(|n| k(n)).collect();
    let ace_kinds: Vec<u16> = ["Owns", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "AllExtendedRights", "AddMember", "ForceChangePassword"]
        .iter()
        .filter_map(|n| k(n))
        .collect();
    let (contains, has_role, member_of, az_owns) = (k("AZContains"), k("AZHasRole"), k("AZMemberOf"), k("AZOwns"));
    let n = g.node_count() as u32;

    // ---- AD, by domain SID prefix
    let mut ad: AHashMap<u32, Ad> = AHashMap::new();
    for id in 0..n {
        let kind = g.kind(id);
        if !matches!(kind, NodeKind::User | NodeKind::Computer | NodeKind::Group) {
            continue;
        }
        let oid = g.oid(id);
        let Some(dom) = oid.starts_with("S-1-5-21-").then(|| oid.rsplit_once('-')).flatten().and_then(|(p, _)| g.lookup(p)) else {
            continue;
        };
        if g.kind(dom) != NodeKind::Domain {
            continue;
        }
        let d = ad.entry(dom).or_default();
        let enabled = g.has_flag(id, flags::ENABLED);
        let (_, iks) = g.in_edges(id);
        d.objects += 1;
        if g.props(id).contains("\"isaclprotected\"") {
            d.with_acl += 1;
        }
        if iks.iter().any(|k| ace_kinds.contains(k)) {
            d.with_owner += 1;
        }
        match kind {
            NodeKind::User => {
                d.users += 1;
                d.users_enabled += enabled as u64;
            }
            NodeKind::Group => d.groups += 1,
            _ => {
                d.computers += 1;
                if enabled {
                    d.computers_enabled += 1;
                    let (_, oks) = g.out_edges(id);
                    if has_session.is_some_and(|h| oks.contains(&h)) {
                        d.with_sessions += 1;
                    }
                    if iks.iter().any(|x| local.contains(x)) {
                        d.with_local_groups += 1;
                    }
                }
            }
        }
    }

    // ---- Entra, by containing tenant
    let mut az: AHashMap<u32, Az> = AHashMap::new();
    for t in (0..n).filter(|&i| g.kind(i) == NodeKind::AzTenant) {
        let mut a = Az::default();
        let (ds, ks) = g.out_edges(t);
        for (&x, &kk) in ds.iter().zip(ks) {
            if Some(kk) != contains {
                continue;
            }
            let (_, oks) = g.out_edges(x);
            let (_, iks) = g.in_edges(x);
            match g.kind(x) {
                NodeKind::AzUser => {
                    a.users += 1;
                    a.role_assignments += oks.iter().filter(|&&k| Some(k) == has_role).count() as u64;
                    a.memberships += oks.iter().filter(|&&k| Some(k) == member_of).count() as u64;
                }
                NodeKind::AzGroup => {
                    a.groups += 1;
                    a.role_assignments += oks.iter().filter(|&&k| Some(k) == has_role).count() as u64;
                }
                NodeKind::AzApp => {
                    a.apps += 1;
                    if az_owns.is_some_and(|o| iks.contains(&o)) {
                        a.app_owners += 1;
                    }
                }
                NodeKind::AzServicePrincipal => {
                    a.service_principals += 1;
                    a.role_assignments += oks.iter().filter(|&&k| Some(k) == has_role).count() as u64;
                }
                NodeKind::AzDevice => {
                    a.devices += 1;
                    if az_owns.is_some_and(|o| iks.contains(&o)) {
                        a.devices_with_owner += 1;
                    }
                }
                NodeKind::AzRole => a.roles += 1,
                NodeKind::AzSubscription => a.subscriptions += 1,
                _ => {}
            }
        }
        az.insert(t, a);
    }

    // ---- freshness from the source manifest
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    // Sources naming the domain / tenant (by name, or by id: AzureHound
    // records the tenant id). Collection time, else the file's date.
    let newest = |name: &str, oid: &str| -> (Option<String>, Option<i64>, u64, bool) {
        let mut best: Option<(i64, String, bool)> = None;
        let mut count = 0;
        for s in sources {
            let doms = s.get("domains").and_then(Value::as_array);
            let hit = |x: &str| x.eq_ignore_ascii_case(name) || x.eq_ignore_ascii_case(oid);
            if !doms.is_some_and(|d| d.iter().any(|x| x.as_str().is_some_and(hit))) {
                continue;
            }
            count += 1;
            let collected = s.get("collected_at").and_then(Value::as_str).map(|a| (a, true));
            let when = collected.or_else(|| s.get("file_mtime").and_then(Value::as_str).map(|a| (a, false)));
            if let Some((at, exact)) = when {
                if let Ok(t) = crate::rfc3339::parse_rfc3339_weak(at) {
                    let t = t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                    if best.as_ref().is_none_or(|b| t > b.0) {
                        best = Some((t, at.to_string(), exact));
                    }
                }
            }
        }
        let age = best.as_ref().map(|b| (now - b.0) / 86_400);
        let exact = best.as_ref().is_some_and(|b| b.2);
        (best.map(|b| b.1), age, count, exact)
    };

    let mut domains: Vec<Value> = ad
        .iter()
        .map(|(&dom, d)| {
            let name = g.name(dom).to_string();
            let (at, age, nsrc, exact) = newest(&name, g.oid(dom));
            let sess = pct(d.with_sessions, d.computers_enabled);
            let lg = pct(d.with_local_groups, d.computers_enabled);
            let acl = if d.with_acl > 0 {
                pct(d.with_acl, d.objects)
            } else if d.with_owner > 0 {
                pct(d.with_owner, d.objects)
            } else {
                None
            };
            let mut warnings: Vec<(&str, String)> = Vec::new();
            if d.computers_enabled > 0 && sess.is_some_and(|p| p < SESSION_MIN * 100.0) {
                warnings.push(("sessions", format!("Session data for {}% of enabled computers.", sess.unwrap_or(0.0))));
            }
            if d.computers_enabled > 0 && lg.is_some_and(|p| p < LOCAL_GROUP_MIN * 100.0) {
                warnings.push(("local_groups", format!("Local group data for {}% of enabled computers.", lg.unwrap_or(0.0))));
            }
            if d.objects > 0 && d.with_acl > 0 && acl.is_some_and(|p| p < ACL_MIN * 100.0) {
                warnings.push(("acl", format!("Only {}% of objects have ACL data.", acl.unwrap_or(0.0))));
            }
            if age.is_some_and(|a| a > STALE_DAYS) {
                warnings.push(("stale", format!("Newest collection is {} days old.", age.unwrap_or(0))));
            }
            let (codes, warnings): (Vec<&str>, Vec<String>) = warnings.into_iter().unzip();
            json!({
                "type": "ad", "id": dom, "name": name, "objectid": g.oid(dom),
                "users": d.users, "users_enabled": d.users_enabled, "groups": d.groups,
                "computers": d.computers, "computers_enabled": d.computers_enabled,
                "session_coverage": sess, "local_group_coverage": lg, "acl_coverage": acl,
                "collected_at": at, "collected_at_exact": exact, "age_days": age, "sources": nsrc, "warnings": warnings,
                "warning_codes": codes,
            })
        })
        .collect();
    domains.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let mut tenants: Vec<Value> = az
        .iter()
        .map(|(&t, a)| {
            let name = g.name(t).to_string();
            let (at, age, nsrc, exact) = newest(&name, g.oid(t));
            let mut warnings: Vec<(&str, String)> = Vec::new();
            if a.roles > 0 && a.role_assignments == 0 {
                warnings.push(("az_roles", "No directory role assignments.".into()));
            }
            if a.groups > 0 && a.memberships == 0 {
                warnings.push(("az_members", "No group memberships were collected.".into()));
            }
            if a.apps > 0 && a.app_owners == 0 {
                warnings.push(("az_owners", "No application owners were collected.".into()));
            }
            if a.subscriptions == 0 {
                warnings.push(("az_subscriptions", "No Azure subscriptions.".into()));
            }
            if age.is_some_and(|x| x > STALE_DAYS) {
                warnings.push(("stale", format!("Newest collection is {} days old.", age.unwrap_or(0))));
            }
            let (codes, warnings): (Vec<&str>, Vec<String>) = warnings.into_iter().unzip();
            json!({
                "type": "tenant", "id": t, "name": name, "objectid": g.oid(t),
                "users": a.users, "groups": a.groups, "apps": a.apps, "service_principals": a.service_principals,
                "devices": a.devices, "roles": a.roles, "role_assignments": a.role_assignments,
                "memberships": a.memberships, "app_owner_coverage": pct(a.app_owners, a.apps),
                "device_owner_coverage": pct(a.devices_with_owner, a.devices), "subscriptions": a.subscriptions,
                "collected_at": at, "collected_at_exact": exact, "age_days": age, "sources": nsrc, "warnings": warnings,
                "warning_codes": codes,
            })
        })
        .collect();
    tenants.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()).then(a["objectid"].as_str().cmp(&b["objectid"].as_str())));
    let unknown = (0..g.node_count() as u32).filter(|&i| g.kind(i) == NodeKind::Unknown).count();
    // Domains with no user, group or computer collected: only referenced (by
    // a trust, a foreign member), or their objects were never loaded.
    let mut uncollected: Vec<Value> = (0..g.node_count() as u32)
        .filter(|&i| g.kind(i) == NodeKind::Domain && !ad.contains_key(&i))
        .map(|i| json!({"name": g.name(i), "objectid": g.oid(i), "tier0": g.has_flag(i, flags::TIER0)}))
        .collect();
    uncollected.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!({
        "domains": domains,
        "tenants": tenants,
        "unknown_objects": unknown,
        "uncollected_domains": uncollected,
        "advice": ADVICE.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<String, Value>>(),
        "not_checked": not_checked(g),
    })
}

/// Findings the data cannot support, by the data they need
/// (`ch_analysis::coverage`).
fn not_checked(g: &Graph) -> Value {
    ch_analysis::coverage::gaps(g)
        .into_iter()
        .map(|gap| {
            json!({
                "source": gap.source.id,
                "label": gap.source.label,
                "how": gap.source.how,
                "findings": gap.findings.iter().map(|f| json!({"id": f.id, "title": f.title, "severity": f.severity})).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// `(graph cache key, day)` and the result: ages count from today.
type Cache = Mutex<Option<((u64, u64), Arc<Value>)>>;

fn cache() -> &'static Cache {
    static C: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

pub async fn quality(State(st): St, axum::Extension(who): axum::Extension<crate::auth::Principal>) -> Result<Json<Value>, ApiError> {
    let st2: Arc<AppState> = st.clone();
    let (v, own) = tokio::task::spawn_blocking(move || -> Result<(Arc<Value>, Option<Vec<String>>), ApiError> {
        let l = crate::view::loaded(&st2, &who)?;
        // Names of the domains and tenants a limited account may see.
        let own = who.envs.as_ref().map(|ids| {
            let envs = crate::env::of_loaded(&l);
            envs.list.iter().filter(|e| ids.iter().any(|i| i.eq_ignore_ascii_case(&e.id))).map(|e| e.name.clone()).collect()
        });
        let day = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
        let key = (l.cache_key(), day);
        if let Some((k, v)) = cache().lock().as_ref() {
            if *k == key {
                return Ok((v.clone(), own));
            }
        }
        // Views carry no ingest provenance; sources only count toward the
        // domains and tenants of the graph at hand, so the loaded graph's do.
        let sources: Vec<Value> = st2.graph.read_recursive().as_ref().and_then(|f| f.graph.meta().ingest.as_ref()).and_then(|m| m.get("sources")).and_then(Value::as_array).cloned().unwrap_or_default();
        let v = Arc::new(compute(&l.graph, &sources));
        *cache().lock() = Some((key, v.clone()));
        Ok((v, own))
    })
    .await
    .map_err(|e| ApiError::from(anyhow::anyhow!("task: {e}")))??;
    let mut out = (*v).clone();
    if let Some(o) = out.as_object_mut() {
        let mut drops = data_drops(&st);
        if let Some(own) = own {
            drops.retain(|d| d.domain.as_ref().is_some_and(|d| own.iter().any(|n| n.eq_ignore_ascii_case(d))));
        }
        o.insert("data_drops".into(), json!(drops));
    }
    Ok(Json(out))
}

/// Node kinds whose collected objects fell by half or more between the last
/// two posture snapshots: data that stopped being collected (a file left out
/// of the upload, a collector that lost access), which would otherwise look
/// like fixed findings.
fn data_drops(st: &AppState) -> Vec<ch_analysis::posture::DataDrop> {
    let history: Vec<ch_analysis::posture::Snapshot> =
        std::fs::read(st.posture_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    match history.as_slice() {
        [.., a, b] => ch_analysis::posture::data_drops(&a.kinds, &b.kinds),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The age of the data counts from today, not from the first look (B28).
    #[tokio::test]
    async fn a_result_of_another_day_is_computed_again() {
        let data = std::env::temp_dir().join(format!("ch-quality-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data);
        ch_synth::generate(&ch_synth::SynthConfig { users: 30, computers: 5, groups: 10, seed: 3 }, &data.join("in")).unwrap();
        let (st, _) = AppState::new(data.join("srv"), None).unwrap();
        let g = ch_ingest::build_graph(&[data.join("in")], &Default::default()).unwrap().graph;
        st.install(g, data.join("g-1"));
        let who = crate::auth::Principal { username: "t".into(), role: crate::auth::Role::Admin, via_token: false, envs: None };
        let get = || quality(State(st.clone()), axum::Extension(who.clone()));
        let key = || cache().lock().as_ref().map(|(k, _)| *k).unwrap();
        assert!(get().await.map_err(|_| "quality").unwrap().0.get("old").is_none());
        let (graph, day) = key();
        *cache().lock() = Some(((graph, day - 1), Arc::new(json!({"old": true}))));
        assert!(get().await.map_err(|_| "quality").unwrap().0.get("old").is_none());
        assert!(key().1 >= day);
        // Cached within the day.
        *cache().lock() = Some((key(), Arc::new(json!({"old": true}))));
        assert_eq!(get().await.map_err(|_| "quality").unwrap().0["old"], true);
        let _ = std::fs::remove_dir_all(&data);
    }
}
