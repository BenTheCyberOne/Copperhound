//! `AZMFAEnforced`: Conditional Access policy → every user it forces through
//! MFA (or blocks) on every sign-in.
//!
//! Only policies whose `enforcesmfa` property is set (enabled, strict grant
//! controls, all cloud apps and client types, no other condition; see
//! [`crate::entra::policy_effect`]) count. A user is covered when the policy
//! includes them and does not exclude them, where a policy reaches
//!
//! * a user listed directly;
//! * every user of the tenant (`All`, an edge to the tenant);
//! * the transitive members of a listed group (`AZMemberOf`);
//! * holders of a listed role: active (`AZHasRole`) and eligible
//!   (`AZRoleEligible`, covered once they activate), directly or through a
//!   role-assignable group;
//! * guests (`userType` Guest) when `includeGuestsOrExternalUsers` is set.
//!
//! Exclusions are resolved the same way and always win.

use ahash::AHashSet;
use ch_model::NodeKind;
use ch_store::{Edge, Graph};
use serde_json::{Map, Value};

fn props(g: &Graph, id: u32) -> Map<String, Value> {
    serde_json::from_str(g.props(id)).unwrap_or_default()
}

fn get<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
    m.iter().find(|(kk, _)| kk.eq_ignore_ascii_case(k)).map(|(_, v)| v)
}

fn is_guest(g: &Graph, u: u32) -> bool {
    get(&props(g, u), "userType").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case("Guest"))
}

struct Kinds {
    includes: u16,
    excludes: u16,
    member_of: Option<u16>,
    has_role: Option<u16>,
    eligible: Option<u16>,
    contains: Option<u16>,
}

/// Users reached by the policy's `edge` targets (plus guests when `guests`).
fn reached(g: &Graph, k: &Kinds, policy: u32, edge: u16, guests: bool, tenant: Option<u32>) -> AHashSet<u32> {
    let mut users = AHashSet::new();
    // Groups whose transitive members count.
    let mut groups: Vec<u32> = Vec::new();
    let (ds, ks) = g.out_edges(policy);
    for (&t, &kk) in ds.iter().zip(ks) {
        if kk != edge {
            continue;
        }
        match g.kind(t) {
            NodeKind::AzUser => {
                users.insert(t);
            }
            NodeKind::AzGroup => groups.push(t),
            NodeKind::AzTenant => users.extend(tenant_users(g, k, t)),
            NodeKind::AzRole => {
                let (srcs, sks) = g.in_edges(t);
                for (&p, &pk) in srcs.iter().zip(sks) {
                    if Some(pk) != k.has_role && Some(pk) != k.eligible {
                        continue;
                    }
                    match g.kind(p) {
                        NodeKind::AzUser => {
                            users.insert(p);
                        }
                        NodeKind::AzGroup => groups.push(p),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(mo) = k.member_of {
        let mut seen: AHashSet<u32> = groups.iter().copied().collect();
        while let Some(gr) = groups.pop() {
            let (srcs, sks) = g.in_edges(gr);
            for (&m, &mk) in srcs.iter().zip(sks) {
                if mk != mo {
                    continue;
                }
                match g.kind(m) {
                    NodeKind::AzUser => {
                        users.insert(m);
                    }
                    NodeKind::AzGroup if seen.insert(m) => groups.push(m),
                    _ => {}
                }
            }
        }
    }
    if guests {
        if let Some(t) = tenant {
            users.extend(tenant_users(g, k, t).into_iter().filter(|&u| is_guest(g, u)));
        }
    }
    users
}

fn tenant_users(g: &Graph, k: &Kinds, t: u32) -> Vec<u32> {
    let Some(c) = k.contains else { return Vec::new() };
    let (ds, ks) = g.out_edges(t);
    ds.iter().zip(ks).filter(|(&u, &kk)| kk == c && g.kind(u) == NodeKind::AzUser).map(|(&u, _)| u).collect()
}

/// Whether the policy targets guests in its `dir` (`include` / `exclude`) list.
fn targets_guests(p: &Map<String, Value>, dir: &str) -> bool {
    let users = get(p, "conditions").and_then(|c| c.as_object()).and_then(|c| get(c, "users")).and_then(Value::as_object);
    let Some(u) = users else { return false };
    let listed = get(u, &format!("{dir}Users"))
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| s.eq_ignore_ascii_case("GuestsOrExternalUsers"))));
    let object = get(u, &format!("{dir}GuestsOrExternalUsers")).is_some_and(|v| !v.is_null());
    listed || object
}

pub fn pass(g: &Graph) -> Vec<Edge> {
    let (Some(includes), Some(excludes), Some(enforced)) = (g.edge_kind_id("AZCAIncludes"), g.edge_kind_id("AZCAExcludes"), g.edge_kind_id("AZMFAEnforced")) else {
        return Vec::new();
    };
    let k = Kinds {
        includes,
        excludes,
        member_of: g.edge_kind_id("AZMemberOf"),
        has_role: g.edge_kind_id("AZHasRole"),
        eligible: g.edge_kind_id("AZRoleEligible"),
        contains: g.edge_kind_id("AZContains"),
    };
    let mut out = Vec::new();
    for pol in (0..g.node_count() as u32).filter(|&i| g.kind(i) == NodeKind::AzCaPolicy) {
        let p = props(g, pol);
        if get(&p, "enforcesmfa").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let tenant = get(&p, "tenantid").and_then(Value::as_str).and_then(|t| g.lookup(t)).filter(|&t| g.kind(t) == NodeKind::AzTenant);
        let inc = reached(g, &k, pol, k.includes, targets_guests(&p, "include"), tenant);
        let exc = reached(g, &k, pol, k.excludes, targets_guests(&p, "exclude"), tenant);
        let mut users: Vec<u32> = inc.difference(&exc).copied().collect();
        users.sort_unstable();
        out.extend(users.into_iter().map(|u| Edge::new(pol, u, enforced)));
    }
    out
}
