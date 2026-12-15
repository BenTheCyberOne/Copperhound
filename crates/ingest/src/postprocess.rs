//! Post-processing passes over the built graph. Each pass returns derived
//! edges; the pipeline merges them in a single CSR rebuild.

mod ad;
pub mod explain;
mod adcs;
mod azure;
mod ca;
mod hybrid;
mod ntlm;
pub mod repl;
mod tiers;
pub use tiers::tiers;
pub(crate) use ad::{domain_of, netbios_name};

use ahash::AHashMap;
use parking_lot::Mutex;
use ch_model::{ek, NodeKind};
use ch_store::{Edge, Graph};
use std::sync::Arc;

/// Assumptions the passes cannot read from the data.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassOptions {
    /// Enterprise CAs lack the November 2024 update (CVE-2024-49019), so
    /// version 1 templates with a supplied subject give `ADCSESC15` edges.
    pub esc15_unpatched_cas: bool,
    /// Password writeback is on: `SyncedToADUser` edges.
    pub password_writeback: bool,
}

pub type Pass = fn(&Graph, &PassOptions) -> Vec<Edge>;

/// Registered passes, run in order.
pub const PASSES: &[(&str, Pass)] = &[
    ("repl", |g, _| repl::pass(g)),
    ("ad", |g, _| ad::pass(g)),
    ("adcs", adcs::pass),
    ("ntlm", |g, _| ntlm::pass(g)),
    ("azure", |g, _| azure::pass(g)),
    ("hybrid", hybrid::pass),
    ("ca", |g, _| ca::pass(g)),
];

/// Nodes that post-processing tags Tier Zero once derived edges exist:
/// Entra Connect sync accounts (both sides) and their server, and the Seamless
/// SSO computer account. See [`hybrid::tier0_nodes`].
pub fn tier0_nodes(g: &Graph) -> Vec<u32> {
    hybrid::tier0_nodes(g)
}

/// Nodes the by-kind default makes Tier Zero at merge time that are not, now
/// that edges exist:
///
/// - domains that were not collected (only referenced, e.g. by a trust) and
///   share no forest with a collected domain: a partner forest is outside
///   this security boundary; trust abuse edges (SID history, TGT
///   delegation) still model what control of it gives. A trust whose type
///   was not collected (only `TrustedBy`, from older SharpHound) may be
///   inside the forest, so its domain stays Tier Zero;
/// - certificate templates not published to any enterprise CA: no CA issues
///   from them. Control of a published template is control of what its CAs
///   issue (ESC4), whatever its current settings, so those stay Tier Zero.
///   Only CA records say what is published, so a template stays Tier Zero
///   unless an enterprise CA of its forest (of any forest, when the
///   template's domain is unknown) was collected.
///
/// Well-known Tier Zero and collector high-value flags are left alone.
pub fn default_tier0_exceptions(g: &Graph) -> Vec<u32> {
    let collected = |i: u32| g.props(i).len() > 2;
    let sft = g.edge_kind_id("SameForestTrust");
    let cft = g.edge_kind_id("CrossForestTrust");
    let published_to = g.edge_kind_id("PublishedTo");
    // Forests with a collected enterprise CA, by domain; `None` for a CA of unknown domain.
    let mut ca_domains: ahash::AHashSet<Option<u32>> = ahash::AHashSet::new();
    let forests = std::sync::OnceLock::new();
    for i in 0..g.node_count() as u32 {
        if g.kind(i) == NodeKind::EnterpriseCa && collected(i) {
            match domain_of(g, i) {
                Some(d) => ca_domains.extend(forests.get_or_init(|| Forests::new(g)).forest(d).into_iter().map(Some)),
                None => {
                    ca_domains.insert(None);
                }
            }
        }
    }
    let cas_known = |t: u32| match domain_of(g, t) {
        Some(d) => ca_domains.contains(&Some(d)) || ca_domains.contains(&None),
        None => !ca_domains.is_empty(),
    };
    let mut out = Vec::new();
    for i in 0..g.node_count() as u32 {
        if !g.has_flag(i, ch_model::flags::TIER0) || g.has_flag(i, ch_model::flags::HIGHVALUE) {
            continue;
        }
        match g.kind(i) {
            NodeKind::Domain if !collected(i) => {
                // Trusts with collected domains: (domain, same forest, cross forest).
                let mut trusts: Vec<(u32, bool, bool)> = Vec::new();
                let (os, oks) = g.out_edges(i);
                let (is, iks) = g.in_edges(i);
                for (&d, &k) in os.iter().zip(oks).chain(is.iter().zip(iks)) {
                    let (s, c) = (Some(k) == sft, Some(k) == cft);
                    if !(s || c || k == ek::TRUSTED_BY) || !collected(d) {
                        continue;
                    }
                    match trusts.iter_mut().find(|t| t.0 == d) {
                        Some(t) => (t.1, t.2) = (t.1 || s, t.2 || c),
                        None => trusts.push((d, s, c)),
                    }
                }
                // Same forest, or a trust of unknown type (TrustedBy only).
                let in_forest = trusts.iter().any(|&(_, s, c)| s || !c);
                if !in_forest {
                    out.push(i);
                }
            }
            NodeKind::CertTemplate => {
                let published = published_to.is_some_and(|k| {
                    let (ds, ks) = g.out_edges(i);
                    ds.iter().zip(ks).any(|(&d, &kk)| kk == k && g.kind(d) == NodeKind::EnterpriseCa)
                });
                if !published && cas_known(i) {
                    out.push(i);
                }
            }
            _ => {}
        }
    }
    out
}

/// Built-in groups that hold (nearly) every principal: their members are never
/// made Tier Zero by membership, so a broad group nested into a Tier Zero group
/// stays visible as exposure instead of turning the whole directory Tier Zero.
pub(crate) fn is_broad_group(oid: &str) -> bool {
    ["513", "514", "515"].iter().any(|r| ch_model::has_domain_rid(oid, r))
        || ["S-1-5-11", "S-1-1-0", "S-1-5-32-545", "S-1-5-32-546"].iter().any(|s| ch_model::is_well_known_sid(oid, s))
}

/// Transitive members (`MemberOf`, `AZMemberOf`) of Tier Zero nodes that are
/// not Tier Zero yet: a member of a Tier Zero group holds its rights, so it is
/// Tier Zero too. Membership is not followed through broad built-in groups
/// (Domain Users, Domain Computers, Authenticated Users, Everyone, ...).
pub fn tier0_members(g: &Graph) -> Vec<u32> {
    let is_t0 = |i: u32| g.has_flag(i, ch_model::flags::TIER0);
    members_of(g, &is_t0, &|_| false)
}

/// Transitive members of the nodes `is_t0` holds, not walking through nodes
/// `block` holds (an operator unmarked them).
fn members_of(g: &Graph, is_t0: &dyn Fn(u32) -> bool, block: &dyn Fn(u32) -> bool) -> Vec<u32> {
    let kinds = [ek::MEMBER_OF, ch_model::ek_of("AZMemberOf")];
    let n = g.node_count();
    let mut seen = Bits::new(n);
    let mut stack: Vec<u32> = (0..n as u32).filter(|&i| is_t0(i)).collect();
    for &t in &stack {
        seen.set(t);
    }
    let mut out = Vec::new();
    while let Some(x) = stack.pop() {
        if is_broad_group(g.oid(x)) {
            continue;
        }
        let (ss, ks) = g.in_edges(x);
        for (&m, k) in ss.iter().zip(ks) {
            if kinds.contains(k) && !seen.get(m) && !is_broad_group(g.oid(m)) && !block(m) {
                seen.set(m);
                out.push(m);
                stack.push(m);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Tier Zero that follows from other Tier Zero objects, to a fixed point:
///
/// - holders of a Tier Zero Entra role (`AZHasRole`, or PIM-eligible
///   `AZRoleEligible`: they can activate it), on tenant-wide role nodes only
///   (role nodes scoped to an administrative unit or object are not Tier Zero);
/// - members of Tier Zero groups (see [`tier0_members`]);
/// - OUs and containers that hold a Tier Zero object, at any depth: control
///   of the container (an inheritable ACE, a linked GPO) controls the object;
/// - GPOs linked to a Tier Zero domain, OU or container: whoever edits them
///   runs code on the Tier Zero objects in scope.
///
/// Nodes this sets are flagged [`flags::TIER0_DERIVED`](ch_model::flags::TIER0_DERIVED)
/// as well, so the derivation can be redone when operator marks change
/// ([`repropagate_tier0`]). Nodes for which `block` is true are never made
/// Tier Zero (nor propagated through). Returns the number of nodes it made
/// Tier Zero.
pub fn propagate_tier0(g: &mut Graph, block: &dyn Fn(u32) -> bool) -> u64 {
    use ch_model::flags::{TIER0, TIER0_DERIVED};
    let n = g.node_count();
    let mut t0 = Bits::new(n);
    for i in 0..n as u32 {
        if g.has_flag(i, TIER0) {
            t0.set(i);
        }
    }
    let role_edges = [ch_model::ek_of("AZHasRole"), ch_model::ek_of("AZRoleEligible")];
    let mut added: Vec<u32> = Vec::new();
    loop {
        let mut new: Vec<u32> = Vec::new();
        let mut fresh = Bits::new(n);
        let add = |t0: &Bits, fresh: &mut Bits, new: &mut Vec<u32>, i: u32| -> bool {
            let ok = !t0.get(i) && !fresh.get(i) && !block(i);
            if ok {
                fresh.set(i);
                new.push(i);
            }
            ok
        };
        // Role holders.
        for r in (0..n as u32).filter(|&i| t0.get(i) && g.kind(i) == NodeKind::AzRole) {
            let (ss, ks) = g.in_edges(r);
            for (&h, k) in ss.iter().zip(ks) {
                if role_edges.contains(k) {
                    add(&t0, &mut fresh, &mut new, h);
                }
            }
        }
        // Group members.
        for m in members_of(g, &|i| t0.get(i), block) {
            add(&t0, &mut fresh, &mut new, m);
        }
        // Containers above Tier Zero objects (and above the ones found here).
        let mut stack: Vec<u32> = (0..n as u32).filter(|&i| t0.get(i)).chain(new.iter().copied()).collect();
        while let Some(c) = stack.pop() {
            let (ss, ks) = g.in_edges(c);
            for (&p, &k) in ss.iter().zip(ks) {
                if k == ek::CONTAINS && matches!(g.kind(p), NodeKind::Ou | NodeKind::Container) && add(&t0, &mut fresh, &mut new, p) {
                    stack.push(p);
                }
            }
        }
        // GPOs linked to Tier Zero scopes (including the containers found above).
        let scopes: Vec<u32> = (0..n as u32)
            .filter(|&i| matches!(g.kind(i), NodeKind::Domain | NodeKind::Ou | NodeKind::Container) && (t0.get(i) || fresh.get(i)))
            .collect();
        for s in scopes {
            let (ss, ks) = g.in_edges(s);
            for (&p, &k) in ss.iter().zip(ks) {
                if k == ek::GP_LINK && g.kind(p) == NodeKind::Gpo {
                    add(&t0, &mut fresh, &mut new, p);
                }
            }
        }
        if new.is_empty() {
            break;
        }
        for &i in &new {
            t0.set(i);
        }
        added.extend(new);
    }
    for &i in &added {
        g.set_flag(i, TIER0, true);
        g.set_flag(i, TIER0_DERIVED, true);
    }
    added.len() as u64
}

/// Redo [`propagate_tier0`] after operator marks changed the Tier Zero seeds:
/// clear what was derived before (except nodes in `keep`, which an operator
/// marked Tier Zero), propagate again from the remaining Tier Zero nodes
/// without going through `block` (nodes an operator unmarked), and recompute
/// the Tier 1 / Tier 2 flags, which depend on Tier Zero.
pub fn repropagate_tier0(g: &mut Graph, keep: &dyn Fn(u32) -> bool, block: &dyn Fn(u32) -> bool) -> u64 {
    use ch_model::flags::{TIER0, TIER0_DERIVED, TIER1, TIER2};
    for i in g.nodes_with_flag(TIER0_DERIVED) {
        g.set_flag(i, TIER0_DERIVED, false);
        if !keep(i) {
            g.set_flag(i, TIER0, false);
        }
    }
    let added = propagate_tier0(g, block);
    for i in 0..g.node_count() as u32 {
        g.set_flag(i, TIER1, false);
        g.set_flag(i, TIER2, false);
    }
    for (id, bits) in tiers(g) {
        for f in [TIER1, TIER2] {
            if bits & f != 0 {
                g.set_flag(id, f, true);
            }
        }
    }
    added
}

/// Forests: connected components of domains over `SameForestTrust` (either
/// direction — intra-forest trusts are two-way and transitive).
pub(crate) struct Forests {
    /// Domain → index into `sets`. Domains without intra-forest trusts are absent.
    of: AHashMap<u32, usize>,
    sets: Vec<Vec<u32>>,
}

impl Forests {
    pub fn new(g: &Graph) -> Self {
        let mut of: AHashMap<u32, usize> = AHashMap::new();
        let mut sets: Vec<Vec<u32>> = Vec::new();
        let Some(sft) = g.edge_kind_id("SameForestTrust") else { return Forests { of, sets } };
        for d in (0..g.node_count() as u32).filter(|&i| g.kind(i) == NodeKind::Domain) {
            if of.contains_key(&d) {
                continue;
            }
            let idx = sets.len();
            let mut set = vec![d];
            of.insert(d, idx);
            let mut i = 0;
            while i < set.len() {
                let x = set[i];
                i += 1;
                let (o, ok) = g.out_edges(x);
                let (n, nk) = g.in_edges(x);
                for (&y, &k) in o.iter().zip(ok).chain(n.iter().zip(nk)) {
                    if k == sft && g.kind(y) == NodeKind::Domain && !of.contains_key(&y) {
                        of.insert(y, idx);
                        set.push(y);
                    }
                }
            }
            if set.len() == 1 {
                of.remove(&d);
            } else {
                sets.push(set);
            }
        }
        Forests { of, sets }
    }

    /// All domains in `d`'s forest, `d` included (just `[d]` when unknown).
    pub fn forest(&self, d: u32) -> Vec<u32> {
        match self.of.get(&d) {
            Some(&i) => self.sets[i].clone(),
            None => vec![d],
        }
    }

    pub fn all(&self) -> &[Vec<u32>] {
        &self.sets
    }
}

/// A top-level boolean property read from raw property JSON without parsing
/// it: `Some(b)` when `"key": true|false` occurs (keys are matched exactly,
/// so `"key"` must be the whole key). Collector properties are flat objects;
/// a nested object with the same key would also match, which callers accept
/// for the flags they read (`isdc`).
pub(crate) fn raw_bool(raw: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let mut from = 0;
    while let Some(i) = raw[from..].find(&pat) {
        let rest = raw[from + i + pat.len()..].trim_start();
        if let Some(v) = rest.strip_prefix(':') {
            let v = v.trim_start();
            if v.starts_with("true") {
                return Some(true);
            }
            if v.starts_with("false") {
                return Some(false);
            }
            return None;
        }
        from += i + pat.len();
    }
    None
}

/// Dense bitmap over node ids.
pub(crate) struct Bits(Vec<u64>);

impl Bits {
    pub fn new(n: usize) -> Self {
        Bits(vec![0; n.div_ceil(64)])
    }
    #[inline]
    pub fn set(&mut self, i: u32) {
        self.0[i as usize >> 6] |= 1 << (i & 63);
    }
    #[inline]
    pub fn get(&self, i: u32) -> bool {
        self.0[i as usize >> 6] & (1 << (i & 63)) != 0
    }
    pub fn and(&mut self, o: &Bits) {
        for (a, b) in self.0.iter_mut().zip(&o.0) {
            *a &= b;
        }
    }
}

/// Cached transitive group membership over `MemberOf` (AD) and `AZMemberOf`.
pub(crate) struct Members<'g> {
    g: &'g Graph,
    kinds: [u16; 2],
    cache: Mutex<AHashMap<u32, Arc<Vec<u32>>>>,
}

impl<'g> Members<'g> {
    pub fn new(g: &'g Graph) -> Self {
        Members { g, kinds: [ek::MEMBER_OF, ch_model::ek_of("AZMemberOf")], cache: Mutex::new(AHashMap::new()) }
    }

    pub fn is_group(&self, id: u32) -> bool {
        matches!(self.g.kind(id), NodeKind::Group | NodeKind::AzGroup)
    }

    /// All transitive members of `id` (empty for non-groups).
    pub fn members(&self, id: u32) -> Arc<Vec<u32>> {
        if let Some(v) = self.cache.lock().get(&id) {
            return v.clone();
        }
        let mut seen = ahash::AHashSet::new();
        let mut out = Vec::new();
        let mut stack = vec![id];
        while let Some(x) = stack.pop() {
            let (ss, ks) = self.g.in_edges(x);
            for (&s, k) in ss.iter().zip(ks) {
                if self.kinds.contains(k) && s != id && seen.insert(s) {
                    out.push(s);
                    stack.push(s);
                }
            }
        }
        let v = Arc::new(out);
        self.cache.lock().insert(id, v.clone());
        v
    }
}

/// Why a Tier Zero node is Tier Zero, in one sentence (`None` when it is not).
/// Operator marks are not visible here; the server adds them.
pub fn tier0_reason(g: &Graph, id: u32) -> Option<String> {
    use ch_model::flags::{HIGHVALUE, TIER0};
    if !g.has_flag(id, TIER0) {
        return None;
    }
    let t0 = |i: u32| g.has_flag(i, TIER0);
    if let Some(name) = ch_model::well_known_tier0_name(g.oid(id)).filter(|_| matches!(g.kind(id), NodeKind::Group | NodeKind::Unknown)) {
        return Some(format!("Built-in Tier Zero group ({name})."));
    }
    let by_kind = match g.kind(id) {
        NodeKind::Domain => Some("Domain object: whoever controls it controls the domain."),
        NodeKind::EnterpriseCa | NodeKind::RootCa | NodeKind::AiaCa | NodeKind::NtAuthStore => {
            Some("AD CS trust object: whoever controls it can issue certificates that log on as anyone.")
        }
        NodeKind::CertTemplate => Some("Certificate template published to an enterprise CA: write access lets anyone make it issue logon certificates for any user (ESC4)."),
        NodeKind::AzTenant => Some("Entra tenant."),
        NodeKind::AzRole => Some("Tier Zero Entra role: its holders can take over the tenant."),
        _ => None,
    };
    if let Some(r) = by_kind {
        return Some(r.into());
    }
    let (dsts, ks) = g.out_edges(id);
    let out = || dsts.iter().copied().zip(ks.iter().copied());
    let hosts_ca = ch_model::ek_of("HostsCAService");
    if g.kind(id) == NodeKind::Computer {
        if out().any(|(d, k)| k == ek::MEMBER_OF && ch_model::is_domain_controllers_group(g.oid(d))) {
            return Some("Domain controller.".into());
        }
        if out().any(|(_, k)| k == hosts_ca) {
            return Some("Hosts a certificate authority.".into());
        }
    }
    if g.has_flag(id, HIGHVALUE) {
        return Some("Marked high value by the collector.".into());
    }
    let named = |d: u32| g.name(d).to_string();
    let (has_role, eligible) = (ch_model::ek_of("AZHasRole"), ch_model::ek_of("AZRoleEligible"));
    if let Some((d, k)) = out().find(|&(d, k)| (k == has_role || k == eligible) && t0(d) && g.kind(d) == NodeKind::AzRole) {
        let how = if k == eligible { "Eligible (PIM) for" } else { "Holds" };
        return Some(format!("{how} the Tier Zero Entra role {}.", named(d)));
    }
    let az_member = ch_model::ek_of("AZMemberOf");
    if let Some((d, _)) = out().find(|&(d, k)| (k == ek::MEMBER_OF || k == az_member) && t0(d)) {
        return Some(format!("Member of the Tier Zero group {}.", named(d)));
    }
    if let Some((d, _)) = out().find(|&(d, k)| k == ek::CONTAINS && t0(d)) {
        return Some(format!("Contains the Tier Zero object {}: control of the container controls it.", named(d)));
    }
    if let Some((d, _)) = out().find(|&(d, k)| k == ek::GP_LINK && t0(d)) {
        return Some(format!("Linked to {}: whoever edits this GPO runs code on the Tier Zero objects there.", named(d)));
    }
    // Last: detecting Entra Connect reads every account's properties.
    if hybrid::tier0_nodes(g).binary_search(&id).is_ok() {
        return Some("Entra Connect: a sync account, the server that holds its credentials, or the Seamless SSO account.".into());
    }
    Some("Tagged Tier Zero at ingest.".into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_bool_reads_flat_flags() {
        use super::raw_bool;
        assert_eq!(raw_bool(r#"{"name":"x","isdc":true}"#, "isdc"), Some(true));
        assert_eq!(raw_bool(r#"{"isdc" : false, "y": 1}"#, "isdc"), Some(false));
        assert_eq!(raw_bool(r#"{"notisdc":true}"#, "isdc"), None);
        assert_eq!(raw_bool(r#"{"description":"isdc","isdc":true}"#, "isdc"), Some(true));
        assert_eq!(raw_bool(r#"{"isdc":null}"#, "isdc"), None);
        assert_eq!(raw_bool("", "isdc"), None);
    }
}
