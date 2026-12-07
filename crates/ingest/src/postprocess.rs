//! Post-processing passes over the built graph. Each pass returns derived
//! edges; the pipeline merges them in a single CSR rebuild.

mod ad;
pub mod explain;
mod adcs;
mod azure;
mod ca;
mod hybrid;
mod ntlm;
mod repl;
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
}

pub type Pass = fn(&Graph, &PassOptions) -> Vec<Edge>;

/// Registered passes, run in order.
pub const PASSES: &[(&str, Pass)] = &[
    ("repl", |g, _| repl::pass(g)),
    ("ad", |g, _| ad::pass(g)),
    ("adcs", adcs::pass),
    ("ntlm", |g, _| ntlm::pass(g)),
    ("azure", |g, _| azure::pass(g)),
    ("hybrid", |g, _| hybrid::pass(g)),
    ("ca", |g, _| ca::pass(g)),
];

/// Nodes that post-processing tags Tier Zero once derived edges exist:
/// Entra Connect sync accounts (both sides) and their server, and the Seamless
/// SSO computer account. See [`hybrid::tier0_nodes`].
pub fn tier0_nodes(g: &Graph) -> Vec<u32> {
    hybrid::tier0_nodes(g)
}

/// Built-in groups that hold (nearly) every principal: their members are never
/// made Tier Zero by membership, so a broad group nested into a Tier Zero group
/// stays visible as exposure instead of turning the whole directory Tier Zero.
pub(crate) fn is_broad_group(oid: &str) -> bool {
    ["-513", "-514", "-515", "S-1-5-11", "S-1-1-0", "S-1-5-32-545", "S-1-5-32-546"].iter().any(|s| oid.ends_with(s))
}

/// Transitive members (`MemberOf`, `AZMemberOf`) of Tier Zero nodes that are
/// not Tier Zero yet: a member of a Tier Zero group holds its rights, so it is
/// Tier Zero too. Membership is not followed through broad built-in groups
/// (Domain Users, Domain Computers, Authenticated Users, Everyone, ...).
pub fn tier0_members(g: &Graph) -> Vec<u32> {
    let kinds = [ek::MEMBER_OF, ch_model::ek_of("AZMemberOf")];
    let n = g.node_count();
    let mut seen = Bits::new(n);
    let mut stack: Vec<u32> = (0..n as u32).filter(|&i| g.has_flag(i, ch_model::flags::TIER0)).collect();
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
            if kinds.contains(k) && !seen.get(m) && !is_broad_group(g.oid(m)) {
                seen.set(m);
                out.push(m);
                stack.push(m);
            }
        }
    }
    out.sort_unstable();
    out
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
