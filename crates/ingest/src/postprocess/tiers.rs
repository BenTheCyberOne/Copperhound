//! Tier 1 and Tier 2 of the AD tier model, as node flags (`n.tier1`,
//! `n.tier2` in CHQL), next to Tier Zero.
//!
//! * **Computers** (enabled, not Tier Zero): a server operating system is
//!   Tier 1, and so is Linux / Unix (almost always servers when joined to
//!   AD); Windows client and macOS are Tier 2. No or an unrecognised
//!   operating system, no tier.
//! * **Users and groups** (not Tier Zero): the tiers of the computers they
//!   are local administrators of (`AdminTo`), directly or through nested
//!   groups. An account can hold both: that is a tiering violation of its own.
//!   Broad built-in groups (Domain Users, Authenticated Users, Everyone, ...)
//!   don't pass their tier on to their members; their rights are a finding
//!   already.

use super::is_broad_group;
use ch_model::{ek, flags, NodeKind};
use ch_store::{Graph, Val};

/// Tier of a computer from its operating system.
fn computer_tier(os: &str) -> Option<u32> {
    let os = os.trim().to_ascii_lowercase();
    const UNIX: &[&str] = &[
        "linux", "ubuntu", "debian", "red hat", "rhel", "centos", "rocky", "alma", "suse", "fedora", "oracle", "amazon", "unix", "bsd", "solaris", "aix",
    ];
    if os.is_empty() {
        None
    } else if os.contains("server") || UNIX.iter().any(|u| os.contains(u)) {
        Some(flags::TIER1)
    } else if os.contains("windows") || os.contains("mac") {
        Some(flags::TIER2)
    } else {
        None
    }
}

/// `(node, TIER1 | TIER2 bits)` for every node that gets a tier.
pub fn tiers(g: &Graph) -> Vec<(u32, u32)> {
    let n = g.node_count();
    let mut mask = vec![0u32; n];
    let tier0 = |i: u32| g.has_flag(i, flags::TIER0);
    for i in 0..n as u32 {
        if g.kind(i) != NodeKind::Computer || tier0(i) || !g.has_flag(i, flags::ENABLED) {
            continue;
        }
        // Streams the one key instead of parsing every property.
        if let Val::Str(os) = g.node_value(i, "operatingsystem") {
            if let Some(t) = computer_tier(&os) {
                mask[i as usize] = t;
            }
        }
    }
    let principal = |i: u32| matches!(g.kind(i), NodeKind::User | NodeKind::Group) && !tier0(i) && !is_broad_group(g.oid(i));
    // Direct local admin rights.
    let mut admin = vec![0u32; n];
    for c in 0..n as u32 {
        let t = mask[c as usize];
        if t == 0 || g.kind(c) != NodeKind::Computer {
            continue;
        }
        let (srcs, kinds) = g.in_edges(c);
        for (&s, &k) in srcs.iter().zip(kinds) {
            if k == ek::ADMIN_TO && principal(s) {
                admin[s as usize] |= t;
            }
        }
    }
    // Members of admin groups hold the same rights, but not through a broad
    // group nested in one (every user is a member of Domain Users).
    let groups: Vec<u32> = (0..n as u32).filter(|&i| admin[i as usize] != 0 && g.kind(i) == NodeKind::Group).collect();
    for grp in groups {
        let t = admin[grp as usize];
        let mut seen: ahash::AHashSet<u32> = ahash::AHashSet::new();
        let mut stack = vec![grp];
        while let Some(x) = stack.pop() {
            let (ss, ks) = g.in_edges(x);
            for (&m, &k) in ss.iter().zip(ks) {
                if k != ek::MEMBER_OF || m == grp || is_broad_group(g.oid(m)) || !seen.insert(m) {
                    continue;
                }
                if principal(m) {
                    admin[m as usize] |= t;
                }
                stack.push(m);
            }
        }
    }
    (0..n as u32)
        .filter_map(|i| {
            let t = if g.kind(i) == NodeKind::Computer { mask[i as usize] } else { admin[i as usize] };
            (t != 0).then_some((i, t))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_tiers() {
        assert_eq!(computer_tier("Windows Server 2022 Datacenter"), Some(flags::TIER1));
        assert_eq!(computer_tier("WINDOWS SERVER 2016 STANDARD"), Some(flags::TIER1));
        assert_eq!(computer_tier("Windows 11 Enterprise"), Some(flags::TIER2));
        assert_eq!(computer_tier("Ubuntu 24.04"), Some(flags::TIER1));
        assert_eq!(computer_tier("Red Hat Enterprise Linux 9.4"), Some(flags::TIER1));
        assert_eq!(computer_tier("macOS 14.5"), Some(flags::TIER2));
        assert_eq!(computer_tier("OnTap"), None);
        assert_eq!(computer_tier("  "), None);
    }
}
