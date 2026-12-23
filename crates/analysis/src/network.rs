//! Network conduits configuration (docs/OT.md, "Network reachability"):
//! parse, validate and resolve against a graph into a [`NetModel`].
//!
//! ```json
//! {"attacker_zone": "IT",
//!  "conduits": [
//!    {"from": "IT", "to": "OT-DMZ", "services": ["rdp"]},
//!    {"from": "OT-DMZ", "to": "OT-L2", "services": ["rdp", "smb"]},
//!    {"from": "OT-L2", "to": "OT-L1", "services": ["plc"]}]}
//! ```
//!
//! Hosts are placed in zones by their `net_zone` property. Zone names match
//! case-insensitively; `"*"` as `from` or `to` means every zone.

use ch_engine::net::{svc, NetModel, NO_ZONE};
use ch_query::{run_capped, Cancel};
use ch_store::{filter::Val, Graph};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Conduits {
    /// Zone an attacker starts in (principals that are not zoned hosts).
    pub attacker_zone: String,
    /// Zones declared up front (others come from conduits and `net_zone`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
    #[serde(default)]
    pub conduits: Vec<Conduit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Conduit {
    pub from: String,
    pub to: String,
    /// `smb`, `rdp`, `winrm`, `rpc`, `mssql`, `plc`, `ssh` or `*`.
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Zone summary for APIs.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneInfo {
    pub name: String,
    /// Nodes with this `net_zone`.
    pub hosts: u64,
}

fn valid_name(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty() && s.len() <= 100 && !s.chars().any(char::is_control)
}

impl Conduits {
    /// Structural checks that need no graph.
    pub fn validate(&self) -> Result<(), String> {
        if !valid_name(&self.attacker_zone) || self.attacker_zone.trim() == "*" {
            return Err("attacker_zone must name a zone".into());
        }
        if self.conduits.len() > 10_000 || self.zones.len() > 1_000 {
            return Err("too many zones or conduits".into());
        }
        for z in &self.zones {
            if !valid_name(z) || z.trim() == "*" {
                return Err(format!("invalid zone name '{z}'"));
            }
        }
        for (i, c) in self.conduits.iter().enumerate() {
            if !valid_name(&c.from) || !valid_name(&c.to) {
                return Err(format!("conduit #{}: from and to must name zones (or *)", i + 1));
            }
            if c.services.is_empty() {
                return Err(format!("conduit #{} ({} → {}): no services", i + 1, c.from, c.to));
            }
            for s in &c.services {
                if svc::parse(s).is_none() {
                    return Err(format!(
                        "conduit #{} ({} → {}): unknown service '{s}' (use {} or *)",
                        i + 1,
                        c.from,
                        c.to,
                        svc::NAMES.join(", ")
                    ));
                }
            }
        }
        Ok(())
    }
}

/// The zone of every node with a `net_zone`, in id order. Surrounding spaces
/// don't count; of a list of zones the first one does.
fn node_zones(g: &Graph) -> Result<Vec<(u32, String)>, String> {
    let cap = g.node_count().max(1);
    let nodes = run_capped(g, "MATCH (n) WHERE n.net_zone IS NOT NULL RETURN n", cap, cap, &Cancel::never())
        .map_err(|e| format!("net_zone lookup: {e}"))?
        .nodes;
    let name = |v: Val| match v {
        Val::Str(s) => Some(s),
        Val::List(l) => l.into_iter().find_map(|x| if let Val::Str(s) = x { Some(s) } else { None }),
        _ => None,
    };
    let zone = |n: u32| name(g.node_value(n, "net_zone")).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Ok(nodes.into_iter().filter_map(|n| Some((n, zone(n)?))).collect())
}

/// Resolve the configuration against a graph.
pub fn build_model(g: &Graph, c: &Conduits) -> Result<(NetModel, Vec<ZoneInfo>), String> {
    c.validate()?;
    let mut zones: Vec<String> = Vec::new();
    let index = |zones: &mut Vec<String>, name: &str| -> u16 {
        let name = name.trim();
        match zones.iter().position(|z| z.eq_ignore_ascii_case(name)) {
            Some(i) => i as u16,
            None => {
                zones.push(name.to_string());
                (zones.len() - 1) as u16
            }
        }
    };
    let origin = index(&mut zones, &c.attacker_zone);
    for z in &c.zones {
        index(&mut zones, z);
    }
    for k in &c.conduits {
        for e in [&k.from, &k.to] {
            if e.trim() != "*" {
                index(&mut zones, e);
            }
        }
    }
    let mut zone_of = vec![NO_ZONE; g.node_count()];
    let mut by_name: std::collections::HashMap<String, u16> = std::collections::HashMap::new();
    for (n, name) in node_zones(g)? {
        // One lookup per distinct spelling; `index` ignores case.
        let z = match by_name.get(&name) {
            Some(&z) => z,
            None => {
                let z = index(&mut zones, &name);
                if zones.len() >= NO_ZONE as usize {
                    return Err("too many zones".into());
                }
                by_name.insert(name, z);
                z
            }
        };
        zone_of[n as usize] = z;
    }
    if zones.len() >= NO_ZONE as usize {
        return Err("too many zones".into());
    }
    let mut hosts = vec![0u64; zones.len()];
    for &z in zone_of.iter().filter(|&&z| z != NO_ZONE) {
        hosts[z as usize] += 1;
    }
    let all: Vec<u16> = (0..zones.len() as u16).collect();
    let pick = |name: &str, zones: &[String]| -> Vec<u16> {
        if name.trim() == "*" {
            all.clone()
        } else {
            zones.iter().position(|z| z.eq_ignore_ascii_case(name.trim())).map(|i| vec![i as u16]).unwrap_or_default()
        }
    };
    let mut rules = Vec::new();
    for k in &c.conduits {
        let s = k.services.iter().filter_map(|s| svc::parse(s)).fold(0u8, |a, b| a | b);
        for &a in &pick(&k.from, &zones) {
            for &b in &pick(&k.to, &zones) {
                rules.push((a, b, s));
            }
        }
    }
    let info = zones
        .iter()
        .zip(hosts)
        .map(|(name, hosts)| ZoneInfo { name: name.clone(), hosts })
        .collect();
    Ok((NetModel::new(g, zones, zone_of, &rules, origin), info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_spellings_are_one_zone() {
        let props = [r#""OT-L2""#, r#""ot-l2""#, r#"" OT-L2 ""#, r#"["OT-L2","IT"]"#, r#""IT""#, r#""  ""#, "null"];
        let n = props.len();
        let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
        let (g, _) = Graph::build(ch_store::GraphParts {
            sessions: Vec::new(),
            kinds: vec![3; n],
            flags: vec![0; n],
            names: vec![None; n],
            oids: (0..n).map(|i| format!("S-{i}")).collect(),
            props: props.iter().map(|p| Some(format!(r#"{{"net_zone":{p}}}"#))).collect(),
            edge_chunks: vec![],
            edge_kinds,
            traversable,
            node_kinds: Vec::new(),
        })
        .unwrap();
        let c: Conduits = serde_json::from_value(serde_json::json!({"attacker_zone": "IT", "conduits": []})).unwrap();
        let (_, info) = build_model(&g, &c).unwrap();
        let zones: Vec<(&str, u64)> = info.iter().map(|z| (z.name.as_str(), z.hosts)).collect();
        assert_eq!(zones, [("IT", 1), ("OT-L2", 4)]);
    }
}
