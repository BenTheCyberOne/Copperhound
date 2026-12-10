//! Findings the loaded data cannot support: "nothing found" versus "not
//! collected".
//!
//! Each finding's query names the labels, relationship kinds and properties it
//! needs ([`ch_query::needs`]). Every need belongs to a data source (sessions,
//! AD CS, Entra, ...). A need is missing when the graph has none of it **and**
//! its source was not collected at all, so derived edges that are simply
//! absent (no ESC1 template, say) don't count. A finding is not checked when
//! one of its need groups is missing entirely; such a finding cannot match.

use crate::findings::{FindingDef, CATALOG};
use ahash::AHashSet;
use ch_model::flags;
use ch_query::Need;
use ch_store::Graph;
use serde::Serialize;

/// A kind of collected data and how to get it.
#[derive(Debug, Serialize)]
pub struct Source {
    pub id: &'static str,
    pub label: &'static str,
    /// One or two sentences: which collector provides it.
    pub how: &'static str,
}

pub const SOURCES: &[Source] = &[
    Source { id: "ad", label: "Active Directory", how: "Collect with SharpHound, bloodhound-python or the built-in LDAP collector." },
    Source {
        id: "sessions",
        label: "Sessions",
        how: "SharpHound session collection, the CopperHound agent, or a logon export (Security event 4624 or Defender XDR).",
    },
    Source {
        id: "local_groups",
        label: "Local admin and remote access rights",
        how: "SharpHound LocalGroup collection or the CopperHound agent. Both need admin rights on the computers they read.",
    },
    Source { id: "adcs", label: "AD Certificate Services", how: "SharpHound CE or the built-in LDAP collector; both read the configuration partition." },
    Source {
        id: "ca_keys",
        label: "CA certificate keys",
        how: "LDAP data: the built-in collector, an LDIF dump or AD Explorer. SharpHound doesn't read CA certificates. Graphs built by an older version need one rebuild.",
    },
    Source {
        id: "template_keys",
        label: "Certificate template key sizes",
        how: "LDAP data: the built-in collector, an LDIF dump or AD Explorer. Graphs built by an older version need one rebuild.",
    },
    Source {
        id: "kerberos_enc",
        label: "Kerberos encryption types",
        how: "SharpHound CE, or LDAP data. Graphs built by an older version need one rebuild.",
    },
    Source {
        id: "tiers",
        label: "Server and workstation tiers",
        how: "Computers need their operating system (SharpHound or LDAP data) to be placed in Tier 1 or Tier 2. Graphs built by an older version need one rebuild.",
    },
    Source {
        id: "passwords",
        label: "Password audit",
        how: "A DSInternals Test-PasswordQuality report (text or JSON) uploaded with the directory data; see docs/DATA.md.",
    },
    Source {
        id: "sysvol",
        label: "Group Policy content (SYSVOL)",
        how: "The output of scripts/Export-CopperHoundSysvol.ps1 uploaded with the directory data; see docs/DATA.md.",
    },
    Source { id: "ntlm", label: "NTLM and SMB signing data", how: "SharpHound CE, which reads them from each computer." },
    Source { id: "entra", label: "Entra ID and Azure", how: "Collect with AzureHound." },
    Source { id: "conditional_access", label: "Conditional Access", how: "Add the tenant under Admin → Collectors → Entra." },
    Source { id: "consent", label: "Delegated permission grants", how: "Add the tenant under Admin → Collectors → Entra." },
    Source { id: "sccm", label: "SCCM", how: "Upload SCCM data as OpenGraph JSON; see docs/SCCM_MSSQL.md." },
    Source { id: "mssql", label: "SQL Server", how: "Upload SQL Server data as OpenGraph JSON; see docs/SCCM_MSSQL.md." },
    Source { id: "ot", label: "OT assets", how: "Tag OT assets with Purdue levels and roles; see docs/OT.md." },
];

/// Flag behind a password audit property.
fn password_flag(p: &str) -> Option<u32> {
    Some(match p {
        "weakpassword" => flags::WEAK_PASSWORD,
        "emptypassword" => flags::EMPTY_PASSWORD,
        "lmhash" => flags::LM_HASH,
        "reversiblepassword" => flags::REVERSIBLE_PASSWORD,
        _ => return None,
    })
}

/// Whether an input of this source format was ingested (a clean password
/// audit or SYSVOL export sets no flags and may draw no edges).
pub fn has_source(g: &Graph, format: &str) -> bool {
    g.meta()
        .ingest
        .as_ref()
        .and_then(|m| m.get("sources"))
        .and_then(|s| s.as_array())
        .is_some_and(|s| s.iter().any(|x| x.get("format").and_then(|f| f.as_str()) == Some(format)))
}

/// `ch_ingest::passwords::FORMAT` (ingest is not a dependency of analysis).
pub const PASSWORD_AUDIT_FORMAT: &str = "password-audit";
/// `ch_ingest::sysvol::FORMAT`.
pub const SYSVOL_FORMAT: &str = "sysvol";

const LOCAL_GROUP_EDGES: &[&str] = &["AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM"];
const ADCS_LABELS: &[&str] = &["EnterpriseCA", "CertTemplate", "RootCA", "AIACA", "NTAuthStore", "IssuancePolicy"];

/// The source a need belongs to.
pub fn source_of(n: &Need) -> &'static str {
    match n {
        Need::Label(l) => match l.as_str() {
            "AZConditionalAccessPolicy" => "conditional_access",
            "AZOAuth2PermissionGrant" => "consent",
            l if l.starts_with("AZ") => "entra",
            l if ADCS_LABELS.contains(&l) => "adcs",
            _ => "ad",
        },
        Need::Edge(e) => match e.as_str() {
            "HasSession" => "sessions",
            "SharedPassword" => "passwords",
            e if LOCAL_GROUP_EDGES.contains(&e) => "local_groups",
            "AZCAExcludes" => "conditional_access",
            "AZDelegatedGrant" => "consent",
            e if e.starts_with("AZ") || e.starts_with("SyncedToEntra") || e == "EntraConnectCredentials" => "entra",
            e if e.starts_with("SCCM_") => "sccm",
            e if e.starts_with("MSSQL_") => "mssql",
            e if e.starts_with("CoerceAndRelayNTLM") => "ntlm",
            e if e.starts_with("ADCS") || e.starts_with("WritePKI") => "adcs",
            "PublishedTo" | "Enroll" | "ManageCA" | "ManageCertificates" | "GoldenCert" | "EnterpriseCAFor" | "RootCAFor"
            | "IssuedSignedBy" | "NTAuthStoreFor" | "TrustedForNTAuth" | "HostsCAService" | "DelegatedEnrollmentAgent"
            | "OIDGroupLink" | "ExtendedByPolicy" => "adcs",
            _ => "ad",
        },
        Need::Prop(p) => match p.as_str() {
            "keyalgorithm" | "keysize" | "signaturehash" | "certselfsigned" => "ca_keys",
            "minimumkeysize" => "template_keys",
            "supportedencryptiontypes" => "kerberos_enc",
            "tier1" | "tier2" => "tiers",
            p if password_flag(p).is_some() => "passwords",
            "gpppassword" => "sysvol",
            "smbsigning" | "restrictoutboundntlm" | "webclientrunning" | "ldapsigning" | "ldapsepa" => "ntlm",
            "purdue_level" | "ot_role" => "ot",
            "enforcesmfa" | "reportonly" | "strictcontrol" => "conditional_access",
            "adminconsent" | "broaddata" | "privileged" => "consent",
            "tenantid" | "usertype" | "isassignabletorole" => "entra",
            "enrolleesuppliessubject" | "requiresmanagerapproval" | "schemaversion" | "isuserspecifiessanenabled" => "adcs",
            _ => "ad",
        },
    }
}

/// What the graph holds.
struct Present<'a> {
    g: &'a Graph,
    labels: AHashSet<String>,
    edges: AHashSet<String>,
}

impl Present<'_> {
    fn has(&self, n: &Need) -> bool {
        match n {
            Need::Label(l) => self.labels.contains(l),
            Need::Edge(e) => self.edges.contains(e),
            // Tier flags are set by ingest; graphs built before them have none.
            Need::Prop(p) if p == "tier1" || p == "tier2" => self.any_flag(if p == "tier1" { flags::TIER1 } else { flags::TIER2 }),
            Need::Prop(p) if password_flag(p).is_some() => password_flag(p).is_some_and(|f| self.any_flag(f)),
            Need::Prop(p) if p == "gpppassword" => self.any_flag(flags::GPP_PASSWORD),
            Need::Prop(p) => self.g.columns().may_have(p),
        }
    }

    /// Whether the source was collected at all.
    fn collected(&self, source: &str) -> bool {
        let label = |l: &str| self.labels.contains(l);
        let edge = |e: &str| self.edges.contains(e);
        let prop = |p: &str| self.g.columns().may_have(p);
        let edge_prefix = |p: &str| self.edges.iter().any(|e| e.starts_with(p));
        match source {
            "ad" => ["Domain", "User", "Computer", "Group"].iter().any(|l| label(l)),
            "sessions" => edge("HasSession"),
            "local_groups" => LOCAL_GROUP_EDGES.iter().any(|e| edge(e)),
            "adcs" => ADCS_LABELS.iter().any(|l| label(l)),
            // Not `keyalgorithm`: templates carry it too.
            "ca_keys" => ["keysize", "signaturehash", "certselfsigned"].iter().any(|p| prop(p)),
            "template_keys" => prop("minimumkeysize"),
            "kerberos_enc" => prop("supportedencryptiontypes"),
            "tiers" => self.any_flag(flags::TIER1 | flags::TIER2),
            "passwords" => has_source(self.g, PASSWORD_AUDIT_FORMAT),
            "sysvol" => has_source(self.g, SYSVOL_FORMAT),
            "ntlm" => ["restrictoutboundntlm", "smbsigning", "webclientrunning", "ldapsigning"].iter().any(|p| prop(p)),
            "entra" => label("AZTenant") || label("AZUser"),
            "conditional_access" => label("AZConditionalAccessPolicy"),
            "consent" => label("AZOAuth2PermissionGrant"),
            "sccm" => edge_prefix("SCCM_"),
            "mssql" => edge_prefix("MSSQL_"),
            "ot" => prop("purdue_level") || prop("ot_role"),
            _ => true,
        }
    }

    fn any_flag(&self, f: u32) -> bool {
        self.g.flags_column().iter().any(|x| x & f != 0)
    }

    fn missing(&self, n: &Need) -> bool {
        !self.has(n) && !self.collected(source_of(n))
    }
}

/// Findings that need one source.
#[derive(Debug, Serialize)]
pub struct Gap {
    pub source: &'static Source,
    pub findings: Vec<&'static FindingDef>,
}

/// The sources whose absence keeps findings from running, in [`SOURCES`]
/// order. A finding missing several sources is listed under each.
pub fn gaps(g: &Graph) -> Vec<Gap> {
    let mut labels = AHashSet::new();
    let mut seen = [false; 256];
    for &k in g.kinds() {
        seen[k as usize] = true;
    }
    for (raw, _) in seen.iter().enumerate().filter(|(_, s)| **s) {
        labels.insert(g.raw_kind_name(raw as u8).to_string());
    }
    let mut seen_e = vec![false; g.edge_kind_count()];
    for &k in g.all_edge_kinds() {
        seen_e[k as usize] = true;
    }
    let edges = (0..seen_e.len()).filter(|&k| seen_e[k]).map(|k| g.edge_kind_name(k as u16).to_string()).collect();
    let p = Present { g, labels, edges };

    let mut out: Vec<Gap> = Vec::new();
    for def in CATALOG {
        let Some(sources) = blocked_by(&p, def) else { continue };
        for s in sources {
            let src = SOURCES.iter().find(|x| x.id == s).expect("every source is listed");
            match out.iter_mut().find(|gap| gap.source.id == s) {
                Some(gap) => gap.findings.push(def),
                None => out.push(Gap { source: src, findings: vec![def] }),
            }
        }
    }
    out.sort_by_key(|gap| SOURCES.iter().position(|s| s.id == gap.source.id));
    out
}

/// The source to name for a group: AD when the group includes AD needs
/// (ACL edges plus `AdminTo`, say), otherwise its only source.
fn group_source(group: &[Need]) -> &'static str {
    if group.iter().any(|n| source_of(n) == "ad") {
        "ad"
    } else {
        source_of(&group[0])
    }
}

/// The sources keeping `def` from matching, or `None` when it can run.
fn blocked_by(p: &Present, def: &FindingDef) -> Option<Vec<&'static str>> {
    let q = ch_query::parse(def.query).expect("catalog queries parse");
    let mut sources = Vec::new();
    for part in ch_query::needs(&q) {
        let blocking: Vec<&'static str> =
            part.iter().filter(|group| group.iter().all(|n| p.missing(n))).map(|group| group_source(group)).collect();
        if blocking.is_empty() {
            return None;
        }
        sources.extend(blocking);
    }
    sources.sort_by_key(|s| SOURCES.iter().position(|x| x.id == *s));
    sources.dedup();
    Some(sources)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every need of every finding maps to a listed source, and mappings to
    /// "ad" are deliberate (no AZ, SCCM or MSSQL name falls through).
    #[test]
    fn every_need_has_a_source() {
        for d in CATALOG {
            let q = ch_query::parse(d.query).unwrap();
            for part in ch_query::needs(&q) {
                for n in part.iter().flatten() {
                    let s = source_of(n);
                    assert!(SOURCES.iter().any(|x| x.id == s), "{}: {n:?}", d.id);
                    let name = match n {
                        Need::Label(x) | Need::Edge(x) | Need::Prop(x) => x.as_str(),
                    };
                    if s == "ad" {
                        for p in ["AZ", "SCCM", "MSSQL", "ADCS", "CoerceAndRelay"] {
                            assert!(!name.starts_with(p), "{}: {n:?} maps to ad", d.id);
                        }
                    }
                }
            }
        }
    }

    /// A finding's needs within one group all come from one source, so the
    /// gap it is listed under is the right one.
    #[test]
    fn groups_are_single_source_or_ad() {
        for d in CATALOG {
            let q = ch_query::parse(d.query).unwrap();
            for part in ch_query::needs(&q) {
                for group in &part {
                    let mut s: Vec<&str> = group.iter().map(source_of).collect();
                    s.sort();
                    s.dedup();
                    // Mixed groups (ACL edges plus AdminTo, say) are named after AD.
                    assert!(s.len() <= 2 && (s.len() < 2 || s.contains(&"ad")), "{}: {group:?} spans {s:?}", d.id);
                }
            }
        }
    }
}
