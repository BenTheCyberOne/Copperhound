//! Hygiene score and compliance frameworks: CIS Controls v8, NIST SP 800-53
//! Rev. 5 and ANSSI's Active Directory checkpoints.
//!
//! Each finding maps to the controls it is evidence against. A control
//! **fails** when any of its findings has open (not risk-accepted) items,
//! **passes** when every finding was checked and is clean, is **partial**
//! when the checked findings are clean but some could not be checked (see
//! [`crate::coverage`]), and is **not checked** when none could be.
//!
//! A finding maps to a control only when every item it reports violates
//! that control; for ANSSI's narrow checkpoints that leaves out findings
//! broader than the checkpoint. "Pass" means no open finding, not that the
//! control is met: these are the parts of each framework an attack-path
//! graph can show, not a full assessment against the framework.

use crate::doc::{Block, Cell, Col, Kpi, Span, Table, Tone};
use crate::findings::{FindingResult, Severity, CATALOG};
use crate::posture::Snapshot;
use ch_store::Graph;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Control {
    pub id: &'static str,
    pub title: &'static str,
    /// ANSSI level (1 is the most urgent); `None` elsewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
}

#[derive(Debug, Serialize)]
pub struct Framework {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    pub controls: &'static [Control],
}

const fn c(id: &'static str, title: &'static str) -> Control {
    Control { id, title, level: None }
}

const fn a(id: &'static str, level: u8, title: &'static str) -> Control {
    Control { id, title, level: Some(level) }
}

const CIS: &[Control] = &[
    c("2.2", "Ensure Authorized Software is Currently Supported"),
    c("3.3", "Configure Data Access Control Lists"),
    c("3.10", "Encrypt Sensitive Data in Transit"),
    c("4.1", "Establish and Maintain a Secure Configuration Process"),
    c("4.7", "Manage Default Accounts on Enterprise Assets and Software"),
    c("5.2", "Use Unique Passwords"),
    c("5.3", "Disable Dormant Accounts"),
    c("5.4", "Restrict Administrator Privileges to Dedicated Administrator Accounts"),
    c("5.5", "Establish and Maintain an Inventory of Service Accounts"),
    c("6.3", "Require MFA for Externally-Exposed Applications"),
    c("6.5", "Require MFA for Administrative Access"),
    c("6.8", "Define and Maintain Role-Based Access Control"),
    c("12.2", "Establish and Maintain a Secure Network Architecture"),
    c("12.8", "Establish and Maintain Dedicated Computing Resources for All Administrative Work"),
];

const NIST: &[Control] = &[
    c("AC-2", "Account Management"),
    c("AC-2(3)", "Disable Accounts"),
    c("AC-3", "Access Enforcement"),
    c("AC-4", "Information Flow Enforcement"),
    c("AC-5", "Separation of Duties"),
    c("AC-6", "Least Privilege"),
    c("AC-6(5)", "Privileged Accounts"),
    c("AC-17", "Remote Access"),
    c("CM-5", "Access Restrictions for Change"),
    c("CM-6", "Configuration Settings"),
    c("CM-7", "Least Functionality"),
    c("IA-2(1)", "Multi-factor Authentication to Privileged Accounts"),
    c("IA-2(2)", "Multi-factor Authentication to Non-privileged Accounts"),
    c("IA-5", "Authenticator Management"),
    c("IA-5(1)", "Password-based Authentication"),
    c("IA-5(2)", "Public Key-based Authentication"),
    c("SA-22", "Unsupported System Components"),
    c("SC-7", "Boundary Protection"),
    c("SC-8", "Transmission Confidentiality and Integrity"),
    c("SC-12", "Cryptographic Key Establishment and Management"),
    c("SC-13", "Cryptographic Protection"),
    c("SC-23", "Session Authenticity"),
];

/// Ids, levels and titles as published in ANSSI's checklist.
const ANSSI: &[Control] = &[
    a("vuln_permissions_naming_context", 1, "Dangerous ACLs expose a naming context root (attack path)"),
    a("vuln_permissions_adminsdholder", 1, "Dangerous permissions on the adminSDHolder object"),
    a("vuln_delegation_t4d", 1, "Unconstrained authentication delegation"),
    a("vuln_spn_priv", 1, "Privileged accounts with SPN"),
    a("vuln_dont_expire_priv", 1, "Privileged accounts with never-expiring passwords"),
    a("vuln_user_accounts_dormant", 1, "Dormant accounts"),
    a("vuln_adcs_control", 1, "Dangerous ACLs expose certificate containers (attack path)"),
    a("vuln_adcs_template_control", 1, "Dangerous ACLs expose certificate template objects (attack path)"),
    a("vuln_adcs_template_auth_enroll_with_name", 1, "Dangerous enrollment permission on authentication certificate templates"),
    a("vuln_certificates_vuln", 1, "Weak or vulnerable certificates"),
    a("vuln_kerberos_properties_preauth", 2, "Kerberos preauthentication disabled"),
    a("vuln_trusts_tgt_deleg", 3, "Inbound trust relationships with delegation"),
    a("vuln_sidhistory_present", 3, "Accounts or groups with SID history set"),
];

pub static FRAMEWORKS: [Framework; 3] = [
    Framework { id: "cis", name: "CIS Controls v8", url: "https://www.cisecurity.org/controls/v8", controls: CIS },
    Framework {
        id: "nist",
        name: "NIST SP 800-53 Rev. 5",
        url: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
        controls: NIST,
    },
    Framework {
        id: "anssi",
        name: "ANSSI Active Directory checkpoints",
        url: "https://cert.cyber.gouv.fr/uploads/ad_checklist.html",
        controls: ANSSI,
    },
];

/// `(finding, CIS, NIST, ANSSI)` control ids.
type Mapping = (&'static str, &'static [&'static str], &'static [&'static str], &'static [&'static str]);

/// ANSSI covers Active Directory only.
#[rustfmt::skip]
const MAP: &[Mapping] = &[
    ("dcsync-non-tier0", &["5.4", "6.8"], &["AC-6", "AC-6(5)"], &["vuln_permissions_naming_context"]),
    ("tier0-control", &["3.3", "6.8"], &["AC-3", "AC-6"], &[]),
    ("domain-control", &["3.3", "6.8"], &["AC-3", "AC-6"], &[]),
    ("broad-group-rights", &["3.3", "6.8"], &["AC-3", "AC-6"], &[]),
    ("broad-group-in-tier0", &["3.3", "6.8"], &["AC-3", "AC-6"], &[]),
    ("delegation-to-tier0", &["6.8"], &["AC-3", "AC-6"], &[]),
    ("ntlm-relay-tier0", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("trust-sid-filtering", &["4.1"], &["AC-3", "AC-4"], &[]),
    ("ntlm-relay-adcs", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("ntlm-relay-ldap", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("ntlm-relay-smb", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("trust-tgt-delegation", &["4.1"], &["AC-4", "AC-6"], &["vuln_trusts_tgt_deleg"]),
    ("coerce-to-tgt", &["4.1", "6.8"], &["AC-6", "CM-6"], &["vuln_delegation_t4d"]),
    ("kerberoastable-privileged", &["5.2", "5.4"], &["IA-5(1)", "AC-6(5)"], &["vuln_spn_priv"]),
    ("asrep-roastable", &["4.1", "5.2"], &["IA-5(1)", "CM-6"], &["vuln_kerberos_properties_preauth"]),
    ("kerberos-rc4-des-only", &["4.1"], &["IA-5", "SC-13"], &[]),
    ("privileged-sessions", &["5.4", "12.8"], &["AC-5", "AC-6(5)"], &[]),
    ("tier2-controls-tier1", &["6.8"], &["AC-5", "AC-6"], &[]),
    ("tier-cross-admin", &["5.4", "12.8"], &["AC-5", "AC-6(5)"], &[]),
    ("tier1-logon-tier2", &["12.8"], &["AC-5", "AC-6(5)"], &[]),
    ("gpp-passwords", &["3.3", "5.2"], &["IA-5(1)"], &[]),
    ("weak-password-privileged", &["5.2"], &["IA-5(1)"], &[]),
    ("weak-passwords", &["5.2"], &["IA-5(1)"], &[]),
    ("computer-default-password", &["5.2"], &["IA-5", "IA-5(1)"], &[]),
    ("shared-password-privileged", &["5.2"], &["IA-5"], &[]),
    ("shared-passwords", &["5.2"], &["IA-5"], &[]),
    ("reversible-passwords", &["4.1"], &["IA-5(1)"], &[]),
    ("lm-hashes", &["4.1"], &["IA-5(1)", "SC-13"], &[]),
    ("gpo-control", &["4.1", "6.8"], &["AC-6", "CM-5"], &[]),
    ("credential-readers", &["3.3", "6.8"], &["AC-3", "IA-5"], &[]),
    ("azureadssoacc", &["6.8"], &["AC-6(5)", "IA-5"], &[]),
    ("dc-ldap-relay", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("smb-signing-off", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("adminsdholder-control", &["6.8"], &["AC-3", "AC-6"], &["vuln_permissions_adminsdholder"]),
    ("write-gplink", &["6.8"], &["AC-6", "CM-5"], &[]),
    ("sid-history", &["6.8"], &["AC-2", "AC-6"], &["vuln_sidhistory_present"]),
    ("pw-not-required", &["5.2"], &["IA-5(1)"], &[]),
    ("privileged-pw-never-expires", &["5.2"], &["IA-5(1)", "AC-6(5)"], &["vuln_dont_expire_priv"]),
    ("stale-privileged", &["5.3"], &["AC-2(3)"], &["vuln_user_accounts_dormant"]),
    ("krbtgt-age", &["4.1"], &["IA-5", "SC-12"], &[]),
    ("legacy-os", &["2.2"], &["SA-22"], &[]),
    ("no-laps", &["4.7", "5.2"], &["IA-5(1)"], &[]),
    ("adcs-escalation", &["4.1", "6.8"], &["AC-6", "IA-5(2)"], &[]),
    ("adcs-web-enrollment-relay", &["3.10", "4.1"], &["SC-8", "SC-23"], &[]),
    ("adcs-san-ca", &["4.1"], &["CM-6", "IA-5(2)"], &[]),
    ("adcs-template-control", &["6.8"], &["AC-6", "CM-5"], &["vuln_adcs_template_control"]),
    ("adcs-pki-object-control", &["6.8"], &["AC-6", "CM-5"], &["vuln_adcs_control"]),
    ("adcs-weak-ca-key", &["4.1"], &["SC-12", "SC-13"], &["vuln_certificates_vuln"]),
    ("adcs-sha1-ca-cert", &["4.1"], &["SC-13"], &["vuln_certificates_vuln"]),
    ("adcs-weak-template-key", &["4.1"], &["IA-5(2)", "SC-13"], &[]),
    ("adcs-esc15", &["4.1"], &["CM-6", "IA-5(2)"], &["vuln_adcs_template_auth_enroll_with_name"]),
    ("adcs-any-purpose", &["6.8"], &["AC-6", "IA-5(2)"], &[]),
    ("adcs-ca-managers", &["5.4", "6.8"], &["AC-6(5)"], &[]),
    ("az-graph-app-permissions", &["6.8"], &["AC-6"], &[]),
    ("az-hybrid-tier0", &["5.4"], &["AC-5", "AC-6(5)"], &[]),
    ("az-hybrid-group-roles", &["5.4", "6.8"], &["AC-6(5)"], &[]),
    ("entra-connect-admins", &["6.8"], &["AC-6(5)"], &[]),
    ("az-assignable-group-owners", &["6.8"], &["AC-6"], &[]),
    ("az-guest-roles", &["6.8"], &["AC-2", "AC-6"], &[]),
    ("az-sp-tenant-control", &["5.5", "6.8"], &["AC-6"], &[]),
    ("az-keyvault-readers", &["3.3"], &["AC-3", "SC-12"], &[]),
    ("az-disabled-with-roles", &["5.3"], &["AC-2"], &[]),
    ("entra-privileged-no-mfa", &["6.5"], &["IA-2(1)"], &[]),
    ("entra-ca-excludes-privileged", &["6.5"], &["IA-2(1)"], &[]),
    ("entra-ca-report-only", &["6.3", "6.5"], &["IA-2(1)", "IA-2(2)"], &[]),
    ("entra-privileged-consent", &["6.8"], &["AC-6"], &[]),
    ("entra-data-consent-all", &["3.3"], &["AC-3", "AC-6"], &[]),
    ("entra-users-no-mfa", &["6.3"], &["IA-2(2)"], &[]),
    ("sccm-tier0-deploy", &["6.8", "12.8"], &["AC-5", "AC-6(5)"], &[]),
    ("sccm-relay", &["3.10", "4.1"], &["SC-23"], &[]),
    ("sccm-tier0-clients", &["12.8"], &["AC-5"], &[]),
    ("sccm-network-access-account", &["5.5"], &["IA-5"], &[]),
    ("sccm-privileged-stored-accounts", &["5.4"], &["AC-6(5)", "IA-5"], &[]),
    ("mssql-tier0-host", &["4.1"], &["CM-7"], &[]),
    ("mssql-relay", &["3.10"], &["SC-23"], &[]),
    ("mssql-linked-as-admin", &["6.8"], &["AC-6"], &[]),
    ("mssql-trustworthy-owner", &["4.1"], &["AC-6", "CM-6"], &[]),
    ("mssql-service-account-tickets", &["5.2", "5.5"], &["IA-5(1)"], &[]),
    ("ot-ews-it-access", &["12.2"], &["AC-4", "SC-7"], &[]),
    ("ot-it-remote-access", &["12.2"], &["AC-17", "SC-7"], &[]),
    ("ot-legacy-os", &["2.2"], &["SA-22"], &[]),
    ("ot-no-laps", &["5.2"], &["IA-5(1)"], &[]),
    ("ot-vendor-accounts", &["5.3"], &["AC-2"], &[]),
];

/// Controls of framework `fw` a finding is evidence against.
pub fn controls_of(finding: &str, fw: &str) -> &'static [&'static str] {
    MAP.iter()
        .find(|m| m.0 == finding)
        .map(|m| match fw {
            "cis" => m.1,
            "nist" => m.2,
            "anssi" => m.3,
            _ => &[],
        })
        .unwrap_or(&[])
}

/// What the scores are computed from.
pub struct Inputs<'a> {
    /// Item count per finding with items.
    pub counts: &'a BTreeMap<String, u64>,
    /// Findings whose risk is accepted.
    pub accepted: &'a HashSet<String>,
    /// Findings the loaded data can't support (empty when unknown).
    pub not_checked: &'a HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Fail,
    Partial,
    Pass,
    NotChecked,
}

#[derive(Debug, Serialize)]
pub struct ControlFinding {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub count: u64,
    pub accepted: bool,
    pub not_checked: bool,
}

#[derive(Debug, Serialize)]
pub struct ControlResult {
    #[serde(flatten)]
    pub control: Control,
    pub status: Status,
    pub findings: Vec<ControlFinding>,
}

#[derive(Debug, Serialize)]
pub struct FrameworkResult {
    pub id: &'static str,
    pub name: &'static str,
    pub url: &'static str,
    /// Passed and partial controls as a percentage of those assessed
    /// (`None` when nothing could be assessed).
    pub score: Option<u8>,
    pub passed: usize,
    pub partial: usize,
    pub failed: usize,
    pub not_checked: usize,
    pub controls: Vec<ControlResult>,
}

fn open(i: &Inputs, id: &str) -> bool {
    i.counts.get(id).is_some_and(|&n| n > 0) && !i.accepted.contains(id)
}

pub fn assess(fw: &'static Framework, i: &Inputs) -> FrameworkResult {
    let mut controls: Vec<ControlResult> = fw
        .controls
        .iter()
        .map(|ctl| {
            let findings: Vec<ControlFinding> = CATALOG
                .iter()
                .filter(|d| controls_of(d.id, fw.id).contains(&ctl.id))
                .map(|d| ControlFinding {
                    id: d.id,
                    title: d.title,
                    severity: d.severity,
                    count: i.counts.get(d.id).copied().unwrap_or(0),
                    accepted: i.accepted.contains(d.id),
                    not_checked: i.not_checked.contains(d.id),
                })
                .collect();
            let checked = findings.iter().filter(|f| !f.not_checked).count();
            let status = if findings.iter().any(|f| open(i, f.id)) {
                Status::Fail
            } else if checked == 0 {
                Status::NotChecked
            } else if checked < findings.len() {
                Status::Partial
            } else {
                Status::Pass
            };
            ControlResult { control: *ctl, status, findings }
        })
        .collect();
    controls.sort_by_key(|c| c.status as u8);
    let n = |s: Status| controls.iter().filter(|c| c.status == s).count();
    let (passed, partial, failed, not_checked) = (n(Status::Pass), n(Status::Partial), n(Status::Fail), n(Status::NotChecked));
    let assessed = passed + partial + failed;
    let score = (assessed > 0).then(|| ((100 * (passed + partial)) as f64 / assessed as f64).round() as u8);
    FrameworkResult { id: fw.id, name: fw.name, url: fw.url, score, passed, partial, failed, not_checked, controls }
}

/// Weight of a finding in the hygiene score.
pub fn weight(s: Severity) -> u32 {
    match s {
        Severity::Critical => 10,
        Severity::High => 5,
        Severity::Medium => 2,
        Severity::Low => 1,
    }
}

/// Severity-weighted share (0–100) of the checked findings with no open
/// items; `None` when nothing was checked.
pub fn hygiene(i: &Inputs) -> Option<u8> {
    let (mut clean, mut total) = (0u32, 0u32);
    for d in CATALOG.iter().filter(|d| !i.not_checked.contains(d.id)) {
        let w = weight(d.severity);
        total += w;
        if !open(i, d.id) {
            clean += w;
        }
    }
    (total > 0).then(|| (100.0 * clean as f64 / total as f64).round() as u8)
}

/// Hygiene and per-framework scores, as stored in posture snapshots
/// (`hygiene`, `cis`, `nist`, `anssi`).
pub fn scores(i: &Inputs) -> BTreeMap<String, u8> {
    let mut m = BTreeMap::new();
    if let Some(h) = hygiene(i) {
        m.insert("hygiene".to_string(), h);
    }
    for fw in &FRAMEWORKS {
        if let Some(s) = assess(fw, i).score {
            m.insert(fw.id.to_string(), s);
        }
    }
    m
}

fn tone(score: u8) -> Tone {
    match score {
        90.. => Tone::Good,
        0..60 => Tone::Bad,
        _ => Tone::Normal,
    }
}

/// The report section: scores, the hygiene trend and failing controls.
/// `findings` are the open findings, `accepted` the accepted finding ids.
pub fn section(g: &Graph, findings: &[FindingResult], accepted: &[&str], posture: &[Snapshot]) -> Vec<Block> {
    let counts: BTreeMap<String, u64> = findings.iter().map(|f| (f.def.id.to_string(), f.items.len() as u64)).collect();
    let accepted: HashSet<String> = accepted.iter().map(|s| s.to_string()).collect();
    let not_checked: HashSet<String> = crate::coverage::gaps(g).iter().flat_map(|gap| gap.findings.iter().map(|f| f.id.to_string())).collect();
    let i = Inputs { counts: &counts, accepted: &accepted, not_checked: &not_checked };
    let results: Vec<FrameworkResult> = FRAMEWORKS.iter().map(|fw| assess(fw, &i)).collect();
    let mut b = Vec::new();
    let mut kpis = Vec::new();
    if let Some(h) = hygiene(&i) {
        kpis.push(Kpi { value: h.to_string(), label: "hygiene score".into(), tone: tone(h), delta: None });
    }
    for r in &results {
        if let Some(s) = r.score {
            kpis.push(Kpi { value: format!("{s}%"), label: r.name.into(), tone: tone(s), delta: None });
        }
    }
    if kpis.is_empty() {
        b.push(Block::Para(vec![Span::plain("Nothing could be checked against the frameworks in this snapshot.")]));
        return b;
    }
    b.push(Block::Kpis(kpis));
    b.push(Block::Para(vec![Span::plain(
        "The hygiene score is the share of checked findings without open items, weighted by severity (critical 10, high 5, medium 2, low 1). \
         A framework's score is the share of its controls with no open finding, among the controls the data could check. \
         Both cover what an attack-path graph can show, not a full assessment against each framework.",
    )]));
    let trend: Vec<(String, f64)> =
        posture.iter().filter_map(|s| s.scores.get("hygiene").map(|&h| (s.created_at.get(..10).unwrap_or(&s.created_at).to_string(), h as f64))).collect();
    if trend.len() >= 2 {
        b.push(Block::Line { points: trend, unit: "hygiene score".into() });
    }
    for r in &results {
        let failing: Vec<&ControlResult> = r.controls.iter().filter(|c| c.status == Status::Fail).collect();
        b.push(Block::Subheading(r.name.to_string()));
        let mut s = format!("{} of {} controls have no open findings", r.passed + r.partial, r.passed + r.partial + r.failed);
        if r.partial > 0 {
            s.push_str(&format!(" ({} only partly checked)", r.partial));
        }
        if r.not_checked > 0 {
            s.push_str(&format!("; {} not checked for lack of data", r.not_checked));
        }
        s.push('.');
        b.push(Block::Para(vec![Span::plain(s)]));
        if failing.is_empty() {
            continue;
        }
        b.push(Block::Table(Table {
            cols: vec![Col::text("Control"), Col::text("Title"), Col::text("Open findings")],
            rows: failing
                .iter()
                .map(|c| {
                    let open: Vec<&str> = c.findings.iter().filter(|f| f.count > 0 && !f.accepted).map(|f| f.title).collect();
                    let id = match c.control.level {
                        Some(l) => format!("{} (level {l})", c.control.id),
                        None => c.control.id.to_string(),
                    };
                    vec![Cell::text(id), Cell::text(c.control.title), Cell::text(open.join("; "))]
                })
                .collect(),
        }));
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_finding_is_mapped_to_existing_controls() {
        for d in CATALOG.iter() {
            assert!(MAP.iter().any(|m| m.0 == d.id), "{} has no mapping", d.id);
            for fw in &FRAMEWORKS {
                for id in controls_of(d.id, fw.id) {
                    assert!(fw.controls.iter().any(|c| c.id == *id), "{}: {} not in {}", d.id, id, fw.id);
                }
            }
            assert!(!controls_of(d.id, "cis").is_empty() && !controls_of(d.id, "nist").is_empty(), "{}", d.id);
        }
        for m in MAP {
            assert!(CATALOG.iter().any(|d| d.id == m.0), "mapping for unknown finding {}", m.0);
        }
        // Every listed control is evidenced by some finding, and ids are unique.
        for fw in &FRAMEWORKS {
            let mut ids = HashSet::new();
            for c in fw.controls {
                assert!(ids.insert(c.id), "duplicate {}", c.id);
                assert!(MAP.iter().any(|m| controls_of(m.0, fw.id).contains(&c.id)), "{} {} unused", fw.id, c.id);
            }
        }
    }

    #[test]
    fn statuses_and_scores() {
        let counts: BTreeMap<String, u64> = [("legacy-os", 3), ("krbtgt-age", 1)].iter().map(|(k, v)| (k.to_string(), *v)).collect();
        let accepted: HashSet<String> = ["krbtgt-age".to_string()].into();
        let not_checked: HashSet<String> = ["ot-legacy-os".to_string(), "ot-no-laps".to_string(), "entra-users-no-mfa".to_string()].into();
        let i = Inputs { counts: &counts, accepted: &accepted, not_checked: &not_checked };
        let cis = assess(&FRAMEWORKS[0], &i);
        let st = |id: &str| cis.controls.iter().find(|c| c.control.id == id).unwrap().status;
        assert_eq!(st("2.2"), Status::Fail, "legacy-os open");
        assert_eq!(st("5.2"), Status::Partial, "ot-no-laps not checked, the rest clean");
        assert_eq!(st("6.3"), Status::Partial);
        assert_eq!(st("12.2"), Status::Pass);
        // krbtgt-age is accepted, so 4.1 doesn't fail on it.
        assert_eq!(st("4.1"), Status::Pass);
        assert_eq!(cis.failed, 1);
        assert_eq!(cis.score, Some(((100.0 * (cis.controls.len() - 1) as f64) / cis.controls.len() as f64).round() as u8));
        // Failing controls sort first.
        assert_eq!(cis.controls[0].status, Status::Fail);

        let nist = assess(&FRAMEWORKS[1], &i);
        assert_eq!(nist.controls.iter().find(|c| c.control.id == "SA-22").unwrap().status, Status::Fail);

        // Hygiene: only legacy-os (Medium, 2) is open.
        let total: u32 = CATALOG.iter().filter(|d| !not_checked.contains(d.id)).map(|d| weight(d.severity)).sum();
        assert_eq!(hygiene(&i), Some((100.0 * (total - 2) as f64 / total as f64).round() as u8));
        let clean = Inputs { counts: &BTreeMap::new(), accepted: &HashSet::new(), not_checked: &HashSet::new() };
        assert_eq!(hygiene(&clean), Some(100));
        assert_eq!(scores(&clean).values().copied().collect::<Vec<_>>(), [100, 100, 100, 100]);
        let all: HashSet<String> = CATALOG.iter().map(|d| d.id.to_string()).collect();
        let none = Inputs { counts: &BTreeMap::new(), accepted: &HashSet::new(), not_checked: &all };
        assert!(scores(&none).is_empty());
    }
}
