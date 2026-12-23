//! Attack-path findings: detections expressed in CHQL, enriched with
//! severity, remediation guidance, MITRE ATT&CK techniques and a measured
//! exposure impact ("fixing this removes N principals' paths to Tier Zero").

use crate::simulate::exposure_in;
use crate::{edge_key, edge_label, EdgeKey, Removal};
use ch_query::{run_capped, Cancel, QueryError};

/// Items collected per finding (counts beyond this are reported as truncated).
pub const FINDING_ITEM_CAP: usize = 10_000_000;
use ch_store::Graph;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    Edges,
    Nodes,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingDef {
    pub id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub category: &'static str,
    pub kind: ItemKind,
    pub description: &'static str,
    pub impact: &'static str,
    pub remediation: &'static str,
    pub mitre: &'static [&'static str],
    /// CHQL; edge findings `RETURN r` (one relationship), node findings `RETURN n`.
    pub query: &'static str,
    /// Edges whose removal measures the impact, when they differ from the
    /// reported items (e.g. permissions whose risk lives in derived edges).
    pub impact_query: Option<&'static str>,
    /// Target set the impact is measured against; `None` is Tier Zero.
    pub target: Option<Target>,
}

/// A target set other than Tier Zero for measuring a finding's impact.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Target {
    /// Shown as "principals would lose every path to <label>".
    pub label: &'static str,
    /// CHQL returning the target nodes.
    pub selector: &'static str,
}

/// Purdue level 0-1 assets (docs/OT.md).
pub const OT_CONTROLLERS: Target =
    Target { label: "OT controllers", selector: "MATCH (n) WHERE n.purdue_level <= 1 RETURN n" };

/// Label of the default target.
pub const TIER0_LABEL: &str = "Tier Zero";

macro_rules! f {
    ($id:literal, $sev:ident, $cat:literal, $kind:ident, $title:literal, [$($m:literal),*], $q:literal,
     desc: $d:literal, impact: $i:literal, fix: $r:literal) => {
        FindingDef { id: $id, title: $title, severity: Severity::$sev, category: $cat, kind: ItemKind::$kind,
                     description: $d, impact: $i, remediation: $r, mitre: &[$($m),*], query: $q, impact_query: None, target: None }
    };
    ($id:literal, $sev:ident, $cat:literal, $kind:ident, $title:literal, [$($m:literal),*], $q:literal, target: $t:expr,
     desc: $d:literal, impact: $i:literal, fix: $r:literal) => {
        FindingDef { id: $id, title: $title, severity: Severity::$sev, category: $cat, kind: ItemKind::$kind,
                     description: $d, impact: $i, remediation: $r, mitre: &[$($m),*], query: $q, impact_query: None, target: Some($t) }
    };
    ($id:literal, $sev:ident, $cat:literal, $kind:ident, $title:literal, [$($m:literal),*], $q:literal, measure: $iq:literal,
     desc: $d:literal, impact: $i:literal, fix: $r:literal) => {
        FindingDef { id: $id, title: $title, severity: Severity::$sev, category: $cat, kind: ItemKind::$kind,
                     description: $d, impact: $i, remediation: $r, mitre: &[$($m),*], query: $q, impact_query: Some($iq), target: None }
    };
}

pub const CATALOG: &[FindingDef] = &[
    // ------------------------------------------------------------ AD critical
    f!("dcsync-non-tier0", Critical, "Active Directory", Edges, "Non-Tier Zero principals can DCSync", ["T1003.006"],
       "MATCH (p)-[r:DCSync]->(d:Domain) WHERE NOT p.tier0 RETURN r",
       desc: "These principals hold both replication rights (GetChanges + GetChangesAll) on a domain but are not Tier Zero.",
       impact: "Anyone controlling them can replicate every password hash in the domain, including krbtgt, and forge tickets for any account.",
       fix: "Remove the 'Replicating Directory Changes' and 'Replicating Directory Changes All' extended rights from the domain object for these principals. Only domain controllers and explicitly approved Tier Zero sync accounts should hold them."),
    f!("tier0-control", Critical, "Active Directory", Edges, "Non-Tier Zero principals control Tier Zero objects", ["T1098", "T1222.001"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|AllExtendedRights|AddMember|ForceChangePassword|AddKeyCredentialLink|AddAllowedToAct|WriteAccountRestrictions|WriteSPN|WriteAltSecurityIdentities|WritePublicInformation|AdminTo]->(t {tier0:true}) WHERE NOT p.tier0 AND NOT t:Domain AND NOT (type(r) = 'AdminTo' AND exists((t)-[:EntraConnectCredentials]->())) RETURN r",
       desc: "Objects outside Tier Zero have direct control rights (ACL rights, ownership or local admin) over Tier Zero objects. Local admins of Entra Connect servers are listed under their own finding instead.",
       impact: "Compromising any of these principals is equivalent to compromising Tier Zero: the attacker can reset passwords, add members, write shadow credentials or take ownership.",
       fix: "Remove the ACEs or ownership from the Tier Zero objects (reset owners to Domain Admins), and remove non-Tier-Zero local administrators from Tier Zero computers. If a principal genuinely needs the right, move it into Tier Zero and protect it accordingly."),
    f!("domain-control", Critical, "Active Directory", Edges, "Non-Tier Zero principals control the domain object", ["T1098", "T1222.001", "T1003.006"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|AllExtendedRights]->(d:Domain) WHERE NOT p.tier0 RETURN r",
       desc: "Objects outside Tier Zero hold control rights (full control, write, ownership, the right to change permissions, or all extended rights) on the domain object itself.",
       impact: "Control of the domain object is control of the domain: the holder can grant itself the replication rights and DCSync every password hash, or link a Group Policy that runs on the domain controllers.",
       fix: "Remove these ACEs from the domain object and reset its owner to Domain Admins. Delegate what the principal needs on the organizational units it manages instead; if it must keep the right, move it into Tier Zero and protect it accordingly."),
    f!("broad-group-rights", Critical, "Active Directory", Edges, "Rights granted to Domain Users, Domain Computers, Authenticated Users or Everyone", ["T1078.002"],
       "MATCH (g:Group)-[r:AdminTo|CanRDP|CanPSRemote|ExecuteDCOM|GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|ForceChangePassword|AddMember|AllExtendedRights|AddKeyCredentialLink|AddAllowedToAct|ReadLAPSPassword]->(n) WHERE g.objectid ENDS WITH '-513' OR g.objectid ENDS WITH '-515' OR g.objectid ENDS WITH 'S-1-5-11' OR g.objectid ENDS WITH 'S-1-1-0' RETURN r",
       desc: "Very large built-in groups hold administrative or control rights.",
       impact: "Every authenticated account (or every computer) inherits these rights, so a single phished user is enough to use them.",
       fix: "Replace the broad group with a dedicated, minimal security group in the ACL / local Administrators / Remote Desktop Users membership, then remove the broad group."),
    f!("broad-group-in-tier0", Critical, "Active Directory", Edges, "Domain Users, Authenticated Users or Everyone nested into a Tier Zero group", ["T1078.002", "T1098"],
       "MATCH (g:Group)-[r:MemberOf]->(t {tier0:true}) WHERE g.objectid ENDS WITH '-513' OR g.objectid ENDS WITH '-514' OR g.objectid ENDS WITH '-515' OR g.objectid ENDS WITH 'S-1-5-11' OR g.objectid ENDS WITH 'S-1-1-0' OR g.objectid ENDS WITH 'S-1-5-32-545' OR g.objectid ENDS WITH 'S-1-5-32-546' RETURN r",
       desc: "A built-in group that holds (nearly) every account is a member of a Tier Zero group, directly or through the group it is nested in.",
       impact: "Every account in the broad group holds the Tier Zero group's rights: a single phished user, or any computer, controls the domain.",
       fix: "Remove the broad group from the Tier Zero group now, then check what the nesting was meant to grant and give it to a dedicated group of named administrators."),
    f!("delegation-to-tier0", Critical, "Active Directory", Edges, "Delegation to Tier Zero systems", ["T1558"],
       "MATCH (p)-[r:AllowedToDelegate|AllowedToAct]->(t {tier0:true}) WHERE NOT p.tier0 RETURN r",
       desc: "Non-Tier-Zero principals are allowed to delegate (constrained delegation or RBCD) to Tier Zero services.",
       impact: "They can obtain service tickets as any user — including Domain Admins — to the Tier Zero system.",
       fix: "Remove the Tier Zero SPNs from msDS-AllowedToDelegateTo, clear msDS-AllowedToActOnBehalfOfOtherIdentity on Tier Zero computers, and mark privileged accounts as 'sensitive and cannot be delegated' / add them to Protected Users."),
    f!("ntlm-relay-tier0", Critical, "Active Directory", Edges, "Tier Zero computers can be coerced and relayed", ["T1187", "T1557.001"],
       "MATCH (a:Group)-[r:CoerceAndRelayNTLMToSMB|CoerceAndRelayNTLMToLDAP|CoerceAndRelayNTLMToLDAPS|CoerceAndRelayNTLMToADCS|CoerceAndRelayNTLMToADCSRPC]->(c:Computer {tier0:true}) RETURN r",
       desc: "Any authenticated user can make a Tier Zero computer (typically a domain controller or a CA server) authenticate over NTLM and relay that authentication to a service that accepts it.",
       impact: "Relaying a DC's authentication to AD CS web enrollment or RPC (ESC8 / ESC11), to LDAP, or to SMB on a host it administers gives the attacker the DC's identity: DCSync and full domain compromise from a single domain account.",
       fix: "Per relay target: require HTTPS with Extended Protection on AD CS web enrollment (or remove it) and enforce RPC encryption on CAs; require LDAP signing and channel binding on DCs; require SMB signing everywhere. Block outgoing NTLM from DCs (Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers = Deny all) and disable the WebClient service on servers."),
    f!("trust-sid-filtering", Critical, "Active Directory", Edges, "Cross-forest trusts without SID filtering", ["T1134.005"],
       "MATCH (a:Domain)-[r:SpoofSIDHistory]->(b:Domain) RETURN r",
       desc: "A domain trusts another forest without SID filtering (quarantine), so SIDs in the SID history of tickets from that forest are honoured.",
       impact: "Whoever compromises the trusted forest can forge tickets carrying privileged SIDs of the trusting domain (RID >= 1000) and take it over: the forest boundary is not a security boundary.",
       fix: "Enable SID filtering on the trust, on the trusting side: `netdom trust` with `/quarantine:yes` for external trusts, `/enablesidhistory:no` for forest trusts. Each item's fix command names the two domains."),
    // ------------------------------------------------------------ AD high
    f!("ntlm-relay-adcs", High, "ADCS", Edges, "Computers whose NTLM can be relayed to AD CS (ESC8 / ESC11)", ["T1187", "T1557.001", "T1649"],
       "MATCH (a:Group)-[r:CoerceAndRelayNTLMToADCS|CoerceAndRelayNTLMToADCSRPC]->(c:Computer) WHERE NOT c.tier0 RETURN r",
       desc: "Any authenticated user can coerce these computers to authenticate and relay the NTLM authentication to an enterprise CA's web enrollment (HTTP, or HTTPS without Extended Protection) or RPC interface (no request encryption), enrolling a certificate for the computer account.",
       impact: "The certificate authenticates as the computer for its full validity period, giving control of the computer (and of whatever its account can reach).",
       fix: "Disable HTTP on AD CS web enrollment and require Extended Protection for Authentication on HTTPS (or remove the role); set IF_ENFORCEENCRYPTICERTREQUEST on the CA; restrict outgoing NTLM."),
    f!("ntlm-relay-ldap", High, "Active Directory", Edges, "Computers whose NTLM can be relayed to LDAP", ["T1187", "T1557.001"],
       "MATCH (a:Group)-[r:CoerceAndRelayNTLMToLDAP|CoerceAndRelayNTLMToLDAPS]->(c:Computer) WHERE NOT c.tier0 RETURN r",
       desc: "These computers run the WebClient service, so they can be coerced to authenticate over HTTP, and a domain controller accepts the relayed NTLM over LDAP without signing or over LDAPS without channel binding.",
       impact: "An attacker with any domain account writes shadow credentials or resource-based constrained delegation on the computer account and takes the computer over.",
       fix: "Require LDAP signing and LDAP channel binding on every domain controller; stop and disable the WebClient service where WebDAV is not needed."),
    f!("ntlm-relay-smb", High, "Active Directory", Edges, "Computers whose NTLM can be relayed to SMB", ["T1187", "T1557.001"],
       "MATCH (a:Group)-[r:CoerceAndRelayNTLMToSMB]->(c:Computer) WHERE NOT c.tier0 RETURN r",
       desc: "These computer accounts are local administrators of other hosts that do not require SMB signing.",
       impact: "Coercing the computer and relaying its authentication over SMB gives local administrator on the hosts it administers.",
       fix: "Require SMB signing on every host, and remove computer accounts from other hosts' local Administrators groups."),
    f!("trust-tgt-delegation", High, "Active Directory", Edges, "Cross-forest trusts with TGT delegation", ["T1558", "T1187"],
       "MATCH (a:Domain)-[r:AbuseTGTDelegation]->(b:Domain) RETURN r",
       desc: "A domain lets its users' TGTs be delegated to another forest that trusts it.",
       impact: "From the trusting forest an attacker can coerce a DC of the trusted domain to authenticate to an unconstrained delegation host (any DC qualifies) and capture its TGT.",
       fix: "Disable TGT delegation across the trust, on the trusted side: `netdom trust` with `/EnableTGTDelegation:No`. Each item's fix command names the two domains."),
    f!("coerce-to-tgt", High, "Active Directory", Nodes, "Unconstrained delegation outside Tier Zero", ["T1558", "T1187"],
       "MATCH (p)-[:CoerceToTGT]->(d:Domain) WHERE NOT p.tier0 RETURN DISTINCT p",
       measure: "MATCH (p)-[r:CoerceToTGT]->(d:Domain) WHERE NOT p.tier0 RETURN r",
       desc: "Enabled accounts trusted for unconstrained delegation that are not Tier Zero. Each is counted once, whatever the number of domains it can capture tickets from (its own and those that trust it).",
       impact: "An attacker who controls one can coerce a domain controller to authenticate to it (e.g. via the print spooler or EFSRPC) and capture the DC's TGT, compromising the domain.",
       fix: "Turn off unconstrained delegation on the account (`Set-ADComputer <name> -TrustedForDelegation $false`, or `Set-ADUser` for a user) and use constrained or resource-based delegation where the service needs it. Disable the Print Spooler on DCs, and add privileged accounts to Protected Users."),
    f!("kerberoastable-privileged", High, "Active Directory", Nodes, "Kerberoastable privileged accounts", ["T1558.003"],
       "MATCH (u:User {hasspn:true, enabled:true}) WHERE (u.gmsa IS NULL OR NOT u.gmsa) AND (u.msa IS NULL OR NOT u.msa) AND (u.tier0 OR u.admincount OR exists((u)-[:MemberOf*0..]->()-[:DCSync|GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|AllExtendedRights|AddMember|ForceChangePassword|AddKeyCredentialLink|AddAllowedToAct|WriteAccountRestrictions|AdminTo]->({tier0:true}))) RETURN u",
       desc: "User accounts with a service principal name that are Tier Zero, carry adminCount, or hold a control right (DCSync, GenericAll, local admin, ...) over a Tier Zero object directly or through their groups. Managed service accounts are left out: their passwords are random and rotated.",
       impact: "Any domain user can request a service ticket for these accounts and crack the password offline.",
       fix: "Remove SPNs from privileged accounts; run services as group Managed Service Accounts (gMSA). Where an SPN must stay, use a 30+ character random password and AES-only encryption."),
    f!("asrep-roastable", High, "Active Directory", Nodes, "Accounts without Kerberos pre-authentication", ["T1558.004"],
       "MATCH (u:User {dontreqpreauth:true, enabled:true}) RETURN u",
       desc: "Enabled users with 'Do not require Kerberos preauthentication'.",
       impact: "Anyone on the network can request an AS-REP for these accounts and crack it offline, without credentials.",
       fix: "Clear DONT_REQ_PREAUTH on these accounts. If an application requires it, give the account a long random password and monitor its logons."),
    f!("kerberos-rc4-des-only", Medium, "Active Directory", Nodes, "Accounts limited to RC4 or DES Kerberos encryption", ["T1558.003"],
       "MATCH (n:User|Computer) WHERE n.enabled = true AND (n.supportedencryptiontypes = 'RC4-HMAC-MD5' OR n.supportedencryptiontypes = 'DES-CBC-CRC' OR n.supportedencryptiontypes = 'DES-CBC-MD5') AND NOT n.supportedencryptiontypes = 'AES128-CTS-HMAC-SHA1-96' AND NOT n.supportedencryptiontypes = 'AES256-CTS-HMAC-SHA1-96' RETURN n",
       desc: "Enabled accounts whose msDS-SupportedEncryptionTypes allows RC4 or DES but no AES.",
       impact: "Service tickets for these accounts are encrypted with RC4 (or DES), which can be cracked offline far faster than AES (Kerberoasting), and DES keys can be brute-forced outright. Windows is retiring RC4 for Kerberos, so these accounts will also stop working.",
       fix: "Set msDS-SupportedEncryptionTypes to 0x18 (AES128 + AES256) and reset the password so AES keys exist. Check first that the services using the account support AES."),
    f!("privileged-sessions", High, "Active Directory", Edges, "Privileged sessions on non-Tier Zero computers", ["T1003.001"],
       "MATCH (c:Computer)-[r:HasSession]->(u:User) WHERE (u.tier0 OR u.admincount) AND NOT c.tier0 RETURN r",
       desc: "Tier Zero or adminCount users are logged on to computers outside Tier Zero.",
       impact: "Their credentials are in memory on lower-tier hosts; local administrators of those hosts can extract them.",
       fix: "Enforce tiered administration: privileged accounts log on only to Tier Zero hosts or PAWs. Use 'Deny log on' user rights via GPO and Authentication Policy Silos."),
    // ------------------------------------------------------------ tiering (Tier 1 / Tier 2 flags from ingest)
    f!("tier2-controls-tier1", High, "Active Directory", Edges, "Tier 2 principals control Tier 1", ["T1222.001", "T1078.002"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|AllExtendedRights|AddMember|ForceChangePassword|AddKeyCredentialLink|AddAllowedToAct|WriteAccountRestrictions|AdminTo]->(t) WHERE t.tier1 AND p.tier2 AND NOT p.tier1 AND NOT p.tier0 AND NOT t.tier0 RETURN r",
       desc: "Workstations, or accounts that only administer workstations, hold control rights over Tier 1 servers or Tier 1 administrators.",
       impact: "Tier 2 is where users browse and open mail, so it is compromised first. From there these rights reach the servers, and every account that administers them.",
       fix: "Remove the rights, or move the principal up to Tier 1 and give it no Tier 2 role. Tier 1 objects should be controlled from Tier 1 or Tier Zero only."),
    f!("tier-cross-admin", Medium, "Active Directory", Nodes, "Accounts and groups that administer both servers and workstations", ["T1078.002"],
       "MATCH (p:User|Group) WHERE p.tier1 AND p.tier2 AND NOT p.tier0 AND (p:Group OR p.enabled = true) AND NOT exists((p)-[:MemberOf]->(:Group {tier1:true, tier2:true})) RETURN p",
       desc: "These enabled accounts and groups are local administrators of Tier 1 servers and of Tier 2 workstations. A group is listed instead of its members when the group itself holds both; members of such a group are only listed when they get the mix some other way.",
       impact: "Signing in to a workstation leaves the account's credentials there. Anyone who takes that workstation can reuse them on the servers.",
       fix: "Split the role: a separate account for server administration that never signs in to workstations, and remove server admin rights from the workstation account. Enforce it with 'Deny log on' user rights or Authentication Policy Silos."),
    f!("tier1-logon-tier2", Medium, "Active Directory", Edges, "Server administrators logged on to workstations", ["T1003.001"],
       "MATCH (c:Computer)-[r:HasSession]->(u:User) WHERE c.tier2 AND u.tier1 AND NOT u.tier0 AND NOT c.tier0 RETURN r",
       desc: "Accounts with local admin on Tier 1 servers are, or recently were, logged on to Tier 2 workstations.",
       impact: "Their credentials are in memory on the workstation. A local administrator there, or malware running as one, can extract them and use them on the servers.",
       fix: "Have Tier 1 administrators work from dedicated admin workstations or jump servers, and deny their logon to Tier 2 with 'Deny log on' user rights or Authentication Policy Silos."),
    f!("weak-password-privileged", Critical, "Active Directory", Nodes, "Privileged accounts with weak or empty passwords", ["T1110.002", "T1078.002"],
       "MATCH (u:User) WHERE u.enabled = true AND (u.weakpassword OR u.emptypassword) AND (u.tier0 OR u.admincount) RETURN u",
       desc: "A password audit found these enabled privileged accounts with an empty password, a password from a weak or breached password list, or their account name as password.",
       impact: "Such passwords fall to the first guesses of a password spray or to offline cracking of a Kerberos ticket within seconds, giving the account's privileges with them.",
       fix: "Reset these passwords now to long unique passphrases, and check the accounts' recent logons. Enforce a banned-password list (Entra Password Protection for AD, or a password filter) so the same passwords cannot be set again."),
    f!("weak-passwords", High, "Active Directory", Nodes, "Accounts with weak or empty passwords", ["T1110.002", "T1110.003"],
       "MATCH (u:User) WHERE u.enabled = true AND (u.weakpassword OR u.emptypassword) AND NOT u.tier0 AND NOT u.admincount RETURN u",
       desc: "A password audit found these enabled user accounts with an empty password, a password from a weak or breached password list, or their account name as password.",
       impact: "Password spraying and offline cracking find these passwords quickly, giving an attacker a first foothold or a step along an attack path.",
       fix: "Have the users change their passwords, and enforce a banned-password list (Entra Password Protection for AD, or a password filter) so weak passwords cannot be set again."),
    f!("computer-default-password", High, "Active Directory", Nodes, "Computer accounts with a default or empty password", ["T1078.002"],
       "MATCH (c:Computer) WHERE c.enabled = true AND (c.weakpassword OR c.emptypassword) RETURN c",
       desc: "A password audit found these enabled computer accounts with their default password (the computer name in lower case, as set for pre-created or 'pre-Windows 2000' computers) or an empty one.",
       impact: "Anyone who can guess the computer name can authenticate as the computer account and use its rights, for example any delegation or ACL rights it holds.",
       fix: "Reset the accounts (Reset-ComputerMachinePassword on the computer, or reset and rejoin it), or delete pre-created accounts that were never joined."),
    f!("shared-password-privileged", Critical, "Active Directory", Edges, "Tier Zero accounts that share a password with other accounts", ["T1550.002", "T1078.002"],
       "MATCH (a)-[r:SharedPassword]->(b) WHERE b.tier0 AND NOT a.tier0 AND b.enabled = true RETURN r",
       desc: "A password audit found accounts outside Tier Zero with the same password (NT hash) as an enabled Tier Zero account.",
       impact: "Whoever obtains the other account's password or hash, by cracking a ticket or dumping it from a computer it logs on to, can log on as the Tier Zero account with it.",
       fix: "Give the Tier Zero account a new, unique password at once. Administrators should never reuse their admin account's password anywhere else."),
    f!("shared-passwords", Medium, "Active Directory", Nodes, "Accounts that share a password", ["T1550.002"],
       "MATCH (u)-[:SharedPassword]->(v) WHERE u.enabled = true AND NOT u.tier0 AND NOT v.tier0 RETURN DISTINCT u",
       desc: "A password audit found enabled accounts outside Tier Zero with the same password (NT hash) as another account outside Tier Zero.",
       impact: "Cracking or dumping one of these passwords gives every account that shares it; shared service account passwords often spread across many systems.",
       fix: "Give each account its own password. Replace shared service account passwords with group Managed Service Accounts, and local administrator passwords with Windows LAPS."),
    f!("reversible-passwords", High, "Active Directory", Nodes, "Passwords stored with reversible encryption", ["T1003.006"],
       "MATCH (n:User|Computer) WHERE n.enabled = true AND n.reversiblepassword RETURN n",
       desc: "A password audit found enabled accounts whose passwords are stored with reversible encryption, set per account or by a fine-grained or domain password policy.",
       impact: "Anyone who can replicate from or read the directory database (DCSync, a DC backup) gets these passwords in clear text, not only their hashes.",
       fix: "Turn off 'Store passwords using reversible encryption' on the accounts and in every password policy, then have the accounts change their passwords so the clear-text copy is removed."),
    f!("lm-hashes", Medium, "Active Directory", Nodes, "Accounts with stored LM hashes", ["T1110.002"],
       "MATCH (n:User|Computer) WHERE n.enabled = true AND n.lmhash RETURN n",
       desc: "A password audit found enabled accounts with an LM hash of their password in the directory.",
       impact: "LM hashes are cracked in minutes whatever the password, so anyone who reads the directory database gets these passwords.",
       fix: "Set 'Network security: Do not store LAN Manager hash value on next password change' (the default since Windows Vista) and have the accounts change their passwords."),
    f!("gpp-passwords", Critical, "Active Directory", Nodes, "Group Policy Preferences with stored passwords", ["T1552.006"],
       "MATCH (g:GPO) WHERE g.gpppassword RETURN g",
       desc: "These GPOs' Preferences (local users, services, scheduled tasks, drive maps or data sources) contain a password (cpassword) in SYSVOL.",
       impact: "Microsoft published the key that encrypts these passwords (MS14-025), so every authenticated user can read SYSVOL and decrypt them. Often the account is a local administrator on every computer the GPO applies to.",
       fix: "Delete the preference items that hold passwords (search the GPO's Preferences XML for cpassword), change every password they contained, and use Windows LAPS for local administrator passwords."),
    f!("gpo-control", High, "Active Directory", Edges, "Non-Tier Zero control of Group Policy objects", ["T1484.001"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns]->(g:GPO) WHERE NOT p.tier0 AND NOT g.tier0 RETURN r",
       desc: "Principals outside Tier Zero can modify GPOs that are not Tier Zero. GPOs linked where Tier Zero objects live (the domain, the Domain Controllers OU) are Tier Zero, and rights over them are reported under 'Non-Tier Zero principals control Tier Zero objects'.",
       impact: "A modified GPO executes code on every computer and user it applies to.",
       fix: "Remove the edit rights with Set-GPPermission or GPMC (Delegation tab), which changes the AD object and the SYSVOL folder together; review GPO ownership."),
    f!("credential-readers", High, "Active Directory", Edges, "Non-Tier Zero readers of LAPS / gMSA passwords", ["T1555"],
       "MATCH (p)-[r:ReadLAPSPassword|SyncLAPSPassword|ReadGMSAPassword]->(t) WHERE NOT p.tier0 AND NOT (type(r) = 'ReadGMSAPassword' AND p:Computer) RETURN r",
       desc: "Principals that can read local administrator (LAPS) or gMSA passwords. Computers allowed to retrieve a gMSA password are left out: that is how the hosts running the service get it.",
       impact: "Readers can become local administrator of the computer or act as the service account.",
       fix: "Scope LAPS read permissions per OU to the support team for that tier only; limit PrincipalsAllowedToRetrieveManagedPassword to the hosts that run the service."),
    f!("azureadssoacc", High, "Hybrid", Nodes, "Seamless SSO account not in Tier Zero", ["T1606.002"],
       "MATCH (c:Computer) WHERE c.name STARTS WITH 'AZUREADSSOACC' AND NOT c.tier0 RETURN c",
       desc: "The AZUREADSSOACC computer account (Entra Seamless SSO) is not treated as Tier Zero.",
       impact: "Its Kerberos key lets an attacker forge sign-ins for any synced user to Entra ID.",
       fix: "Tag AZUREADSSOACC as Tier Zero, roll its Kerberos decryption key regularly, and restrict who can manage it."),
    // ------------------------------------------------------------ AD medium / low
    f!("dc-ldap-relay", High, "Active Directory", Nodes, "Domain controllers without LDAP signing or channel binding", ["T1557.001"],
       "MATCH (c:Computer) WHERE c.isdc = true AND (c.ldapsigning = false OR c.ldapsepa = false) RETURN c",
       desc: "Domain controllers that accept unsigned LDAP binds, or LDAPS binds without channel binding.",
       impact: "Relayed NTLM authentication from any coercible computer (WebClient running) can modify the directory as that computer.",
       fix: "Set 'Domain controller: LDAP server signing requirements' to Require signing and 'LDAP server channel binding token requirements' to Always."),
    f!("smb-signing-off", Medium, "Active Directory", Nodes, "Computers that do not require SMB signing", ["T1557.001"],
       "MATCH (c:Computer {enabled:true}) WHERE c.smbsigning = false RETURN c",
       desc: "Enabled computers whose SMB server does not require signing.",
       impact: "Relayed NTLM authentication of an account that administers the host gives remote code execution on it.",
       fix: "Enable 'Microsoft network server: Digitally sign communications (always)' on every host (default on Windows 11 24H2 and Server 2025)."),
    f!("adminsdholder-control", Medium, "Active Directory", Edges, "Non-Tier Zero control of AdminSDHolder", ["T1098"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns]->(c:Container) WHERE c.distinguishedname STARTS WITH 'CN=ADMINSDHOLDER,CN=SYSTEM,' AND NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero can change the AdminSDHolder container's permissions.",
       impact: "Within the hour, the ProtectAdminGroups task copies AdminSDHolder's DACL onto every protected account and group (Domain Admins, Administrators, ...): a grant there becomes control of Tier Zero.",
       fix: "Remove the ACEs from CN=AdminSDHolder,CN=System and treat the container as Tier Zero; monitor changes to it."),
    f!("write-gplink", Medium, "Active Directory", Edges, "Non-Tier Zero principals can link GPOs", ["T1484.001"],
       "MATCH (p)-[r:WriteGPLink]->(o) WHERE NOT p.tier0 RETURN r",
       desc: "Principals that can change which GPOs apply to an OU or domain.",
       impact: "Combined with control of any GPO, they can apply it to computers and users under that container.",
       fix: "Remove gPLink write permissions from non-administrative principals."),
    f!("sid-history", Medium, "Active Directory", Edges, "Principals carrying SID history", ["T1134.005"],
       "MATCH (p)-[r:HasSIDHistory]->(t) RETURN r",
       desc: "Accounts with SID history from earlier migrations.",
       impact: "SID history grants the access of the historical principal, often a privileged one, and is frequently overlooked in reviews.",
       fix: "Clear sIDHistory once migrations are complete; enable SID filtering on trusts."),
    f!("pw-not-required", Medium, "Active Directory", Nodes, "Accounts that may have an empty password", ["T1078.002"],
       "MATCH (u:User {enabled:true, passwordnotreqd:true}) RETURN u",
       desc: "Enabled accounts with PASSWD_NOTREQD set.",
       impact: "The password policy does not apply; the account may have a blank or trivially short password.",
       fix: "Clear PASSWD_NOTREQD (userAccountControl flag 0x20) and force a password reset."),
    f!("privileged-pw-never-expires", Medium, "Active Directory", Nodes, "Privileged passwords that never expire", ["T1078.002"],
       "MATCH (u:User {enabled:true, admincount:true, pwdneverexpires:true}) RETURN u",
       desc: "Privileged accounts exempt from password expiry.",
       impact: "Leaked or cracked passwords stay valid indefinitely.",
       fix: "Remove DONT_EXPIRE_PASSWORD from privileged accounts, or replace them with gMSAs / managed identities."),
    f!("stale-privileged", Medium, "Active Directory", Nodes, "Stale privileged accounts", ["T1078.002"],
       "MATCH (u:User {enabled:true, admincount:true}) WHERE u.lastlogontimestamp < days_ago(90) RETURN u",
       desc: "Enabled privileged accounts without a logon in 90 days.",
       impact: "Unused privileged accounts are rarely monitored and are attractive persistence targets.",
       fix: "Disable and later delete unused privileged accounts; review adminCount and group memberships."),
    f!("krbtgt-age", Medium, "Active Directory", Nodes, "krbtgt password older than 180 days", ["T1558.001"],
       "MATCH (u:User) WHERE u.objectid ENDS WITH '-502' AND u.pwdlastset < days_ago(180) RETURN u",
       desc: "The krbtgt password has not been rotated recently.",
       impact: "Golden tickets forged with a previously stolen krbtgt key keep working until the key is rotated twice.",
       fix: "Rotate the krbtgt password twice (with replication in between) on a regular schedule."),
    f!("legacy-os", Medium, "Active Directory", Nodes, "Unsupported operating systems", ["T1210"],
       "MATCH (c:Computer {enabled:true}) WHERE os_end_of_support(c.operatingsystem, c.operatingsystemversion) < days_ago(0) RETURN c",
       desc: "Enabled computers running a Windows version whose Microsoft support has ended (for example Windows 7, Server 2012 R2, and Windows 10 since 14 October 2025). Windows 11 versions are only checked when the build number was collected.",
       impact: "No security updates, unless the organisation pays for Extended Security Updates: these hosts stay exposed to every remote code execution vulnerability published since.",
       fix: "Upgrade these systems, or enrol them in Extended Security Updates while you do; isolate what cannot be upgraded and remove privileged sessions and credentials from it."),
    f!("no-laps", Low, "Active Directory", Nodes, "Computers without LAPS", ["T1078.003"],
       "MATCH (c:Computer {enabled:true}) WHERE NOT c.haslaps AND NOT c.tier0 AND (c.operatingsystem IS NULL OR toLower(c.operatingsystem) CONTAINS 'windows') RETURN c",
       desc: "Enabled Windows computers (or computers of unknown operating system) without a managed local administrator password. Linux and other systems joined to AD are left out: LAPS does not manage them.",
       impact: "Shared local administrator passwords allow lateral movement between machines.",
       fix: "Deploy Windows LAPS to all workstations and member servers."),
    // ------------------------------------------------------------ ADCS
    f!("adcs-escalation", Critical, "ADCS", Edges, "Certificate-based privilege escalation (ESC)", ["T1649"],
       "MATCH (p)-[r:ADCSESC1|ADCSESC3|ADCSESC4|ADCSESC6a|ADCSESC6b|ADCSESC7|ADCSESC9a|ADCSESC9b|ADCSESC10a|ADCSESC10b|ADCSESC12|ADCSESC13|ADCSESC16|ADCSESC5|ADCSESC15]->(d) WHERE NOT p.tier0 RETURN r",
       desc: "Principals that can obtain a certificate authenticating as a privileged user (or gain a linked group) through a vulnerable template or CA configuration.",
       impact: "Certificates remain valid after password resets, so this grants durable domain compromise.",
       fix: "Per ESC type: disable 'Supply in the request' on authentication templates (ESC1), require manager approval or authorized signatures, restrict enrollment rights to specific groups, remove write rights on templates (ESC4), disable EDITF_ATTRIBUTESUBJECTALTNAME2 on CAs (ESC6), limit CA management roles and enable role separation (ESC7), keep interactive logon on CA hosts to Tier Zero (ESC12), enforce strong certificate binding on DCs (ESC9/10), review issuance-policy group links (ESC13), re-enable the SID security extension on CAs (ESC16), restrict write access to root CA objects and the NTAuth store (ESC5) and patch CAs for CVE-2024-49019 (ESC15)."),
    f!("adcs-web-enrollment-relay", High, "ADCS", Nodes, "CAs accepting relayed NTLM", ["T1557.001", "T1649"],
       "MATCH (ca:EnterpriseCA) WHERE ca.hasvulnerableendpoint = true OR ca.rpcencryptionenforced = false RETURN ca",
       desc: "Enterprise CAs with web enrollment over HTTP or over HTTPS without Extended Protection (ESC8), or whose RPC interface does not require request encryption (ESC11).",
       impact: "Any computer that can be coerced to authenticate can be relayed here to obtain a certificate for its account; the CoerceAndRelayNTLMToADCS / ADCSRPC edges show which computers qualify.",
       fix: "Disable HTTP on the web enrollment and CES endpoints, enable Extended Protection for Authentication on HTTPS, and run `certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST`, then restart the CA."),
    f!("adcs-san-ca", High, "ADCS", Nodes, "CAs accepting requester-supplied SANs", ["T1649"],
       "MATCH (ca:EnterpriseCA {isuserspecifiessanenabled:true}) RETURN ca",
       desc: "Enterprise CAs with EDITF_ATTRIBUTESUBJECTALTNAME2 enabled.",
       impact: "Any template a user can enroll in becomes an ESC1-style escalation.",
       fix: "Run `certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2` on the CA and restart the certificate service."),
    f!("adcs-template-control", High, "ADCS", Edges, "Non-Tier Zero control of certificate templates", ["T1649"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns|WritePKINameFlag|WritePKIEnrollmentFlag]->(t:CertTemplate) WHERE NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero can modify certificate templates.",
       impact: "They can turn a template into an ESC1 escalation at will (ESC4).",
       fix: "Restrict template write permissions to PKI administrators in Tier Zero."),
    f!("adcs-pki-object-control", High, "ADCS", Edges, "Non-Tier Zero control of PKI objects (ESC5)", ["T1649"],
       "MATCH (p)-[r:GenericAll|GenericWrite|WriteOwner|WriteDacl|Owns]->(o:EnterpriseCA|RootCA|AIACA|NTAuthStore|IssuancePolicy) WHERE NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero can modify an enterprise CA, root or intermediate CA, the NTAuth store or an issuance policy object in Active Directory.",
       impact: "Write access to the NTAuth store or a root CA object lets them make a CA they control trusted for logon (forging certificates for anyone); write access to an enterprise CA object lets them publish any template on it; write access to an issuance policy lets them link it to a privileged group (ESC13).",
       fix: "Restrict write access on the objects under CN=Public Key Services,CN=Services,CN=Configuration to Tier Zero PKI administrators."),
    f!("adcs-weak-ca-key", High, "ADCS", Nodes, "CA certificates with keys shorter than 2048 bits", ["T1649"],
       "MATCH (ca:EnterpriseCA|RootCA|AIACA) WHERE ca.keyalgorithm IN ['RSA', 'DSA'] AND ca.keysize < 2048 RETURN ca",
       desc: "Certification authorities in Active Directory whose RSA or DSA key is shorter than 2048 bits. Read from the CA certificates by CopperHound's LDAP collector; SharpHound does not collect CA keys.",
       impact: "Anyone who recovers the CA's private key can issue a certificate that logs on as any user, including domain administrators, and it stays valid until the CA itself is removed. Keys under 2048 bits have been deprecated since 2013 and are within reach of a well-funded attacker.",
       fix: "Build a new CA hierarchy with RSA 3072+ (or ECDSA P-384) keys, move templates to it, and remove the old CA certificates from the NTAuth store and the trusted root and intermediate containers once nothing depends on them. Renewing the CA certificate with a new, longer key also works for a subordinate CA."),
    f!("adcs-sha1-ca-cert", Medium, "ADCS", Nodes, "CA certificates signed with SHA-1 or MD5", ["T1649"],
       "MATCH (ca:EnterpriseCA|RootCA|AIACA) WHERE ca.signaturehash IN ['SHA-1', 'MD5'] AND ca.certselfsigned = false RETURN ca",
       desc: "Subordinate CA certificates whose issuer signed them with SHA-1 or MD5. Self-signed root certificates are left out: nobody checks a trust anchor's own signature.",
       impact: "Collision attacks on SHA-1 and MD5 are practical: a forged certificate with the same signature could chain to the trusted root. A CA certificate signed this way usually also means the parent CA still issues with that hash.",
       fix: "Switch the issuing (parent) CA to SHA-256 (`certutil -setreg ca\\csp\\CNGHashAlgorithm SHA256`, then restart the service), renew the subordinate CA certificate, and publish the new certificate."),
    f!("adcs-weak-template-key", Medium, "ADCS", Nodes, "Published templates allowing RSA keys under 2048 bits", ["T1649"],
       "MATCH (t:CertTemplate)-[:PublishedTo]->(:EnterpriseCA) WHERE t.keyalgorithm = 'RSA' AND t.minimumkeysize < 2048 RETURN DISTINCT t",
       desc: "Certificate templates published on an enterprise CA whose minimum RSA key size is below 2048 bits (msPKI-Minimal-Key-Size).",
       impact: "Certificates can be issued with keys that are weak today; for an authentication template, recovering such a key means logging on as its subject.",
       fix: "Set the template's minimum key size to 2048 or more (3072 for certificates valid past 2030), then re-enroll the existing certificates."),
    f!("adcs-esc15", High, "ADCS", Edges, "Schema v1 templates with a supplied subject (ESC15 / EKUwu)", ["T1649"],
       "MATCH (p)-[r:Enroll|GenericAll|AllExtendedRights]->(t:CertTemplate)-[:PublishedTo]->(ca:EnterpriseCA) WHERE t.schemaversion = 1 AND t.enrolleesuppliessubject = true AND t.requiresmanagerapproval = false AND NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero can enroll in a published version 1 template that lets the requester supply the subject (for example the default WebServer template).",
       impact: "On CAs without the November 2024 security update (CVE-2024-49019) the requester can add application policies of their choice, such as Client Authentication, and name any user in the subject: a certificate that logs on as a domain administrator. If your CAs are not patched, turn on 'CAs lack the November 2024 update' in the ingest settings to draw these as ADCSESC15 attack paths.",
       fix: "Install the November 2024 (or later) update on every CA, then duplicate the template as a version 2+ template and unpublish the version 1 original, or remove 'Supply in the request' and restrict enrollment."),
    f!("adcs-any-purpose", Medium, "ADCS", Edges, "Any Purpose or no-EKU templates enrollable outside Tier Zero (ESC2)", ["T1649"],
       "MATCH (p)-[r:Enroll|GenericAll|AllExtendedRights]->(t:CertTemplate)-[:PublishedTo]->(ca:EnterpriseCA) WHERE (size(t.effectiveekus) = 0 OR '2.5.29.37.0' IN t.effectiveekus) AND t.requiresmanagerapproval = false AND (t.authorizedsignatures IS NULL OR t.authorizedsignatures = 0) AND NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero can enroll in a published template whose certificates are valid for any purpose (Any Purpose EKU, or no EKU at all).",
       impact: "Such a certificate works for client authentication and as an enrollment agent certificate: it can request certificates on behalf of other users from version 1 templates (ESC3); with a supplied subject it is ESC1.",
       fix: "Give the template only the EKUs it needs, require manager approval, or restrict enrollment to the accounts that need it."),
    f!("adcs-ca-managers", Medium, "ADCS", Edges, "Non-Tier Zero CA managers", ["T1649"],
       "MATCH (p)-[r:ManageCA|ManageCertificates]->(ca:EnterpriseCA) WHERE NOT p.tier0 RETURN r",
       desc: "Principals with ManageCA or ManageCertificates outside Tier Zero.",
       impact: "They can change CA configuration or issue denied requests; where a template takes the subject from the request this is an ESC7 path to the domain (ADCSESC7).",
       fix: "Limit CA management roles to Tier Zero PKI administrators and enable role separation."),
    // ------------------------------------------------------------ Azure
    f!("az-graph-app-permissions", Critical, "Azure", Edges, "Service principals with tenant-takeover Graph permissions", ["T1098.003"],
       "MATCH (sp:AZServicePrincipal)-[r:AZMGApplication_ReadWrite_All|AZMGAppRoleAssignment_ReadWrite_All|AZMGDirectory_ReadWrite_All|AZMGGroup_ReadWrite_All|AZMGGroupMember_ReadWrite_All|AZMGRoleManagement_ReadWrite_Directory|AZMGServicePrincipalEndpoint_ReadWrite_All]->(g:AZServicePrincipal) RETURN r",
       measure: "MATCH (sp:AZServicePrincipal)-[r:AZMGAddSecret|AZMGAddOwner|AZMGAddMember|AZMGGrantAppRoles|AZMGGrantRole]->(t) RETURN r",
       desc: "Applications granted Microsoft Graph application permissions that allow privilege escalation.",
       impact: "Anyone who can authenticate as the application (secret, certificate, owner, or managed identity) can grant themselves Global Administrator or add members to privileged groups.",
       fix: "Remove the application permission or replace it with a least-privilege scope; protect the app's credentials and owners as Tier Zero."),
    f!("az-hybrid-tier0", Critical, "Hybrid", Edges, "Synced on-prem accounts holding Tier Zero Entra roles", ["T1078.004"],
       "MATCH (u:User)-[r:SyncedToEntraUser]->(a:AZUser)-[:AZMemberOf*0..]->()-[:AZHasRole|AZRoleEligible]->(role:AZRole {tier0:true}) RETURN r",
       desc: "Entra Tier Zero roles are held by, or eligible (PIM) to, accounts synchronised from Active Directory, directly or through a role-assignable group.",
       impact: "Compromising the on-premises account (or AD itself) yields cloud Global Administrator.",
       fix: "Use cloud-only, MFA-enforced accounts for Entra privileged roles; keep synced accounts unprivileged."),
    f!("az-hybrid-group-roles", High, "Hybrid", Edges, "Synced on-prem groups holding Azure roles", ["T1098", "T1078.004"],
       "MATCH (g:Group)-[r:SyncedToEntraGroup]->(a:AZGroup)-[:AZOwner|AZUserAccessAdministrator|AZContributor|AZKeyVaultContributor|AZVMContributor|AZVMAdminLogin|AZAutomationContributor|AZWebsiteContributor|AZLogicAppContributor|AZAKSContributor|AZAvereContributor|AZOwns|AZHasRole]->(x) RETURN r",
       desc: "Groups synchronised from Active Directory hold Azure RBAC roles on subscriptions, resource groups or resources, or own Entra objects. (Entra directory roles cannot be given to synced groups: only cloud-only, role-assignable groups take them. A synced group shown with one here is worth checking in the tenant.)",
       impact: "Anyone who can change the AD group's membership (AddMember, GenericAll, Account Operators, ...) gets the cloud rights after the next sync cycle, crossing from AD into Azure.",
       fix: "Give Azure roles to cloud-only groups (managed through PIM where possible) and remove them from synced groups; protect the AD group as the cloud rights require until then."),
    f!("entra-connect-admins", Critical, "Hybrid", Edges, "Non-Tier Zero administrators of Entra Connect servers", ["T1003", "T1078.004"],
       "MATCH (p)-[r:AdminTo]->(c:Computer)-[:EntraConnectCredentials]->(a) WHERE NOT p.tier0 RETURN r",
       desc: "Principals outside Tier Zero are local administrators of a server that runs Entra Connect.",
       impact: "Local admins can decrypt the sync credentials: the MSOL_ account (usually DCSync rights on AD) and the Sync_ account (directory synchronisation in Entra ID), compromising both directories.",
       fix: "Manage the Entra Connect server as Tier Zero: remove non-Tier Zero local administrators and sessions, and restrict who can log on to it."),
    f!("az-assignable-group-owners", High, "Azure", Edges, "Owners of role-assignable groups", ["T1098"],
       "MATCH (p)-[r:AZOwns]->(g:AZGroup {isAssignableToRole:true}) RETURN r",
       desc: "Principals owning groups that can be assigned Entra roles.",
       impact: "Owners can add themselves to the group and inherit its directory roles.",
       fix: "Remove owners from role-assignable groups or treat them as holders of the group's roles; manage membership through PIM."),
    f!("az-guest-roles", High, "Azure", Edges, "Guest users holding directory roles", ["T1078.004"],
       "MATCH (u:AZUser)-[r:AZHasRole]->(role:AZRole) WHERE u.userType = 'Guest' RETURN r",
       desc: "External guest accounts have Entra directory roles.",
       impact: "The security of these roles depends on another organisation's identity controls.",
       fix: "Remove directory roles from guests; use dedicated member accounts for administration."),
    f!("az-sp-tenant-control", High, "Azure", Edges, "Service principals with tenant-level control", ["T1098.003"],
       "MATCH (sp:AZServicePrincipal)-[r:AZGlobalAdmin|AZPrivilegedRoleAdmin|AZPrivilegedAuthAdmin]->(t:AZTenant) RETURN r",
       desc: "Applications hold Global Administrator, Privileged Role Administrator or Privileged Authentication Administrator.",
       impact: "Application credentials (often long-lived secrets) are as powerful as a Global Administrator.",
       fix: "Remove Tier Zero roles from service principals; grant narrowly scoped Graph permissions instead and protect credentials."),
    f!("az-keyvault-readers", Medium, "Azure", Edges, "Non-Tier Zero Key Vault secret readers", ["T1555.006"],
       "MATCH (p)-[r:AZGetSecrets|AZGetKeys|AZGetCertificates]->(kv:AZKeyVault) WHERE NOT p.tier0 RETURN r",
       desc: "Principals that can read Key Vault secrets, keys or certificates.",
       impact: "Vault contents often include credentials for other systems and service principals.",
       fix: "Move vaults to Azure RBAC, grant secret access per application identity, and remove broad access policies."),
    f!("az-disabled-with-roles", Low, "Azure", Edges, "Disabled users still holding roles", ["T1078.004"],
       "MATCH (u:AZUser)-[r:AZHasRole]->(role:AZRole) WHERE u.isdisabled RETURN r",
       desc: "Disabled accounts keep their directory role assignments.",
       impact: "Re-enabling the account (or a sync mistake) restores privileged access silently.",
       fix: "Remove role assignments when accounts are disabled; automate in the leaver process."),
    // ------------------------------------------------------------ Entra: Conditional Access and consent
    f!("entra-privileged-no-mfa", Critical, "Azure", Nodes, "Privileged Entra users without enforced MFA", ["T1078.004", "T1556.006"],
       "MATCH (pol:AZConditionalAccessPolicy) WITH collect(DISTINCT pol.tenantid) AS ts MATCH (u:AZUser)-[:AZMemberOf*0..]->()-[:AZHasRole|AZRoleEligible]->(r:AZRole {tier0:true}) WHERE u.tenantid IN ts AND u.enabled AND NOT ()-[:AZMFAEnforced]->(u) RETURN DISTINCT u",
       desc: "Users holding (or eligible for) a Tier Zero directory role whom no enabled Conditional Access policy forces through MFA on every sign-in: they are not targeted, are excluded, or every policy that targets them has a condition (location, platform, device, risk, client app, app exclusion) or lets another control replace MFA.",
       impact: "A phished, sprayed or reset password signs these administrators in without a second factor, and every attack path that ends in their password ends at Tier Zero.",
       fix: "Add an enabled policy that requires MFA (or a phishing-resistant authentication strength) for all users or for the privileged roles, on all cloud apps and client apps, without location or device exemptions. Keep exclusions to monitored break-glass accounts."),
    f!("entra-ca-excludes-privileged", High, "Azure", Edges, "MFA policies that exclude privileged users", ["T1556.006"],
       "MATCH (pol:AZConditionalAccessPolicy)-[r:AZCAExcludes]->(x) WHERE pol.enforcesmfa AND (x.tier0 OR (x)<-[:AZMemberOf*0..]-(:AZUser)-[:AZMemberOf*0..]->()-[:AZHasRole|AZRoleEligible]->(:AZRole {tier0:true}) OR (x)-[:AZMemberOf*0..]->()-[:AZHasRole|AZRoleEligible]->(:AZRole {tier0:true})) RETURN r",
       desc: "Policies that would force MFA on every sign-in exclude Tier Zero roles, holders of Tier Zero roles, or groups that contain them.",
       impact: "The excluded administrators sign in with a password alone. One or two monitored break-glass accounts are expected; anything else is a gap an attacker looks for first.",
       fix: "Remove the exclusion, or move the account into a dedicated break-glass group with long random passwords or FIDO2 keys, sign-in alerts and no day-to-day use. Accept the risk here for those accounts only."),
    f!("entra-ca-report-only", Low, "Azure", Nodes, "MFA policies in report-only mode", ["T1556.006"],
       "MATCH (p:AZConditionalAccessPolicy) WHERE p.reportonly AND p.strictcontrol RETURN p",
       desc: "Conditional Access policies that would require MFA or block sign-in are set to report-only.",
       impact: "Report-only policies log what they would do and enforce nothing.",
       fix: "Review the policy's sign-in log impact and switch it to On, or delete it if it was a test."),
    f!("entra-privileged-consent", High, "Azure", Edges, "Applications granted directory-control delegated permissions", ["T1528", "T1098.003"],
       "MATCH (sp)-[r:AZDelegatedGrant]->(g:AZOAuth2PermissionGrant) WHERE g.privileged RETURN r",
       desc: "Applications hold delegated (OAuth2) permissions that change the directory, such as Directory.ReadWrite.All, RoleManagement.ReadWrite.Directory or AppRoleAssignment.ReadWrite.All, for one user or (admin consent) for everyone.",
       impact: "When an administrator signs in to the application, it acts with their rights through these scopes. Whoever controls the application (owners, secret writers) can take over the tenant the next time that happens, or lure an administrator into signing in.",
       fix: "Revoke the grant (Remove-MgOauth2PermissionGrant) unless the application truly needs it, check the application's owners and credentials, and restrict user consent to verified publishers and low-impact permissions."),
    f!("entra-data-consent-all", Medium, "Azure", Edges, "Admin-consented access to every user's mail or files", ["T1528", "T1114.002"],
       "MATCH (sp)-[r:AZDelegatedGrant]->(g:AZOAuth2PermissionGrant) WHERE g.adminconsent AND g.broaddata RETURN r",
       desc: "Applications were granted, for every user of the organisation, delegated permissions to read or change mail, files, sites or chats.",
       impact: "Every user who signs in to the application hands it their mailbox or files; whoever controls the application can read them.",
       fix: "Confirm the application needs these permissions for all users; otherwise revoke the organisation-wide grant and let users consent individually, or narrow the scopes."),
    f!("entra-users-no-mfa", Medium, "Azure", Nodes, "Enabled Entra users without enforced MFA", ["T1078.004"],
       "MATCH (pol:AZConditionalAccessPolicy) WITH collect(DISTINCT pol.tenantid) AS ts MATCH (u:AZUser) WHERE u.tenantid IN ts AND u.enabled AND NOT ()-[:AZMFAEnforced]->(u) RETURN u",
       desc: "Enabled users of tenants with Conditional Access data whom no policy forces through MFA on every sign-in.",
       impact: "Password spraying and phishing work against these accounts. Each one is a foothold for cloud attack paths and, when synced, for on-premises ones.",
       fix: "Require MFA for all users on all cloud apps with a single baseline policy; handle exceptions with narrowly scoped, documented exclusions."),
    // ------------------------------------------------- SCCM (docs/SCCM_MSSQL.md)
    // Only with data from an SCCM collector (OpenGraph).
    f!("sccm-tier0-deploy", Critical, "SCCM", Edges, "SCCM administrators can run code on Tier Zero hosts", ["T1072"],
       "MATCH (a)-[r:SCCM_FullAdministrator|SCCM_ApplicationAdministrator|SCCM_OperationsAdministrator|SCCM_ComplianceSettingsManager|SCCM_OSDManager|SCCM_SecurityAdministrator]->(d)-[:SCCM_SameHostAs]->(c:Computer) WHERE c.tier0 RETURN r",
       desc: "SCCM administrators hold a role that deploys code (applications, scripts, task sequences, configuration items) on a collection containing a Tier Zero computer.",
       impact: "Each of these administrators, and every account that controls them, can run code as SYSTEM on a domain controller or other Tier Zero server through SCCM.",
       fix: "Manage Tier Zero servers from a separate hierarchy (or not with SCCM), or move them into collections that only Tier Zero administrators are scoped to. Remove lower-tier roles from collections such as All Systems."),
    f!("sccm-relay", Critical, "SCCM", Edges, "Any user can take over SCCM by NTLM relay", ["T1557.001", "T1187"],
       "MATCH (g)-[r:SCCM_CoerceAndRelayToAdminService|SCCM_CoerceAndRelayToSMB]->(t) RETURN r",
       desc: "A site server can be coerced into NTLM authentication that can be relayed to an SMS Provider's AdminService or to a site system without SMB signing.",
       impact: "Any domain user can become SCCM Full Administrator (AdminService) or local administrator of a site system (SMB) and from there control every managed device.",
       fix: "Require Extended Protection on SMS Provider IIS and update to a release whose AdminService refuses NTLM; require SMB signing on every site system; restrict outbound NTLM from site servers."),
    f!("sccm-tier0-clients", High, "SCCM", Nodes, "Tier Zero hosts managed by SCCM", ["T1072"],
       "MATCH (s)-[:SCCM_HasClient]->(d)-[:SCCM_SameHostAs]->(c:Computer) WHERE c.tier0 RETURN c",
       desc: "Tier Zero computers are SCCM clients, so the SCCM site, its servers, database and administrators are Tier Zero too.",
       impact: "Whoever controls the site (an administrator, the site server, the SMS Provider or the site database) controls these hosts.",
       fix: "Either protect the whole SCCM hierarchy as Tier Zero, or stop managing Tier Zero servers with it."),
    f!("sccm-network-access-account", High, "SCCM", Edges, "SCCM network access accounts", ["T1552"],
       "MATCH (s)-[r:SCCM_HasNetworkAccessAccount]->(a) RETURN r",
       desc: "SCCM sites use a network access account, whose password every client receives.",
       impact: "Anyone with local admin on any client, or able to register a fake client, can recover the account's password.",
       fix: "Switch to Enhanced HTTP and remove the network access accounts; if one must remain, give it no rights beyond reading the content shares."),
    f!("sccm-privileged-stored-accounts", High, "SCCM", Edges, "Privileged accounts stored in SCCM", ["T1552"],
       "MATCH (s)-[r:SCCM_HasStoredAccount|SCCM_HasNetworkAccessAccount]->(a) WHERE a.tier0 OR a.admincount RETURN r",
       desc: "SCCM stores the password of Tier Zero or adminCount accounts (client push, task sequence or other configured accounts).",
       impact: "Control of the site (an SCCM administrator, the site server or the site database) yields these privileged passwords.",
       fix: "Replace these accounts with dedicated low-privilege ones; client push in particular needs local admin on clients only, never Domain Admins."),
    // ------------------------------------------------ MSSQL (docs/SCCM_MSSQL.md)
    f!("mssql-tier0-host", Critical, "MSSQL", Edges, "SQL Server instances on Tier Zero hosts", ["T1505.001"],
       "MATCH (s)-[r:MSSQL_ExecuteOnHost]->(c:Computer) WHERE c.tier0 RETURN r",
       desc: "SQL Server instances run on Tier Zero computers; their administrators can run commands on the host.",
       impact: "Every sysadmin of these instances, and every route to sysadmin, is a route to Tier Zero.",
       fix: "Move the databases off Tier Zero hosts, or restrict sysadmin to Tier Zero administrators and remove the other routes to it."),
    f!("mssql-relay", High, "MSSQL", Edges, "SQL Server logins reachable by NTLM relay", ["T1557.001", "T1187"],
       "MATCH (g)-[r:MSSQL_CoerceAndRelayToMSSQL]->(l) RETURN r",
       desc: "A computer with a SQL Server login can be coerced into NTLM authentication that the instance accepts without Extended Protection.",
       impact: "Any domain user can sign in to SQL Server as that computer's login; for an SCCM site database this is sysadmin and control of the site.",
       fix: "Set Extended Protection to Required and force encryption on the instance; restrict outbound NTLM from servers."),
    f!("mssql-linked-as-admin", High, "MSSQL", Edges, "Linked servers that log in as sysadmin", ["T1210"],
       "MATCH (a)-[r:MSSQL_LinkedAsAdmin]->(b) RETURN r",
       desc: "Linked servers connect to another instance with a login that is sysadmin there.",
       impact: "Logins allowed to use the link control the remote instance, often across environment or tier boundaries.",
       fix: "Map links to low-privilege remote logins or to the caller's own identity, and remove unused links."),
    f!("mssql-trustworthy-owner", High, "MSSQL", Edges, "TRUSTWORTHY databases owned by privileged logins", ["T1505.001"],
       "MATCH (d)-[r:MSSQL_ExecuteAsOwner]->(t) RETURN r",
       desc: "TRUSTWORTHY databases are owned by a login with high server rights.",
       impact: "Anyone who controls the database (db_owner) can run code as the owner and take over the instance.",
       fix: "Turn TRUSTWORTHY off where it is not required and make databases owned by a disabled low-privilege login."),
    f!("mssql-service-account-tickets", Medium, "MSSQL", Edges, "SQL Server service accounts with passwords", ["T1558.002", "T1558.003"],
       "MATCH (u:User {hasspn:true})-[r:MSSQL_GetAdminTGS]->(s) WHERE (u.gmsa IS NULL OR NOT u.gmsa) AND (u.msa IS NULL OR NOT u.msa) RETURN r",
       desc: "User accounts with SPNs (not managed service accounts) run SQL Server instances where a domain principal is sysadmin.",
       impact: "A cracked or stolen service account password lets an attacker forge service tickets and become sysadmin on the instance.",
       fix: "Run SQL Server as a group managed service account, or give the service account a long random password."),
    // ------------------------------------------------------------ OT (docs/OT.md)
    // IT principals: no purdue_level and no ot_role. Impact is measured
    // against OT controllers (Purdue level 0-1), not Tier Zero.
    f!("ot-ews-it-access", Critical, "OT", Edges, "IT principals can access engineering workstations", ["T0886", "T0843"],
       "MATCH (p)-[r:AdminTo|CanRDP|CanPSRemote|ExecuteDCOM]->(c:Computer) WHERE (c.ot_role = 'EWS' OR (c)-[:CanProgram]->()) AND p.purdue_level IS NULL AND p.ot_role IS NULL AND NOT p.tier0 RETURN r",
       target: OT_CONTROLLERS,
       desc: "Principals not marked as OT (no purdue_level or ot_role) and not Tier Zero hold local admin or remote logon rights on engineering workstations.",
       impact: "Engineering workstations can program controllers. Whoever compromises one of these IT principals can log on to the workstation and download modified logic or firmware to the PLCs it manages.",
       fix: "Remove IT groups from the local Administrators, Remote Desktop Users and Distributed COM / Remote Management Users groups of engineering workstations (check GPOs and restricted groups that target them). Administer them with dedicated OT accounts from the OT jump host."),
    f!("ot-it-remote-access", High, "OT", Edges, "IT principals can access OT hosts", ["T0886", "T0859"],
       "MATCH (p)-[r:AdminTo|CanRDP|CanPSRemote|ExecuteDCOM]->(c:Computer) WHERE c.purdue_level <= 3 AND NOT (c.ot_role = 'EWS' OR (c)-[:CanProgram]->()) AND p.purdue_level IS NULL AND p.ot_role IS NULL AND NOT p.tier0 RETURN r",
       target: OT_CONTROLLERS,
       desc: "Principals not marked as OT and not Tier Zero hold local admin or remote logon rights on Purdue level 0-3 computers (HMIs, historians, SCADA servers) other than engineering workstations.",
       impact: "IT compromise reaches into the control network directly, bypassing the OT DMZ; from these hosts an attacker can operate the process or move on to engineering workstations.",
       fix: "Route all access from IT through the OT DMZ jump host with dedicated OT accounts; remove IT groups (and broad groups such as Domain Users) from local groups of OT hosts."),
    f!("ot-legacy-os", Medium, "OT", Nodes, "Legacy Windows in OT", ["T0866"],
       "MATCH (c:Computer {enabled:true}) WHERE c.purdue_level <= 3 AND os_end_of_support(c.operatingsystem, c.operatingsystemversion) < days_ago(0) RETURN c",
       desc: "Purdue level 0-3 computers run Windows versions past end of support (such as XP, 7, Embedded 7, 8.1, Server 2008-2012 R2, and Windows 10 since 14 October 2025).",
       impact: "Unpatched remote code execution vulnerabilities give an attacker on the network an easy foothold next to the controllers.",
       fix: "Plan upgrades with the control system vendor. Until then, isolate these hosts in their own zone, allow only the conduits the process needs, and disable unused services (SMB, RDP) where the vendor permits."),
    f!("ot-no-laps", Medium, "OT", Nodes, "OT hosts without LAPS", ["T0859"],
       "MATCH (c:Computer {enabled:true}) WHERE c.purdue_level <= 3 AND NOT c.haslaps AND (c.operatingsystem IS NULL OR toLower(c.operatingsystem) CONTAINS 'windows') RETURN c",
       desc: "Purdue level 0-3 computers without a LAPS-managed local administrator password.",
       impact: "OT hosts often share one local administrator password; one compromised host gives local admin on the others.",
       fix: "Deploy Windows LAPS where the vendor supports it; otherwise set unique local administrator passwords and keep them in a vault, and disable the built-in Administrator for network logons."),
    f!("ot-vendor-accounts", Medium, "OT", Nodes, "Enabled vendor accounts", ["T0822", "T0859"],
       "MATCH (u:User {enabled:true}) WHERE u.ot_role = 'Vendor' RETURN u",
       desc: "Vendor or integrator accounts (ot_role Vendor) are enabled permanently.",
       impact: "Standing third-party access is a common way into OT networks; these passwords are often shared and rarely changed.",
       fix: "Disable vendor accounts between support sessions and enable them on request for a limited time; require MFA on the remote access path and record sessions."),
];

#[derive(Debug, Clone, Serialize)]
pub struct Exposure {
    /// Principals that would lose every path to the target if these edges
    /// went (0 when they all have another way in).
    pub principals_cut: u64,
    /// Principals with a path to the target through at least one of these
    /// edges: how many attackers' paths the weakness is on, whether or not
    /// they have alternatives.
    pub principals_through: u64,
    pub percent_of_exposed: f64,
    /// What the principals lose their paths to ("Tier Zero", "OT controllers").
    pub target: &'static str,
}

#[derive(Debug, Clone)]
pub enum Items {
    Edges(Vec<EdgeKey>),
    Nodes(Vec<u32>),
}

impl Items {
    pub fn len(&self) -> usize {
        match self {
            Items::Edges(v) => v.len(),
            Items::Nodes(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone)]
pub struct FindingResult {
    pub def: &'static FindingDef,
    pub items: Items,
    pub truncated: bool,
    pub exposure: Option<Exposure>,
}

impl FindingResult {
    /// `(key, label)` per item, stable across snapshots.
    pub fn item_labels(&self, g: &Graph) -> Vec<(String, String)> {
        match &self.items {
            Items::Edges(es) => es.iter().map(|&e| (edge_key(g, e), edge_label(g, e))).collect(),
            Items::Nodes(ns) => ns.iter().map(|&n| (g.oid(n).to_string(), g.name(n).to_string())).collect(),
        }
    }
}

/// Exposed principals toward `tier0` with nothing removed.
pub fn baseline(g: &Graph, tier0: &[u32]) -> u64 {
    baseline_in(g, &ch_engine::EdgeFilter::traversable(g), tier0)
}

/// [`baseline`] over the edges `f` permits (see [`crate::simulate::exposure_in`]).
pub fn baseline_in(g: &Graph, f: &ch_engine::EdgeFilter, tier0: &[u32]) -> u64 {
    exposure_in(g, f, tier0, &Removal::default(), 0).exposed_principals
}

/// Evaluate one finding; `None` when it has no items (or the query failed:
/// [`try_evaluate_one_in`] tells the two apart).
/// `tier0` and `baseline` are the default target; findings with their own
/// [`Target`] measure against it.
pub fn evaluate_one(g: &Graph, def: &'static FindingDef, tier0: &[u32], baseline: u64, cancel: &Cancel) -> Option<FindingResult> {
    evaluate_one_in(g, &ch_engine::EdgeFilter::traversable(g), def, tier0, baseline, cancel)
}

/// [`evaluate_one`] with the impact measured over the edges `f` permits;
/// `baseline` is [`baseline_in`] for the same filter.
pub fn evaluate_one_in(
    g: &Graph,
    f: &ch_engine::EdgeFilter,
    def: &'static FindingDef,
    tier0: &[u32],
    baseline: u64,
    cancel: &Cancel,
) -> Option<FindingResult> {
    try_evaluate_one_in(g, f, def, tier0, baseline, cancel).ok().flatten()
}

/// [`evaluate_one_in`], with the error of a finding query that failed or was
/// stopped: such a finding was not evaluated, which is not "no items". When
/// only the impact cannot be measured the items are returned without one.
pub fn try_evaluate_one_in(
    g: &Graph,
    f: &ch_engine::EdgeFilter,
    def: &'static FindingDef,
    tier0: &[u32],
    baseline: u64,
    cancel: &Cancel,
) -> Result<Option<FindingResult>, QueryError> {
    let res = run_capped(g, def.query, FINDING_ITEM_CAP, FINDING_ITEM_CAP, cancel)?;
    // One item per edge / node, however many matches reach it.
    let items = match def.kind {
        ItemKind::Edges => Items::Edges(dedup_keep_order(&res.edges)),
        ItemKind::Nodes => Items::Nodes(dedup_keep_order(&res.nodes)),
    };
    if items.is_empty() {
        return Ok(None);
    }
    let own_target;
    let (targets, baseline, label): (&[u32], u64, &'static str) = match def.target {
        None => (tier0, baseline, TIER0_LABEL),
        Some(t) => {
            let mut nodes = run_capped(g, t.selector, g.node_count().max(1), g.node_count().max(1), cancel).map(|r| r.nodes).unwrap_or_default();
            nodes.sort_unstable();
            nodes.dedup();
            own_target = nodes;
            let base = if own_target.is_empty() { 0 } else { baseline_in(g, f, &own_target) };
            (&own_target, base, t.label)
        }
    };
    // Impact edges: the finding's own items, or a dedicated measurement query.
    let measured: Option<Vec<EdgeKey>> = match (def.impact_query, &items) {
        (Some(q), _) => run_capped(g, q, FINDING_ITEM_CAP, FINDING_ITEM_CAP, cancel).ok().map(|r| r.edges),
        (None, Items::Edges(es)) => Some(es.clone()),
        (None, Items::Nodes(_)) => None,
    };
    let measure = |es: Vec<EdgeKey>| {
        let through = principals_through_in(g, f, targets, &es);
        let removal = Removal { edges: es.into_iter().collect(), ..Default::default() };
        let after = exposure_in(g, f, targets, &removal, 0).exposed_principals;
        let cut = baseline.saturating_sub(after);
        Exposure { principals_cut: cut, principals_through: through, percent_of_exposed: 100.0 * cut as f64 / baseline as f64, target: label }
    };
    let exposure = measured.filter(|_| baseline > 0).map(measure);
    Ok(Some(FindingResult { def, items, truncated: res.truncated, exposure }))
}

/// Principals (enabled, outside the targets and Tier Zero) with a path to
/// `targets` that uses at least one of `edges`: they reach an edge's source,
/// and its destination is a target or reaches one.
pub fn principals_through(g: &Graph, targets: &[u32], edges: &[EdgeKey]) -> u64 {
    principals_through_in(g, &ch_engine::EdgeFilter::traversable(g), targets, edges)
}

/// [`principals_through`] over the edges `f` permits.
pub fn principals_through_in(g: &Graph, f: &ch_engine::EdgeFilter, targets: &[u32], edges: &[EdgeKey]) -> u64 {
    use ch_engine::{par_bfs, Dir, INF};
    if targets.is_empty() || edges.is_empty() {
        return 0;
    }
    let allow = |s: u32, d: u32, k: u16| f.permits(g, s, d, k);
    let to_target = par_bfs(g, targets, Dir::Reverse, &allow).dist;
    let mut sources: Vec<u32> = edges.iter().filter(|&&(s, d, k)| f.permits(g, s, d, k) && to_target[d as usize] != INF).map(|&(s, _, _)| s).collect();
    sources.sort_unstable();
    sources.dedup();
    if sources.is_empty() {
        return 0;
    }
    let mut is_target = vec![false; g.node_count()];
    for &t in targets {
        is_target[t as usize] = true;
    }
    // Walk back from the sources without passing through the targets: a path
    // that already got there does not need these edges. Tier Zero objects relay
    // paths to other targets (OT controllers), as they do for the exposure.
    let reach = par_bfs(g, &sources, Dir::Reverse, &|s: u32, d: u32, k: u16| f.permits(g, s, d, k) && !is_target[s as usize]);
    reach
        .order
        .iter()
        .filter(|&&v| !is_target[v as usize] && ch_engine::is_entry(g, v) && !g.has_flag(v, ch_model::flags::TIER0))
        .count() as u64
}

fn dedup_keep_order<T: Copy + Eq + std::hash::Hash>(v: &[T]) -> Vec<T> {
    let mut seen = std::collections::HashSet::with_capacity(v.len());
    v.iter().copied().filter(|x| seen.insert(*x)).collect()
}

/// Order by severity, then by exposure impact: principals that would lose
/// every path, then principals whose paths use the finding.
pub fn sort_results(out: &mut [FindingResult]) {
    out.sort_by(|a, b| {
        a.def.severity.cmp(&b.def.severity).then_with(|| {
            let key = |r: &FindingResult| r.exposure.as_ref().map_or((0, 0), |e| (e.principals_cut, e.principals_through));
            key(b).cmp(&key(a))
        })
    });
}

/// Run every finding. `progress(done, total)` is called after each one.
pub fn evaluate(g: &Graph, tier0: &[u32], cancel: &Cancel, progress: &dyn Fn(usize, usize)) -> Vec<FindingResult> {
    evaluate_in(g, &ch_engine::EdgeFilter::traversable(g), tier0, cancel, progress)
}

/// [`evaluate`] with impacts measured over the edges `f` permits.
pub fn evaluate_in(
    g: &Graph,
    f: &ch_engine::EdgeFilter,
    tier0: &[u32],
    cancel: &Cancel,
    progress: &dyn Fn(usize, usize),
) -> Vec<FindingResult> {
    evaluate_all_in(g, f, tier0, cancel, progress).0
}

/// A finding whose query failed or was stopped: whether it has items is
/// unknown.
#[derive(Debug, Clone, Serialize)]
pub struct NotEvaluated {
    pub id: &'static str,
    pub title: &'static str,
    pub error: QueryError,
}

/// [`evaluate_in`], and the findings that could not be evaluated.
pub fn evaluate_all_in(
    g: &Graph,
    f: &ch_engine::EdgeFilter,
    tier0: &[u32],
    cancel: &Cancel,
    progress: &dyn Fn(usize, usize),
) -> (Vec<FindingResult>, Vec<NotEvaluated>) {
    let base = baseline_in(g, f, tier0);
    let (mut out, mut failed) = (Vec::new(), Vec::new());
    for (i, def) in CATALOG.iter().enumerate() {
        progress(i, CATALOG.len());
        match try_evaluate_one_in(g, f, def, tier0, base, cancel) {
            Ok(r) => out.extend(r),
            Err(error) => failed.push(NotEvaluated { id: def.id, title: def.title, error }),
        }
    }
    progress(CATALOG.len(), CATALOG.len());
    sort_results(&mut out);
    (out, failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_well_formed() {
        let mut ids = std::collections::HashSet::new();
        for d in CATALOG {
            assert!(ids.insert(d.id), "duplicate {}", d.id);
            ch_query::parse(d.query).unwrap_or_else(|e| panic!("{}: {e}", d.id));
            if let Some(iq) = d.impact_query {
                ch_query::parse(iq).unwrap_or_else(|e| panic!("{} impact: {e}", d.id));
            }
            assert!(!d.mitre.is_empty() && !d.remediation.is_empty());
            let ret_ok = match d.kind {
                ItemKind::Edges => d.query.trim_end().ends_with("RETURN r"),
                ItemKind::Nodes => !d.query.trim_end().ends_with("RETURN r"),
            };
            assert!(ret_ok, "{} returns the wrong item kind", d.id);
        }
    }

    /// User 0 is a member of the Tier Zero group 1, which administers 2; 3
    /// is reached from 2.
    fn small() -> Graph {
        use ch_model::{ek, flags};
        use ch_store::Edge;
        let (edge_kinds, traversable) = ch_model::builtin_kind_tables();
        Graph::build(ch_store::GraphParts {
            sessions: Vec::new(),
            kinds: vec![1, 2, 3, 3],
            flags: vec![flags::ENABLED, flags::TIER0, 0, 0],
            names: vec![None; 4],
            oids: (0..4).map(|i| format!("S-{i}")).collect(),
            props: vec![None; 4],
            edge_chunks: vec![vec![Edge::new(0, 1, ek::GENERIC_ALL), Edge::new(1, 2, ek::ADMIN_TO), Edge::new(2, 3, ek::ADMIN_TO)]],
            edge_kinds,
            traversable,
            node_kinds: Vec::new(),
        })
        .unwrap()
        .0
    }

    #[test]
    fn paths_through_tier_zero_count_for_other_targets() {
        let g = small();
        let f = ch_engine::EdgeFilter::traversable(&g);
        let edge = (1, 2, ch_model::ek::ADMIN_TO);
        let removal = Removal { edges: [edge].into_iter().collect(), ..Default::default() };
        let cut = baseline_in(&g, &f, &[3]) - exposure_in(&g, &f, &[3], &removal, 0).exposed_principals;
        assert!(cut > 0);
        assert!(principals_through_in(&g, &f, &[3], &[edge]) >= cut, "fewer principals through the edge than removing it cuts");
        // Tier Zero as the target: whoever got there does not need the edge.
        assert_eq!(principals_through_in(&g, &f, &[1], &[edge]), 0);
    }

    #[test]
    fn stopped_findings_are_not_empty_ones() {
        let g = small();
        let f = ch_engine::EdgeFilter::traversable(&g);
        let (_, failed) = evaluate_all_in(&g, &f, &[1], &Cancel::never(), &|_, _| {});
        assert!(failed.is_empty(), "{failed:?}");
        let c = Cancel::never();
        c.cancel();
        let (res, failed) = evaluate_all_in(&g, &f, &[1], &c, &|_, _| {});
        assert_eq!((res.len(), failed.len()), (0, CATALOG.len()));
        assert!(failed.iter().all(|x| x.error.code == "cancelled"));
    }
}
