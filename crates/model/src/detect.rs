//! Detection data for every traversable edge kind: the MITRE ATT&CK
//! techniques an attacker uses to abuse it, and where that activity can be
//! seen (Windows event IDs, cloud audit logs). Used for detection coverage
//! and purple-team test plans (`ch_analysis::detection`).
//!
//! *Passive* kinds need no action to use (membership, containment, an
//! account synchronised to another): there is nothing to detect at that step.

/// How abuse of an edge kind can be seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeDetection {
    /// ATT&CK technique ids (`T1003.006`; ICS techniques are `T0xxx`).
    pub techniques: &'static [&'static str],
    /// Where the activity shows up.
    pub signals: &'static [&'static str],
}

// Signals, shared between kinds.
const GROUP_ADD: &str = "Security 4728/4732/4756: member added to a security group";
const AD_WRITE: &str = "Security 5136: directory object modified (needs an auditing SACL)";
const AD_PERM: &str = "Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)";
const PW_RESET: &str = "Security 4724: password reset by another account";
const NET_LOGON: &str = "Security 4624 logon type 3 on the target host";
const SERVICE: &str = "System 7045 / Security 4697: service installed";
const TASK: &str = "Security 4698: scheduled task created";
const WMI: &str = "Processes started by WmiPrvSE.exe (4688 / Sysmon 1)";
const RDP: &str = "Security 4624 logon type 10; TerminalServices-RemoteConnectionManager 1149";
const WINRM: &str = "WinRM Operational 91; processes started by wsmprovhost.exe (4688 / Sysmon 1)";
const DCOM: &str = "Processes started by mmc.exe or explorer.exe after a network logon (4688 / Sysmon 1)";
const LSASS: &str = "Sysmon 10: LSASS process access; EDR credential-dumping alerts";
const LSA_SECRETS: &str = "Reads of HKLM\\SECURITY (LSA secrets) and SAM; EDR credential-dumping alerts";
const REPLICATION: &str = "Security 4662 with DS-Replication-Get-Changes-All from a host that is not a domain controller";
const NTDS: &str = "Copies of ntds.dit (volume shadow copies, ntdsutil); 4662 replication from non-DCs";
const TGS: &str = "Security 4769: service tickets requested with RC4 or in unusual numbers";
const S4U: &str = "Security 4769 with S4U2Self / S4U2Proxy (transited services)";
const PKINIT: &str = "Security 4768 with certificate pre-authentication (PKINIT)";
const LAPS: &str = "Security 4662: read of the LAPS password attribute (needs an auditing SACL)";
const GMSA: &str = "Security 4662: read of msDS-ManagedPassword (needs an auditing SACL)";
const CERT_ISSUED: &str = "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)";
const CA_CHANGE: &str = "CA 4890/4892/4898/4899/4900: CA settings, security or templates changed";
const GPO_CHANGE: &str = "Security 5136 on groupPolicyContainer or gPLink; 5145 writes to SYSVOL policy files";
const COERCE: &str = "RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts";
const RELAY: &str = "Security 4624 with NTLM for machine accounts from unexpected IP addresses";
const SID_HISTORY: &str = "Security 4765/4766: SID history added; logons carrying SIDs of another domain";
const INTER_REALM: &str = "Security 4769: referral tickets for the trust account (krbtgt of the other domain)";
const SPN_CHANGE: &str = "Security 5136: servicePrincipalName changed, then 4769 for the new SPN";
const KEY_CRED: &str = "Security 5136: msDS-KeyCredentialLink changed; 4768 with PKINIT for the account";
const DELEG_CHANGE: &str = "Security 5136: msDS-AllowedToActOnBehalfOfOtherIdentity or delegation settings changed";
const ALT_SEC: &str = "Security 5136: altSecurityIdentities changed; 4768 with certificate pre-authentication";
const VALID: &str = "Logons by the account from unusual hosts or at unusual times (4624, Entra sign-in logs)";
const ENTRA_ROLE: &str = "Entra audit log: \"Add member to role\" / role eligibility added";
const ENTRA_APP_CRED: &str = "Entra audit log: certificates and secrets added to an application or service principal";
const ENTRA_OWNER: &str = "Entra audit log: owner added to an application, service principal or group";
const ENTRA_GROUP: &str = "Entra audit log: \"Add member to group\"";
const ENTRA_PW: &str = "Entra audit log: \"Reset user password\"";
const ENTRA_GRANT: &str = "Entra audit log: app role assignment or consent granted";
const SP_SIGNIN: &str = "Entra service principal and managed identity sign-in logs";
const AZ_ROLE: &str = "Azure Activity log: Microsoft.Authorization/roleAssignments/write";
const AZ_RUN: &str = "Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments";
const AZ_SECRETS: &str = "Key Vault diagnostic logs: SecretGet, KeyGet, CertificateGet";
const SEAMLESS_SSO: &str = "Security 4769 for the AZUREADSSOACC account; Entra sign-ins through Seamless SSO";
const CONNECT_CREDS: &str = "Access to the Entra Connect database and its key (DPAPI); sign-ins of the sync account from other hosts";
const SQL_AUDIT: &str = "SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes";
const SQL_CMD: &str = "SQL Server audit: xp_cmdshell / CLR / agent jobs; processes started by sqlservr.exe";
const SQL_CREDS: &str = "SQL Server audit: use of credentials, proxies and linked servers";
const SCCM_DEPLOY: &str = "SCCM status messages and SMS Provider audit: new deployments, scripts, applications";
const SCCM_RBAC: &str = "SMS Provider audit: administrative users and security roles changed";
const SCCM_SECRETS: &str = "Policy requests from unknown or new clients; network access account logons outside SCCM";
const ICS_PROGRAM: &str = "Engineering software and controller logs: program downloads and mode changes";

/// Kinds with nothing to detect at their step.
pub fn is_passive(kind: &str) -> bool {
    matches!(
        kind,
        "MemberOf"
            | "Contains"
            | "AZContains"
            | "AZMemberOf"
            | "AZHasRole"
            | "ClaimSpecialIdentity"
            | "SyncedToEntraUser"
            | "SyncedToADUser"
            | "SyncedToEntraGroup"
            | "SCCM_Contains"
            | "SCCM_SameHostAs"
            | "SCCM_IsMappedTo"
            | "SCCM_AdminsReplicatedTo"
            | "MSSQL_Contains"
            | "MSSQL_MemberOf"
            | "MSSQL_IsMappedTo"
            | "MSSQL_ControlServer"
            | "MSSQL_ControlDB"
    )
}

/// Detection data for an active edge kind; `None` for passive and unknown
/// kinds.
pub fn edge_detection(kind: &str) -> Option<EdgeDetection> {
    let d = |techniques, signals| Some(EdgeDetection { techniques, signals });
    match kind {
        // Hosts.
        "AdminTo" => d(&["T1021.002", "T1569.002", "T1047", "T1053.005"], &[NET_LOGON, SERVICE, WMI, TASK]),
        "CanRDP" => d(&["T1021.001"], &[RDP]),
        "CanPSRemote" => d(&["T1021.006"], &[WINRM]),
        "ExecuteDCOM" => d(&["T1021.003"], &[NET_LOGON, DCOM]),
        "HasSession" | "SCCM_HasCurrentUser" | "SCCM_HasPrimaryUser" | "SCCM_HasADLastLogonUser" => {
            d(&["T1003.001", "T1134.001"], &[LSASS])
        }
        "DumpSMSAPassword" => d(&["T1003.004"], &[LSA_SECRETS]),
        "SharedPassword" => d(&["T1110.002", "T1078.002"], &[VALID]),
        "DCFor" => d(&["T1003.003", "T1003.006"], &[NTDS]),
        "SQLAdmin" | "MSSQL_ExecuteOnHost" => d(&["T1505.001"], &[SQL_CMD]),
        "CanProgram" => d(&["T0843"], &[ICS_PROGRAM]),

        // Directory rights.
        "AddMember" | "AddSelf" => d(&["T1098.007"], &[GROUP_ADD]),
        "ForceChangePassword" => d(&["T1098"], &[PW_RESET]),
        "GenericAll" | "AllExtendedRights" => d(&["T1098", "T1222.001"], &[AD_WRITE, PW_RESET, GROUP_ADD]),
        "GenericWrite" | "WritePublicInformation" => d(&["T1098"], &[AD_WRITE]),
        "WriteDacl" | "WriteOwner" | "Owns" | "OwnsLimitedRights" | "WriteOwnerLimitedRights" => d(&["T1222.001"], &[AD_PERM]),
        "AddKeyCredentialLink" => d(&["T1556"], &[KEY_CRED]),
        "WriteAltSecurityIdentities" => d(&["T1556"], &[ALT_SEC]),
        "WriteSPN" => d(&["T1558.003"], &[SPN_CHANGE, TGS]),
        "AddAllowedToAct" | "WriteAccountRestrictions" => d(&["T1098", "T1558"], &[DELEG_CHANGE, S4U]),
        "AllowedToAct" | "AllowedToDelegate" => d(&["T1558"], &[S4U]),
        "ReadLAPSPassword" | "SyncLAPSPassword" => d(&["T1555"], &[LAPS]),
        "ReadGMSAPassword" => d(&["T1555"], &[GMSA]),
        "DCSync" => d(&["T1003.006"], &[REPLICATION]),
        "GPLink" | "WriteGPLink" => d(&["T1484.001"], &[GPO_CHANGE]),
        "HasSIDHistory" | "SpoofSIDHistory" => d(&["T1134.005"], &[SID_HISTORY]),
        "SameForestTrust" | "HasTrustKeys" => d(&["T1558.001", "T1134.005"], &[INTER_REALM, SID_HISTORY]),
        "AbuseTGTDelegation" => d(&["T1558"], &[INTER_REALM, S4U]),
        "CoerceToTGT" => d(&["T1187", "T1558"], &[COERCE]),

        // NTLM relay.
        "CoerceAndRelayNTLMToSMB" | "CoerceAndRelayNTLMToLDAP" | "CoerceAndRelayNTLMToLDAPS" | "SCCM_CoerceAndRelayToSMB"
        | "SCCM_CoerceAndRelayToAdminService" | "MSSQL_CoerceAndRelayToMSSQL" => d(&["T1187", "T1557.001"], &[COERCE, RELAY]),
        "CoerceAndRelayNTLMToADCS" | "CoerceAndRelayNTLMToADCSRPC" => d(&["T1187", "T1557.001", "T1649"], &[COERCE, RELAY, CERT_ISSUED]),

        // AD CS.
        "ADCSESC1" | "ADCSESC3" | "ADCSESC6a" | "ADCSESC6b" | "ADCSESC9a" | "ADCSESC9b" | "ADCSESC10a" | "ADCSESC10b" | "ADCSESC13"
        | "ADCSESC15" | "ADCSESC16" => d(&["T1649"], &[CERT_ISSUED, PKINIT]),
        "ADCSESC4" => d(&["T1649", "T1484"], &[AD_WRITE, CERT_ISSUED, PKINIT]),
        "ADCSESC5" => d(&["T1649", "T1484"], &[AD_WRITE, CA_CHANGE, PKINIT]),
        "ADCSESC7" | "ManageCA" | "ManageCertificates" => d(&["T1649"], &[CA_CHANGE, CERT_ISSUED]),
        "ADCSESC12" | "GoldenCert" => d(&["T1649", "T1552.004"], &[LSA_SECRETS, PKINIT]),

        // Hybrid.
        "SeamlessSSO" => d(&["T1558.002"], &[SEAMLESS_SSO]),
        "EntraConnectCredentials" => d(&["T1555", "T1078.004"], &[CONNECT_CREDS]),

        // Entra ID and Azure.
        "AZGlobalAdmin" | "AZPrivilegedRoleAdmin" | "AZMGGrantRole" => d(&["T1098.003"], &[ENTRA_ROLE]),
        "AZPrivilegedAuthAdmin" | "AZResetPassword" => d(&["T1098"], &[ENTRA_PW]),
        "AZAppAdmin" | "AZCloudAppAdmin" | "AZAddSecret" | "AZMGAddSecret" => d(&["T1098.001"], &[ENTRA_APP_CRED, SP_SIGNIN]),
        "AZAddOwner" | "AZMGAddOwner" | "AZOwns" => d(&["T1098", "T1098.001"], &[ENTRA_OWNER, ENTRA_APP_CRED]),
        "AZAddMembers" | "AZMGAddMember" => d(&["T1098"], &[ENTRA_GROUP]),
        "AZMGGrantAppRoles" => d(&["T1098.003"], &[ENTRA_GRANT]),
        "AZOwner" | "AZUserAccessAdministrator" => d(&["T1098.003"], &[AZ_ROLE]),
        "AZContributor" | "AZVMContributor" | "AZAvereContributor" | "AZWebsiteContributor" | "AZLogicAppContributor"
        | "AZAutomationContributor" | "AZAKSContributor" | "AZExecuteCommand" => d(&["T1651"], &[AZ_RUN]),
        "AZVMAdminLogin" => d(&["T1021.001", "T1078.004"], &[RDP, VALID]),
        "AZKeyVaultContributor" => d(&["T1098.003", "T1555.006"], &[AZ_ROLE, AZ_SECRETS]),
        "AZGetKeys" | "AZGetSecrets" | "AZGetCertificates" => d(&["T1555.006"], &[AZ_SECRETS]),
        "AZManagedIdentity" | "AZRunsAs" | "AZAuthenticatesTo" | "AZNodeResourceGroup" => d(&["T1528", "T1078.004"], &[SP_SIGNIN]),

        // SCCM.
        "SCCM_AllPermissions" | "SCCM_FullAdministrator" | "SCCM_ApplicationAdministrator" | "SCCM_OperationsAdministrator"
        | "SCCM_ComplianceSettingsManager" | "SCCM_OSDManager" | "SCCM_HasClient" | "SCCM_LocalAdminRequired" => d(&["T1072"], &[SCCM_DEPLOY]),
        "SCCM_SecurityAdministrator" | "SCCM_AssignAllPermissions" => d(&["T1098"], &[SCCM_RBAC]),
        "SCCM_HasStoredAccount" | "SCCM_HasNetworkAccessAccount" => d(&["T1552"], &[SCCM_SECRETS]),

        // MSSQL.
        "MSSQL_AddMember" | "MSSQL_GrantAnyPermission" | "MSSQL_GrantAnyDBPermission" | "MSSQL_Owns" | "MSSQL_ChangeOwner"
        | "MSSQL_ChangePassword" => d(&["T1098"], &[SQL_AUDIT]),
        "MSSQL_ExecuteAs" | "MSSQL_ExecuteAsOwner" => d(&["T1134"], &[SQL_AUDIT]),
        "MSSQL_HasLogin" | "MSSQL_LinkedAsAdmin" => d(&["T1078"], &[SQL_CREDS]),
        "MSSQL_HasMappedCred" | "MSSQL_HasDBScopedCred" | "MSSQL_HasProxyCred" => d(&["T1555"], &[SQL_CREDS]),
        "MSSQL_HostFor" => d(&["T1003"], &[LSA_SECRETS]),
        "MSSQL_GetTGS" | "MSSQL_GetAdminTGS" => d(&["T1558"], &[TGS]),
        _ => None,
    }
}

/// Whether `id` looks like an ATT&CK technique id (`T1234`, `T1234.001`).
pub fn is_technique_id(id: &str) -> bool {
    let b = id.as_bytes();
    let base = b.len() >= 5 && b[0] == b'T' && b[1..5].iter().all(u8::is_ascii_digit);
    base && (b.len() == 5 || (b.len() == 9 && b[5] == b'.' && b[6..].iter().all(u8::is_ascii_digit)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_traversable_kind_is_classified() {
        for &(kind, traversable) in crate::BUILTIN_EDGE_KINDS {
            let active = edge_detection(kind);
            if traversable {
                assert!(is_passive(kind) != active.is_some(), "{kind}: passive {} / detection {:?}", is_passive(kind), active);
            }
            if let Some(d) = active {
                assert!(!d.techniques.is_empty() && !d.signals.is_empty(), "{kind}");
                assert!(d.techniques.iter().all(|t| is_technique_id(t)), "{kind}: {:?}", d.techniques);
            }
        }
        assert!(is_technique_id("T1003.006") && is_technique_id("T0843") && !is_technique_id("T1003.06") && !is_technique_id("t1003"));
    }
}
