// ATT&CK techniques and signals per active edge kind (passive kinds are absent).
// GENERATED from ch_model::detect (crates/model/src/detect.rs); do not edit.
// Regenerate with `CH_BLESS=1 cargo test -p ch-model`.

export const EDGE_DETECT: Record<string, { techniques: string[]; signals: string[] }> = {
  AdminTo: {
    techniques: ["T1021.002", "T1569.002", "T1047", "T1053.005"],
    signals: ["Security 4624 logon type 3 on the target host", "System 7045 / Security 4697: service installed", "Processes started by WmiPrvSE.exe (4688 / Sysmon 1)", "Security 4698: scheduled task created"],
  },
  HasSession: {
    techniques: ["T1003.001", "T1134.001"],
    signals: ["Sysmon 10: LSASS process access; EDR credential-dumping alerts"],
  },
  CanRDP: {
    techniques: ["T1021.001"],
    signals: ["Security 4624 logon type 10; TerminalServices-RemoteConnectionManager 1149"],
  },
  CanPSRemote: {
    techniques: ["T1021.006"],
    signals: ["WinRM Operational 91; processes started by wsmprovhost.exe (4688 / Sysmon 1)"],
  },
  ExecuteDCOM: {
    techniques: ["T1021.003"],
    signals: ["Security 4624 logon type 3 on the target host", "Processes started by mmc.exe or explorer.exe after a network logon (4688 / Sysmon 1)"],
  },
  AllowedToDelegate: {
    techniques: ["T1558"],
    signals: ["Security 4769 with S4U2Self / S4U2Proxy (transited services)"],
  },
  AllowedToAct: {
    techniques: ["T1558"],
    signals: ["Security 4769 with S4U2Self / S4U2Proxy (transited services)"],
  },
  HasSIDHistory: {
    techniques: ["T1134.005"],
    signals: ["Security 4765/4766: SID history added; logons carrying SIDs of another domain"],
  },
  GPLink: {
    techniques: ["T1484.001"],
    signals: ["Security 5136 on groupPolicyContainer or gPLink; 5145 writes to SYSVOL policy files"],
  },
  DCSync: {
    techniques: ["T1003.006"],
    signals: ["Security 4662 with DS-Replication-Get-Changes-All from a host that is not a domain controller"],
  },
  GenericAll: {
    techniques: ["T1098", "T1222.001"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)", "Security 4724: password reset by another account", "Security 4728/4732/4756: member added to a security group"],
  },
  GenericWrite: {
    techniques: ["T1098"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)"],
  },
  WriteOwner: {
    techniques: ["T1222.001"],
    signals: ["Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)"],
  },
  WriteDacl: {
    techniques: ["T1222.001"],
    signals: ["Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)"],
  },
  Owns: {
    techniques: ["T1222.001"],
    signals: ["Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)"],
  },
  AddMember: {
    techniques: ["T1098.007"],
    signals: ["Security 4728/4732/4756: member added to a security group"],
  },
  ForceChangePassword: {
    techniques: ["T1098"],
    signals: ["Security 4724: password reset by another account"],
  },
  AllExtendedRights: {
    techniques: ["T1098", "T1222.001"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)", "Security 4724: password reset by another account", "Security 4728/4732/4756: member added to a security group"],
  },
  AddKeyCredentialLink: {
    techniques: ["T1556"],
    signals: ["Security 5136: msDS-KeyCredentialLink changed; 4768 with PKINIT for the account"],
  },
  AddAllowedToAct: {
    techniques: ["T1098", "T1558"],
    signals: ["Security 5136: msDS-AllowedToActOnBehalfOfOtherIdentity or delegation settings changed", "Security 4769 with S4U2Self / S4U2Proxy (transited services)"],
  },
  ReadLAPSPassword: {
    techniques: ["T1555"],
    signals: ["Security 4662: read of the LAPS password attribute (needs an auditing SACL)"],
  },
  ReadGMSAPassword: {
    techniques: ["T1555"],
    signals: ["Security 4662: read of msDS-ManagedPassword (needs an auditing SACL)"],
  },
  WriteSPN: {
    techniques: ["T1558.003"],
    signals: ["Security 5136: servicePrincipalName changed, then 4769 for the new SPN", "Security 4769: service tickets requested with RC4 or in unusual numbers"],
  },
  AddSelf: {
    techniques: ["T1098.007"],
    signals: ["Security 4728/4732/4756: member added to a security group"],
  },
  WriteAccountRestrictions: {
    techniques: ["T1098", "T1558"],
    signals: ["Security 5136: msDS-AllowedToActOnBehalfOfOtherIdentity or delegation settings changed", "Security 4769 with S4U2Self / S4U2Proxy (transited services)"],
  },
  SyncLAPSPassword: {
    techniques: ["T1555"],
    signals: ["Security 4662: read of the LAPS password attribute (needs an auditing SACL)"],
  },
  OwnsLimitedRights: {
    techniques: ["T1222.001"],
    signals: ["Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)"],
  },
  WriteOwnerLimitedRights: {
    techniques: ["T1222.001"],
    signals: ["Security 5136 / 4662: security descriptor or owner changed (needs an auditing SACL)"],
  },
  ManageCA: {
    techniques: ["T1649"],
    signals: ["CA 4890/4892/4898/4899/4900: CA settings, security or templates changed", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)"],
  },
  ManageCertificates: {
    techniques: ["T1649"],
    signals: ["CA 4890/4892/4898/4899/4900: CA settings, security or templates changed", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)"],
  },
  GoldenCert: {
    techniques: ["T1649", "T1552.004"],
    signals: ["Reads of HKLM\\SECURITY (LSA secrets) and SAM; EDR credential-dumping alerts", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC1: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC3: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC4: {
    techniques: ["T1649", "T1484"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC6a: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC6b: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC9a: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC9b: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC10a: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC10b: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC13: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  WritePublicInformation: {
    techniques: ["T1098"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)"],
  },
  AZOwns: {
    techniques: ["T1098", "T1098.001"],
    signals: ["Entra audit log: owner added to an application, service principal or group", "Entra audit log: certificates and secrets added to an application or service principal"],
  },
  AZRunsAs: {
    techniques: ["T1528", "T1078.004"],
    signals: ["Entra service principal and managed identity sign-in logs"],
  },
  AZManagedIdentity: {
    techniques: ["T1528", "T1078.004"],
    signals: ["Entra service principal and managed identity sign-in logs"],
  },
  AZNodeResourceGroup: {
    techniques: ["T1528", "T1078.004"],
    signals: ["Entra service principal and managed identity sign-in logs"],
  },
  AZAuthenticatesTo: {
    techniques: ["T1528", "T1078.004"],
    signals: ["Entra service principal and managed identity sign-in logs"],
  },
  AZAppAdmin: {
    techniques: ["T1098.001"],
    signals: ["Entra audit log: certificates and secrets added to an application or service principal", "Entra service principal and managed identity sign-in logs"],
  },
  AZCloudAppAdmin: {
    techniques: ["T1098.001"],
    signals: ["Entra audit log: certificates and secrets added to an application or service principal", "Entra service principal and managed identity sign-in logs"],
  },
  AZOwner: {
    techniques: ["T1098.003"],
    signals: ["Azure Activity log: Microsoft.Authorization/roleAssignments/write"],
  },
  AZContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZUserAccessAdministrator: {
    techniques: ["T1098.003"],
    signals: ["Azure Activity log: Microsoft.Authorization/roleAssignments/write"],
  },
  AZKeyVaultContributor: {
    techniques: ["T1098.003", "T1555.006"],
    signals: ["Azure Activity log: Microsoft.Authorization/roleAssignments/write", "Key Vault diagnostic logs: SecretGet, KeyGet, CertificateGet"],
  },
  AZVMContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZVMAdminLogin: {
    techniques: ["T1021.001", "T1078.004"],
    signals: ["Security 4624 logon type 10; TerminalServices-RemoteConnectionManager 1149", "Logons by the account from unusual hosts or at unusual times (4624, Entra sign-in logs)"],
  },
  AZAvereContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZWebsiteContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZLogicAppContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZAutomationContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZAKSContributor: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  AZGetKeys: {
    techniques: ["T1555.006"],
    signals: ["Key Vault diagnostic logs: SecretGet, KeyGet, CertificateGet"],
  },
  AZGetSecrets: {
    techniques: ["T1555.006"],
    signals: ["Key Vault diagnostic logs: SecretGet, KeyGet, CertificateGet"],
  },
  AZGetCertificates: {
    techniques: ["T1555.006"],
    signals: ["Key Vault diagnostic logs: SecretGet, KeyGet, CertificateGet"],
  },
  AZMGAddSecret: {
    techniques: ["T1098.001"],
    signals: ["Entra audit log: certificates and secrets added to an application or service principal", "Entra service principal and managed identity sign-in logs"],
  },
  AZMGAddOwner: {
    techniques: ["T1098", "T1098.001"],
    signals: ["Entra audit log: owner added to an application, service principal or group", "Entra audit log: certificates and secrets added to an application or service principal"],
  },
  AZMGAddMember: {
    techniques: ["T1098"],
    signals: ["Entra audit log: \"Add member to group\""],
  },
  AZMGGrantAppRoles: {
    techniques: ["T1098.003"],
    signals: ["Entra audit log: app role assignment or consent granted"],
  },
  AZMGGrantRole: {
    techniques: ["T1098.003"],
    signals: ["Entra audit log: \"Add member to role\" / role eligibility added"],
  },
  AZGlobalAdmin: {
    techniques: ["T1098.003"],
    signals: ["Entra audit log: \"Add member to role\" / role eligibility added"],
  },
  AZPrivilegedRoleAdmin: {
    techniques: ["T1098.003"],
    signals: ["Entra audit log: \"Add member to role\" / role eligibility added"],
  },
  AZPrivilegedAuthAdmin: {
    techniques: ["T1098"],
    signals: ["Entra audit log: \"Reset user password\""],
  },
  AZResetPassword: {
    techniques: ["T1098"],
    signals: ["Entra audit log: \"Reset user password\""],
  },
  AZAddMembers: {
    techniques: ["T1098"],
    signals: ["Entra audit log: \"Add member to group\""],
  },
  AZAddSecret: {
    techniques: ["T1098.001"],
    signals: ["Entra audit log: certificates and secrets added to an application or service principal", "Entra service principal and managed identity sign-in logs"],
  },
  AZAddOwner: {
    techniques: ["T1098", "T1098.001"],
    signals: ["Entra audit log: owner added to an application, service principal or group", "Entra audit log: certificates and secrets added to an application or service principal"],
  },
  AZExecuteCommand: {
    techniques: ["T1651"],
    signals: ["Azure Activity log: VM run command / extensions, automation jobs, logic app or web app deployments"],
  },
  WriteGPLink: {
    techniques: ["T1484.001"],
    signals: ["Security 5136 on groupPolicyContainer or gPLink; 5145 writes to SYSVOL policy files"],
  },
  CoerceToTGT: {
    techniques: ["T1187", "T1558"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts"],
  },
  SameForestTrust: {
    techniques: ["T1558.001", "T1134.005"],
    signals: ["Security 4769: referral tickets for the trust account (krbtgt of the other domain)", "Security 4765/4766: SID history added; logons carrying SIDs of another domain"],
  },
  SpoofSIDHistory: {
    techniques: ["T1134.005"],
    signals: ["Security 4765/4766: SID history added; logons carrying SIDs of another domain"],
  },
  AbuseTGTDelegation: {
    techniques: ["T1558"],
    signals: ["Security 4769: referral tickets for the trust account (krbtgt of the other domain)", "Security 4769 with S4U2Self / S4U2Proxy (transited services)"],
  },
  SeamlessSSO: {
    techniques: ["T1558.002"],
    signals: ["Security 4769 for the AZUREADSSOACC account; Entra sign-ins through Seamless SSO"],
  },
  EntraConnectCredentials: {
    techniques: ["T1555", "T1078.004"],
    signals: ["Access to the Entra Connect database and its key (DPAPI); sign-ins of the sync account from other hosts"],
  },
  HasTrustKeys: {
    techniques: ["T1558.001", "T1134.005"],
    signals: ["Security 4769: referral tickets for the trust account (krbtgt of the other domain)", "Security 4765/4766: SID history added; logons carrying SIDs of another domain"],
  },
  CanProgram: {
    techniques: ["T0843"],
    signals: ["Engineering software and controller logs: program downloads and mode changes"],
  },
  CoerceAndRelayNTLMToSMB: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  CoerceAndRelayNTLMToLDAP: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  CoerceAndRelayNTLMToLDAPS: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  CoerceAndRelayNTLMToADCS: {
    techniques: ["T1187", "T1557.001", "T1649"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)"],
  },
  CoerceAndRelayNTLMToADCSRPC: {
    techniques: ["T1187", "T1557.001", "T1649"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)"],
  },
  ADCSESC16: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  WriteAltSecurityIdentities: {
    techniques: ["T1556"],
    signals: ["Security 5136: altSecurityIdentities changed; 4768 with certificate pre-authentication"],
  },
  DCFor: {
    techniques: ["T1003.003", "T1003.006"],
    signals: ["Copies of ntds.dit (volume shadow copies, ntdsutil); 4662 replication from non-DCs"],
  },
  DumpSMSAPassword: {
    techniques: ["T1003.004"],
    signals: ["Reads of HKLM\\SECURITY (LSA secrets) and SAM; EDR credential-dumping alerts"],
  },
  SQLAdmin: {
    techniques: ["T1505.001"],
    signals: ["SQL Server audit: xp_cmdshell / CLR / agent jobs; processes started by sqlservr.exe"],
  },
  ADCSESC5: {
    techniques: ["T1649", "T1484"],
    signals: ["Security 5136: directory object modified (needs an auditing SACL)", "CA 4890/4892/4898/4899/4900: CA settings, security or templates changed", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  ADCSESC15: {
    techniques: ["T1649"],
    signals: ["CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  SCCM_AllPermissions: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_ApplicationAdministrator: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_AssignAllPermissions: {
    techniques: ["T1098"],
    signals: ["SMS Provider audit: administrative users and security roles changed"],
  },
  SCCM_CoerceAndRelayToAdminService: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  SCCM_CoerceAndRelayToSMB: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  SCCM_ComplianceSettingsManager: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_FullAdministrator: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_HasADLastLogonUser: {
    techniques: ["T1003.001", "T1134.001"],
    signals: ["Sysmon 10: LSASS process access; EDR credential-dumping alerts"],
  },
  SCCM_HasClient: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_HasCurrentUser: {
    techniques: ["T1003.001", "T1134.001"],
    signals: ["Sysmon 10: LSASS process access; EDR credential-dumping alerts"],
  },
  SCCM_HasNetworkAccessAccount: {
    techniques: ["T1552"],
    signals: ["Policy requests from unknown or new clients; network access account logons outside SCCM"],
  },
  SCCM_HasPrimaryUser: {
    techniques: ["T1003.001", "T1134.001"],
    signals: ["Sysmon 10: LSASS process access; EDR credential-dumping alerts"],
  },
  SCCM_HasStoredAccount: {
    techniques: ["T1552"],
    signals: ["Policy requests from unknown or new clients; network access account logons outside SCCM"],
  },
  SCCM_LocalAdminRequired: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_OperationsAdministrator: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_OSDManager: {
    techniques: ["T1072"],
    signals: ["SCCM status messages and SMS Provider audit: new deployments, scripts, applications"],
  },
  SCCM_SecurityAdministrator: {
    techniques: ["T1098"],
    signals: ["SMS Provider audit: administrative users and security roles changed"],
  },
  MSSQL_AddMember: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_ChangeOwner: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_ChangePassword: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_CoerceAndRelayToMSSQL: {
    techniques: ["T1187", "T1557.001"],
    signals: ["RPC calls to EFSRPC / MS-RPRN / DFSNM (RPC filters, network sensors); machine-account logons to unusual hosts", "Security 4624 with NTLM for machine accounts from unexpected IP addresses"],
  },
  MSSQL_ExecuteAs: {
    techniques: ["T1134"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_ExecuteAsOwner: {
    techniques: ["T1134"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_ExecuteOnHost: {
    techniques: ["T1505.001"],
    signals: ["SQL Server audit: xp_cmdshell / CLR / agent jobs; processes started by sqlservr.exe"],
  },
  MSSQL_GetAdminTGS: {
    techniques: ["T1558"],
    signals: ["Security 4769: service tickets requested with RC4 or in unusual numbers"],
  },
  MSSQL_GetTGS: {
    techniques: ["T1558"],
    signals: ["Security 4769: service tickets requested with RC4 or in unusual numbers"],
  },
  MSSQL_GrantAnyDBPermission: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_GrantAnyPermission: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  MSSQL_HasDBScopedCred: {
    techniques: ["T1555"],
    signals: ["SQL Server audit: use of credentials, proxies and linked servers"],
  },
  MSSQL_HasLogin: {
    techniques: ["T1078"],
    signals: ["SQL Server audit: use of credentials, proxies and linked servers"],
  },
  MSSQL_HasMappedCred: {
    techniques: ["T1555"],
    signals: ["SQL Server audit: use of credentials, proxies and linked servers"],
  },
  MSSQL_HasProxyCred: {
    techniques: ["T1555"],
    signals: ["SQL Server audit: use of credentials, proxies and linked servers"],
  },
  MSSQL_HostFor: {
    techniques: ["T1003"],
    signals: ["Reads of HKLM\\SECURITY (LSA secrets) and SAM; EDR credential-dumping alerts"],
  },
  MSSQL_LinkedAsAdmin: {
    techniques: ["T1078"],
    signals: ["SQL Server audit: use of credentials, proxies and linked servers"],
  },
  MSSQL_Owns: {
    techniques: ["T1098"],
    signals: ["SQL Server audit: role membership, permission grants, EXECUTE AS, ownership changes"],
  },
  ADCSESC7: {
    techniques: ["T1649"],
    signals: ["CA 4890/4892/4898/4899/4900: CA settings, security or templates changed", "CA 4886/4887: certificate requested and issued (unusual subject, SAN or template)"],
  },
  ADCSESC12: {
    techniques: ["T1649", "T1552.004"],
    signals: ["Reads of HKLM\\SECURITY (LSA secrets) and SAM; EDR credential-dumping alerts", "Security 4768 with certificate pre-authentication (PKINIT)"],
  },
  SharedPassword: {
    techniques: ["T1110.002", "T1078.002"],
    signals: ["Logons by the account from unusual hosts or at unusual times (4624, Entra sign-in logs)"],
  },
};
