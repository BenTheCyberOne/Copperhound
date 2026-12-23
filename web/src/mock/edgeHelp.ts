// Help text for every built-in edge kind, as served by GET /edge-kinds.
// GENERATED from ch_model::edge_help (crates/model/src/help.rs); do not edit.
// Regenerate with `CH_BLESS=1 cargo test -p ch-model`.

import type { EdgeHelp } from "../api/types";

export const EDGE_HELP: Record<string, EdgeHelp> = {
  MemberOf: {
    description: "The source principal is a member of the target group (direct membership or primary group). It holds every right and privilege granted to the group; nested groups chain further MemberOf edges.",
    abuse: "No action needed: any right held by the group can be used by its members. Long nesting chains often hide indirect routes into privileged groups.",
    remediation: "Remove unnecessary memberships, keep Tier Zero groups (Domain Admins, Administrators, Account/Server/Backup/Print Operators) small and audited, and never nest lower-tier groups into Tier Zero groups.",
  },
  AdminTo: {
    description: "The source principal is a member of the local Administrators group of the target computer (from local group collection).",
    abuse: "Execute code remotely as SYSTEM (service creation, scheduled tasks, WMI) and harvest the credentials of logged-on users from LSASS and the local SAM / LSA secrets.",
    remediation: "Remove the principal from the computer's local Administrators group (or the GPO / Restricted Groups setting that adds it); use Windows LAPS for local administrator passwords and tiered administration so that admins of one tier never administer another.",
  },
  HasSession: {
    description: "A session of the target user was observed on the source computer. Control of the computer exposes the user's credentials and tokens while the session lasts.",
    abuse: "With administrative control of the computer, take the user's credential material from memory (LSASS dumping, token impersonation) and act as the user.",
    remediation: "Keep privileged accounts off lower-tier hosts (logon restrictions, Authentication Policy Silos), add them to Protected Users, enable Credential Guard, and sign out idle or disconnected sessions.",
  },
  CanRDP: {
    description: "The source principal may log on to the target computer through Remote Desktop (Remote Desktop Users membership or the corresponding user right).",
    abuse: "Interactive logon to the host; combined with local privilege escalation or other users' sessions on it, this leads to credential theft.",
    remediation: "Remove the principal from Remote Desktop Users and limit 'Allow log on through Remote Desktop Services' to the administrators of that host's tier; require Network Level Authentication.",
  },
  CanPSRemote: {
    description: "The source principal may open a PowerShell Remoting (WinRM) session on the target computer (Remote Management Users membership).",
    abuse: "Run commands on the host remotely over WinRM; with an elevated session or local privilege escalation this yields control of the host.",
    remediation: "Remove the principal from Remote Management Users, restrict WinRM to administrative networks, and use Just Enough Administration (JEA) endpoints for delegated tasks.",
  },
  ExecuteDCOM: {
    description: "The source principal is a member of Distributed COM Users on the target computer and may launch and activate DCOM objects remotely.",
    abuse: "Instantiate DCOM applications that expose command execution (for example MMC20.Application or ShellWindows) on the host for lateral movement.",
    remediation: "Remove the principal from Distributed COM Users and tighten machine-wide DCOM launch and activation permissions.",
  },
  AllowedToDelegate: {
    description: "The source account is configured for Kerberos constrained delegation to services on the target computer (msDS-AllowedToDelegateTo).",
    abuse: "With the source account's credentials, use S4U2Self / S4U2Proxy to obtain service tickets to the target as any delegable user, such as a domain admin; the service name in the ticket is not protected, so any service on the host is reachable.",
    remediation: "Remove delegation that is not needed, scope what remains to the exact service, protect the source account at the target's tier, and mark privileged accounts 'sensitive and cannot be delegated' or add them to Protected Users.",
  },
  AllowedToAct: {
    description: "The source principal is listed in the target computer's msDS-AllowedToActOnBehalfOfOtherIdentity: resource-based constrained delegation (RBCD) to the target.",
    abuse: "As the source account (which needs an SPN, e.g. a computer account), use S4U2Self / S4U2Proxy to impersonate an administrator to the target computer.",
    remediation: "Clear unexpected entries from msDS-AllowedToActOnBehalfOfOtherIdentity, mark privileged accounts sensitive / Protected Users, and set ms-DS-MachineAccountQuota to 0 so users cannot create computer accounts.",
  },
  HasSIDHistory: {
    description: "The source account carries the SID of the target principal in its sIDHistory attribute, so the source's logon tokens include the target's SID and all its access.",
    abuse: "Authenticate as the source account and use every right of the target principal; injecting SID history is also a known persistence technique.",
    remediation: "Clear sIDHistory once migrations are complete, alert on changes to the attribute, and keep SID filtering enabled on trusts.",
  },
  Contains: {
    description: "The source domain, OU or container contains the target object. Inheritable ACEs and GPOs applied to the container flow down to the object.",
    abuse: "With control of the container, add an inheritable ACE (e.g. full control over descendant users or computers) or link a GPO, compromising every object below it.",
    remediation: "Treat OUs and containers that hold Tier Zero objects as Tier Zero: restrict who can change their DACL and gPLink, and keep Tier Zero objects in dedicated OUs with inheritance reviewed.",
  },
  GPLink: {
    description: "The source GPO is linked to the target domain or OU, so its settings apply to the users and computers in that scope.",
    abuse: "Whoever can edit the GPO can push scheduled tasks, startup scripts, local group changes or user rights assignments to every object in scope (GPO abuse).",
    remediation: "Limit edit rights on GPOs linked to Tier Zero scopes to Tier Zero administrators; review GPO delegation and SYSVOL file permissions.",
  },
  TrustedBy: {
    description: "The source domain is trusted by the target domain (the target trusts the source); the edge points from trusted to trusting. Informational and not traversable: SameForestTrust, SpoofSIDHistory and AbuseTGTDelegation model the exploitable trust configurations.",
    abuse: "None by itself. Principals of the source domain can be granted access to resources in the target domain.",
    remediation: "Informational. Remove obsolete trusts and keep SID filtering and selective authentication enabled on external and forest trusts.",
  },
  DCSync: {
    description: "The source principal holds both DS-Replication-Get-Changes and DS-Replication-Get-Changes-All on the target domain, directly or through (nested) group membership, possibly through different groups. Derived after ingest; the edge starts at the first principal in the membership chain that holds both (its members reach it through MemberOf), and at every principal that holds both rights itself. A right held by Authenticated Users or Everyone counts for every principal.",
    abuse: "Use the directory replication protocol (MS-DRSR) to pull the password hashes of any account, including krbtgt (DCSync), then forge tickets or authenticate as anyone.",
    remediation: "Remove replication rights from everything except domain controllers and required directory sync accounts (protect those as Tier Zero); alert on replication requests (event 4662) from non-DC sources.",
  },
  GetChanges: {
    description: "The source principal holds DS-Replication-Get-Changes on the target domain. Not traversable alone: together with GetChangesAll it forms DCSync, and together with GetChangesInFilteredSet it allows reading LAPS passwords (SyncLAPSPassword).",
    abuse: "On its own it only replicates non-secret attributes; it becomes dangerous in combination with the other replication rights.",
    remediation: "Grant replication rights only to domain controllers and directory sync accounts; review the domain root ACL.",
  },
  GetChangesAll: {
    description: "The source principal holds DS-Replication-Get-Changes-All (replication of secret attributes) on the target domain. Not traversable alone: together with GetChanges it forms DCSync.",
    abuse: "Combined with GetChanges, possibly held through a different group, it allows DCSync of every password hash in the domain.",
    remediation: "Remove the right from every principal except domain controllers and required directory sync accounts.",
  },
  GetChangesInFilteredSet: {
    description: "The source principal holds DS-Replication-Get-Changes-In-Filtered-Set on the target domain. Not traversable alone: together with GetChanges it allows replicating confidential attributes such as LAPS passwords.",
    abuse: "Combined with GetChanges, read LAPS passwords and other confidential attributes through DirSync (see SyncLAPSPassword).",
    remediation: "Remove the right from every principal except domain controllers and required directory sync accounts.",
  },
  GenericAll: {
    description: "The source principal has full control of the target object.",
    abuse: "Depends on the target: reset a user's password, add shadow credentials or an SPN (targeted Kerberoasting), add group members, configure RBCD on or read the LAPS password of a computer, edit a GPO, replicate secrets from a domain (DCSync), or reconfigure a certificate template (ESC4).",
    remediation: "Remove the ACE from the target's DACL, or the inheritable ACE on its parent container; for protected accounts also check the AdminSDHolder DACL.",
  },
  GenericWrite: {
    description: "The source principal can write all non-protected attributes of the target object.",
    abuse: "On users: set an SPN (targeted Kerberoasting), add shadow credentials or change the logon script; on groups: add members; on computers: configure RBCD or shadow credentials; on GPOs: change policy; on certificate templates: reconfigure them (ESC4).",
    remediation: "Remove the write ACE from the target (or its parent's inheritable ACE); delegate narrowly scoped property writes instead of GenericWrite.",
  },
  WriteOwner: {
    description: "The source principal can change the owner of the target object.",
    abuse: "Make itself the owner, then use the owner's implicit right to rewrite the DACL and grant itself full control.",
    remediation: "Remove the WriteOwner ACE; where owners must exist outside Tier Zero, add an OWNER RIGHTS ACE that limits the owner's implicit rights.",
  },
  WriteDacl: {
    description: "The source principal can modify the DACL of the target object.",
    abuse: "Grant itself any right on the target (full control, or replication rights on a domain for DCSync) and abuse it.",
    remediation: "Remove the WriteDacl ACE; monitor DACL changes (event 5136) on Tier Zero objects.",
  },
  Owns: {
    description: "The source principal owns the target object. Owners implicitly hold read-control and write-DACL unless an OWNER RIGHTS ACE restricts them.",
    abuse: "Rewrite the DACL to grant itself full control, then abuse the target as with GenericAll.",
    remediation: "Set the owner of Tier Zero objects to a Tier Zero group (e.g. Domain Admins); objects created by delegated accounts keep their creator as owner, so review ownership regularly.",
  },
  AddMember: {
    description: "The source principal can add arbitrary members to the target group (write access to the member attribute, or a group manager allowed to update membership). Rights held by a group are reached through MemberOf, not copied to each member.",
    abuse: "Add a controlled account to the group and inherit the group's rights.",
    remediation: "Remove the write-member right or the manager's 'can update membership' setting; alert on membership changes of privileged groups (events 4728 / 4732 / 4756).",
  },
  ForceChangePassword: {
    description: "The source principal holds the User-Force-Change-Password extended right on the target user.",
    abuse: "Reset the user's password without knowing the current one and log on as the user (disruptive, so it may be noticed).",
    remediation: "Remove the extended right; scope helpdesk password-reset delegation to OUs without privileged accounts.",
  },
  AllExtendedRights: {
    description: "The source principal holds all extended rights on the target object.",
    abuse: "On a user: force a password reset; on a domain: replicate secrets (DCSync); on a computer with LAPS: read the local administrator password; on a certificate template: enroll.",
    remediation: "Remove the ACE; grant individual extended rights only where they are needed.",
  },
  AddKeyCredentialLink: {
    description: "The source principal can write msDS-KeyCredentialLink on the target user or computer.",
    abuse: "Add a key credential (Shadow Credentials) and authenticate as the target with PKINIT, obtaining its TGT and NT hash.",
    remediation: "Remove write access to msDS-KeyCredentialLink; treat Key Admins and Enterprise Key Admins as Tier Zero; alert on changes to the attribute.",
  },
  AddAllowedToAct: {
    description: "The source principal can write msDS-AllowedToActOnBehalfOfOtherIdentity on the target computer.",
    abuse: "Configure resource-based constrained delegation from an account it controls and impersonate an administrator to the computer (RBCD).",
    remediation: "Remove the write right; set ms-DS-MachineAccountQuota to 0 and protect privileged accounts with Protected Users / 'sensitive and cannot be delegated'.",
  },
  ReadLAPSPassword: {
    description: "The source principal can read the target computer's LAPS-managed local administrator password (ms-Mcs-AdmPwd or msLAPS-Password).",
    abuse: "Read the password and log on to the computer as local administrator.",
    remediation: "Restrict read access to the LAPS password attributes to the administrators of that computer's tier, and audit who holds it (including through All Extended Rights).",
  },
  ReadGMSAPassword: {
    description: "The source principal may retrieve the managed password of the target group managed service account (listed in msDS-GroupMSAMembership).",
    abuse: "Read msDS-ManagedPassword, derive the account's NT hash and authenticate as the gMSA.",
    remediation: "Limit PrincipalsAllowedToRetrieveManagedPassword to the hosts that run the service, and protect those hosts at the gMSA's tier.",
  },
  WriteSPN: {
    description: "The source principal can write servicePrincipalName on the target user.",
    abuse: "Set an SPN on the user, request a service ticket for it and crack the password offline (targeted Kerberoasting).",
    remediation: "Remove the write right; use gMSAs or long random passwords for service accounts and disable RC4 for Kerberos.",
  },
  AddSelf: {
    description: "The source principal can add itself (and only itself) to the target group through the Self-Membership validated write.",
    abuse: "Add itself to the group and inherit the group's rights.",
    remediation: "Remove the Self-Membership right from the group's DACL; alert on membership changes of privileged groups.",
  },
  WriteAccountRestrictions: {
    description: "The source principal can write the User-Account-Restrictions property set of the target computer, which includes msDS-AllowedToActOnBehalfOfOtherIdentity.",
    abuse: "Configure resource-based constrained delegation on the computer and impersonate an administrator to it (RBCD).",
    remediation: "Remove the property-set write (often granted to the account that joined the computer); set ms-DS-MachineAccountQuota to 0.",
  },
  SyncLAPSPassword: {
    description: "The source principal holds GetChanges and GetChangesInFilteredSet on the domain of the target computer (directly or through group membership, emitted where the pair first completes, like DCSync), so it can obtain the computer's LAPS password through DirSync without explicit read access. Targets are the domain's computers with haslaps. Not emitted for principals that can also DCSync, which already yields the whole domain.",
    abuse: "Issue a DirSync LDAP query that returns the confidential LAPS password attribute, then log on as local administrator.",
    remediation: "Remove the replication rights from every principal except domain controllers and required directory sync accounts.",
  },
  OwnsLimitedRights: {
    description: "The source principal owns the target object, but an OWNER RIGHTS ACE replaces the owner's implicit rights; the edge exists because that ACE still grants the owner abusable permissions.",
    abuse: "Use whatever the OWNER RIGHTS ACE grants (for example write or full control) as with the equivalent ACL edge.",
    remediation: "Reduce the OWNER RIGHTS ACE to read-only rights, or change the owner to a Tier Zero group.",
  },
  WriteOwnerLimitedRights: {
    description: "The source principal can change the owner of the target object, and an OWNER RIGHTS ACE defines what the new owner gets; the edge exists because that ACE still grants abusable permissions.",
    abuse: "Take ownership and use the permissions the OWNER RIGHTS ACE grants to the owner.",
    remediation: "Remove the WriteOwner ACE, or reduce the OWNER RIGHTS ACE to read-only rights.",
  },
  Enroll: {
    description: "The source principal holds the Certificate-Enrollment right on the target certificate template or enterprise CA. Not traversable: it is an input to the ADCSESC edges, which require enrollment on both the template and the CA.",
    abuse: "Request certificates from the template; dangerous only when the template or CA is misconfigured (see the ADCSESC edges).",
    remediation: "Grant enrollment only to the principals that need the template; avoid Domain Users, Domain Computers or Authenticated Users on templates that allow authentication.",
  },
  ManageCA: {
    description: "The source principal holds the CA Administrator (Manage CA) permission on the target enterprise CA.",
    abuse: "Change the CA's configuration: grant itself Certificate Manager, publish a template and issue its own failed request (ADCSESC7), or enable the user-specified SAN flag (EDITF_ATTRIBUTESUBJECTALTNAME2).",
    remediation: "Restrict CA Administrator to Tier Zero administrators and treat every enterprise CA as Tier Zero; alert on CA configuration changes.",
  },
  ManageCertificates: {
    description: "The source principal holds the Certificate Manager (Issue and Manage Certificates) permission on the target enterprise CA.",
    abuse: "Issue pending or denied certificate requests, which defeats manager approval and template enrollment rights (ADCSESC7).",
    remediation: "Restrict Certificate Manager to Tier Zero administrators; use certificate manager restrictions on the CA.",
  },
  WritePKIEnrollmentFlag: {
    description: "The source principal can write msPKI-Enrollment-Flag on the target certificate template. Not traversable: one of the rights combinations that make up ADCSESC4.",
    abuse: "Turn off manager approval or change enrollment behaviour so that, with enrollment rights, the template becomes exploitable (ESC4).",
    remediation: "Remove write access to certificate templates from every principal outside Tier Zero.",
  },
  WritePKINameFlag: {
    description: "The source principal can write msPKI-Certificate-Name-Flag on the target certificate template. Not traversable: one of the rights combinations that make up ADCSESC4.",
    abuse: "Set the 'enrollee supplies subject' flag so that, with enrollment rights, the template behaves like an ESC1 template (ESC4).",
    remediation: "Remove write access to certificate templates from every principal outside Tier Zero.",
  },
  PublishedTo: {
    description: "The source certificate template is published on (enabled for) the target enterprise CA, which issues certificates from it. Structural and not traversable.",
    abuse: "None by itself; the ADCSESC edges are evaluated per published template.",
    remediation: "Informational. Unpublish templates that are no longer used.",
  },
  HostsCAService: {
    description: "The source computer hosts the target enterprise CA service. Structural and not traversable; the host is tagged Tier Zero and is the source of GoldenCert.",
    abuse: "None by itself; see GoldenCert.",
    remediation: "Informational. Treat CA hosts as Tier Zero.",
  },
  DelegatedEnrollmentAgent: {
    description: "The CA's enrollment agent restrictions allow the source principal to enroll on behalf of others for the target certificate template. Not traversable; an input to ADCSESC3 when the CA enforces restrictions.",
    abuse: "None by itself; see ADCSESC3.",
    remediation: "Keep enrollment agent restrictions limited to the agents and templates that are actually required.",
  },
  RootCAFor: {
    description: "The source root CA object is trusted as a root by the target domain (Certification Authorities container). Structural and not traversable.",
    abuse: "None by itself; the ESC and GoldenCert edges require the issuing CA to chain to a root trusted by the domain.",
    remediation: "Informational. Remove stale root CA objects from the Configuration partition.",
  },
  NTAuthStoreFor: {
    description: "The source NTAuth store belongs to the target domain. CAs whose certificates are in it can issue certificates that domain controllers accept for logon. Structural and not traversable.",
    abuse: "None by itself; the ESC and GoldenCert edges require the issuing CA to be in the domain's NTAuth store.",
    remediation: "Informational. Keep only actively used issuing CAs in NTAuthCertificates.",
  },
  OIDGroupLink: {
    description: "The source issuance policy is linked to the target group (msDS-OIDToGroupLink): a logon with a certificate carrying the policy adds the group to the token. Structural and not traversable; used by ADCSESC13.",
    abuse: "None by itself; see ADCSESC13.",
    remediation: "Do not link issuance policies to privileged groups; remove links that are not required.",
  },
  TrustedForNTAuth: {
    description: "The source enterprise CA's certificate is in the target NTAuth store, so domain controllers accept its certificates for Kerberos (PKINIT) and Schannel logon. Structural and not traversable.",
    abuse: "None by itself; required by the ESC and GoldenCert edges.",
    remediation: "Informational. Remove CAs that do not need to issue logon certificates from NTAuthCertificates.",
  },
  IssuedSignedBy: {
    description: "The source CA's certificate was issued and signed by the target CA (matched by the next thumbprint in the source's certificate chain). Structural and not traversable.",
    abuse: "None by itself; used to validate chains to a trusted root.",
    remediation: "Informational.",
  },
  EnterpriseCAFor: {
    description: "The source enterprise CA uses the same certificate (thumbprint) as the target root CA or AIA CA object. Structural and not traversable.",
    abuse: "None by itself; used to validate chains to a trusted root.",
    remediation: "Informational.",
  },
  ExtendedByPolicy: {
    description: "The source certificate template carries the target issuance policy (a certificate policy OID of the same domain). Structural and not traversable; used by ADCSESC13.",
    abuse: "None by itself; see ADCSESC13.",
    remediation: "Informational. Review templates that carry policies linked to groups.",
  },
  EnrollOnBehalfOf: {
    description: "Certificates from the source template (Certificate Request Agent) can be used to enroll on behalf of other users in the target template, which accepts agent-signed requests. Structural and not traversable; an input to ADCSESC3.",
    abuse: "None by itself; see ADCSESC3.",
    remediation: "Restrict enrollment on enrollment agent templates and enable enrollment agent restrictions on the CA.",
  },
  GoldenCert: {
    description: "The source computer hosts an enterprise CA that the target domain trusts for authentication (it chains to a trusted root and is in the domain's NTAuth store).",
    abuse: "With control of the CA host, extract the CA's private key and forge certificates for any principal (Golden Certificate), then authenticate with PKINIT or Schannel.",
    remediation: "Treat CA hosts as Tier Zero: restrict local administrators, protect the CA private key with an HSM, and monitor CA key backup or export.",
  },
  ADCSESC1: {
    description: "The source principal can enroll (template and CA) in a template, published to a CA the target domain trusts, that lets the enrollee supply the subject, allows client authentication, needs no manager approval and no authorized signatures.",
    abuse: "Request a certificate with a privileged user's identity in the subject alternative name and authenticate as that user (ESC1).",
    remediation: "Remove 'enrollee supplies subject' from authentication templates, or require manager approval; restrict enrollment; enforce strong certificate mapping (KB5014754).",
  },
  ADCSESC3: {
    description: "The source principal can enroll in an enrollment agent template and in a target template that accepts agent-signed requests (no manager approval, authentication allowed), on CAs trusted by the target domain, within any enrollment agent restrictions.",
    abuse: "Obtain an enrollment agent certificate and use it to request an authentication certificate on behalf of a privileged user (ESC3).",
    remediation: "Restrict enrollment on enrollment agent templates, configure enrollment agent restrictions on the CA, and require manager approval on templates that accept agent requests.",
  },
  ADCSESC4: {
    description: "The source principal can enroll through a CA the target domain trusts and holds enough write or control rights on a published template to make it exploitable (control rights, GenericWrite plus enrollment, or the name / enrollment flag rights plus enrollment).",
    abuse: "Reconfigure the template into an ESC1-style template, enroll as a privileged user and authenticate as that user (ESC4).",
    remediation: "Remove owner, DACL and write rights on certificate templates from every principal outside Tier Zero.",
  },
  ADCSESC6a: {
    description: "The CA allows requester-specified SANs (EDITF_ATTRIBUTESUBJECTALTNAME2) and the source principal can enroll in a published template without manager approval that allows authentication and has no security extension. For templates that require a DNS name, only computers and (g)MSAs qualify.",
    abuse: "Request a certificate with a privileged user in the SAN; without the SID security extension the domain controller maps it by the SAN (ESC6).",
    remediation: "Remove EDITF_ATTRIBUTESUBJECTALTNAME2 from the CA's policy EditFlags and enforce strong certificate binding (StrongCertificateBindingEnforcement = 2).",
  },
  ADCSESC6b: {
    description: "The CA allows requester-specified SANs (EDITF_ATTRIBUTESUBJECTALTNAME2), the source principal can enroll in a published template without manager approval that allows Schannel authentication, and a domain controller in the forest has UPN mapping enabled for Schannel (CertificateMappingMethods 0x4).",
    abuse: "Request a certificate with a privileged user's UPN in the SAN and authenticate as that user over Schannel, e.g. LDAPS (ESC6).",
    remediation: "Remove EDITF_ATTRIBUTESUBJECTALTNAME2 from the CA and remove the UPN flag (0x4) from CertificateMappingMethods on domain controllers.",
  },
  ADCSESC9a: {
    description: "The source principal has write access (GenericAll, GenericWrite, Owns, WriteOwner, WriteDacl or WritePublicInformation) to a user that can enroll in a template with no security extension whose subject is built from the UPN, and a domain controller in the forest uses weak certificate binding (StrongCertificateBindingEnforcement 0 or 1).",
    abuse: "Change the victim's UPN to a privileged account's name, enroll as the victim, restore the UPN and authenticate with the certificate as the privileged account (ESC9).",
    remediation: "Set StrongCertificateBindingEnforcement = 2 on all domain controllers, remove the no-security-extension flag from templates, and remove write access to user objects.",
  },
  ADCSESC9b: {
    description: "The source principal has write access (GenericAll, GenericWrite, Owns, WriteOwner or WriteDacl) to a computer that can enroll in a template with no security extension whose subject is built from the DNS name, and a domain controller in the forest uses weak certificate binding.",
    abuse: "Change the victim computer's dNSHostName to that of a privileged computer (e.g. a DC), enroll as the victim and authenticate as the privileged computer (ESC9).",
    remediation: "Set StrongCertificateBindingEnforcement = 2 on all domain controllers, remove the no-security-extension flag from templates, and remove write access to computer objects.",
  },
  ADCSESC10a: {
    description: "The source principal has write access (GenericAll, GenericWrite, Owns, WriteOwner, WriteDacl or WritePublicInformation) to a user that can enroll in a Schannel-capable template whose subject is built from the UPN, and a domain controller in the forest maps certificates by UPN for Schannel (CertificateMappingMethods 0x4).",
    abuse: "Change the victim's UPN to a privileged account's name, enroll as the victim, restore the UPN and authenticate over Schannel as the privileged account (ESC10).",
    remediation: "Remove the UPN flag (0x4) from CertificateMappingMethods on domain controllers and remove write access to user objects.",
  },
  ADCSESC10b: {
    description: "The source principal has write access (GenericAll, GenericWrite, Owns, WriteOwner or WriteDacl) to a computer that can enroll in a Schannel-capable template whose subject is built from the DNS name, and a domain controller in the forest maps certificates by UPN for Schannel (CertificateMappingMethods 0x4).",
    abuse: "Change the victim computer's dNSHostName to that of a privileged computer, enroll as the victim and authenticate over Schannel as the privileged computer (ESC10).",
    remediation: "Remove the UPN flag (0x4) from CertificateMappingMethods on domain controllers and remove write access to computer objects.",
  },
  ADCSESC13: {
    description: "The source principal can enroll (template and CA) in a template without manager approval that allows authentication and carries an issuance policy linked to the target group (OIDGroupLink). Points to the group, not the domain. Only for groups without members in the data: Active Directory links issuance policies to empty universal groups only and refuses members while the link exists.",
    abuse: "Enroll and authenticate with the certificate; the resulting logon token contains the linked group (ESC13).",
    remediation: "Remove the issuance policy's group link or restrict enrollment on the template; never link issuance policies to privileged groups.",
  },
  WritePublicInformation: {
    description: "The source principal can write the Public-Information property set of the target user or computer, which includes altSecurityIdentities and userPrincipalName. Traversable since 0.4.0 (ESC14 scenario A); also an attacker right for ADCSESC9a and ADCSESC10a.",
    abuse: "Add an explicit certificate mapping (X509IssuerSerialNumber, X509SKI or X509SHA1PublicKey) of a certificate the attacker holds to the target's altSecurityIdentities, then authenticate as the target with PKINIT or Schannel (ESC14A). Alternatively rewrite the UPN as part of ESC9 / ESC10.",
    remediation: "Remove write access to the Public-Information property set from principals that do not administer the account; review altSecurityIdentities values on privileged accounts.",
  },
  AZContains: {
    description: "The source scope (tenant, management group, subscription or resource group) contains the target object. Rights granted on a scope apply to everything below it.",
    abuse: "Use rights held on the container against its children, e.g. Owner on a subscription controls every VM, key vault and automation account in it.",
    remediation: "Grant Azure RBAC at the narrowest scope; audit Owner, Contributor and User Access Administrator on management groups and subscriptions.",
  },
  AZMemberOf: {
    description: "The source principal is a member of the target Entra ID group and inherits its directory roles, Azure RBAC assignments and app access.",
    abuse: "No action needed: rights held by the group can be used by its members.",
    remediation: "Remove unnecessary memberships; assign privileged roles only to role-assignable groups and protect their owners.",
  },
  AZOwns: {
    description: "The source principal is an owner of the target Entra ID group, application or service principal.",
    abuse: "Group owners can add members; application and service principal owners can add client secrets or certificates and authenticate as the service principal.",
    remediation: "Remove owners that are not needed, keep privileged apps and role-assignable groups owned only by Tier Zero accounts, and restrict credential types with app management policies.",
  },
  AZHasRole: {
    description: "The source principal holds an active assignment of the target Entra ID directory role (directly, or through a role-assignable group). Tenant-wide assignments point to the tenant's role node; assignments scoped to an administrative unit, an application or a single object point to a separate scoped role node (\"<role> (scope: <name>)\") that grants only what the scope allows (see AZScopedTo).",
    abuse: "Use the role's permissions; the role's own outgoing edges (AZResetPassword, AZAddSecret, AZAddOwner, ...) show what it controls.",
    remediation: "Remove standing assignments; use PIM with approval and MFA for privileged roles, and prefer the least-privileged role.",
  },
  AZRunsAs: {
    description: "The source application registration is instantiated as the target service principal; credentials added to the app authenticate as the service principal.",
    abuse: "Whoever can add credentials to the app (owners, Application Administrators, Application.ReadWrite.All) can sign in as the service principal and use its roles and permissions.",
    remediation: "Protect applications whose service principals are privileged: restrict owners and alert on new application credentials.",
  },
  AZManagedIdentity: {
    description: "The source Azure resource (VM, scale set, web or function app, logic app, automation account, AKS cluster, ...) runs with the target service principal as its managed identity.",
    abuse: "With code execution on the resource, request tokens for the managed identity from the instance metadata endpoint and use its permissions.",
    remediation: "Give managed identities least privilege and restrict who can run code on, or reconfigure, the resource.",
  },
  AZNodeResourceGroup: {
    description: "The source AKS cluster places its node pool resources (VM scale sets and their identities) in the target node resource group.",
    abuse: "Control of the cluster gives control of the node resources, including the managed identities attached to them.",
    remediation: "Restrict cluster-level roles (AKS Contributor, cluster admin) and give the kubelet and node identities least privilege.",
  },
  AZAuthenticatesTo: {
    description: "The source federated identity credential (an external workload identity such as a CI pipeline or Kubernetes service account) can exchange its tokens for tokens of the target application.",
    abuse: "Control of the external identity (e.g. pushing to the trusted repository branch) yields tokens as the application (workload identity federation abuse).",
    remediation: "Scope federated credentials to exact subjects (branch, environment, service account), protect the external system at the app's privilege level, and remove unused credentials.",
  },
  AZRoleEligible: {
    description: "The source principal is eligible (PIM) for the target directory role at tenant scope and must activate it before use. Not traversable.",
    abuse: "Activate the role through PIM when the activation requirements (MFA, justification, approval) can be met.",
    remediation: "Require approval and MFA or an authentication context for activation of privileged roles; review eligible assignments regularly.",
  },
  AZRoleApprover: {
    description: "The source user or group is a PIM approver for activations of the target directory role (from AzureHound role management policies; only roles whose activation requires approval). When approval is required but no approver is listed, the Privileged Role Administrator and Global Administrator roles are the source. Not traversable: an approver cannot approve its own request.",
    abuse: "Approve an activation request of a compromised or colluding eligible principal.",
    remediation: "Limit approvers of privileged roles to Tier Zero administrators.",
  },
  AZAppAdmin: {
    description: "The source principal holds Application Administrator scoped to the target application.",
    abuse: "Add a client secret or certificate to the application and authenticate as its service principal.",
    remediation: "Remove the scoped role assignment, or make sure the application's service principal holds no privileges beyond the assignee's.",
  },
  AZCloudAppAdmin: {
    description: "The source principal holds Cloud Application Administrator scoped to the target application.",
    abuse: "Add a client secret or certificate to the application and authenticate as its service principal.",
    remediation: "Remove the scoped role assignment, or make sure the application's service principal holds no privileges beyond the assignee's.",
  },
  AZOwner: {
    description: "The source principal holds the Azure RBAC Owner role on the target scope or resource.",
    abuse: "Full control including role assignment: run commands on VMs, read key vault contents, take over managed identities, or grant itself any role.",
    remediation: "Remove the Owner assignment or narrow its scope; use PIM for Owner on management groups and subscriptions.",
  },
  AZContributor: {
    description: "The source principal holds the Azure RBAC Contributor role on the target scope or resource (manage everything except role assignments).",
    abuse: "Run commands on VMs, deploy code to web and function apps, edit runbooks, and act as the resources' managed identities.",
    remediation: "Remove the Contributor assignment or replace it with narrower roles; scope it to the resources that need it.",
  },
  AZUserAccessAdministrator: {
    description: "The source principal holds User Access Administrator on the target scope or resource and can manage its role assignments.",
    abuse: "Grant itself Owner (or any role) on the scope and abuse it.",
    remediation: "Remove the assignment; restrict role-assignment rights with PIM and Azure RBAC conditions.",
  },
  AZKeyVaultContributor: {
    description: "The source principal holds Key Vault Contributor on the target key vault: it manages the vault, including its access policies, but has no data-plane access by default.",
    abuse: "On vaults using access policies, add an access policy granting itself access to keys, secrets and certificates.",
    remediation: "Move vaults to the Azure RBAC permission model and remove the assignment where not needed.",
  },
  AZVMContributor: {
    description: "The source principal holds Virtual Machine Contributor on the target VM.",
    abuse: "Run commands on the VM as SYSTEM or root (Run Command, custom script extension) and use its managed identity.",
    remediation: "Remove the assignment; restrict who can run commands on VMs that hold privileged identities or credentials.",
  },
  AZVMAdminLogin: {
    description: "The source principal holds Virtual Machine Administrator Login on the target VM (Entra ID sign-in as local administrator).",
    abuse: "Sign in as administrator and harvest credentials and tokens on the VM, including its managed identity.",
    remediation: "Remove the assignment; grant Virtual Machine User Login where administrative access is not needed.",
  },
  AZAvereContributor: {
    description: "The source principal holds Avere Contributor on the target VM, which includes VM management permissions.",
    abuse: "Run commands on the VM as with Virtual Machine Contributor and use its managed identity.",
    remediation: "Remove the assignment where Avere vFXT management is not required.",
  },
  AZWebsiteContributor: {
    description: "The source principal holds Website Contributor on the target web or function app.",
    abuse: "Deploy code or use the SCM (Kudu) console to execute code in the app, read its settings and use its managed identity.",
    remediation: "Remove the assignment; disable basic SCM publishing credentials and limit deployment rights on apps with privileged identities.",
  },
  AZLogicAppContributor: {
    description: "The source principal holds Logic App Contributor on the target logic app.",
    abuse: "Edit the workflow so that it acts with the logic app's managed identity or API connections.",
    remediation: "Remove the assignment; give logic app identities and connections least privilege.",
  },
  AZAutomationContributor: {
    description: "The source principal holds Automation Contributor on the target automation account.",
    abuse: "Create or edit runbooks that run as the account's managed identity and read its stored credentials and variables.",
    remediation: "Remove the assignment; give automation identities least privilege and avoid stored credentials.",
  },
  AZAKSContributor: {
    description: "The source principal holds Azure Kubernetes Service Contributor on the target cluster.",
    abuse: "Reconfigure the cluster or run commands in it to reach its workloads, secrets and identities.",
    remediation: "Remove the assignment; use Entra ID integration with Kubernetes RBAC and restrict cluster-level roles.",
  },
  AZGetKeys: {
    description: "The source principal has Get permission on the keys of the target key vault (access policy).",
    abuse: "Use or read the vault's keys, for example to decrypt data protected by them.",
    remediation: "Remove the access policy entry or move the vault to the Azure RBAC permission model with least privilege.",
  },
  AZGetSecrets: {
    description: "The source principal has Get permission on the secrets of the target key vault (access policy).",
    abuse: "Read stored secrets such as passwords, connection strings and client secrets, and use them to authenticate elsewhere.",
    remediation: "Remove the access policy entry or move the vault to the Azure RBAC permission model with least privilege.",
  },
  AZGetCertificates: {
    description: "The source principal has Get permission on the certificates of the target key vault (access policy).",
    abuse: "Retrieve certificates, including exportable private keys, and authenticate as the identities they belong to (e.g. service principals).",
    remediation: "Remove the access policy entry or move the vault to the Azure RBAC permission model with least privilege.",
  },
  AZMGApplication_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission Application.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; the azure pass derives AZMGAddSecret and AZMGAddOwner over every application and service principal of the tenant.",
    abuse: "See AZMGAddSecret: add credentials to any application or service principal and authenticate as it.",
    remediation: "Revoke the permission unless strictly required; treat its holders as Tier Zero and protect their credentials.",
  },
  AZMGAppRoleAssignment_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission AppRoleAssignment.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; derives AZMGGrantAppRoles to the tenant.",
    abuse: "See AZMGGrantAppRoles: grant itself any application permission, including RoleManagement.ReadWrite.Directory.",
    remediation: "Revoke the permission unless strictly required; treat its holders as Tier Zero.",
  },
  AZMGDirectory_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission Directory.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; derives AZMGAddMember and AZMGAddOwner over non-role-assignable groups.",
    abuse: "See AZMGAddMember: add principals to groups and inherit their access.",
    remediation: "Revoke the permission or replace it with narrower Graph permissions.",
  },
  AZMGGroup_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission Group.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; derives AZMGAddMember and AZMGAddOwner over non-role-assignable groups.",
    abuse: "See AZMGAddMember and AZMGAddOwner.",
    remediation: "Revoke the permission or replace it with narrower Graph permissions; assign privileged access only to role-assignable groups.",
  },
  AZMGGroupMember_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission GroupMember.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; derives AZMGAddMember over non-role-assignable groups.",
    abuse: "See AZMGAddMember.",
    remediation: "Revoke the permission or scope the application's use; assign privileged access only to role-assignable groups.",
  },
  AZMGRoleManagement_ReadWrite_Directory: {
    description: "The source service principal holds the Microsoft Graph application permission RoleManagement.ReadWrite.Directory (the target is the Microsoft Graph service principal). Not traversable; derives AZMGGrantRole over every directory role.",
    abuse: "See AZMGGrantRole: assign any directory role, including Global Administrator.",
    remediation: "Revoke the permission; treat its holders as Tier Zero.",
  },
  AZMGServicePrincipalEndpoint_ReadWrite_All: {
    description: "The source service principal holds the Microsoft Graph application permission ServicePrincipalEndpoint.ReadWrite.All (the target is the Microsoft Graph service principal). Not traversable; like BloodHound CE, the azure pass derives AZMGAddOwner over every service principal from it.",
    abuse: "See AZMGAddOwner.",
    remediation: "Revoke the permission unless strictly required.",
  },
  AZMGAddSecret: {
    description: "The source service principal (Application.ReadWrite.All) can add credentials to the target application or service principal.",
    abuse: "Add a client secret or certificate and authenticate as the target service principal, using its roles and permissions.",
    remediation: "Revoke Application.ReadWrite.All from the source; alert on credential additions to privileged applications.",
  },
  AZMGAddOwner: {
    description: "The source service principal can add owners to the target application, service principal or non-role-assignable group (from Application.ReadWrite.All, Directory.ReadWrite.All, Group.ReadWrite.All or ServicePrincipalEndpoint.ReadWrite.All).",
    abuse: "Make a controlled principal owner of the target, then add credentials (apps, service principals) or members (groups).",
    remediation: "Revoke the underlying Graph permission from the source; alert on owner changes of privileged objects.",
  },
  AZMGAddMember: {
    description: "The source service principal can add members to the target non-role-assignable group (from Directory.ReadWrite.All, Group.ReadWrite.All or GroupMember.ReadWrite.All).",
    abuse: "Add a controlled principal to the group and inherit its Azure RBAC and application access.",
    remediation: "Revoke the underlying Graph permission; assign privileged access only to role-assignable groups.",
  },
  AZMGGrantAppRoles: {
    description: "The source service principal holds AppRoleAssignment.ReadWrite.All and can grant any application permission in the target tenant.",
    abuse: "Grant itself a dangerous Microsoft Graph permission (e.g. RoleManagement.ReadWrite.Directory) and use it to become Global Administrator.",
    remediation: "Revoke AppRoleAssignment.ReadWrite.All; treat its holders as Tier Zero.",
  },
  AZMGGrantRole: {
    description: "The source service principal holds RoleManagement.ReadWrite.Directory and can assign the target directory role to any principal.",
    abuse: "Assign Global Administrator (or another privileged role) to a principal it controls.",
    remediation: "Revoke RoleManagement.ReadWrite.Directory; treat its holders as Tier Zero.",
  },
  AZGlobalAdmin: {
    description: "The source principal holds Global Administrator in the target tenant (directly or through a role-assignable group).",
    abuse: "Full control of Entra ID; Global Administrators can also elevate themselves to User Access Administrator over every Azure subscription.",
    remediation: "Keep Global Administrators to a few cloud-only, phishing-resistant-MFA accounts activated through PIM.",
  },
  AZPrivilegedRoleAdmin: {
    description: "The source principal holds Privileged Role Administrator in the target tenant.",
    abuse: "Assign any directory role, including Global Administrator, to itself or another principal.",
    remediation: "Treat the role as Tier Zero: few cloud-only accounts, PIM with approval, phishing-resistant MFA.",
  },
  AZPrivilegedAuthAdmin: {
    description: "The source principal holds Privileged Authentication Administrator in the target tenant.",
    abuse: "Reset the password and authentication methods of any user, including Global Administrators, and sign in as them.",
    remediation: "Treat the role as Tier Zero: few cloud-only accounts, PIM with approval, phishing-resistant MFA.",
  },
  AZResetPassword: {
    description: "The source directory role can reset the password of the target user. Global and Privileged Authentication Administrators (and Partner Tier2 Support) reach every user; User, Helpdesk, Authentication and Password Administrators only users without roles or with lesser roles (roles held at any scope count), outside role-assignable groups. Also emitted from Directory Synchronization Accounts to every synced user. A role assigned at a single-user scope reaches only that user; administrative-unit scopes grant no edges because AU membership is not collected. Holders reach the role through AZHasRole.",
    abuse: "Reset the user's password (and, where the role allows, authentication methods) and sign in as the user.",
    remediation: "Remove standing assignments of password-reset roles, use PIM, scope helpdesk roles with administrative units, and protect privileged users with role-assignable groups.",
  },
  AZAddMembers: {
    description: "The source principal can add members to the target group: Global and Privileged Role Administrators to any group; Groups, User, Intune, Knowledge and Identity Governance Administrators, Knowledge Managers and Directory Writers to non-role-assignable groups. For a role assigned at a single-group scope the source is the scoped role node and the target only that group.",
    abuse: "Add a controlled principal to the group and inherit its roles, Azure RBAC and application access.",
    remediation: "Remove standing assignments of these roles; grant privileged access only through role-assignable groups.",
  },
  AZAddSecret: {
    description: "The source directory role (Application Administrator or Cloud Application Administrator, tenant-wide, or scoped to the target service principal) can add credentials to the target application or service principal. Holders reach the role through AZHasRole. Assignments scoped to one application are AZAppAdmin / AZCloudAppAdmin instead.",
    abuse: "Add a client secret or certificate to the target and authenticate as its service principal.",
    remediation: "Use PIM for application administration roles; keep privileged service principals few and monitor credential additions.",
  },
  AZAddOwner: {
    description: "The source directory role (Hybrid Identity Administrator, Partner Tier1 / Tier2 Support or Directory Synchronization Accounts) can add owners to the target application or service principal. Holders reach the role through AZHasRole.",
    abuse: "Make a controlled principal owner of the target, add credentials and authenticate as its service principal.",
    remediation: "Remove standing assignments of these roles; alert on owner changes of privileged applications.",
  },
  AZExecuteCommand: {
    description: "The source principal holds Intune Administrator and the target is a Windows device in the same tenant (or the source is an Intune Administrator role scoped to that device).",
    abuse: "Deploy a script or application through Intune that runs as SYSTEM on the device, and harvest credentials of its users.",
    remediation: "Treat Intune Administrator as highly privileged: PIM, multi-admin approval for script deployment, and separate devices for Tier Zero administrators.",
  },
  SyncedToEntraUser: {
    description: "The AD user is synchronised by Entra Connect to the target Entra ID user (matched by onPremisesSecurityIdentifier or onPremisesImmutableId).",
    abuse: "With password hash sync or pass-through authentication the on-premises password is the cloud password: control of the AD user is control of the Entra user.",
    remediation: "Keep privileged Entra roles on cloud-only accounts; protect synced accounts with MFA and Conditional Access.",
  },
  SyncedToADUser: {
    description: "The Entra ID user is the synchronised copy of the target AD user.",
    abuse: "With password writeback enabled, a cloud password reset changes the on-premises password.",
    remediation: "Disable password writeback for privileged accounts and keep privileged AD accounts out of sync scope.",
  },
  WriteGPLink: {
    description: "The source principal can write the gPLink attribute of the target domain or OU.",
    abuse: "Link a GPO it controls to the scope and run code on, or change settings for, every user and computer in it (GPO abuse). No GPO is needed with default settings: a gPLink can point at a policy the attacker hosts, using a computer account it may create (ms-DS-MachineAccountQuota) and a DNS record any user may add (the OUned technique), which is why the edge counts on its own.",
    remediation: "Restrict write access to gPLink on scopes that contain Tier Zero objects to Tier Zero administrators; alert on gPLink changes.",
  },
  CoerceToTGT: {
    description: "The source account is enabled, trusted for unconstrained delegation and not a domain controller (those always are; DCFor covers them). Any principal of the target domain that authenticates to it forwards a TGT. Within a forest (and across trusts with TGT delegation enabled) every domain whose DCs can be coerced is a target.",
    abuse: "Coerce a domain controller of the target domain (PrinterBug / PetitPotam / DFSCoerce) to authenticate to the host, extract the DC's TGT from memory and DCSync.",
    remediation: "Replace unconstrained delegation with constrained or resource-based delegation (never on a domain controller); disable the Print Spooler on DCs; add privileged accounts to Protected Users.",
  },
  SameForestTrust: {
    description: "The source domain trusts the target domain, and both are in the same forest (parent-child, tree-root or shortcut trust). The forest, not the domain, is the security boundary: SID filtering does not apply inside a forest.",
    abuse: "Control of any domain in the forest yields the forest: forge a ticket with the Enterprise Admins SID in its SID history (ExtraSids) or coerce a DC of the other domain to an unconstrained delegation host.",
    remediation: "Not removable. Treat every domain in the forest as one Tier Zero; split security boundaries into separate forests.",
  },
  CrossForestTrust: {
    description: "The source domain trusts the target domain across a forest (forest or external trust). Principals of the target domain can access resources in the source domain. Not traversable by itself.",
    abuse: "No direct abuse; see SpoofSIDHistory and AbuseTGTDelegation for the configurations that make a cross-forest trust exploitable.",
    remediation: "Keep SID filtering (quarantine) and selective authentication enabled; disable TGT delegation across the trust.",
  },
  SpoofSIDHistory: {
    description: "The target domain trusts the source domain across a forest without SID filtering, so SIDs in a ticket's SID history are honoured. (Inside a forest there is no SID filtering at all; SameForestTrust covers that case.)",
    abuse: "With control of the source domain, forge a referral ticket whose SID history carries a privileged SID of the target domain (across forests: RID >= 1000 only).",
    remediation: "Enable SID filtering on the trust: `netdom trust <trusting> /domain:<trusted> /quarantine:yes` (external) or `/enablesidhistory:no` (forest).",
  },
  AbuseTGTDelegation: {
    description: "The source domain trusts the target domain across a forest, and the target domain allows TGT delegation over that trust, so its principals forward their TGTs to unconstrained delegation hosts in the source domain.",
    abuse: "From the source domain, coerce a DC of the target domain to authenticate to an unconstrained delegation host (every DC qualifies) and capture its TGT.",
    remediation: "Disable TGT delegation on the trusted (target) side: `netdom trust <trusted> /domain:<trusting> /EnableTGTDelegation:no`.",
  },
  SyncedToEntraGroup: {
    description: "The AD group is synchronised to the target Entra ID group. Its members are members of the cloud group.",
    abuse: "Add a principal to the AD group (AddMember, GenericAll, ...) and it inherits the cloud group's roles and resource access after the next sync cycle.",
    remediation: "Do not grant Entra roles or privileged Azure RBAC to synced groups; use cloud-only role-assignable groups.",
  },
  SyncedToADGroup: {
    description: "The Entra ID group is the synchronised copy of the target AD group. Membership is mastered on-premises, so this is informational and not traversable.",
    abuse: "None by itself.",
    remediation: "Informational.",
  },
  SeamlessSSO: {
    description: "The AZUREADSSOACC computer account holds the Kerberos key Entra ID uses for Seamless SSO. The edge points to every synced Entra user of the account's AD domain.",
    abuse: "With the account's NT hash or AES key (DCSync, or control of the object), forge a Kerberos service ticket for any synced user and exchange it at Entra ID for a sign-in as that user.",
    remediation: "Treat AZUREADSSOACC as Tier Zero, roll its Kerberos decryption key regularly (Update-AzureADSSOForest), and disable Seamless SSO where it is not required.",
  },
  EntraConnectCredentials: {
    description: "The source computer runs Entra Connect (AAD Connect) and stores the credentials of the target sync account: MSOL_* in AD (replication rights) or Sync_* in Entra ID (Directory Synchronization Accounts).",
    abuse: "As local administrator of the server, decrypt the ADSync configuration (e.g. AADInternals Get-AADIntSyncCredentials) to obtain both accounts' passwords.",
    remediation: "Treat the Entra Connect server as Tier Zero: restrict local administrators, keep it on a Tier Zero network segment, and monitor the ADSync database.",
  },
  AZScopedTo: {
    description: "The source is a scoped role node (a directory role assigned at an administrative unit, application or single-object scope) and the target is its scope. Informational and not traversable: the rights the scope allows are separate edges from the scoped role node; administrative units appear as untyped nodes because their membership is not collected.",
    abuse: "None by itself. Holders of the scoped role (AZHasRole to the source) act on the scope's objects; for an administrative unit, on its members (not modelled).",
    remediation: "Review scoped assignments like tenant-wide ones; keep privileged users out of administrative units managed by lower-tier administrators, or use restricted management administrative units.",
  },
  HasTrustKeys: {
    description: "The source domain trusts the domain of the target user, which is the trust account the trusted domain keeps for that trust (named after the source domain's NetBIOS name, e.g. CORP$). The trusting domain stores the same key (the trust key) in its trusted domain object.",
    abuse: "With administrative access to a DC of the source domain, dump the trust key (mimikatz lsadump::trust /patch, the [ Out ] key) and request a TGT as the trust account in the target domain with its RC4 key. This gives an authenticated foothold in the trusted domain (Kerberos network logons only).",
    remediation: "Treat every domain that trusts another as able to authenticate into it; protect DCs of trusting domains as Tier Zero, rotate trust keys after compromise (netdom trust /resetOneSide) and alert on logons by trust accounts (event 4768 / 4624).",
  },
  CanProgram: {
    description: "The source can change the logic, configuration or firmware of the target controller (PLC, RTU, safety controller, drive): typically an engineering workstation running the vendor's programming software, or an account with programming rights in it. Not collected from AD; supplied as OpenGraph from an OT asset inventory (docs/OT.md).",
    abuse: "Control of the source (local admin or a logon on the engineering workstation, or the programming account) lets an attacker download modified logic or firmware to the controller, change setpoints or stop the process (MITRE ATT&CK for ICS: Modify Controller Tasking, Program Download).",
    remediation: "Limit which workstations and accounts can program each controller; keep engineering workstations out of IT administration (no IT admin groups as local admins, no IT admin logons), require the controller's key switch or password for downloads, and monitor program changes.",
  },
  CoerceAndRelayNTLMToSMB: {
    description: "Any authenticated user can coerce the target computer to authenticate over NTLM and relay it over SMB to another computer where the target computer's account is a local administrator and SMB signing is not required. The target computer does not restrict outgoing NTLM.",
    abuse: "Coerce the computer (PetitPotam, PrinterBug, DFSCoerce) and relay the authentication with ntlmrelayx to SMB on the host it administers; this gives local administrator on that host.",
    remediation: "Require SMB signing on every host (Microsoft network server: Digitally sign communications (always)); remove computer accounts from other hosts' local Administrators; restrict outgoing NTLM.",
  },
  CoerceAndRelayNTLMToLDAP: {
    description: "Any authenticated user can coerce the target computer to authenticate over HTTP (the WebClient service is running, so WebDAV coercion yields NTLM without signing) and relay it to LDAP on a domain controller of its domain that does not require LDAP signing. The computer does not restrict outgoing NTLM.",
    abuse: "Coerce over WebDAV (for example PetitPotam with a \\\\host@80\\x path) and relay to LDAP to write shadow credentials (msDS-KeyCredentialLink) or resource-based constrained delegation on the computer account, then take it over.",
    remediation: "Require LDAP signing on every DC (Domain controller: LDAP server signing requirements = Require signing); stop and disable the WebClient service where WebDAV is not needed; restrict outgoing NTLM.",
  },
  CoerceAndRelayNTLMToLDAPS: {
    description: "Any authenticated user can coerce the target computer to authenticate over HTTP (WebClient running) and relay it to LDAPS on a domain controller of its domain that does not enforce channel binding (Extended Protection for Authentication). The computer does not restrict outgoing NTLM.",
    abuse: "Coerce over WebDAV and relay to LDAPS (signing is not checked over TLS) to write shadow credentials or resource-based constrained delegation on the computer account.",
    remediation: "Set LDAP server channel binding token requirements to Always on every DC; disable the WebClient service where it is not needed; restrict outgoing NTLM.",
  },
  CoerceAndRelayNTLMToADCS: {
    description: "Any authenticated user can coerce the target computer to authenticate over NTLM and relay it to web enrollment on an enterprise CA that accepts NTLM over HTTP, or over HTTPS without Extended Protection (ESC8). The computer can enroll in an authentication template the CA publishes without manager approval, the CA is trusted for NTAuth in the source's domain, and the computer does not restrict outgoing NTLM.",
    abuse: "Coerce the computer (PetitPotam, PrinterBug, DFSCoerce), relay to /certsrv/ (ntlmrelayx --adcs), obtain a certificate for the computer account and authenticate as it; for a DC this leads to DCSync.",
    remediation: "Disable HTTP on web enrollment and CES endpoints, require HTTPS with Extended Protection for Authentication, or remove web enrollment; restrict outgoing NTLM from servers and DCs.",
  },
  CoerceAndRelayNTLMToADCSRPC: {
    description: "Any authenticated user can coerce the target computer to authenticate over NTLM and relay it to the RPC enrollment interface of an enterprise CA that does not enforce request encryption (IF_ENFORCEENCRYPTICERTREQUEST off, ESC11). The computer can enroll in an authentication template the CA publishes without manager approval, and it does not restrict outgoing NTLM.",
    abuse: "Coerce the computer and relay to the CA's ICertPassage RPC interface (ntlmrelayx -t rpc://<ca> -rpc-mode ICPR), then authenticate with the issued computer certificate.",
    remediation: "Enable request encryption (certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST) and restart the CA; restrict outgoing NTLM.",
  },
  ADCSESC16: {
    description: "An enterprise CA trusted for NTAuth allows requester-specified SANs (EDITF_ATTRIBUTESUBJECTALTNAME2) and has the SID security extension (1.3.6.1.4.1.311.25.2) disabled for every certificate it issues. The source principal can enroll (template and CA) in an authentication template published by it without manager approval.",
    abuse: "Request a certificate with a privileged user's UPN (and, under full enforcement, a SID URL) in the SAN; the CA issues it without the SID security extension, so the certificate authenticates as that user.",
    remediation: "Remove 1.3.6.1.4.1.311.25.2 from the CA's DisableExtensionList, clear EDITF_ATTRIBUTESUBJECTALTNAME2 (certutil -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2) and restart the CA; enforce strong certificate binding on DCs.",
  },
  WriteAltSecurityIdentities: {
    description: "The source principal can write altSecurityIdentities on the target user or computer (ESC14 scenario A).",
    abuse: "Add an explicit certificate mapping (X509IssuerSerialNumber, X509SKI or X509SHA1PublicKey) of a certificate the attacker holds, then authenticate as the target with PKINIT or Schannel.",
    remediation: "Remove write access to altSecurityIdentities from principals that do not administer the account; review altSecurityIdentities values on privileged accounts.",
  },
  DCFor: {
    description: "The source computer is a domain controller of the target domain. Control of a DC is control of the domain.",
    abuse: "With administrative access to the DC, dump the domain's secrets (ntds.dit, DCSync) or forge tickets with the krbtgt key.",
    remediation: "Treat every DC as Tier Zero: restrict local and remote logons to Tier Zero administrators.",
  },
  DumpSMSAPassword: {
    description: "The target standalone managed service account (sMSA) is installed on the source computer (msDS-HostServiceAccount). The computer stores the account's password as an LSA secret.",
    abuse: "With administrative access to the computer, read the sMSA password from the LSA secrets (mimikatz lsadump::secrets) and act as the account.",
    remediation: "Treat the host as at least as privileged as the account; do not grant sMSAs privileges beyond the service they run; prefer gMSAs with a tightly scoped PrincipalsAllowedToRetrieveManagedPassword.",
  },
  ClaimSpecialIdentity: {
    description: "Membership of the target special identity is decided when a principal authenticates, not by a member list, so any authenticated principal (the source) can obtain it: for example Network (S-1-5-2), This Organization (S-1-5-15), NTLM Authentication (S-1-5-64-10), Schannel Authentication (S-1-5-64-14) or Key Trust (S-1-18-4). Every enabled user and computer also gets the edge to its domain's Authenticated Users (S-1-5-11), and Authenticated Users to Everyone (S-1-1-0): these broad identities have no member list either. From Everyone, the edge points to the domain's Guest account when it is enabled.",
    abuse: "Authenticate in the way that adds the identity to the token (over the network, with NTLM, with a certificate over Schannel, with shadow credentials over PKINIT) and use the rights granted to it; log on as Guest when it is enabled.",
    remediation: "Do not grant rights to special identities; remove such ACEs and keep the Guest account disabled.",
  },
  ProtectAdminGroups: {
    description: "The source AdminSDHolder container's security descriptor is copied onto the target protected object (adminsdholderprotected) by the ProtectAdminGroups task on the PDC emulator, by default every hour. Not traversable: the change applies only on the next run.",
    abuse: "Write access to AdminSDHolder (Owns, WriteOwner, WriteDacl) grants rights that spread to every protected account and group within the hour, a common persistence technique.",
    remediation: "Treat AdminSDHolder as Tier Zero, review its DACL for non-default entries, and monitor changes to it (event 5136).",
  },
  SQLAdmin: {
    description: "The source account runs a Microsoft SQL Server instance on the target computer (an MSSQLSvc service principal name for the host is registered on the account). By default the service account is sysadmin of the instance.",
    abuse: "Log on to the instance as the service account, read every database, and run operating system commands through SQL Server (xp_cmdshell, agent jobs, CLR) as the service account.",
    remediation: "Run SQL Server as a gMSA or virtual account, remove the service account's sysadmin membership where possible, and protect the account at the tier of the data it serves.",
  },
  ADCSESC5: {
    description: "The source principal controls (GenericAll, GenericWrite, WriteDacl, WriteOwner or ownership) both a root CA object trusted for the target domain (CN=Certification Authorities) and the domain's NTAuth store (NTAuthCertificates), and an enterprise CA issues logon certificates for the domain.",
    abuse: "Create a self-signed CA certificate, add it to the root CA object's cACertificate and to the NTAuth store; once DCs pick up the change (Group Policy refresh, up to about 8 hours) forge a certificate for any user with that CA (certipy forge) and authenticate with PKINIT.",
    remediation: "Restrict write access on the objects under CN=Public Key Services,CN=Services,CN=Configuration to Tier Zero PKI administrators, and alert on changes to cACertificate on root CA objects and the NTAuth store.",
  },
  ADCSESC15: {
    description: "The source principal can enroll (template and CA) in a schema version 1 template published without manager approval that lets the requester supply the subject, on an enterprise CA trusted for the domain. Drawn only when the ingest setting says CAs lack the November 2024 update (CVE-2024-49019): the data cannot show whether a CA is patched.",
    abuse: "Request a certificate from the template with the Client Authentication application policy and a privileged user's UPN and SID in the subject alternative name (certipy req -application-policies) and authenticate as that user over Schannel (LDAPS); or request the Certificate Request Agent policy instead and use it to enroll on behalf of the user in another template, then authenticate with PKINIT.",
    remediation: "Install the November 2024 (or later) cumulative update on every CA; duplicate the template as version 2+ and unpublish the version 1 original, or clear 'Supply in the request' and restrict enrollment.",
  },
  AZCAIncludes: {
    description: "The Conditional Access policy targets the principal: a user, a group (its members, nested ones included), a directory role (its holders) or, pointing at the tenant, all users.",
    abuse: "Informational: which sign-ins the policy governs.",
    remediation: "Informational.",
  },
  AZCAExcludes: {
    description: "The Conditional Access policy leaves the principal out: a user, a group's members or a role's holders. Exclusions win over inclusions.",
    abuse: "An excluded account signs in without the policy's controls; with a policy requiring MFA, a stolen or reset password is enough.",
    remediation: "Keep exclusions to break-glass accounts that are monitored, have strong credentials and hold no standing privileged role besides Global Administrator for emergencies.",
  },
  AZMFAEnforced: {
    description: "Derived: the enabled Conditional Access policy requires MFA (or an authentication strength) or blocks sign-in for every cloud app, with no location, platform, device, risk or client-app condition that could leave a sign-in uncovered, and the user is included and not excluded (holders of an eligible role count once they activate it).",
    abuse: "Informational: a password alone does not sign this user in. Paths that end in resetting or stealing the user's password still need a second factor or a session token.",
    remediation: "Informational.",
  },
  AZDelegatedGrant: {
    description: "The client application (service principal) holds delegated permissions (OAuth2 scopes) described by the grant node: it acts as the signed-in user with those scopes.",
    abuse: "Whoever controls the application (owners, holders of AZAddSecret / AZAddOwner) receives tokens with these scopes each time a consenting user signs in to it, and can lure users into doing so.",
    remediation: "Review consented applications regularly, remove unused grants, allow user consent only to verified publishers for low-impact permissions, and require admin consent workflows.",
  },
  AZGrantTo: {
    description: "The delegated permission grant is for this resource API (for example Microsoft Graph or Exchange Online).",
    abuse: "Informational.",
    remediation: "Informational.",
  },
  AZConsentFor: {
    description: "Who the delegated permissions apply to: one user (that user consented, or an admin consented on their behalf) or, pointing at the tenant, every user (admin consent for the organisation).",
    abuse: "With admin consent for the organisation, any user who signs in to the application gives it the granted access to their data, or to the directory for privileged scopes held by an administrator.",
    remediation: "Revoke grants that are not needed (Remove-MgOauth2PermissionGrant) and prefer per-user consent for broad scopes.",
  },
  SCCM_AdminsReplicatedTo: {
    description: "Administrative data (admin users, role and scope assignments) of the source site replicates to the target site: a central administration site and its primaries in both directions, a primary to its secondaries.",
    abuse: "An administrator added at one site is an administrator everywhere the data replicates. Control of one site's RBAC is control of the hierarchy.",
    remediation: "Treat every site in a hierarchy as one security boundary: the same Tier Zero protection for all site servers, SMS Providers and site databases.",
  },
  SCCM_AllPermissions: {
    description: "The source SCCM administrator holds Full Administrator with the All scope on All Systems and All Users and User Groups: unrestricted control of the target site.",
    abuse: "Deploy applications, scripts or task sequences to any client, read stored credentials, and change RBAC to add more administrators.",
    remediation: "Keep Full Administrator with the All scope to a few Tier Zero accounts; give everyone else built-in or custom roles limited to specific collections.",
  },
  SCCM_ApplicationAdministrator: {
    description: "The source SCCM administrator holds Application Administrator on a collection containing the target client device.",
    abuse: "Create an application or package whose installer is attacker-controlled and deploy it to the device; it runs as SYSTEM on the client.",
    remediation: "Scope application deployment rights to collections of the administrator's own tier; never let lower-tier admins deploy to collections that contain servers of a higher tier.",
  },
  SCCM_ApplicationAuthor: {
    description: "The source SCCM administrator holds Application Author on a collection containing the target client device. Not traversable: authors can create and change applications but not deploy them.",
    abuse: "Change an application that someone else deploys (for example a required deployment to the device) so that its next run executes attacker code.",
    remediation: "Review who can author applications that higher-tier admins deploy; require change control for applications deployed to servers.",
  },
  SCCM_AssignAllPermissions: {
    description: "The source can write SCCM's administrative data directly and so grant itself Full Administrator on the target site: an SMS Provider host, or the site database (through code run in the database).",
    abuse: "From the SMS Provider (local admin, or relayed site server authentication to the AdminService) or with db_owner on the site database, insert a new Full Administrator and take over the site.",
    remediation: "Treat SMS Provider hosts and the site database server as Tier Zero: restrict local administrators and sysadmin, require SMB signing and Extended Protection, and block NTLM where possible.",
  },
  SCCM_CoerceAndRelayToAdminService: {
    description: "Any authenticated user (the source group) can make the site server authenticate with NTLM and relay that to the AdminService of an SMS Provider, which accepts it as the site server: control of the target site.",
    abuse: "Coerce the site server (PetitPotam, PrinterBug and similar), relay to the AdminService REST API, and add a Full Administrator.",
    remediation: "Require Extended Protection for Authentication on the SMS Provider's IIS, upgrade to a version whose AdminService rejects NTLM, and restrict outbound NTLM from site servers.",
  },
  SCCM_CoerceAndRelayToSMB: {
    description: "Any authenticated user (the source group) can make a site server authenticate with NTLM and relay it over SMB to the target site system, which does not require SMB signing and has the site server as a local administrator.",
    abuse: "Coerce the site server and relay to the target's SMB to run code as local administrator (for example through the service control manager).",
    remediation: "Require SMB signing on all site systems, restrict outbound NTLM from site servers, and turn off the services that coercion relies on where possible.",
  },
  SCCM_ComplianceSettingsManager: {
    description: "The source SCCM administrator holds Compliance Settings Manager on a collection containing the target client device.",
    abuse: "Create a configuration item with a script setting (or remediation script) and deploy it in a baseline; the script runs as SYSTEM on the device.",
    remediation: "Scope compliance settings rights to the administrator's own tier; restrict who can deploy baselines with script settings to servers.",
  },
  SCCM_Contains: {
    description: "The target collection, security role or administrator object belongs to the source site.",
    abuse: "Control of the site gives control of the objects it holds: change collection membership, role definitions or admin assignments.",
    remediation: "Protect the site as a whole; there is nothing to fix on this edge itself.",
  },
  SCCM_FullAdministrator: {
    description: "The source SCCM administrator holds Full Administrator on a collection containing the target client device.",
    abuse: "Deploy an application, script or task sequence to the device, or use its remote tools; code runs as SYSTEM on the client.",
    remediation: "Keep Full Administrator to Tier Zero accounts; build separate collections per tier and scope other administrators to their own tier's collections only.",
  },
  SCCM_HasADLastLogonUser: {
    description: "The target user was the last one AD recorded signing in to the source client device. Weaker evidence of a future session than a current logon.",
    abuse: "Wait for or trigger the user's next sign-in on the controlled device and take their credentials.",
    remediation: "Keep privileged accounts off lower-tier devices (logon restrictions, Authentication Policy Silos).",
  },
  SCCM_HasClient: {
    description: "The target device is a client of the source site.",
    abuse: "Whoever controls the site can deploy code to all of its clients, so control of the site is control of every managed device.",
    remediation: "Do not manage Tier Zero servers (domain controllers, PKI) from a site that lower tiers administer; use a dedicated hierarchy or another tool for them.",
  },
  SCCM_HasCurrentUser: {
    description: "The target user is logged on to the source client device, as SCCM reports it.",
    abuse: "With administrative control of the device, take the user's credentials from memory, like a HasSession edge.",
    remediation: "Keep privileged accounts off lower-tier devices; add them to Protected Users and enable Credential Guard.",
  },
  SCCM_HasMember: {
    description: "The target device, user or group is a member of the source collection. Informational and not traversable.",
    abuse: "None by itself; administrators scoped to the collection manage its members.",
    remediation: "Keep collections tier-pure: a collection that mixes tiers lets its administrators reach the higher tier.",
  },
  SCCM_HasNetworkAccessAccount: {
    description: "The source site uses the target AD account as its network access account, whose password is delivered to every client.",
    abuse: "Recover the password from any client (local admin on the device, or by registering a fake client with the management point) and use the account.",
    remediation: "Remove network access accounts and use Enhanced HTTP; if one must stay, give it no rights beyond reading the content shares.",
  },
  SCCM_HasPrimaryUser: {
    description: "The target user is the primary user of the source client device (SCCM user device affinity). They usually sign in there, but not necessarily now.",
    abuse: "Wait for or trigger the user's next sign-in on the controlled device and take their credentials.",
    remediation: "Do not give privileged accounts device affinity with lower-tier devices; use separate admin accounts and privileged access workstations.",
  },
  SCCM_HasStoredAccount: {
    description: "The source site stores the password of the target AD account: a client push, network access, task sequence, discovery or other account configured in SCCM.",
    abuse: "With control of the site (Full Administrator, the SMS Provider, the site database or the site server), decrypt the stored password and use the account.",
    remediation: "Give each SCCM account only the rights it needs (no Domain Admins for client push), prefer Enhanced HTTP over network access accounts, and remove accounts that are no longer used.",
  },
  SCCM_IsAssigned: {
    description: "The source SCCM administrator is assigned the target security role or collection scope. Informational and not traversable: the effective rights are the role edges to client devices.",
    abuse: "None by itself.",
    remediation: "Review assignments when reviewing the role edges they produce.",
  },
  SCCM_IsMappedTo: {
    description: "The source AD user or group is the target SCCM administrator: its rights in SCCM are the target's.",
    abuse: "Compromise the AD account (or join the group) to act as the SCCM administrator.",
    remediation: "Protect SCCM administrators at the tier of the devices they manage; prefer individual accounts to groups, and keep the groups' membership small.",
  },
  SCCM_LocalAdminRequired: {
    description: "The source site server needs local administrator rights on the target site system (or child secondary site server) for SCCM to work.",
    abuse: "Control of the site server gives local admin on the other site systems through its computer account (for example over SMB, or by relaying its authentication).",
    remediation: "Accept the dependency and protect every site system at the same tier as the site server; require SMB signing on all of them.",
  },
  SCCM_OperationsAdministrator: {
    description: "The source SCCM administrator holds Operations Administrator on a collection containing the target client device: every right except security administration.",
    abuse: "Deploy applications, scripts or task sequences to the device, or use its remote tools; code runs as SYSTEM on the client.",
    remediation: "Treat Operations Administrator like Full Administrator for tiering; scope it to collections of the administrator's own tier.",
  },
  SCCM_OSDManager: {
    description: "The source SCCM administrator holds Operating System Deployment Manager on a collection containing the target client device.",
    abuse: "Deploy a task sequence with a Run Command Line step (or a modified boot image) to the device; it runs as SYSTEM.",
    remediation: "Scope OS deployment rights to build and workstation collections; never deploy task sequences to collections that contain Tier Zero servers.",
  },
  SCCM_SameHostAs: {
    description: "The source and target are the same machine: the AD computer and its SCCM client record.",
    abuse: "Control of either is control of the other.",
    remediation: "Nothing to fix on the edge; it ties SCCM data to the AD graph.",
  },
  SCCM_SecurityAdministrator: {
    description: "The source SCCM administrator holds Security Administrator on a collection containing the target client device, and can change role and scope assignments.",
    abuse: "Assign itself (or another account) Full Administrator over the device's collection, then deploy code to the device.",
    remediation: "Limit Security Administrator to Tier Zero accounts and alert on RBAC changes in the site.",
  },
  MSSQL_AddMember: {
    description: "The source principal can add members to the target server or database role (ALTER on the role, or ALTER ANY SERVER / DATABASE ROLE for user-defined roles).",
    abuse: "Add a principal the attacker controls to the role and use its permissions.",
    remediation: "Restrict role management to administrators and monitor role membership changes.",
  },
  MSSQL_Alter: {
    description: "The source principal holds ALTER on the target role, login or database. Not traversable: the usable routes are MSSQL_AddMember and MSSQL_ChangePassword.",
    abuse: "See the specific edges.",
    remediation: "Revoke ALTER grants that are not required.",
  },
  MSSQL_AlterAnyAppRole: {
    description: "The source principal holds ALTER ANY APPLICATION ROLE on the target database. Not traversable.",
    abuse: "Change an application role's password and activate it to use its permissions.",
    remediation: "Limit ALTER ANY APPLICATION ROLE to database administrators.",
  },
  MSSQL_AlterAnyDBRole: {
    description: "The source principal holds ALTER ANY ROLE on the target database. Not traversable: the usable routes are MSSQL_AddMember edges.",
    abuse: "Add members to user-defined database roles.",
    remediation: "Limit ALTER ANY ROLE to database administrators.",
  },
  MSSQL_AlterAnyLogin: {
    description: "The source principal holds ALTER ANY LOGIN on the target instance. Not traversable: the usable routes are MSSQL_ChangePassword edges.",
    abuse: "Reset passwords of SQL logins that are not sysadmin.",
    remediation: "Limit ALTER ANY LOGIN to instance administrators.",
  },
  MSSQL_AlterAnyServerRole: {
    description: "The source principal holds ALTER ANY SERVER ROLE on the target instance. Not traversable: the usable routes are MSSQL_AddMember edges.",
    abuse: "Add members to user-defined server roles it can change.",
    remediation: "Limit ALTER ANY SERVER ROLE to instance administrators.",
  },
  MSSQL_ChangeOwner: {
    description: "The source principal can take ownership of the target role or database (TAKE OWNERSHIP, or CONTROL) and then control it.",
    abuse: "ALTER AUTHORIZATION ON the target TO the attacker's principal, then add members or change permissions.",
    remediation: "Revoke TAKE OWNERSHIP and CONTROL grants that are not required.",
  },
  MSSQL_ChangePassword: {
    description: "The source principal can reset the password of the target SQL login (ALTER ANY LOGIN, or ALTER on the login).",
    abuse: "Set a new password and sign in as the login (mixed-mode authentication must be on).",
    remediation: "Restrict ALTER ANY LOGIN to instance administrators; prefer Windows logins and turn off mixed mode where possible.",
  },
  MSSQL_CoerceAndRelayToMSSQL: {
    description: "Any authenticated user (the source group) can make a computer that has the target login authenticate with NTLM and relay that to the SQL Server instance, which does not require Extended Protection.",
    abuse: "Coerce the computer (for example the site server, which is sysadmin on the site database) and relay to SQL Server to sign in as its login.",
    remediation: "Turn on Extended Protection (Required) and force encryption on SQL Server, restrict outbound NTLM from servers, and avoid sysadmin logins for computer accounts.",
  },
  MSSQL_Connect: {
    description: "The source principal holds CONNECT on the target instance or database. Not traversable.",
    abuse: "None by itself.",
    remediation: "Revoke CONNECT for principals that do not need the instance or database.",
  },
  MSSQL_ConnectAnyDatabase: {
    description: "The source principal can connect to every database on the target instance. Not traversable.",
    abuse: "Read metadata and data in every database where guest or public have rights.",
    remediation: "Grant CONNECT ANY DATABASE only to monitoring or administration logins.",
  },
  MSSQL_Contains: {
    description: "The source server or database contains the target (a database, login, role or database user).",
    abuse: "Control of the container gives control of what it contains.",
    remediation: "Nothing to fix on the edge; protect the container.",
  },
  MSSQL_Control: {
    description: "The source principal holds CONTROL on the target login, role or user. Not traversable: the usable routes are the specific edges (MSSQL_ExecuteAs, MSSQL_AddMember, MSSQL_ChangePassword, MSSQL_ChangeOwner).",
    abuse: "See the specific edges.",
    remediation: "Revoke CONTROL grants that are not required.",
  },
  MSSQL_ControlDB: {
    description: "The source principal has CONTROL on the target database (for example db_owner): full control of the database.",
    abuse: "Read and change all data; on a TRUSTWORTHY database owned by a privileged login, escalate to that login (MSSQL_ExecuteAsOwner).",
    remediation: "Limit db_owner, keep TRUSTWORTHY off, and have databases owned by a disabled low-privilege login.",
  },
  MSSQL_ControlServer: {
    description: "The source principal has CONTROL SERVER on the target instance (for example the sysadmin role): full control of the instance.",
    abuse: "Do anything on the instance, including running commands on the host (MSSQL_ExecuteOnHost).",
    remediation: "Limit sysadmin and CONTROL SERVER to the instance's administrators, at the tier of the data it holds.",
  },
  MSSQL_ExecuteAs: {
    description: "The source principal can impersonate the target login or user (IMPERSONATE, or IMPERSONATE ANY LOGIN on the server).",
    abuse: "EXECUTE AS LOGIN (or USER) = the target and use its rights.",
    remediation: "Revoke IMPERSONATE grants that are not required; never grant it on privileged logins.",
  },
  MSSQL_ExecuteAsOwner: {
    description: "Control of the source database runs code as the login that owns it, because the database is TRUSTWORTHY; the owner has high server rights.",
    abuse: "Create a stored procedure WITH EXECUTE AS OWNER in the database and run server-level commands as the owner (often sysadmin).",
    remediation: "Turn TRUSTWORTHY off (ALTER DATABASE ... SET TRUSTWORTHY OFF) unless required, and change the owner to a low-privilege login.",
  },
  MSSQL_ExecuteOnHost: {
    description: "Control of the source SQL Server instance runs operating system commands on the target host, as the SQL Server service account (xp_cmdshell, SQL Agent jobs, CLR, OLE automation).",
    abuse: "As sysadmin, enable xp_cmdshell or create an Agent job; with the service account's impersonation privilege, escalate to SYSTEM on the host.",
    remediation: "Run SQL Server as a low-privilege virtual or managed service account, keep xp_cmdshell disabled, and limit sysadmin to the instance's tier.",
  },
  MSSQL_GetAdminTGS: {
    description: "The source AD account runs the target SQL Server instance, and some domain principal is sysadmin on it. A forged service ticket for that principal gives control of the instance.",
    abuse: "Crack or steal the service account's key, forge a service ticket for the sysadmin principal, and take over the instance.",
    remediation: "Run SQL Server as a group managed service account and keep domain principals out of sysadmin where possible.",
  },
  MSSQL_GetTGS: {
    description: "The source AD account runs the SQL Server instance of the target login. Knowing its password or key, one can forge a Kerberos service ticket to the instance for any domain user (silver ticket) and sign in as the login.",
    abuse: "Crack or steal the service account's key (Kerberoasting when it has a weak password), forge a ticket for a domain user who has the login, and use the instance as them.",
    remediation: "Run SQL Server as a group managed service account (long random passwords), or rotate the service account's password regularly and make it long.",
  },
  MSSQL_GrantAnyDBPermission: {
    description: "The source principal is a member of db_securityadmin (or equivalent) on the target database and can grant database permissions.",
    abuse: "Grant CONTROL on the database to a controlled user, or add it to db_owner where allowed.",
    remediation: "Treat db_securityadmin like db_owner: limit and review its membership.",
  },
  MSSQL_GrantAnyPermission: {
    description: "The source principal is a member of securityadmin (or equivalent) on the target instance and can grant server permissions.",
    abuse: "Grant CONTROL SERVER (or IMPERSONATE ANY LOGIN) to a controlled login and take over the instance.",
    remediation: "Treat securityadmin as sysadmin: limit and review its membership.",
  },
  MSSQL_HasDBScopedCred: {
    description: "The source database holds a database scoped credential with the password of the target AD account. Possible: the stored password may be out of date.",
    abuse: "With control of the database, use the credential for external data access to act as the AD account.",
    remediation: "Remove database scoped credentials that are not needed and give the stored accounts no rights beyond the data source they reach.",
  },
  MSSQL_HasLogin: {
    description: "The source AD principal has the target login on the SQL Server instance (a Windows login for the account or a group it belongs to).",
    abuse: "Sign in to the instance as the principal; the login's rights apply.",
    remediation: "Grant logins to groups that match the data's tier and remove logins for accounts that do not need database access.",
  },
  MSSQL_HasMappedCred: {
    description: "The source login is mapped to a SQL Server credential that stores the password of the target AD account. Possible: the stored password may be out of date.",
    abuse: "As the login (or as sysadmin), use the credential for external access (for example through a CLR or OLE routine) to act as the AD account off the server.",
    remediation: "Remove credentials that are not needed and keep the stored accounts low-privileged; rotate their passwords when admins of the instance change.",
  },
  MSSQL_HasProxyCred: {
    description: "The source login may use a SQL Agent proxy whose credential holds the password of the target AD account. Possible: the stored password may be out of date.",
    abuse: "Create an Agent job step (CmdExec, PowerShell) that runs under the proxy; the step runs as the AD account.",
    remediation: "Limit who may use proxies, give proxy accounts only the rights the jobs need, and review Agent jobs regularly.",
  },
  MSSQL_HostFor: {
    description: "The source computer runs the target SQL Server instance.",
    abuse: "Local administrators of the host can take over the instance (for example by restarting it in single-user mode or acting as its service).",
    remediation: "Protect database servers at the tier of the data and applications they hold.",
  },
  MSSQL_Impersonate: {
    description: "The source principal holds the IMPERSONATE permission on the target. Not traversable: the usable route is MSSQL_ExecuteAs.",
    abuse: "See MSSQL_ExecuteAs.",
    remediation: "Revoke IMPERSONATE grants that are not required.",
  },
  MSSQL_ImpersonateAnyLogin: {
    description: "The source principal holds IMPERSONATE ANY LOGIN on the target instance. Not traversable: the usable routes are MSSQL_ExecuteAs edges to each login.",
    abuse: "Impersonate a sysadmin login and take over the instance.",
    remediation: "Grant IMPERSONATE ANY LOGIN only to instance administrators.",
  },
  MSSQL_IsMappedTo: {
    description: "The source login is mapped to the target database user, and acts as that user in the database.",
    abuse: "Sign in as the login and use the database user's permissions.",
    remediation: "Remove database users for logins that do not need the database.",
  },
  MSSQL_IsTrustedBy: {
    description: "The source database is TRUSTWORTHY on the target instance. Not traversable: a route exists only when the owner is privileged (MSSQL_ExecuteAsOwner).",
    abuse: "With control of the database, run code as its owner.",
    remediation: "Turn TRUSTWORTHY off unless an application requires it.",
  },
  MSSQL_LinkedAsAdmin: {
    description: "The source instance has a linked server to the target instance whose remote login is sysadmin (or equivalent) there.",
    abuse: "As a login allowed to use the link, run queries through it (EXEC ... AT, OPENQUERY) as the remote sysadmin and take over the target.",
    remediation: "Map linked server logins to low-privilege remote logins, or use the caller's own credentials, and remove links that are not needed.",
  },
  MSSQL_LinkedTo: {
    description: "The source instance has a linked server to the target instance with a remote login that is not sysadmin. Not traversable.",
    abuse: "Run queries on the target as the remote login and look for further escalation there.",
    remediation: "Remove links that are not needed and map the rest to the least privileged remote logins.",
  },
  MSSQL_MemberOf: {
    description: "The source login or database principal is a member of the target server or database role and holds its permissions.",
    abuse: "Use the role's permissions directly.",
    remediation: "Keep membership of sysadmin, securityadmin and db_owner small and review it regularly.",
  },
  MSSQL_Owns: {
    description: "The source principal owns the target object (database, role or login) and has full control of it.",
    abuse: "Change the object's permissions or membership as its owner.",
    remediation: "Have objects owned by administrators or by a disabled low-privilege login.",
  },
  MSSQL_ServiceAccountFor: {
    description: "The source AD account runs the target SQL Server instance. Not traversable: the confirmed route through the service account is MSSQL_GetAdminTGS.",
    abuse: "With the account's password or key, forge service tickets to the instance (see MSSQL_GetTGS) or act as the instance on the network.",
    remediation: "Use a group managed service account, give it no other rights, and keep it out of privileged groups.",
  },
  MSSQL_TakeOwnership: {
    description: "The source principal holds TAKE OWNERSHIP on the target. Not traversable: the usable route is MSSQL_ChangeOwner.",
    abuse: "See MSSQL_ChangeOwner.",
    remediation: "Revoke TAKE OWNERSHIP grants that are not required.",
  },
  ADCSESC7: {
    description: "The source principal manages an enterprise CA trusted for NTAuth in the target domain. Either it holds ManageCA (CA Administrator) and the CA does not enforce role separation, or it holds ManageCertificates (Certificate Manager) and Enroll on the CA. In both cases a template that lets the requester supply the subject and allows authentication is available: published on the CA, or for ManageCA anywhere in the forest (SubCA exists by default).",
    abuse: "With ManageCA, add itself as a certificate manager and grant itself Enroll (certipy ca -add-officer), publish the template (certipy ca -enable-template SubCA). Request a certificate for a privileged user from the template; the CA denies it when the requester may not enroll, and the manager issues the denied request anyway (certipy ca -issue-request, then certipy req -retrieve). Authenticate with PKINIT.",
    remediation: "Limit ManageCA and ManageCertificates to Tier Zero PKI administrators, enable role separation (certutil -setreg CA\\RoleSeparationEnabled 1), unpublish SubCA and other templates with a supplied subject where not needed, and set certificate manager restrictions.",
  },
  ADCSESC12: {
    description: "The source principal can log on to the host of an enterprise CA trusted for NTAuth in the target domain (CanRDP, CanPSRemote or ExecuteDCOM, without administrator rights), and the CA's private key is stored on a YubiHSM2. The key storage provider is read by copperhound-agent from the CA host's registry (cakeyproviders); without it this edge is not drawn.",
    abuse: "The YubiHSM key storage provider keeps the device's authentication password in the registry (HKLM\\SOFTWARE\\Yubico\\YubiHSM\\AuthKeysetPassword) in clear text. Log on to the CA host, read it and use the CA key through the provider to sign a certificate for any user (forge a Golden Certificate, or certutil -sign a request with a privileged user's SAN), then authenticate with PKINIT.",
    remediation: "Treat CA hosts as Tier Zero: remove Remote Desktop, Remote Management and DCOM access for anyone outside Tier Zero, and protect the YubiHSM password (restrict the registry key, use a YubiHSM authentication key that needs touch or a smaller set of capabilities).",
  },
  SharedPassword: {
    description: "A password audit (DSInternals Test-PasswordQuality) found that both accounts have the same NT hash, so they have the same password.",
    abuse: "Anyone who has one account's password or NT hash, by cracking a Kerberos ticket, dumping it from a computer or reading it in a script, can log on as the other with it (pass-the-hash works too). Resetting the source account's password does not reveal the shared one, so this edge needs the credential itself, not control of the account.",
    remediation: "Give every account its own password; use a separate, unique password for each privileged account and Windows LAPS for local administrators. Run the audit again after the change.",
  },
};
