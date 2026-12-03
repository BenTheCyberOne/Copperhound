//! Help text for the SCCM (Configuration Manager) and MSSQL edge kinds. These
//! are not collected by CopperHound: SCCM and SQL Server collectors supply
//! them as OpenGraph (docs/SCCM_MSSQL.md). Kept apart from `help.rs` only for
//! size; `edge_help` falls back to this table.

use crate::help::EdgeHelp;

pub(crate) fn edge_help(name: &str) -> Option<EdgeHelp> {
    let h = |description, abuse, remediation| Some(EdgeHelp { description, abuse, remediation });
    match name {
        // ------------------------------------------------------------------
        // SCCM: hierarchy and RBAC
        // ------------------------------------------------------------------
        "SCCM_AdminsReplicatedTo" => h(
            "Administrative data (admin users, role and scope assignments) of the source site replicates to the target site: a central administration site and its primaries in both directions, a primary to its secondaries.",
            "An administrator added at one site is an administrator everywhere the data replicates. Control of one site's RBAC is control of the hierarchy.",
            "Treat every site in a hierarchy as one security boundary: the same Tier Zero protection for all site servers, SMS Providers and site databases.",
        ),
        "SCCM_AllPermissions" => h(
            "The source SCCM administrator holds Full Administrator with the All scope on All Systems and All Users and User Groups: unrestricted control of the target site.",
            "Deploy applications, scripts or task sequences to any client, read stored credentials, and change RBAC to add more administrators.",
            "Keep Full Administrator with the All scope to a few Tier Zero accounts; give everyone else built-in or custom roles limited to specific collections.",
        ),
        "SCCM_ApplicationAdministrator" => h(
            "The source SCCM administrator holds Application Administrator on a collection containing the target client device.",
            "Create an application or package whose installer is attacker-controlled and deploy it to the device; it runs as SYSTEM on the client.",
            "Scope application deployment rights to collections of the administrator's own tier; never let lower-tier admins deploy to collections that contain servers of a higher tier.",
        ),
        "SCCM_ApplicationAuthor" => h(
            "The source SCCM administrator holds Application Author on a collection containing the target client device. Not traversable: authors can create and change applications but not deploy them.",
            "Change an application that someone else deploys (for example a required deployment to the device) so that its next run executes attacker code.",
            "Review who can author applications that higher-tier admins deploy; require change control for applications deployed to servers.",
        ),
        "SCCM_AssignAllPermissions" => h(
            "The source can write SCCM's administrative data directly and so grant itself Full Administrator on the target site: an SMS Provider host, or the site database (through code run in the database).",
            "From the SMS Provider (local admin, or relayed site server authentication to the AdminService) or with db_owner on the site database, insert a new Full Administrator and take over the site.",
            "Treat SMS Provider hosts and the site database server as Tier Zero: restrict local administrators and sysadmin, require SMB signing and Extended Protection, and block NTLM where possible.",
        ),
        "SCCM_Contains" => h(
            "The target collection, security role or administrator object belongs to the source site.",
            "Control of the site gives control of the objects it holds: change collection membership, role definitions or admin assignments.",
            "Protect the site as a whole; there is nothing to fix on this edge itself.",
        ),
        "SCCM_FullAdministrator" => h(
            "The source SCCM administrator holds Full Administrator on a collection containing the target client device.",
            "Deploy an application, script or task sequence to the device, or use its remote tools; code runs as SYSTEM on the client.",
            "Keep Full Administrator to Tier Zero accounts; build separate collections per tier and scope other administrators to their own tier's collections only.",
        ),
        "SCCM_ComplianceSettingsManager" => h(
            "The source SCCM administrator holds Compliance Settings Manager on a collection containing the target client device.",
            "Create a configuration item with a script setting (or remediation script) and deploy it in a baseline; the script runs as SYSTEM on the device.",
            "Scope compliance settings rights to the administrator's own tier; restrict who can deploy baselines with script settings to servers.",
        ),
        "SCCM_OperationsAdministrator" => h(
            "The source SCCM administrator holds Operations Administrator on a collection containing the target client device: every right except security administration.",
            "Deploy applications, scripts or task sequences to the device, or use its remote tools; code runs as SYSTEM on the client.",
            "Treat Operations Administrator like Full Administrator for tiering; scope it to collections of the administrator's own tier.",
        ),
        "SCCM_OSDManager" => h(
            "The source SCCM administrator holds Operating System Deployment Manager on a collection containing the target client device.",
            "Deploy a task sequence with a Run Command Line step (or a modified boot image) to the device; it runs as SYSTEM.",
            "Scope OS deployment rights to build and workstation collections; never deploy task sequences to collections that contain Tier Zero servers.",
        ),
        "SCCM_SecurityAdministrator" => h(
            "The source SCCM administrator holds Security Administrator on a collection containing the target client device, and can change role and scope assignments.",
            "Assign itself (or another account) Full Administrator over the device's collection, then deploy code to the device.",
            "Limit Security Administrator to Tier Zero accounts and alert on RBAC changes in the site.",
        ),
        "SCCM_HasClient" => h(
            "The target device is a client of the source site.",
            "Whoever controls the site can deploy code to all of its clients, so control of the site is control of every managed device.",
            "Do not manage Tier Zero servers (domain controllers, PKI) from a site that lower tiers administer; use a dedicated hierarchy or another tool for them.",
        ),
        "SCCM_IsMappedTo" => h(
            "The source AD user or group is the target SCCM administrator: its rights in SCCM are the target's.",
            "Compromise the AD account (or join the group) to act as the SCCM administrator.",
            "Protect SCCM administrators at the tier of the devices they manage; prefer individual accounts to groups, and keep the groups' membership small.",
        ),
        "SCCM_IsAssigned" => h(
            "The source SCCM administrator is assigned the target security role or collection scope. Informational and not traversable: the effective rights are the role edges to client devices.",
            "None by itself.",
            "Review assignments when reviewing the role edges they produce.",
        ),
        "SCCM_HasMember" => h(
            "The target device, user or group is a member of the source collection. Informational and not traversable.",
            "None by itself; administrators scoped to the collection manage its members.",
            "Keep collections tier-pure: a collection that mixes tiers lets its administrators reach the higher tier.",
        ),
        // ------------------------------------------------------------------
        // SCCM: hosts, credentials, users
        // ------------------------------------------------------------------
        "SCCM_SameHostAs" => h(
            "The source and target are the same machine: the AD computer and its SCCM client record.",
            "Control of either is control of the other.",
            "Nothing to fix on the edge; it ties SCCM data to the AD graph.",
        ),
        "SCCM_LocalAdminRequired" => h(
            "The source site server needs local administrator rights on the target site system (or child secondary site server) for SCCM to work.",
            "Control of the site server gives local admin on the other site systems through its computer account (for example over SMB, or by relaying its authentication).",
            "Accept the dependency and protect every site system at the same tier as the site server; require SMB signing on all of them.",
        ),
        "SCCM_HasCurrentUser" => h(
            "The target user is logged on to the source client device, as SCCM reports it.",
            "With administrative control of the device, take the user's credentials from memory, like a HasSession edge.",
            "Keep privileged accounts off lower-tier devices; add them to Protected Users and enable Credential Guard.",
        ),
        "SCCM_HasPrimaryUser" => h(
            "The target user is the primary user of the source client device (SCCM user device affinity). They usually sign in there, but not necessarily now.",
            "Wait for or trigger the user's next sign-in on the controlled device and take their credentials.",
            "Do not give privileged accounts device affinity with lower-tier devices; use separate admin accounts and privileged access workstations.",
        ),
        "SCCM_HasADLastLogonUser" => h(
            "The target user was the last one AD recorded signing in to the source client device. Weaker evidence of a future session than a current logon.",
            "Wait for or trigger the user's next sign-in on the controlled device and take their credentials.",
            "Keep privileged accounts off lower-tier devices (logon restrictions, Authentication Policy Silos).",
        ),
        "SCCM_HasStoredAccount" => h(
            "The source site stores the password of the target AD account: a client push, network access, task sequence, discovery or other account configured in SCCM.",
            "With control of the site (Full Administrator, the SMS Provider, the site database or the site server), decrypt the stored password and use the account.",
            "Give each SCCM account only the rights it needs (no Domain Admins for client push), prefer Enhanced HTTP over network access accounts, and remove accounts that are no longer used.",
        ),
        "SCCM_HasNetworkAccessAccount" => h(
            "The source site uses the target AD account as its network access account, whose password is delivered to every client.",
            "Recover the password from any client (local admin on the device, or by registering a fake client with the management point) and use the account.",
            "Remove network access accounts and use Enhanced HTTP; if one must stay, give it no rights beyond reading the content shares.",
        ),
        "SCCM_CoerceAndRelayToAdminService" => h(
            "Any authenticated user (the source group) can make the site server authenticate with NTLM and relay that to the AdminService of an SMS Provider, which accepts it as the site server: control of the target site.",
            "Coerce the site server (PetitPotam, PrinterBug and similar), relay to the AdminService REST API, and add a Full Administrator.",
            "Require Extended Protection for Authentication on the SMS Provider's IIS, upgrade to a version whose AdminService rejects NTLM, and restrict outbound NTLM from site servers.",
        ),
        "SCCM_CoerceAndRelayToSMB" => h(
            "Any authenticated user (the source group) can make a site server authenticate with NTLM and relay it over SMB to the target site system, which does not require SMB signing and has the site server as a local administrator.",
            "Coerce the site server and relay to the target's SMB to run code as local administrator (for example through the service control manager).",
            "Require SMB signing on all site systems, restrict outbound NTLM from site servers, and turn off the services that coercion relies on where possible.",
        ),
        // ------------------------------------------------------------------
        // MSSQL: hosts and accounts
        // ------------------------------------------------------------------
        "MSSQL_HostFor" => h(
            "The source computer runs the target SQL Server instance.",
            "Local administrators of the host can take over the instance (for example by restarting it in single-user mode or acting as its service).",
            "Protect database servers at the tier of the data and applications they hold.",
        ),
        "MSSQL_ExecuteOnHost" => h(
            "Control of the source SQL Server instance runs operating system commands on the target host, as the SQL Server service account (xp_cmdshell, SQL Agent jobs, CLR, OLE automation).",
            "As sysadmin, enable xp_cmdshell or create an Agent job; with the service account's impersonation privilege, escalate to SYSTEM on the host.",
            "Run SQL Server as a low-privilege virtual or managed service account, keep xp_cmdshell disabled, and limit sysadmin to the instance's tier.",
        ),
        "MSSQL_HasLogin" => h(
            "The source AD principal has the target login on the SQL Server instance (a Windows login for the account or a group it belongs to).",
            "Sign in to the instance as the principal; the login's rights apply.",
            "Grant logins to groups that match the data's tier and remove logins for accounts that do not need database access.",
        ),
        "MSSQL_ServiceAccountFor" => h(
            "The source AD account runs the target SQL Server instance. Not traversable: the confirmed route through the service account is MSSQL_GetAdminTGS.",
            "With the account's password or key, forge service tickets to the instance (see MSSQL_GetTGS) or act as the instance on the network.",
            "Use a group managed service account, give it no other rights, and keep it out of privileged groups.",
        ),
        "MSSQL_GetTGS" => h(
            "The source AD account runs the SQL Server instance of the target login. Knowing its password or key, one can forge a Kerberos service ticket to the instance for any domain user (silver ticket) and sign in as the login.",
            "Crack or steal the service account's key (Kerberoasting when it has a weak password), forge a ticket for a domain user who has the login, and use the instance as them.",
            "Run SQL Server as a group managed service account (long random passwords), or rotate the service account's password regularly and make it long.",
        ),
        "MSSQL_GetAdminTGS" => h(
            "The source AD account runs the target SQL Server instance, and some domain principal is sysadmin on it. A forged service ticket for that principal gives control of the instance.",
            "Crack or steal the service account's key, forge a service ticket for the sysadmin principal, and take over the instance.",
            "Run SQL Server as a group managed service account and keep domain principals out of sysadmin where possible.",
        ),
        "MSSQL_CoerceAndRelayToMSSQL" => h(
            "Any authenticated user (the source group) can make a computer that has the target login authenticate with NTLM and relay that to the SQL Server instance, which does not require Extended Protection.",
            "Coerce the computer (for example the site server, which is sysadmin on the site database) and relay to SQL Server to sign in as its login.",
            "Turn on Extended Protection (Required) and force encryption on SQL Server, restrict outbound NTLM from servers, and avoid sysadmin logins for computer accounts.",
        ),
        "MSSQL_HasMappedCred" => h(
            "The source login is mapped to a SQL Server credential that stores the password of the target AD account. Possible: the stored password may be out of date.",
            "As the login (or as sysadmin), use the credential for external access (for example through a CLR or OLE routine) to act as the AD account off the server.",
            "Remove credentials that are not needed and keep the stored accounts low-privileged; rotate their passwords when admins of the instance change.",
        ),
        "MSSQL_HasDBScopedCred" => h(
            "The source database holds a database scoped credential with the password of the target AD account. Possible: the stored password may be out of date.",
            "With control of the database, use the credential for external data access to act as the AD account.",
            "Remove database scoped credentials that are not needed and give the stored accounts no rights beyond the data source they reach.",
        ),
        "MSSQL_HasProxyCred" => h(
            "The source login may use a SQL Agent proxy whose credential holds the password of the target AD account. Possible: the stored password may be out of date.",
            "Create an Agent job step (CmdExec, PowerShell) that runs under the proxy; the step runs as the AD account.",
            "Limit who may use proxies, give proxy accounts only the rights the jobs need, and review Agent jobs regularly.",
        ),
        // ------------------------------------------------------------------
        // MSSQL: server and database principals
        // ------------------------------------------------------------------
        "MSSQL_Contains" => h(
            "The source server or database contains the target (a database, login, role or database user).",
            "Control of the container gives control of what it contains.",
            "Nothing to fix on the edge; protect the container.",
        ),
        "MSSQL_MemberOf" => h(
            "The source login or database principal is a member of the target server or database role and holds its permissions.",
            "Use the role's permissions directly.",
            "Keep membership of sysadmin, securityadmin and db_owner small and review it regularly.",
        ),
        "MSSQL_IsMappedTo" => h(
            "The source login is mapped to the target database user, and acts as that user in the database.",
            "Sign in as the login and use the database user's permissions.",
            "Remove database users for logins that do not need the database.",
        ),
        "MSSQL_ControlServer" => h(
            "The source principal has CONTROL SERVER on the target instance (for example the sysadmin role): full control of the instance.",
            "Do anything on the instance, including running commands on the host (MSSQL_ExecuteOnHost).",
            "Limit sysadmin and CONTROL SERVER to the instance's administrators, at the tier of the data it holds.",
        ),
        "MSSQL_ControlDB" => h(
            "The source principal has CONTROL on the target database (for example db_owner): full control of the database.",
            "Read and change all data; on a TRUSTWORTHY database owned by a privileged login, escalate to that login (MSSQL_ExecuteAsOwner).",
            "Limit db_owner, keep TRUSTWORTHY off, and have databases owned by a disabled low-privilege login.",
        ),
        "MSSQL_ExecuteAsOwner" => h(
            "Control of the source database runs code as the login that owns it, because the database is TRUSTWORTHY; the owner has high server rights.",
            "Create a stored procedure WITH EXECUTE AS OWNER in the database and run server-level commands as the owner (often sysadmin).",
            "Turn TRUSTWORTHY off (ALTER DATABASE ... SET TRUSTWORTHY OFF) unless required, and change the owner to a low-privilege login.",
        ),
        "MSSQL_ExecuteAs" => h(
            "The source principal can impersonate the target login or user (IMPERSONATE, or IMPERSONATE ANY LOGIN on the server).",
            "EXECUTE AS LOGIN (or USER) = the target and use its rights.",
            "Revoke IMPERSONATE grants that are not required; never grant it on privileged logins.",
        ),
        "MSSQL_Impersonate" => h(
            "The source principal holds the IMPERSONATE permission on the target. Not traversable: the usable route is MSSQL_ExecuteAs.",
            "See MSSQL_ExecuteAs.",
            "Revoke IMPERSONATE grants that are not required.",
        ),
        "MSSQL_ImpersonateAnyLogin" => h(
            "The source principal holds IMPERSONATE ANY LOGIN on the target instance. Not traversable: the usable routes are MSSQL_ExecuteAs edges to each login.",
            "Impersonate a sysadmin login and take over the instance.",
            "Grant IMPERSONATE ANY LOGIN only to instance administrators.",
        ),
        "MSSQL_ChangePassword" => h(
            "The source principal can reset the password of the target SQL login (ALTER ANY LOGIN, or ALTER on the login).",
            "Set a new password and sign in as the login (mixed-mode authentication must be on).",
            "Restrict ALTER ANY LOGIN to instance administrators; prefer Windows logins and turn off mixed mode where possible.",
        ),
        "MSSQL_ChangeOwner" => h(
            "The source principal can take ownership of the target role or database (TAKE OWNERSHIP, or CONTROL) and then control it.",
            "ALTER AUTHORIZATION ON the target TO the attacker's principal, then add members or change permissions.",
            "Revoke TAKE OWNERSHIP and CONTROL grants that are not required.",
        ),
        "MSSQL_AddMember" => h(
            "The source principal can add members to the target server or database role (ALTER on the role, or ALTER ANY SERVER / DATABASE ROLE for user-defined roles).",
            "Add a principal the attacker controls to the role and use its permissions.",
            "Restrict role management to administrators and monitor role membership changes.",
        ),
        "MSSQL_GrantAnyPermission" => h(
            "The source principal is a member of securityadmin (or equivalent) on the target instance and can grant server permissions.",
            "Grant CONTROL SERVER (or IMPERSONATE ANY LOGIN) to a controlled login and take over the instance.",
            "Treat securityadmin as sysadmin: limit and review its membership.",
        ),
        "MSSQL_GrantAnyDBPermission" => h(
            "The source principal is a member of db_securityadmin (or equivalent) on the target database and can grant database permissions.",
            "Grant CONTROL on the database to a controlled user, or add it to db_owner where allowed.",
            "Treat db_securityadmin like db_owner: limit and review its membership.",
        ),
        "MSSQL_Owns" => h(
            "The source principal owns the target object (database, role or login) and has full control of it.",
            "Change the object's permissions or membership as its owner.",
            "Have objects owned by administrators or by a disabled low-privilege login.",
        ),
        "MSSQL_LinkedAsAdmin" => h(
            "The source instance has a linked server to the target instance whose remote login is sysadmin (or equivalent) there.",
            "As a login allowed to use the link, run queries through it (EXEC ... AT, OPENQUERY) as the remote sysadmin and take over the target.",
            "Map linked server logins to low-privilege remote logins, or use the caller's own credentials, and remove links that are not needed.",
        ),
        "MSSQL_LinkedTo" => h(
            "The source instance has a linked server to the target instance with a remote login that is not sysadmin. Not traversable.",
            "Run queries on the target as the remote login and look for further escalation there.",
            "Remove links that are not needed and map the rest to the least privileged remote logins.",
        ),
        "MSSQL_IsTrustedBy" => h(
            "The source database is TRUSTWORTHY on the target instance. Not traversable: a route exists only when the owner is privileged (MSSQL_ExecuteAsOwner).",
            "With control of the database, run code as its owner.",
            "Turn TRUSTWORTHY off unless an application requires it.",
        ),
        "MSSQL_Connect" => h(
            "The source principal holds CONNECT on the target instance or database. Not traversable.",
            "None by itself.",
            "Revoke CONNECT for principals that do not need the instance or database.",
        ),
        "MSSQL_ConnectAnyDatabase" => h(
            "The source principal can connect to every database on the target instance. Not traversable.",
            "Read metadata and data in every database where guest or public have rights.",
            "Grant CONNECT ANY DATABASE only to monitoring or administration logins.",
        ),
        "MSSQL_Control" => h(
            "The source principal holds CONTROL on the target login, role or user. Not traversable: the usable routes are the specific edges (MSSQL_ExecuteAs, MSSQL_AddMember, MSSQL_ChangePassword, MSSQL_ChangeOwner).",
            "See the specific edges.",
            "Revoke CONTROL grants that are not required.",
        ),
        "MSSQL_Alter" => h(
            "The source principal holds ALTER on the target role, login or database. Not traversable: the usable routes are MSSQL_AddMember and MSSQL_ChangePassword.",
            "See the specific edges.",
            "Revoke ALTER grants that are not required.",
        ),
        "MSSQL_AlterAnyLogin" => h(
            "The source principal holds ALTER ANY LOGIN on the target instance. Not traversable: the usable routes are MSSQL_ChangePassword edges.",
            "Reset passwords of SQL logins that are not sysadmin.",
            "Limit ALTER ANY LOGIN to instance administrators.",
        ),
        "MSSQL_AlterAnyServerRole" => h(
            "The source principal holds ALTER ANY SERVER ROLE on the target instance. Not traversable: the usable routes are MSSQL_AddMember edges.",
            "Add members to user-defined server roles it can change.",
            "Limit ALTER ANY SERVER ROLE to instance administrators.",
        ),
        "MSSQL_AlterAnyDBRole" => h(
            "The source principal holds ALTER ANY ROLE on the target database. Not traversable: the usable routes are MSSQL_AddMember edges.",
            "Add members to user-defined database roles.",
            "Limit ALTER ANY ROLE to database administrators.",
        ),
        "MSSQL_AlterAnyAppRole" => h(
            "The source principal holds ALTER ANY APPLICATION ROLE on the target database. Not traversable.",
            "Change an application role's password and activate it to use its permissions.",
            "Limit ALTER ANY APPLICATION ROLE to database administrators.",
        ),
        "MSSQL_TakeOwnership" => h(
            "The source principal holds TAKE OWNERSHIP on the target. Not traversable: the usable route is MSSQL_ChangeOwner.",
            "See MSSQL_ChangeOwner.",
            "Revoke TAKE OWNERSHIP grants that are not required.",
        ),
        _ => None,
    }
}
