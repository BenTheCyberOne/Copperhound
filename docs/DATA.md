# Data sources and merging

What CopperHound ingests, how to collect raw LDAP data, which edges it derives,
and how several collections are merged into one graph.

## Supported input

| collector | format | notes |
|---|---|---|
| SharpHound (v4–v6 JSON, CE) | `{"data":[…],"meta":{…}}`, `.zip` | `meta` before or after `data` |
| bloodhound-python | same as SharpHound | |
| ldapdomaindump | `domain_users.json`, `domain_groups.json`, `domain_computers.json`, `domain_policy.json` | DN references resolved globally; UAC flags decoded |
| SharpHound ADCS | `certtemplates`, `enterprisecas`, `rootcas`, `aiacas`, `ntauthstores`, `issuancepolicies` | incl. `CARegistryData` and DC cert-mapping registry values |
| AzureHound (v2 and v3) | `{"data":[{"kind":"AZ…","data":{…}}],"meta":{"type":"azure"}}` | all kinds mixed in one file; ids compared case-insensitively |
| LDIF (`ldapsearch`, `ldifde`) | RFC 2849, `.ldif` / `.ldf` / `.ldif.gz`, any number of files / naming contexts | detected by content; ACLs decoded from `nTSecurityDescriptor` |
| Sysinternals AD Explorer | snapshot `.dat` | memory-mapped, read in place |
| OpenGraph (BloodHound CE format, any system) | `{"metadata":{"source_kind":…},"graph":{"nodes":[…],"edges":[…]}}` | custom node and edge kinds; see [Custom data (OpenGraph)](#custom-data-opengraph) |
| CopperHound logon export | `{"meta":{"type":"copperhound-logons"},"data":[…]}` from `scripts/Export-CopperHoundLogons.ps1` | sessions from Security event 4624; see [Sessions from logon data](#sessions-from-logon-data) |
| Microsoft Defender XDR `DeviceLogonEvents` | advanced hunting export as JSON array or `.csv` | sessions; same section |
| `copperhound-agent` | `{"meta":{"type":"copperhound-agent"},"data":[…]}` | sessions and local group members; see [Session and local-group agent](#session-and-local-group-agent) |
| `copperhound-entra` | `{"meta":{"type":"copperhound-entra"},"data":[…]}` | Conditional Access policies and OAuth2 grants; see [Conditional Access and consent](#conditional-access-and-consent) |
| CopperHound SYSVOL export | `{"meta":{"type":"copperhound-sysvol"},"data":[…]}` from `scripts/Export-CopperHoundSysvol.ps1` | Group Policy local groups and stored passwords; see [Group Policy content](#group-policy-content) |
| DSInternals `Test-PasswordQuality` | the text report (`.txt`, UTF-8 or UTF-16) or the result as JSON, e.g. from `scripts/Export-CopperHoundPasswords.ps1` | weak, empty and shared passwords; see [Password audit](#password-audit) |

All inputs can be given as files, directories or `.zip` archives (zips may
contain LDIF, `.ldif.gz` and snapshots too), on the CLI or uploaded to the
server. JSON, CSV and LDIF files may be UTF-8, or UTF-16 with a byte order mark
(`ldifde -u`, PowerShell 5.1 `>`).

### Built-in LDAP collection

Under **Admin → Collectors → Built-in LDAP collection**, give CopperHound a DC
URL (`ldaps://…`, or `ldap://` with StartTLS) and a read-only account, and it
collects the domain and configuration partition (ADCS, trusts) on a schedule:
the same data as the `ldapsearch` commands below, ingested automatically.
**Test** checks connectivity and **Collect now** runs immediately.

### Raw LDAP dumps (LDIF, AD Explorer)

LDIF and snapshots produce the same graph SharpHound would for the directory
(tested against a SharpHound JSON fixture of the same domain in
`crates/ingest/tests/ldap.rs`): users / computers / groups / domains / OUs /
containers / GPOs with SharpHound ids and names, `member` + `primaryGroupID`
membership, `Contains`, ACL edges (`GenericAll`, `GenericWrite`, `WriteDacl`,
`WriteOwner`, `Owns`, `AllExtendedRights`, `ForceChangePassword`, `AddMember`,
`AddSelf`, `WriteSPN`, `AddKeyCredentialLink`, `AddAllowedToAct`,
`WriteAccountRestrictions`, `WriteGPLink`, `GetChanges*` → `DCSync`,
`ReadLAPSPassword`, `Enroll`, `WritePKI*Flag`), `ReadGMSAPassword`
(`msDS-GroupMSAMembership`), `AllowedToAct` (RBCD), `AllowedToDelegate`
(SPN host → computer), `HasSIDHistory`, `GPLink` (disabled links skipped),
`TrustedBy` (`trustedDomain`), foreign security principals and well-known SIDs
(`CORP.LOCAL-S-1-5-11`, …), and the ADCS objects of the Configuration NC
(templates with SharpHound's derived flags, enterprise / root / AIA CAs with
thumbprints and chains rebuilt from `cACertificate`, NTAuth store, issuance
policies) so the ADCS escalation passes run unchanged.

On top of SharpHound's properties, LDAP input also records crypto facts used by
the weak-crypto findings and the post-quantum readiness section:

| Object | Properties |
|---|---|
| Enterprise / root / AIA CA (from `cACertificate`) | `keyalgorithm` (`RSA`, `ECDSA`, `EdDSA`, `ML-DSA`, …), `keysize` (bits; ML-DSA parameter set), `keyparameters` (curve or parameter set), `signaturealgorithm`, `signaturehash`, `certnotbefore` / `certnotafter` (Unix seconds), `certselfsigned` |
| Certificate template | `minimumkeysize` (`msPKI-Minimal-Key-Size`), `keyalgorithm` (`RSA` or `ECC`, from `msPKI-Asymmetric-Algorithm` or the CSPs) |
| User, computer | `supportedencryptiontypes` (`msDS-SupportedEncryptionTypes`, in SharpHound's format: `RC4-HMAC-MD5`, `AES256-CTS-HMAC-SHA1-96`, …, `Not defined` for 0) |

Recommended collection (OpenLDAP `ldapsearch`; one file per naming context,
paged, with the SD-flags control so non-admins receive owner + DACL):

```sh
DC=dc01.corp.local; BASE='DC=corp,DC=local'
Q="-LLL -o ldif-wrap=no -H ldap://$DC -Y GSSAPI -E pr=1000/noprompt -E !1.2.840.113556.1.4.801=::MAMCAQc="
A="* nTSecurityDescriptor msDS-GroupMSAMembership msDS-AllowedToActOnBehalfOfOtherIdentity"
ldapsearch $Q -b "$BASE" '(objectClass=*)' $A > corp-domain.ldif
ldapsearch $Q -b "CN=Configuration,$BASE" '(objectClass=*)' $A > corp-config.ldif
# optional: LAPS schema GUIDs (ReadLAPSPassword) without dumping the schema
ldapsearch $Q -b "CN=Schema,CN=Configuration,$BASE" \
  '(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password)(lDAPDisplayName=msLAPS-EncryptedPassword))' \
  lDAPDisplayName schemaIDGUID objectClass > corp-schema.ldif
gzip *.ldif   # optional; .ldif.gz is read directly
```

(`-Y GSSAPI` can be replaced by `-x -D user@corp.local -W`. `MAMCAQc=` is the
BER value `SEQUENCE { INTEGER 7 }` = OWNER | GROUP | DACL.) For an AD Explorer
snapshot use *File → Create Snapshot* and ingest the `.dat`.

Known gaps versus SharpHound:

- No sessions, local groups, user rights or CA / DC registry data. LDAP does not
  hold them, so `HasSession`, `AdminTo`, `CanRDP` and the ESC6 / ESC9 / ESC10
  inputs are absent.
- Groups with more than 1,500 members come back from ldapsearch / ldifde as
  `member;range=0-1499` only. Fetch the remaining ranges with
  `tools/ldap-member-ranges.sh` (ldapsearch) or `tools/ldap-member-ranges.ps1`
  (Windows, no RSAT needed) and drop the output next to the dump (see
  [Importing multiple dumps](#importing-multiple-dumps)). AD Explorer is not
  affected.
- Principals referenced only by SID that are not in the dump keep kind `Unknown`.
- `AllowedToDelegate` and `SQLAdmin` match the SPN's host by its full name. A
  name without a domain means a computer of the account's own domain, else the
  only computer with that name in the input. Other hosts give no edge.
- `CREATOR OWNER` and `PRINCIPAL SELF` ACEs are ignored.
- Template flag strings (`enrollmentflag`, `certificatenameflag`) are not
  rendered, only the derived booleans.

## Sessions from logon data

SharpHound finds sessions with NetSessionEnum and NetWkstaUserEnum, which
current Windows versions restrict to administrators, so `HasSession` edges are
often missing. Logon data fills the gap:

- **Security event 4624**: `scripts/Export-CopperHoundLogons.ps1` reads the
  Security log of the given computers (or a Windows Event Forwarding
  collector's `ForwardedEvents`, `-LogName ForwardedEvents`) for the last
  `-Days` days and writes one record per computer, user and logon type with the
  first and last time seen. Run it with rights to read those logs.
- **Microsoft Defender XDR**: export `DeviceLogonEvents` from advanced hunting
  (for example `DeviceLogonEvents | where Timestamp > ago(7d) and ActionType == "LogonSuccess"`)
  as CSV or JSON and upload it.

Rules:
- Only logon types that leave reusable credentials on the computer count:
  interactive (2), batch (4), service (5), unlock (7), network cleartext (8),
  new credentials (9), remote interactive (10) and the cached variants (11–13).
  Network logons (3) do not.
- The user must be a domain account (`S-1-5-21-…`) that the collected AD data
  knows as a user. The computer is matched by SID when given, else by DNS name
  (a bare host name matches a unique `HOST.*` computer). Unmatched records are
  dropped and counted (`logon_sessions_unmatched` in the ingest report); no
  node is created from logon data.
- Logon sessions are not owned by any collection, so newer AD collections do
  not remove them. They combine with SharpHound sessions: each `HasSession`
  edge carries the first and last time it was seen, the sources and the logon
  types (`sessions.bin` in the graph; CHQL `r.lastseen`, `r.firstseen`,
  `r.sessionsources`, `r.logontypes`; `GET /edges/session`). SharpHound
  sessions take their collection's time.
- **Max age**: `--session-max-age-days N` (server: `ingest.session_max_age_days`)
  drops sessions last seen more than N days before the newest time in the
  input (collection and logon times, not the wall clock, so re-ingesting the
  same files gives the same graph). Sessions with no known time are kept.

## Session and local-group agent

`copperhound-agent.exe` is a small Windows collector for what LDAP cannot
see: who is logged on where, and who is in each computer's local
Administrators, Remote Desktop Users, Distributed COM Users and Remote
Management Users groups. Register it under **Admin → Collectors** (type
*CopperHound agent*): you get a token, an install script and a scheduled-task
line. Each run it

1. asks the server which computers to poll (`GET /agent/targets`: enabled
   computers that logged on within `agent.stale_days`, default 90);
2. checks TCP 445, then calls NetWkstaUserEnum, NetSessionEnum and
   NetLocalGroupGetMembers on each (32 at a time, `--threads`). On computers
   that run an enterprise CA it also reads, over Remote Registry, which key
   storage provider holds each CA's key (`--no-ca-keys` turns this off);
3. uploads the result (`POST /agent/upload`), which starts an ingest.

Run it as a domain account that is local admin on the computers it polls:
current Windows only answers NetWkstaUserEnum and remote SAM calls for
administrators. Calls that fail are listed per computer and never remove
older data.

How the results merge:
- **Sessions** carry the poll time, so repeated polls extend first / last
  seen and old sessions age out with `session_max_age_days`. A NetSessionEnum
  session is recorded on the computer the user connected *from* (reverse DNS
  or NetBIOS name matched against the targets); unknown or ambiguous clients
  are dropped. The agent's own sessions, computer accounts and local accounts
  are skipped; users must resolve to domain SIDs.
- **Local groups** work like SharpHound's: a successful enumeration replaces
  that group's members from older collections; a failed one changes nothing.
  Local accounts are not modelled; Authenticated Users, Everyone and similar
  are scoped to the computer's domain.
- **CA key storage** becomes the computer's `cakeyproviders` property, added
  to what SharpHound or LDAP knows about the computer. A YubiHSM provider
  turns the computer's Remote Desktop, Remote Management and DCOM users into
  `ADCSESC12` edges (docs/EDGES.md).
- **Storage**: each result is saved as `uploads/agent-<account>-<time>.json`
  (a short code follows account names with special characters).
  Earlier days are compacted into one `agent-<account>-day-<date>.json` per
  day, which ingests to the same graph (tested), and days older than
  `agent.retention_days` (default 30) are deleted. Compaction can shift a
  local-group claim to later in the same day, which matters only if another
  collector read the same computer's local groups in between.

If the server is unreachable or busy, a run tries again after 5, 20 and 60
seconds. With `--out results\`, a result that still could not be uploaded stays
there as `agent-<time>.unsent.json`, and a later run with the same folder sends
it. The folder keeps the last 24 results, sent or not.

The token comes from `--token-file` or the `COPPERHOUND_TOKEN` environment
variable. The agent refuses a plain `http://` server on another computer,
because anyone on the way could read the token; `--allow-http` (or
`COPPERHOUND_ALLOW_HTTP=1`) allows it.

Without a server: `copperhound-agent run --targets hosts.txt --no-upload --out
results\` writes the JSON for a manual upload. In a target file, add `ca`
after a host name to read its CA keys. `copperhound-agent check
HOST` prints what the agent sees on one computer.

## Conditional Access and consent

AzureHound doesn't read Conditional Access or delegated (OAuth2) permission
grants. CopperHound can, alongside it: under **Admin → Collectors → Entra**,
add the tenant with an app registration that has the `Policy.Read.All` and
`Directory.Read.All` application permissions (admin consented) and a client
secret. **Test** signs in and checks both permissions.

Each run writes `uploads/entra-<name>.json` and ingests it. You get:

- `AZConditionalAccessPolicy` nodes with `AZCAIncludes` / `AZCAExcludes` edges
  to the users, groups, roles (or the tenant, for *All users*) they target.
- `AZMFAEnforced` from a policy to each user it forces through MFA (or
  blocks) on every sign-in. Only policies that are on, require MFA or an
  authentication strength (alone or AND-ed with other controls) or block, and
  cover all cloud apps and client types with no location, platform, device,
  risk or flow condition count. Users are reached directly, through *All
  users*, nested groups, active or eligible role holders (eligible ones are
  covered once they activate), and guests when the policy targets them.
  Exclusions win.
- `AZOAuth2PermissionGrant` nodes: client service principal
  `-AZDelegatedGrant->` grant `-AZGrantTo->` resource, and `-AZConsentFor->`
  the tenant (admin consent) or the one user. Properties flag privileged
  scopes (`Directory.ReadWrite.All`, `RoleManagement.ReadWrite.Directory`, …)
  and broad data scopes (`Mail.Read`, `Files.ReadWrite.All`, …).

None of these edges are traversable. They feed findings: privileged users
without enforced MFA, MFA policies that exclude privileged users, report-only
MFA policies, apps with directory-control or organisation-wide data grants, and
users without enforced MFA. The MFA findings only look at tenants with
policy data.

When several Entra files are loaded, the newest one decides a policy's
targets. The collector overwrites its file each run, so deleted policies and
revoked grants drop out at the next ingest.

## Group Policy content

GPOs can add accounts to every computer's local Administrators, Remote Desktop
Users, Distributed COM Users or Remote Management Users group. CopperHound draws
`AdminTo`, `CanRDP`, `ExecuteDCOM` and `CanPSRemote` edges for them from two
sources:

- **SharpHound** (`GPOLocalGroup`, part of its default collection): the
  `GPOChanges` of each OU and domain. Nothing to do.
- **SYSVOL** (for the built-in LDAP collector, LDIF or AD Explorer data, which
  can't read it): run `scripts/Export-CopperHoundSysvol.ps1` as any domain user
  and upload its output with the directory data. It reads Restricted Groups
  (`GptTmpl.inf`) and Group Policy Preferences local groups (`Groups.xml`).

Both follow SharpHound's rule: a GPO's settings apply to every computer under
the OU or domain it is linked to. Block inheritance, security filtering, WMI
filters and loopback are not evaluated, so an edge can exist where the GPO
doesn't actually apply. From SYSVOL, preference items that are disabled,
delete the group, or use item-level targeting are left out, and members are
matched by SID (well-known ones like Authenticated Users too). The rebuild
message and `post.sysvol` in the ingest report count matched GPOs, edges and
members that matched nothing.

The SYSVOL export also finds **stored passwords**: a `cpassword` in any
Preferences file (local users, services, scheduled tasks, drive maps, data
sources). Anyone can decrypt those (MS14-025), so the GPO gets the
`gpppassword` flag and the `gpp-passwords` finding. CopperHound never decrypts
or keeps the password.

`GPOChanges` edges are not removed by a newer collection of the same OU (they
don't belong to an endpoint's record); they go when the older file is removed.
SYSVOL files are matched to GPOs of the export's own domain (the script records it;
the Default Domain Policy has the same folder name in every domain). An export without
a domain only matches folder names that a single domain uses. The newest
export of a domain replaces its older ones entirely, so a policy file that was
removed stops counting.

## Password audit

LDAP data can't say whether a password is weak or reused. A password audit
can: [DSInternals](https://github.com/MichaelGrafnetter/DSInternals)
`Test-PasswordQuality` compares every account's NT hash with weak and breached
password lists and with each other. Upload its result with the domain's
collector data:

- **The script** (recommended): `scripts/Export-CopperHoundPasswords.ps1
  -Server dc01 -WeakPasswordHashesSortedFile pwned-passwords-ntlm-ordered-by-hash.txt`
  runs the audit and adds each listed account's SID, so accounts are matched
  exactly.
- **A report you already have**: the text report
  (`Get-ADReplAccount -All -Server dc01 | Test-PasswordQuality | Out-File report.txt`)
  or the result as JSON (`… | ConvertTo-Json -Depth 3`).

Reading hashes needs replication rights; run the audit from an admin
workstation. The files hold account names (and SIDs) only, never hashes.

What CopperHound takes from it:

| From the audit | In CopperHound |
|---|---|
| found in the weak / breached list, account name as password, computer default password | `weakpassword` |
| no password set | `emptypassword` |
| LM hash stored | `lmhash` |
| reversible encryption | `reversiblepassword` |
| groups with the same password | `SharedPassword` edges, both ways |

The other checks in the report (AES keys, pre-authentication, Kerberoastable,
password never expires…) come from the directory data already and are ignored.

Rules:
- Without SIDs, `CORP\alice` is matched through the domain's NetBIOS name
  (its `netbios` property, else the first label of its DNS name) and
  `samaccountname`. A name that matches no account, or more than one, is
  dropped and counted (`post.passwords.unmatched` in the ingest report).
- Groups of up to 16 accounts get an edge between every pair. Larger groups
  are linked through one member outside Tier Zero, plus direct edges between
  each Tier Zero member and every other member.
- When several audits cover the same domain, the newest decides for that
  domain (`CopperHound.Collected`, else the file time), so a password changed
  since an older audit no longer shows. A plain-text report only covers the
  domains its account names use; one that lists no accounts at all can't say
  which domain it audited, so use the script's JSON (it records the domains).
- Seven findings use the audit: weak or empty passwords (privileged and other
  accounts), computer default passwords, Tier Zero accounts sharing a password,
  other shared passwords, reversible encryption and LM hashes. Without an
  audit they are listed under **Not checked**.

## Derived edges

- **AD:** `DCSync` (from `GetChanges` + `GetChangesAll`), local-group rights
  (`AdminTo`, `CanRDP`, `ExecuteDCOM`, `CanPSRemote`) from SharpHound `LocalGroups` and the agent.
- **ADCS:** `PublishedTo`, `HostsCAService`, `IssuedSignedBy`,
  `EnterpriseCAFor`, `TrustedForNTAuth`, `RootCAFor`, `NTAuthStoreFor`,
  `ExtendedByPolicy`, `OIDGroupLink`, `EnrollOnBehalfOf`,
  `DelegatedEnrollmentAgent`, and the escalations `GoldenCert`, `ADCSESC1`,
  `ESC3`, `ESC4`, `ESC6a/b`, `ESC7`, `ESC9a/b`, `ESC10a/b`, `ESC12`, `ESC13`. Each requires
  CA chain validity to the domain (RootCA chain + NTAuth trust + an enabled
  host), with group-level reporting of enrollment rights.
  Findings also cover what is not an edge: ESC2 (Any Purpose / no-EKU
  templates), ESC4 (template control), ESC5 (control of CA, root, NTAuth and
  issuance policy objects), ESC6 (CA SAN flag), every CA manager and ESC15
  / EKUwu (schema v1 templates with a supplied subject, exploitable on CAs
  without the November 2024 update). ESC8 / ESC11 (NTLM relay to AD CS) and
  ESC16 are edges (docs/EDGES.md, "NTLM relay"); they need SharpHound's CA
  registry and web enrollment data (or the built-in collector's probes for
  HTTP web enrollment). `ADCSESC5` (control of both a root CA object and the
  NTAuth store) is an edge too, and `ADCSESC15` when the ingest setting
  "CAs lack the November 2024 update" is on (docs/EDGES.md, "NTLM relay").
- **Azure:** containment, membership, ownership, role assignments, RBAC
  (`AZOwner`, `AZContributor`, `AZUserAccessAdministrator`, …), managed
  identities, key vault access, MS Graph app permissions, plus post-processed
  `AZGlobalAdmin`, `AZPrivilegedRoleAdmin`, `AZPrivilegedAuthAdmin`,
  `AZResetPassword`, `AZAddMembers`, `AZAddSecret`, `AZAddOwner`,
  `AZExecuteCommand`, `AZMG*`, and `AZMFAEnforced` from Conditional Access
  (see [Conditional Access and consent](#conditional-access-and-consent)).
- **Hybrid:** `SyncedToEntraUser` / `SyncedToADUser` link synced Entra users to
  their AD accounts (by on-prem SID or immutable id);
  `SyncedToEntraGroup` / `SyncedToADGroup` do the same for groups.
  `EntraConnectCredentials` points from the Entra Connect server to the MSOL_ /
  Sync_ accounts, and `SeamlessSSO` from AZUREADSSOACC to the synced users it
  can impersonate. Together these let paths cross between on-prem and cloud.
- **Trusts:** `SameForestTrust` (closed over each forest), `CrossForestTrust`,
  `SpoofSIDHistory` and `AbuseTGTDelegation` (SID-filtering / TGT-delegation
  aware), and `CoerceToTGT` across the forest. See [docs/EDGES.md](EDGES.md).

## Tier Zero defaults

Tier Zero by default: well-known privileged SIDs, domains, domain controllers,
ADCS infrastructure (CAs, NTAuth store, templates, CA hosts, Cert Publishers),
Azure tenants and the Global Admin / Privileged Role Admin / Privileged Auth
Admin / Partner Tier2 / Hybrid Identity Admin / Directory Synchronization
Accounts roles, Entra Connect sync accounts and server, AZUREADSSOACC, and
legacy `highvalue`. Well-known groups are matched on the SID (domain RIDs 512,
516, 517, 518, 519, 526, 527; S-1-5-9 Enterprise Domain Controllers; BUILTIN
Administrators and Account / Server / Print / Backup Operators), never on the
name. From those, to a fixed point:

- every transitive member (`MemberOf` / `AZMemberOf`): a member of Domain Admins
  holds its rights, so it is Tier Zero, not an exposed principal;
- holders of a tenant-wide Tier Zero Entra role, active or PIM-eligible
  (through groups too);
- OUs and containers holding a Tier Zero object: whoever controls the
  container controls what it holds;
- GPOs linked to a Tier Zero domain, OU or container: whoever edits them runs
  code there.

Each object's detail says why it is Tier Zero. Membership is not followed through broad built-in groups
(Domain Users, Domain Computers, Domain Guests, Authenticated Users, Everyone,
BUILTIN\Users and BUILTIN\Guests); such a nesting stays visible as exposure.
Marking or unmarking an object Tier Zero in the UI re-derives all of this at
once: unmarking a group also drops its members, and the OUs and GPOs that were
Tier Zero only because of them.

Exposure counts enabled accounts only (users, computers, Entra users, service
principals, Entra devices); disabled ones still carry paths but are not
counted. AD and Entra Tier Zero form one target set by default
(setting `analysis.unified_tier0`). Tier Zero and owned marks can be added or
removed in the UI and persist across re-ingest.

The derivation rules follow the source-verified references in
[docs/research/](research/).

## Custom data (OpenGraph)

Data from any other system (GitHub, Okta, databases, CI, in-house tools) can be
added alongside the AD and Entra data as OpenGraph JSON, the format BloodHound
CE uses:

```json
{"metadata": {"source_kind": "GitHub"},
 "graph": {
   "nodes": [{"id": "gh-u-1", "kinds": ["GHUser"], "properties": {"name": "alice"}},
             {"id": "gh-r-1", "kinds": ["GHRepository"], "properties": {"name": "infra"}}],
   "edges": [{"kind": "GHCanPush", "start": {"value": "gh-u-1"}, "end": {"value": "gh-r-1"}},
             {"kind": "GHLinkedAccount", "start": {"value": "S-1-5-21-…-1104"},
              "end": {"value": "alice", "match_by": "name", "kind": "GHUser"}}]}}
```

- A node's kind is its first kind that is not a `Tag_*` tag. Built-in kind names
  (`User`, `Computer`, `AZUser`, …) give a built-in node, so OpenGraph records
  can also enrich collected objects (properties merge key by key). Other names
  become custom kinds (up to 192 per graph), shown with their own colour,
  searchable and usable as CHQL labels (`MATCH (n:GHRepository)`). All kinds and
  the `source_kind` are kept in the node's `kinds` property.
- Edge kinds that are not built in become custom, traversable kinds, so paths
  cross between systems (an AD user → their GitHub account → a repository that
  deploys to the domain). A collector's schema file can mark some of them as
  not traversable (see [SCCM_MSSQL.md](SCCM_MSSQL.md#schema-files)). Edge
  properties are not stored.
- Edge ends match by object id (default) or by `"match_by": "name"`, optionally
  restricted to a kind; a name that matches no node or several nodes drops the
  edge (counted as `name_edges_unresolved` in the ingest report).
- `enabled: true` marks a node enabled; `Tag_Tier_Zero` (or `system_tags`
  containing `admin_tier_0`) marks it Tier Zero, `Tag_Owned` marks it owned.
- A record without `name` (or `displayname`) keeps the collected object's name;
  a new node without one is named by its id.
- OT asset inventories use this format to add Purdue levels, controllers and
  `CanProgram` edges: see [OT.md](OT.md).
- SCCM and SQL Server collectors' output is understood natively (built-in edge
  kinds, findings): see [SCCM_MSSQL.md](SCCM_MSSQL.md).
- An extension schema file (`{"schema": …, "node_kinds": …,
  "relationship_kinds": …}`) uploaded with the data is installed, not ingested
  (listed as `extension_schemas` in the ingest report).

## Importing multiple dumps

Every ingest reads **all** inputs together (CLI: every path given; server:
everything in the uploads directory) and builds one graph:

- **Identity.** Objects are matched by id: SIDs for users, computers, groups
  and domains (SIDs outside `S-1-5-21-…` are prefixed with the domain, e.g.
  `CORP.LOCAL-S-1-5-32-544`), objectGUIDs for OUs, GPOs, containers and ADCS
  objects, Entra object ids / ARM ids for Azure, all case-insensitively.
  Different domains, forests and tenants sit side by side, connected by their
  trusts.
- **Hybrid.** AD and Azure dumps are linked after the merge
  (`SyncedToEntraUser` / `SyncedToADUser` … by on-prem SID or immutable id),
  whichever dumps they come from.
- **The same domain twice — newest wins.** Each file (and zip entry) is a
  source with a collection time: AD Explorer snapshot time, a collector `meta`
  time, a `YYYYMMDDHHMMSS_` file-name prefix (SharpHound and bloodhound-python
  name their output this way) or a date-only `YYYYMMDD_` one (midnight UTC), the
  zip entry time, for logon exports the newest event (a lower bound), or for LDIF the latest
  `whenChanged`. When several sources describe one object:
  - the newest collection's record defines its name, kind and flags;
  - properties merge per key (newest value wins; keys only an older collector
    wrote are kept);
  - relationships the newer record carries completely (ACEs, group members,
    sessions, local admins, containment, GPO links, trusts, Azure members /
    owners / role assignments, …) replace the older ones, so an ACE, membership
    or session removed between two collections disappears;
  - relationships the newer dump did not collect (e.g. sessions of an
    unreachable host, or a DCOnly run) keep the older data.

  Undated files and files with equal times are combined as a plain union;
  CopperHound never guesses an order. To date any file, prefix its name with
  `YYYYMMDDHHMMSS_` or `YYYYMMDD_` (UTC). Objects present only in an older dump stay, since a
  newer dump may have had a narrower scope. With the default `newest` policy,
  nodes described by several files carry `_sources` (ids into the source
  manifest, newest first). Full rules, including which record
  owns which edge type: [docs/ARCHITECTURE.md](ARCHITECTURE.md#merge-semantics).
- **Different collectors** for one domain (SharpHound + LDIF + ldapdomaindump +
  AD Explorer) merge the same way; a newer LDIF supersedes the categories it
  actually contains (e.g. `member`, `nTSecurityDescriptor`).
- **Sessions:** by default only the newest session data of each computer is
  kept; `--session-window-hours N` (server: `ingest.session_window_hours`)
  also keeps sessions seen up to N hours earlier. Sessions from logon data are
  kept until they age out (`session_max_age_days`, see
  [Sessions from logon data](#sessions-from-logon-data)).
- **Old behaviour:** `--merge union` (server: `ingest.merge_policy: "union"`)
  unions everything (flags OR'd, last record's properties, all edges kept).
- **Large groups in LDIF:** `member;range=X-Y` attributes and continuation
  entries for the same DN (as written by `tools/ldap-member-ranges.*`) are
  unioned into the group's membership.
- **Server: replace vs merge.** The watch folder's `replace` mode archives the
  previous uploads before importing a new drop (the graph shows only the new
  collection); `merge` mode keeps them, and the merge rules above decide what
  survives. Uploads via the UI / `POST /upload` always add to the uploads
  directory; delete old ones with `DELETE /uploads/{name}`. `GET /sources` and
  `GET /uploads` show each file's collection time, domains, object counts and
  how much of it was superseded.

The CLI prints the merge summary (`merge newest — N sources (M dated), …`);
the source manifest is stored in the graph's `meta.json` (`ingest.sources`).
