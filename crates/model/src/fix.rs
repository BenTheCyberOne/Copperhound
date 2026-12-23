//! Suggested remediation commands for a single attack edge.
//!
//! Each command is a PowerShell snippet that removes the specific
//! relationship the edge stands for (a group membership, an ACE, a delegation
//! entry, a role assignment) between the two objects, identified by object id
//! (SID, GUID, Entra object id or Azure resource id) so names that changed
//! since collection do not matter. They are suggestions for the person fixing
//! the issue: review them, and expect to adapt them when the right comes from
//! a GPO, an inherited ACE or a higher Azure scope. Edges with no single
//! scripted fix (derived edges, structural ones, CA-side permissions) return
//! `None`; their [`crate::edge_help`] remediation text still applies.
//!
//! Requirements: the ActiveDirectory module (RSAT) for AD, Microsoft.Graph
//! for Entra ID, Az.Resources for Azure RBAC.

/// One end of an edge.
#[derive(Debug, Clone, Copy)]
pub struct FixEnd<'a> {
    pub oid: &'a str,
    pub name: &'a str,
    /// Node kind label (`User`, `Computer`, `AZApp`, …).
    pub kind: &'a str,
}

/// PowerShell single-quoted string literal. PowerShell also ends single-
/// quoted strings at the typographic quotes U+2018-U+201B, so every one of
/// them is doubled, not just the ASCII quote; names are collected data.
fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// The SID in a node object id: `S-1-…`, or a domain-prefixed well-known SID
/// (`CORP.LOCAL-S-1-5-32-544`).
fn sid(oid: &str) -> Option<&str> {
    let s = oid.trim();
    let s = if s.len() > 4 && s.is_char_boundary(4) && s[..4].eq_ignore_ascii_case("S-1-") {
        s
    } else {
        let i = s.to_ascii_uppercase().find("-S-1-")?;
        &s[i + 1..]
    };
    // Only digits and dashes after the prefix: object ids are collected data.
    s[4..].bytes().all(|c| c.is_ascii_digit() || c == b'-').then_some(s)
}

fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36 && b.iter().enumerate().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { *c == b'-' } else { c.is_ascii_hexdigit() })
}

/// Node kinds stored in the configuration partition (AD CS objects): a GUID
/// lookup there needs `-Partition`, the default is the domain partition.
fn in_configuration(kind: &str) -> bool {
    matches!(kind, "CertTemplate" | "EnterpriseCA" | "RootCA" | "AIACA" | "NTAuthStore" | "IssuancePolicy")
}

/// PowerShell expression yielding the AD object of an edge end.
fn ad_object(end: &FixEnd) -> Option<String> {
    let oid = end.oid;
    if let Some(s) = sid(oid) {
        Some(format!("Get-ADObject -Filter \"objectSid -eq '{}'\"", s.replace('\'', "")))
    } else if is_guid(oid) {
        let partition = if in_configuration(end.kind) { " -Partition (Get-ADRootDSE).configurationNamingContext" } else { "" };
        Some(format!("Get-ADObject -Identity {}{partition}", q(oid)))
    } else {
        None
    }
}

/// DNS name of the domain holding an edge end, from its name
/// (`BOB@CORP.LOCAL`, `WS01.CORP.LOCAL`, `CORP.LOCAL`). Only DNS characters.
fn domain_of(end: &FixEnd) -> Option<String> {
    let n = end.name.trim();
    let d = if end.kind == "Domain" {
        n
    } else if let Some((_, d)) = n.rsplit_once('@') {
        d
    } else if end.kind == "Computer" {
        n.split_once('.')?.1
    } else {
        return None;
    };
    let ok = d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && d.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-');
    ok.then(|| d.to_ascii_lowercase())
}

/// Module import, plus the domain every AD and Group Policy cmdlet of the
/// command talks to; without it they use the signed-in user's domain and
/// find nothing for objects of another domain. `modules`: `ActiveDirectory`
/// or `GroupPolicy, ActiveDirectory`.
fn header(modules: &str, server: Option<&str>) -> String {
    match server {
        Some(d) => format!(
            "Import-Module {modules}\n# Every AD and Group Policy cmdlet below talks to {d}.\n$PSDefaultParameterValues = @{{ '*-AD*:Server' = {s}; '*-GP*:Server' = {s} }}",
            s = q(d)
        ),
        None => format!("Import-Module {modules}"),
    }
}

/// `$path` for `Get-Acl`/`Set-Acl` on `$target`. The `AD:` drive is bound to
/// the signed-in user's domain, so another domain gets its own drive. The
/// drive is created even under `-WhatIf`: without it a dry run fails at `Get-Acl`.
fn acl_path(server: Option<&str>) -> String {
    match server {
        Some(d) => format!(
            "$drive = 'New-PSDrive -Name CHAD -PSProvider ActiveDirectory -Root ''//RootDSE/'' -Server {qq} | Out-Null; '
$null = New-PSDrive -Name CHAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Server {q} -WhatIf:$false
$path = \"CHAD:$($target.DistinguishedName)\"",
            q = q(d),
            qq = q(d).replace('\'', "''"),
        ),
        None => "$drive = ''\n$path = \"AD:$($target.DistinguishedName)\"".to_string(),
    }
}

/// Account names that suggest a directory sync account (Entra Connect's
/// `MSOL_…`, or a service account named for syncing), whose replication
/// rights are usually needed.
fn looks_like_sync_account(name: &str) -> bool {
    let n = name.split('@').next().unwrap_or(name).to_ascii_uppercase();
    n.starts_with("MSOL_") || n.starts_with("AAD_") || n.contains("SYNC")
}

/// Why the fix for `src -[kind]-> dst` needs a second look before it runs:
/// `"sync_account"` for the replication rights of what looks like a
/// directory sync account, whose removal breaks password hash sync. Bulk
/// actions (Add all to fix list, the downloaded script) leave such items out
/// unless they are chosen one by one.
pub fn fix_caution(kind: &str, src_name: &str) -> Option<&'static str> {
    let replication = matches!(kind, "DCSync" | "GetChanges" | "GetChangesAll" | "GetChangesInFilteredSet" | "AllExtendedRights");
    (replication && looks_like_sync_account(src_name)).then_some("sync_account")
}

/// DNS host name of a computer node (`WS01.CORP.LOCAL`).
fn host(c: &FixEnd) -> String {
    c.name.to_string()
}

/// Save the object's current security descriptor (SDDL) before `Set-Acl`, so
/// the change can be undone. Expects `$target` (an AD object), `$path` and
/// `$drive` (from [`acl_path`]), and `$acl`. The backup is written even
/// under `-WhatIf` (a dry run), so its "saved" line is true. The undo line is single-quoted text filled in with `-f`, so it
/// prints `$a` as written and both paths quoted, ready to paste.
const BACKUP_ACL: &str = "$backup = Join-Path $env:TEMP ('copperhound-acl-{0}-{1}.sddl' -f $target.ObjectGUID, (Get-Date -Format 'yyyyMMddHHmmss'))
$acl.Sddl | Set-Content -Path $backup -Encoding ascii -WhatIf:$false
\"Previous ACL saved to $backup\"
'To undo: {2}$a = Get-Acl -Path ''{0}''; $a.SetSecurityDescriptorSddlForm((Get-Content -Path ''{1}'')); Set-Acl -Path ''{0}'' -AclObject $a' -f ($path -replace \"'\", \"''\"), ($backup -replace \"'\", \"''\"), $drive";

/// Run each command in its own script block, stopping at the first error, so
/// variables of one command never leak into the next when several are pasted
/// into one script, and a failed lookup cannot act on a previous object.
fn scoped(body: String) -> String {
    format!("& {{\n$ErrorActionPreference = 'Stop'\n{body}\n}}")
}

/// DNS name of the domain holding the object with distinguished name `$dn`
/// (PowerShell expression).
const DN_DOMAIN: &str = "(($target.DistinguishedName -split ',' | Where-Object { $_ -like 'DC=*' } | ForEach-Object { $_.Substring(3) }) -join '.')";

/// Remove explicit Allow ACEs that grant `src` the edge's right on `dst`.
/// `rights` is an ActiveDirectoryRights name; `exact` requires all its bits
/// (GenericAll), otherwise any overlap counts. `types`: ObjectType GUIDs the
/// ACE must apply to (the all-zero GUID — every property / right — always
/// counts); empty means any.
fn ace_removal(src: &FixEnd, dst: &FixEnd, what: &str, rights: &str, exact: bool, types: &[&str]) -> Option<String> {
    let s = sid(src.oid)?;
    let obj = ad_object(dst)?;
    let server = domain_of(dst);
    let (hdr, path) = (header("ActiveDirectory", server.as_deref()), acl_path(server.as_deref()));
    let rights_test = if exact {
        "(($_.ActiveDirectoryRights -band $r) -eq $r)".to_string()
    } else {
        "($_.ActiveDirectoryRights -band $r)".to_string()
    };
    let type_test = if types.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = std::iter::once("00000000-0000-0000-0000-000000000000").chain(types.iter().copied()).map(q).collect();
        format!(" -and (@({}) -contains $_.ObjectType.ToString())", list.join(", "))
    };
    Some(format!(
        "{hdr}
# Remove {what} granted to {src_name} on {dst_name}
$target = {obj}
{path}
$acl = Get-Acl -Path $path
$r = [System.DirectoryServices.ActiveDirectoryRights]{rights}
function Get-AceSid($ref) {{ try {{ $ref.Translate([System.Security.Principal.SecurityIdentifier]).Value }} catch {{ $ref.Value }} }}
$aces = @($acl.Access | Where-Object {{ $_.AccessControlType -eq 'Allow' -and -not $_.IsInherited -and (Get-AceSid $_.IdentityReference) -eq {sid} -and {rights_test}{type_test} }})
if ($aces.Count -eq 0) {{
  # Nothing to remove here: the right may be inherited (fix it on the parent container) or come from a group.
  'No matching explicit ACE found; nothing changed.'
  return
}}
{BACKUP_ACL}
$aces | ForEach-Object {{ [void]$acl.RemoveAccessRule($_) }}
Set-Acl -Path $path -AclObject $acl
\"Removed $($aces.Count) ACE(s)\"",
        src_name = src.name,
        dst_name = dst.name,
        rights = q(rights),
        sid = q(s),
    ))
}

/// GPO permissions live in two places: the AD object (groupPolicyContainer)
/// and the policy folder in SYSVOL. `Set-GPPermission` changes both.
fn gpo_permission(src: &FixEnd, dst: &FixEnd) -> Option<String> {
    let s = sid(src.oid)?;
    // The node id is the groupPolicyContainer's objectGUID; the GPO id is its cn.
    let gpo = ad_object(dst)?;
    let target_type = match src.kind {
        "User" => "User",
        "Computer" => "Computer",
        "Group" => "Group",
        _ => return None,
    };
    let domain = domain_of(dst);
    let domain_arg = domain.as_deref().map(|d| format!(" -DomainName {}", q(d))).unwrap_or_default();
    let hdr = header("GroupPolicy, ActiveDirectory", domain.as_deref());
    let path = acl_path(domain.as_deref());
    Some(format!(
        "{hdr}
# Remove the GPO edit permissions of {src_name} on {dst_name} (AD object and SYSVOL folder together)
$gpo = {gpo} -Properties cn
$guid = $gpo.cn.Trim('{{}}')
$target = $gpo
{path}
$who = ([System.Security.Principal.SecurityIdentifier]{sid}).Translate([System.Security.Principal.NTAccount]).Value
Get-GPPermission -Guid $guid{domain_arg} -TargetName $who -TargetType {target_type}
# If the GPO applies to {src_name} (security filtering), keep Read and Apply: removing
# every permission would silently stop the GPO from applying to it.
$applyRight = [guid]'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
$applies = (Get-Acl -Path $path -ErrorAction Stop).Access | Where-Object {{ $_.AccessControlType -eq 'Allow' -and $_.ObjectType -eq $applyRight -and $_.IdentityReference.Value -eq $who }}
$level = if ($applies) {{ 'GpoApply' }} else {{ 'None' }}
Set-GPPermission -Guid $guid{domain_arg} -TargetName $who -TargetType {target_type} -PermissionLevel $level -Replace
# A custom permission (shown as 'Custom' in GPMC) may survive this: remove it in GPMC, Delegation > Advanced, which also updates SYSVOL.",
        src_name = src.name,
        dst_name = dst.name,
        sid = q(s),
    ))
}

/// A native command (not a cmdlet): `-WhatIf` / `$WhatIfPreference` does not
/// reach it, so a dry run prints it instead of running it. `cmd` must not
/// contain a single quote.
fn native(cmd: &str) -> String {
    debug_assert!(!cmd.contains('\''));
    format!("if ($WhatIfPreference) {{ 'What if: {cmd}' }} else {{ {cmd} }}")
}

fn local_group(src: &FixEnd, dst: &FixEnd, group_sid: &str, group: &str) -> Option<String> {
    let s = sid(src.oid)?;
    Some(format!(
        "# Remove {src_name} from {group} on {host}
Invoke-Command -ComputerName {h} -ArgumentList $WhatIfPreference -ScriptBlock {{ param($whatIf) Remove-LocalGroupMember -SID {g} -Member {m} -WhatIf:$whatIf }}
# If a GPO (Restricted Groups / Group Policy Preferences) adds it, fix the GPO or it returns.",
        src_name = src.name,
        host = host(dst),
        h = q(&host(dst)),
        g = q(group_sid),
        m = q(s),
    ))
}

fn azure_rbac(src: &FixEnd, dst: &FixEnd, role: &str) -> Option<String> {
    if !dst.oid.starts_with('/') {
        return None;
    }
    Some(format!(
        "Import-Module Az.Resources
# Remove the {role} assignment of {src_name} on {dst_name}
Remove-AzRoleAssignment -ObjectId {o} -Scope {s} -RoleDefinitionName {r}
# Fails if the assignment is inherited: remove it at the parent scope (Get-AzRoleAssignment -ObjectId {o} shows where).",
        src_name = src.name,
        dst_name = dst.name,
        o = q(&src.oid.to_ascii_lowercase()),
        s = q(dst.oid),
        r = q(role),
    ))
}

fn graph_app_role(src: &FixEnd, dst: &FixEnd, permission: &str, app_role_id: &str) -> Option<String> {
    if !is_guid(src.oid) {
        return None;
    }
    Some(format!(
        "Connect-MgGraph -Scopes 'AppRoleAssignment.ReadWrite.All'
# Remove the Microsoft Graph application permission {permission} from {src_name} (it reaches {dst_name} through it)
Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId {sp} -All | Where-Object {{ $_.AppRoleId -eq {role} }} | ForEach-Object {{
  Remove-MgServicePrincipalAppRoleAssignment -ServicePrincipalId {sp} -AppRoleAssignmentId $_.Id
}}",
        src_name = src.name,
        dst_name = dst.name,
        sp = q(&src.oid.to_ascii_lowercase()),
        role = q(app_role_id),
    ))
}

const MEMBER: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
const SPN: &str = "f3a64788-5306-11d1-a9c5-0000f8031498";
const KEY_CREDENTIAL_LINK: &str = "5b47d60f-6090-40b2-9f37-2a4de88f3063";
const ALLOWED_TO_ACT: &str = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79";
const ACCOUNT_RESTRICTIONS: &str = "4c164200-20c0-11d0-a768-00aa006e0529";
const GP_LINK: &str = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";
const FORCE_CHANGE_PASSWORD: &str = "00299570-246d-11d0-a768-00aa006e0529";
const GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
const GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
const GET_CHANGES_FILTERED: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
const CERT_ENROLL: &str = "0e10c968-78fb-11d2-90d4-00c04f79dc55";

/// Pseudo edge kinds for node findings whose fix is an account setting, not
/// a relationship: `src` and `dst` are the same account.
pub const FIX_NO_PREAUTH: &str = "NoPreAuth";
pub const FIX_SPN: &str = "HasSPN";

/// Suggested PowerShell that removes the edge `src -[kind]-> dst`, or `None`
/// when there is no single scripted fix. Also takes the pseudo kinds
/// [`FIX_NO_PREAUTH`] and [`FIX_SPN`].
pub fn fix_command(kind: &str, src: FixEnd, dst: FixEnd) -> Option<String> {
    command(kind, src, dst).map(scoped)
}

fn command(kind: &str, src: FixEnd, dst: FixEnd) -> Option<String> {
    // Names come from collected data and end up in comments and quoted
    // strings: keep them on one line.
    let clean = |n: &str| n.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>();
    let (sn, dn) = (clean(src.name), clean(dst.name));
    let (src, dst) = (FixEnd { name: &sn, ..src }, FixEnd { name: &dn, ..dst });
    let (src, dst) = (&src, &dst);
    // The domain of the object the command changes.
    let server = match kind {
        "AllowedToDelegate" | "HasSIDHistory" | "CoerceToTGT" | FIX_NO_PREAUTH | FIX_SPN => domain_of(src),
        _ => domain_of(dst),
    };
    let hdr = header("ActiveDirectory", server.as_deref());
    let hdr_gp = header("GroupPolicy, ActiveDirectory", server.as_deref());
    let path = acl_path(server.as_deref());
    match kind {
        "MemberOf" if dst.kind == "Group" => {
            let (s, d) = (sid(src.oid)?, sid(dst.oid)?);
            // Remove-ADGroupMember looks the member up in the group's domain
            // only. A member from elsewhere is listed by its own DN (same
            // forest) or as a foreign security principal.
            if let (Some(sd), Some(dd)) = (domain_of(src), server.as_deref()) {
                if !sd.eq_ignore_ascii_case(dd) {
                    return Some(format!(
                        "{hdr}
# Remove {} (of {sd}) from {}
$group = Get-ADGroup -Identity {} -Properties member
$member = @($group.member | Where-Object {{ $_ -like {} }})
if (-not $member) {{ $member = @(Get-ADObject -Server {} -Filter {} | ForEach-Object DistinguishedName | Where-Object {{ $group.member -contains $_ }}) }}
if ($member) {{ Set-ADObject -Identity $group.DistinguishedName -Remove @{{member = [string[]]$member}} }} else {{ Write-Warning 'The member was not found in the group.' }}",
                        src.name,
                        dst.name,
                        q(d),
                        q(&format!("CN={s},CN=ForeignSecurityPrincipals,*")),
                        q(&sd),
                        q(&format!("objectSid -eq '{s}'")),
                    ));
                }
            }
            Some(format!(
                "{hdr}
# Remove {} from {}
Remove-ADGroupMember -Identity {} -Members {} -Confirm:$false
# A primary group membership cannot be removed this way: change the member's primaryGroupID first.",
                src.name,
                dst.name,
                q(d),
                q(s)
            ))
        }
        "AdminTo" => local_group(src, dst, "S-1-5-32-544", "the local Administrators group"),
        "CanRDP" => local_group(src, dst, "S-1-5-32-555", "Remote Desktop Users"),
        "CanPSRemote" => local_group(src, dst, "S-1-5-32-580", "Remote Management Users"),
        "ExecuteDCOM" => local_group(src, dst, "S-1-5-32-562", "Distributed COM Users"),
        "HasSession" => Some(format!(
            "# {} has a session on {}: list sessions, then sign it out
query user /server:{}
# logoff <SESSIONID> /server:{}
# Then keep the account off this tier: logon restrictions, Protected Users, Authentication Policy Silos.",
            dst.name,
            src.name,
            q(&host(src)),
            q(&host(src))
        )),
        "AllowedToDelegate" => {
            let obj = ad_object(src)?;
            let short = dst.name.split('.').next().unwrap_or(dst.name);
            Some(format!(
                "{hdr}
# Remove constrained delegation from {} to services on {}
$o = {obj} -Properties 'msDS-AllowedToDelegateTo'
$spns = @($o.'msDS-AllowedToDelegateTo' | Where-Object {{ $_ -match ('/' + [regex]::Escape({}) + '([.:/]|$)') }})
$spns
if ($spns.Count) {{ Set-ADObject -Identity $o.DistinguishedName -Remove @{{'msDS-AllowedToDelegateTo' = [string[]]$spns}} }}",
                src.name,
                dst.name,
                q(short)
            ))
        }
        "CoerceToTGT" if matches!(src.kind, "User" | "Computer") => {
            let obj = ad_object(src)?;
            Some(format!(
                "{hdr}
# Stop trusting {} for unconstrained delegation (it can capture the TGT of anyone who connects, {} included)
$o = {obj} -Properties userAccountControl
# Domain controllers need this setting: without it replication fails.
if ($o.userAccountControl -band 0x4002000) {{ throw 'This is a domain controller: leave it trusted for delegation.' }}
Set-ADAccountControl -Identity $o.DistinguishedName -TrustedForDelegation $false
# A service that needs delegation should get constrained (or resource-based) delegation to the services it calls instead.",
                src.name, dst.name
            ))
        }
        FIX_NO_PREAUTH if src.kind == "User" && src.oid == dst.oid => {
            let obj = ad_object(src)?;
            Some(format!(
                "{hdr}
# Require Kerberos pre-authentication for {}
$o = {obj}
Set-ADAccountControl -Identity $o.DistinguishedName -DoesNotRequirePreAuth $false
# Then change its password: an AS-REP may already have been captured.",
                src.name
            ))
        }
        FIX_SPN if src.kind == "User" && src.oid == dst.oid => {
            let obj = ad_object(src)?;
            Some(format!(
                "{hdr}
# {} has service principal names, so anyone can request a ticket for it and crack its password offline.
$o = {obj} -Properties servicePrincipalName, pwdLastSet
'Service principal names:'
$o.servicePrincipalName
'Password last set: ' + [DateTime]::FromFileTime($o.pwdLastSet)
# Pick one, then run it:
# 1. The service is gone: remove the names.
#    Set-ADUser -Identity $o.DistinguishedName -ServicePrincipalNames @{{Remove = [string[]]$o.servicePrincipalName}}
# 2. The service is in use: move it to a group managed service account (gMSA), or set a random password of 30+ characters
#    and take the account out of privileged groups.",
                src.name
            ))
        }
        "AllowedToAct" => {
            let (s, d) = (sid(src.oid)?, sid(dst.oid)?);
            Some(format!(
                "{hdr}
# Remove {} from resource-based constrained delegation on {}
$c = Get-ADComputer -Identity {} -Properties PrincipalsAllowedToDelegateToAccount
$keep = @($c.PrincipalsAllowedToDelegateToAccount | Where-Object {{ (Get-ADObject -Identity $_ -Properties objectSid).objectSid.Value -ne {} }})
if ($keep.Count) {{ Set-ADComputer -Identity $c -PrincipalsAllowedToDelegateToAccount $keep }} else {{ Set-ADComputer -Identity $c -PrincipalsAllowedToDelegateToAccount $null }}",
                src.name,
                dst.name,
                q(d),
                q(s)
            ))
        }
        "HasSIDHistory" => {
            let obj = ad_object(src)?;
            let d = sid(dst.oid)?;
            Some(format!(
                "{hdr}
# Remove the SID history entry of {} from {}
$o = {obj}
Set-ADObject -Identity $o.DistinguishedName -Remove @{{sIDHistory = {}}}",
                dst.name,
                src.name,
                q(d)
            ))
        }
        "ReadGMSAPassword" => {
            let (s, d) = (sid(src.oid)?, sid(dst.oid)?);
            Some(format!(
                "{hdr}
# Stop {} from retrieving the managed password of {}
$sa = Get-ADServiceAccount -Identity {} -Properties PrincipalsAllowedToRetrieveManagedPassword
$keep = @($sa.PrincipalsAllowedToRetrieveManagedPassword | Where-Object {{ (Get-ADObject -Identity $_ -Properties objectSid).objectSid.Value -ne {} }})
'Principals that will still retrieve the password:'
$keep
if ($keep.Count -eq 0) {{
  'No principal would be left: every host running this gMSA would stop working. Nothing changed.'
  return
}}{host_note}
Set-ADServiceAccount -Identity $sa -PrincipalsAllowedToRetrieveManagedPassword $keep",
                src.name,
                dst.name,
                q(d),
                q(s),
                host_note = if src.kind == "Computer" {
                    format!("\n# {} is a computer: if it runs a service as this gMSA, that service stops working after this change.", src.name)
                } else {
                    String::new()
                }
            ))
        }
        "GPLink" => {
            let gpo = ad_object(src)?;
            let target = ad_object(dst)?;
            Some(format!(
                "{hdr_gp}
# Unlink GPO {} from {}
$gpo = {gpo} -Properties cn
$target = {target}
Remove-GPLink -Guid $gpo.cn.Trim('{{}}') -Target $target.DistinguishedName",
                src.name, dst.name
            ))
        }
        "Owns" => {
            let obj = ad_object(dst)?;
            Some(format!(
                "{hdr}
# {} owns {}: hand ownership to Domain Admins of the object's domain
$target = {obj}
{path}
$acl = Get-Acl -Path $path
$da = [System.Security.Principal.SecurityIdentifier]((Get-ADDomain -Identity {DN_DOMAIN}).DomainSID.Value + '-512')
$owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
if ($owner -eq $da) {{
  'Domain Admins already own this object; nothing changed.'
  return
}}
if ($owner.Value -ne {}) {{
  \"The owner is now $($owner.Value), not the collected one; review before changing it.\"
  return
}}
{BACKUP_ACL}
$acl.SetOwner($da)
Set-Acl -Path $path -AclObject $acl",
                src.name,
                dst.name,
                q(sid(src.oid)?)
            ))
        }
        "GenericAll" | "GenericWrite" | "WriteDacl" | "WriteOwner" if dst.kind == "GPO" => gpo_permission(src, dst),
        "GenericAll" => ace_removal(src, dst, "full control (GenericAll)", "GenericAll", true, &[]),
        "GenericWrite" => ace_removal(src, dst, "write access to all properties (GenericWrite)", "WriteProperty", false, &["00000000-0000-0000-0000-000000000000"]),
        "WriteDacl" => ace_removal(src, dst, "WriteDacl", "WriteDacl", false, &[]),
        "WriteOwner" => ace_removal(src, dst, "WriteOwner", "WriteOwner", false, &[]),
        "AllExtendedRights" => ace_removal(src, dst, "all extended rights", "ExtendedRight", false, &["00000000-0000-0000-0000-000000000000"]),
        "ForceChangePassword" => ace_removal(src, dst, "the Reset Password right", "ExtendedRight", false, &[FORCE_CHANGE_PASSWORD]),
        "AddMember" => ace_removal(src, dst, "write access to group membership", "WriteProperty", false, &[MEMBER]),
        "AddSelf" => ace_removal(src, dst, "the right to add itself to the group", "Self", false, &[MEMBER]),
        "WriteSPN" => ace_removal(src, dst, "write access to servicePrincipalName", "WriteProperty", false, &[SPN]),
        "AddKeyCredentialLink" => ace_removal(src, dst, "write access to msDS-KeyCredentialLink", "WriteProperty", false, &[KEY_CREDENTIAL_LINK]),
        "AddAllowedToAct" => ace_removal(src, dst, "write access to msDS-AllowedToActOnBehalfOfOtherIdentity", "WriteProperty", false, &[ALLOWED_TO_ACT]),
        "WriteAccountRestrictions" => ace_removal(src, dst, "write access to account restrictions", "WriteProperty", false, &[ACCOUNT_RESTRICTIONS]),
        "WriteGPLink" => ace_removal(src, dst, "write access to gPLink", "WriteProperty", false, &[GP_LINK]),
        "GetChanges" => ace_removal(src, dst, "Replicating Directory Changes", "ExtendedRight", false, &[GET_CHANGES]),
        "GetChangesAll" => ace_removal(src, dst, "Replicating Directory Changes All", "ExtendedRight", false, &[GET_CHANGES_ALL]),
        "GetChangesInFilteredSet" => ace_removal(src, dst, "Replicating Directory Changes In Filtered Set", "ExtendedRight", false, &[GET_CHANGES_FILTERED]),
        "DCSync" => {
            let cmd = ace_removal(src, dst, "directory replication rights (DCSync)", "ExtendedRight", false, &[GET_CHANGES, GET_CHANGES_ALL])?;
            Some(if looks_like_sync_account(src.name) {
                format!(
                    "# WARNING: {} looks like a directory sync account (Entra Connect / AAD Connect or another sync tool).
# It may need these rights: removing them breaks password hash sync and sign-in for synced users.
# Confirm what uses the account first; if it is Entra Connect, protect the account and its server as Tier Zero instead.
{cmd}",
                    src.name
                )
            } else {
                cmd
            })
        }
        "Enroll" if dst.kind == "CertTemplate" => ace_removal(src, dst, "the Enroll right", "ExtendedRight", false, &[CERT_ENROLL]),

        // ------------------------------------------------------------ trusts
        // Attack direction: src is the trusted domain, dst the trusting one.
        // Domain names go on the netdom command line unquoted: only validated
        // DNS names (domain_of) are used.
        "SpoofSIDHistory" if dst.kind == "Domain" && src.kind == "Domain" => {
            let (trusting, trusted) = (domain_of(dst)?, domain_of(src)?);
            Some(format!(
                "{hdr}
# {trusting} trusts {trusted} without SID filtering. Run on a DC of {trusting}, as a Domain Admin of it.
# The trust's type decides the fix; the script reads it.
$t = Get-ADTrust -Identity {q_trusted}
if ($t.ForestTransitive) {{
  # Forest trust: stop accepting SID history from the other forest.
  {forest}
}} else {{
  # External trust: turn SID filtering (quarantine) back on.
  {external}
}}",
                q_trusted = q(&trusted),
                forest = native(&format!("netdom trust {trusting} /domain:{trusted} /enablesidhistory:no")),
                external = native(&format!("netdom trust {trusting} /domain:{trusted} /quarantine:yes")),
            ))
        }
        "AbuseTGTDelegation" if dst.kind == "Domain" && src.kind == "Domain" => {
            let (trusting, trusted) = (domain_of(src)?, domain_of(dst)?);
            Some(format!(
                "# {trusting} trusts {trusted}, and {trusted} lets its users' TGTs be delegated there. On a DC of {trusted}:
{}",
                native(&format!("netdom trust {trusted} /domain:{trusting} /EnableTGTDelegation:No"))
            ))
        }

        // ---------------------------------------------------------- Entra ID
        // A synced account holding an Entra role (az-hybrid-tier0): the fix is
        // the role, not the sync. List the account's roles, active and
        // eligible, its own and its groups'; nothing is changed.
        "SyncedToEntraUser" if is_guid(dst.oid) => Some(format!(
            "Connect-MgGraph -Scopes 'RoleManagement.Read.Directory', 'GroupMember.Read.All'
# {} is synced to {}, which holds Entra roles (directly, through a role-assignable group, or eligible in PIM).
# Give those roles to a cloud-only admin account first. This only lists them; nothing is changed.
$id = {}
$principals = @($id) + @(Get-MgUserTransitiveMemberOf -UserId $id -All | Select-Object -ExpandProperty Id)
foreach ($p in $principals) {{
  Get-MgRoleManagementDirectoryRoleAssignment -Filter \"principalId eq '$p'\" -ExpandProperty RoleDefinition -All |
    Select-Object @{{n='Principal';e={{$p}}}}, @{{n='Role';e={{$_.RoleDefinition.DisplayName}}}}, @{{n='Type';e={{'active'}}}}, Id
  Get-MgRoleManagementDirectoryRoleEligibilitySchedule -Filter \"principalId eq '$p'\" -ExpandProperty RoleDefinition -All |
    Select-Object @{{n='Principal';e={{$p}}}}, @{{n='Role';e={{$_.RoleDefinition.DisplayName}}}}, @{{n='Type';e={{'eligible'}}}}, Id
}}
# Then remove the account's own assignments (Principal = $id) with the AZHasRole / AZRoleEligible fix,
# or take it out of the role-assignable group (Remove-MgGroupMemberByRef) when the role comes from one.",
            src.name,
            dst.name,
            q(&dst.oid.to_ascii_lowercase()),
        )),
        "AZMemberOf" if is_guid(dst.oid) && is_guid(src.oid) => Some(format!(
            "Connect-MgGraph -Scopes 'GroupMember.ReadWrite.All'
# Remove {} from group {}
Remove-MgGroupMemberByRef -GroupId {} -DirectoryObjectId {}
# Dynamic groups: change the membership rule instead. Role-assignable groups need RoleManagement.ReadWrite.Directory.",
            src.name,
            dst.name,
            q(&dst.oid.to_ascii_lowercase()),
            q(&src.oid.to_ascii_lowercase())
        )),
        "AZHasRole" | "AZRoleEligible" => {
            if !is_guid(src.oid) {
                return None;
            }
            let role = dst.oid.split('@').next().unwrap_or(dst.oid).to_ascii_lowercase();
            if !is_guid(&role) {
                return None;
            }
            let (p, r) = (q(&src.oid.to_ascii_lowercase()), q(&role));
            Some(if kind == "AZHasRole" {
                format!(
                    "Connect-MgGraph -Scopes 'RoleManagement.ReadWrite.Directory'
# Remove the {} role from {}
Get-MgRoleManagementDirectoryRoleAssignment -Filter \"principalId eq {p} and roleDefinitionId eq {r}\" -All | ForEach-Object {{
  Remove-MgRoleManagementDirectoryRoleAssignment -UnifiedRoleAssignmentId $_.Id
}}
# Active PIM assignments are removed with New-MgRoleManagementDirectoryRoleAssignmentScheduleRequest -Action adminRemove.",
                    dst.name, src.name
                )
            } else {
                format!(
                    "Connect-MgGraph -Scopes 'RoleManagement.ReadWrite.Directory'
# Remove the PIM eligibility of {} for {}
Get-MgRoleManagementDirectoryRoleEligibilitySchedule -Filter \"principalId eq {p} and roleDefinitionId eq {r}\" -All | ForEach-Object {{
  New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest -BodyParameter @{{ action = 'adminRemove'; principalId = $_.PrincipalId; roleDefinitionId = $_.RoleDefinitionId; directoryScopeId = $_.DirectoryScopeId }}
}}",
                    src.name, dst.name
                )
            })
        }
        "AZOwns" if is_guid(src.oid) && is_guid(dst.oid) => {
            let (o, t) = (q(&src.oid.to_ascii_lowercase()), q(&dst.oid.to_ascii_lowercase()));
            let body = match dst.kind {
                "AZApp" => format!("$app = Get-MgApplication -Filter \"appId eq {t}\"\nRemove-MgApplicationOwnerByRef -ApplicationId $app.Id -DirectoryObjectId {o}"),
                "AZServicePrincipal" => format!("Remove-MgServicePrincipalOwnerByRef -ServicePrincipalId {t} -DirectoryObjectId {o}"),
                "AZGroup" => format!("Remove-MgGroupOwnerByRef -GroupId {t} -DirectoryObjectId {o}"),
                _ => return None,
            };
            Some(format!("Connect-MgGraph -Scopes 'Application.ReadWrite.All', 'Group.ReadWrite.All'\n# Remove {} as an owner of {}\n{body}", src.name, dst.name))
        }
        "AZMGGrantRole" => graph_app_role(src, dst, "RoleManagement.ReadWrite.Directory", "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"),
        "AZMGGrantAppRoles" => graph_app_role(src, dst, "AppRoleAssignment.ReadWrite.All", "06b708a9-e830-4db3-a914-8e69da51d44f"),

        // ------------------------------------------------------- Azure RBAC
        "AZOwner" => azure_rbac(src, dst, "Owner"),
        "AZContributor" => azure_rbac(src, dst, "Contributor"),
        "AZUserAccessAdministrator" => azure_rbac(src, dst, "User Access Administrator"),
        "AZKeyVaultContributor" => azure_rbac(src, dst, "Key Vault Contributor"),
        "AZVMContributor" => azure_rbac(src, dst, "Virtual Machine Contributor"),
        "AZVMAdminLogin" => azure_rbac(src, dst, "Virtual Machine Administrator Login"),
        "AZAvereContributor" => azure_rbac(src, dst, "Avere Contributor"),
        "AZWebsiteContributor" => azure_rbac(src, dst, "Website Contributor"),
        "AZLogicAppContributor" => azure_rbac(src, dst, "Logic App Contributor"),
        "AZAutomationContributor" => azure_rbac(src, dst, "Automation Contributor"),
        "AZAKSContributor" => azure_rbac(src, dst, "Azure Kubernetes Service Contributor Role"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_covers_typographic_quotes() {
        assert_eq!(q("it's"), "'it''s'");
        assert_eq!(q("WS01\u{2019}; calc #"), "'WS01\u{2019}\u{2019}; calc #'");
        for c in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            assert_eq!(q(&format!("a{c}b")), format!("'a{c}{c}b'"));
        }
    }

    fn end<'a>(oid: &'a str, name: &'a str, kind: &'a str) -> FixEnd<'a> {
        FixEnd { oid, name, kind }
    }

    #[test]
    fn sids_and_guids() {
        assert_eq!(sid("S-1-5-21-1-2-3-1105"), Some("S-1-5-21-1-2-3-1105"));
        assert_eq!(sid("CORP.LOCAL-S-1-5-32-544"), Some("S-1-5-32-544"));
        assert_eq!(sid("2b3c0e5e-0000-0000-0000-000000000001"), None);
        assert!(is_guid("2B3C0E5E-0000-0000-0000-000000000001"));
        assert!(!is_guid("/subscriptions/x"));
        assert_eq!(q("O'Brien"), "'O''Brien'");
        assert_eq!(sid("S-1-5-21-1'; rm -rf"), None, "only digits and dashes");
        let evil = end("S-1-5-21-1-2-3-1105", "X\nRemove-Item C:\\ -Recurse", "User");
        let c = fix_command("MemberOf", evil, end("S-1-5-21-1-2-3-512", "G", "Group")).unwrap();
        assert!(c.lines().all(|l| !l.starts_with("Remove-Item")), "{c}");
    }

    #[test]
    fn ad_commands_name_both_objects() {
        let u = end("S-1-5-21-1-2-3-1105", "BOB@CORP.LOCAL", "User");
        let g = end("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL", "Group");
        let c = end("S-1-5-21-1-2-3-1201", "WS01.CORP.LOCAL", "Computer");
        let m = fix_command("MemberOf", u, g).unwrap();
        assert!(m.contains("Remove-ADGroupMember -Identity 'S-1-5-21-1-2-3-512' -Members 'S-1-5-21-1-2-3-1105'"), "{m}");
        let a = fix_command("AdminTo", u, c).unwrap();
        assert!(a.contains("-ComputerName 'WS01.CORP.LOCAL'") && a.contains("-SID 'S-1-5-32-544' -Member 'S-1-5-21-1-2-3-1105'"), "{a}");
        // A remote session does not inherit -WhatIf: a dry run passes it in.
        assert!(a.contains("-ArgumentList $WhatIfPreference") && a.contains("-WhatIf:$whatIf"), "{a}");
        let ga = fix_command("GenericAll", u, g).unwrap();
        assert!(ga.contains("objectSid -eq 'S-1-5-21-1-2-3-512'") && ga.contains("-eq 'S-1-5-21-1-2-3-1105'") && ga.contains("-eq $r)"), "{ga}");
        let am = fix_command("AddMember", u, g).unwrap();
        assert!(am.contains(MEMBER) && am.contains("'WriteProperty'"), "{am}");
        let ou = end("6A1B2C3D-0000-0000-0000-00000000000A", "SERVERS@CORP.LOCAL", "OU");
        assert!(fix_command("WriteDacl", u, ou).unwrap().contains("Get-ADObject -Identity '6A1B2C3D-0000-0000-0000-00000000000A'"));
        let s = fix_command("HasSession", c, u).unwrap();
        assert!(s.contains("query user /server:'WS01.CORP.LOCAL'"), "{s}");
        // Structural / derived edges have no single command.
        assert!(fix_command("Contains", ou, u).is_none());
        assert!(fix_command("ADCSESC1", u, g).is_none());
        // A member of an Entra group is not an AD membership.
        assert!(fix_command("MemberOf", u, end("x", "y", "AZGroup")).is_none());
    }

    #[test]
    fn safety_rails() {
        let u = end("S-1-5-21-1-2-3-1105", "BOB@CORP.LOCAL", "User");
        let g = end("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL", "Group");
        // Every command runs in its own scope and stops at the first error.
        let ga = fix_command("GenericAll", u, g).unwrap();
        assert!(ga.starts_with("& {\n$ErrorActionPreference = 'Stop'\n") && ga.ends_with("\n}"), "{ga}");
        // ACL changes: nothing is written when no ACE matches, and the old ACL is saved first.
        let no_op = ga.find("if ($aces.Count -eq 0)").unwrap();
        let backup = ga.find("$acl.Sddl | Set-Content -Path $backup -Encoding ascii -WhatIf:$false").unwrap();
        let set = ga.find("Set-Acl -Path $path").unwrap();
        assert!(no_op < backup && backup < set, "{ga}");
        // Ownership goes to Domain Admins of the object's own domain, and only when it changes.
        let o = fix_command("Owns", u, g).unwrap();
        assert!(o.contains("Get-ADDomain -Identity ((") && o.contains("if ($owner -eq $da)") && !o.contains("(Get-ADDomain).DomainSID"), "{o}");
        // GPO rights: Set-GPPermission (AD and SYSVOL), not an AD-only ACL edit.
        let gpo = end("6A1B2C3D-0000-0000-0000-0000000000C1", "DEFAULT DOMAIN POLICY@CORP.LOCAL", "GPO");
        for k in ["GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"] {
            let c = fix_command(k, u, gpo).unwrap();
            assert!(c.contains("Set-GPPermission -Guid $guid -DomainName 'corp.local' -TargetName $who -TargetType User -PermissionLevel $level -Replace"), "{k}: {c}");
            // Security filtering survives: a trustee the GPO applies to keeps Read and Apply.
            assert!(c.contains("$level = if ($applies) { 'GpoApply' } else { 'None' }") && c.contains("edacfd8f-ffb3-11d1-b41d-00a0c968f939"), "{k}: {c}");
            assert!(!c.contains("Set-Acl"), "{k}: {c}");
            // The ACL is read through a drive bound to the GPO's own domain (the AD: drive is the signed-in user's).
            assert!(c.contains("-Server 'corp.local' -WhatIf:$false\n$path = \"CHAD:$($target.DistinguishedName)\"") && c.contains("Get-Acl -Path $path"), "{k}: {c}");
            assert!(c.find("$target = $gpo").unwrap() < c.find("Get-Acl").unwrap() && !c.contains("'AD:'"), "{k}: {c}");
        }
        // gMSA: never empties the list, and warns when the reader is a host.
        let ws = end("S-1-5-21-1-2-3-1201", "WS01.CORP.LOCAL", "Computer");
        let gmsa = end("S-1-5-21-1-2-3-1300", "GMSA_WEB$@CORP.LOCAL", "User");
        let r = fix_command("ReadGMSAPassword", ws, gmsa).unwrap();
        assert!(r.contains("if ($keep.Count -eq 0)") && r.contains("WS01.CORP.LOCAL is a computer"), "{r}");
        assert!(!fix_command("ReadGMSAPassword", u, gmsa).unwrap().contains("is a computer"));
    }

    #[test]
    fn domain_partition_and_undo() {
        let u = end("S-1-5-21-1-2-3-1105", "BOB@CORP.LOCAL", "User");
        let g = end("S-1-5-21-9-9-9-512", "DOMAIN ADMINS@CHILD.CORP.LOCAL", "Group");
        // Every AD cmdlet goes to the changed object's domain, ACLs through a drive bound to it.
        let ga = fix_command("GenericAll", u, g).unwrap();
        assert!(ga.contains("$PSDefaultParameterValues = @{ '*-AD*:Server' = 'child.corp.local'; '*-GP*:Server' = 'child.corp.local' }"), "{ga}");
        assert!(ga.contains("-Server 'child.corp.local' -WhatIf:$false\n$path = \"CHAD:$($target.DistinguishedName)\""), "{ga}");
        // A member of another domain is removed by its DN or its foreign
        // security principal; Remove-ADGroupMember only finds local members.
        let m = fix_command("MemberOf", u, g).unwrap();
        assert!(m.contains("CN=S-1-5-21-1-2-3-1105,CN=ForeignSecurityPrincipals,*") && m.contains("Get-ADObject -Server 'corp.local' -Filter 'objectSid -eq ") && m.contains("S-1-5-21-1-2-3-1105"), "{m}");
        assert!(!m.contains("Remove-ADGroupMember"), "{m}");
        let own = end("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL", "Group");
        assert!(fix_command("MemberOf", u, own).unwrap().contains("Remove-ADGroupMember"));
        // The undo hint is single-quoted text: `$a` is printed, not expanded.
        assert!(ga.contains("'To undo: {2}$a = Get-Acl -Path ''{0}''"), "{ga}");
        assert!(!ga.contains("(undo: $a"), "{ga}");
        let m = fix_command("MemberOf", u, g).unwrap();
        assert!(m.contains("'*-AD*:Server' = 'child.corp.local'"), "{m}");
        // Delegation and SID history change the source object.
        let c = end("S-1-5-21-1-2-3-1201", "WS01.CORP.LOCAL", "Computer");
        let d = fix_command("AllowedToDelegate", c, end("S-1-5-21-9-9-9-1000", "DC01.CHILD.CORP.LOCAL", "Computer")).unwrap();
        assert!(d.contains("'*-AD*:Server' = 'corp.local'"), "{d}");
        // AD CS objects live in the configuration partition.
        let t = fix_command("Enroll", u, end("6A1B2C3D-0000-0000-0000-00000000000B", "USERTEMPLATE@CORP.LOCAL", "CertTemplate")).unwrap();
        assert!(t.contains("Get-ADObject -Identity '6A1B2C3D-0000-0000-0000-00000000000B' -Partition (Get-ADRootDSE).configurationNamingContext"), "{t}");
        let ou = end("6A1B2C3D-0000-0000-0000-00000000000A", "SERVERS@CORP.LOCAL", "OU");
        assert!(!fix_command("WriteDacl", u, ou).unwrap().contains("-Partition"));
        // No usable domain name: no server line, the default AD: drive.
        let bare = end("S-1-5-21-1-2-3-1106", "NODOMAIN", "User");
        let n = fix_command("GenericAll", u, bare).unwrap();
        assert!(!n.contains("PSDefaultParameterValues") && n.contains("$path = \"AD:$("), "{n}");
        assert_eq!(domain_of(&end("x", "A@EVIL.LOCAL; calc", "User")), None);
    }

    #[test]
    fn node_finding_fixes() {
        let u = end("S-1-5-21-1-2-3-1105", "BOB@CORP.LOCAL", "User");
        let c = end("S-1-5-21-1-2-3-1201", "WS01.CORP.LOCAL", "Computer");
        let dom = end("S-1-5-21-1-2-3", "CORP.LOCAL", "Domain");
        let t = fix_command("CoerceToTGT", c, dom).unwrap();
        assert!(t.contains("Set-ADAccountControl -Identity $o.DistinguishedName -TrustedForDelegation $false") && t.contains("'*-AD*:Server' = 'corp.local'"), "{t}");
        assert!(t.find("0x4002000").unwrap() < t.find("Set-ADAccountControl").unwrap(), "never on a domain controller: {t}");
        let p = fix_command(FIX_NO_PREAUTH, u, u).unwrap();
        assert!(p.contains("-DoesNotRequirePreAuth $false"), "{p}");
        let s = fix_command(FIX_SPN, u, u).unwrap();
        assert!(s.contains("$o.servicePrincipalName") && !s.lines().any(|l| l.starts_with("Set-ADUser")), "SPN removal stays a choice: {s}");
        // Pseudo kinds need the same account on both ends.
        assert!(fix_command(FIX_NO_PREAUTH, u, end("S-1-5-21-1-2-3-1106", "EVE@CORP.LOCAL", "User")).is_none());
    }

    #[test]
    fn trusts_and_sync_accounts() {
        let corp = end("S-1-5-21-1-2-3", "CORP.LOCAL", "Domain");
        let partner = end("S-1-5-21-4-5-6", "PARTNER.LOCAL", "Domain");
        let s = fix_command("SpoofSIDHistory", partner, corp).unwrap();
        assert!(s.contains("$t = Get-ADTrust -Identity 'partner.local'") && s.contains("if ($t.ForestTransitive)"), "{s}");
        assert!(s.contains("{ netdom trust corp.local /domain:partner.local /enablesidhistory:no }") && s.contains("{ netdom trust corp.local /domain:partner.local /quarantine:yes }"), "{s}");
        // netdom is not a cmdlet: a dry run (-WhatIf) prints it instead of running it.
        assert!(s.contains("if ($WhatIfPreference) { 'What if: netdom trust corp.local /domain:partner.local /quarantine:yes' } else"), "{s}");
        let d = fix_command("AbuseTGTDelegation", partner, corp).unwrap();
        assert!(d.contains("if ($WhatIfPreference) { 'What if: netdom trust corp.local /domain:partner.local /EnableTGTDelegation:No' } else { netdom trust"), "{d}");
        assert!(fix_command("SpoofSIDHistory", end("S-1-5-21-4-5-6", "X & calc", "Domain"), corp).is_none());
        let sync = end("S-1-5-21-1-2-3-1110", "SVC_SYNC@CORP.LOCAL", "User");
        assert!(fix_command("DCSync", sync, corp).unwrap().contains("# WARNING: SVC_SYNC@CORP.LOCAL looks like a directory sync account"));
        let bob = end("S-1-5-21-1-2-3-1105", "BOB@CORP.LOCAL", "User");
        assert!(!fix_command("DCSync", bob, corp).unwrap().contains("WARNING"));
    }

    #[test]
    fn azure_commands() {
        let u = end("4E7F0000-0000-0000-0000-000000000001", "ALICE@CONTOSO", "AZUser");
        let r = end("62E90394-69F5-4237-9190-012177145E10@6C12B0B0-0000-0000-0000-000000000000", "GLOBAL ADMINISTRATOR@CONTOSO", "AZRole");
        let h = fix_command("AZHasRole", u, r).unwrap();
        assert!(h.contains("principalId eq '4e7f0000-0000-0000-0000-000000000001' and roleDefinitionId eq '62e90394-69f5-4237-9190-012177145e10'"), "{h}");
        let sub = end("/SUBSCRIPTIONS/0B1F0000-0000-0000-0000-000000000000", "PROD", "AZSubscription");
        let o = fix_command("AZOwner", u, sub).unwrap();
        assert!(o.contains("-Scope '/SUBSCRIPTIONS/0B1F0000-0000-0000-0000-000000000000' -RoleDefinitionName 'Owner'"), "{o}");
        let app = end("1A2B0000-0000-0000-0000-000000000000", "APP", "AZApp");
        assert!(fix_command("AZOwns", u, app).unwrap().contains("appId eq '1a2b0000-0000-0000-0000-000000000000'"));
        assert!(fix_command("AZOwns", u, end("1A2B0000-0000-0000-0000-000000000000", "VM", "AZVM")).is_none());
    }

    const SCRIPTED: &[&str] = &[
        "MemberOf", "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM", "HasSession", "AllowedToDelegate", "AllowedToAct", "HasSIDHistory", "ReadGMSAPassword", "GPLink", "Owns",
        "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "AllExtendedRights", "ForceChangePassword", "AddMember", "AddSelf", "WriteSPN", "AddKeyCredentialLink",
        "AddAllowedToAct", "WriteAccountRestrictions", "WriteGPLink", "GetChanges", "GetChangesAll", "GetChangesInFilteredSet", "DCSync", "Enroll", "AZMemberOf", "AZHasRole",
        "AZRoleEligible", "AZOwns", "AZMGGrantRole", "AZMGGrantAppRoles", "AZOwner", "AZContributor", "AZUserAccessAdministrator", "AZKeyVaultContributor", "AZVMContributor",
        "AZVMAdminLogin", "AZAvereContributor", "AZWebsiteContributor", "AZLogicAppContributor", "AZAutomationContributor", "AZAKSContributor", "SyncedToEntraUser",
    ];

    /// Sample ends that make every scripted kind produce a command.
    fn sample(kind: &str) -> (FixEnd<'static>, FixEnd<'static>) {
        let user = end("S-1-5-21-1-2-3-1105", "O'BRIEN@CORP.LOCAL", "User");
        let comp = end("S-1-5-21-1-2-3-1201", "WS01.CORP.LOCAL", "Computer");
        let az = end("4E7F0000-0000-0000-0000-000000000001", "ALICE@CONTOSO", "AZUser");
        match kind {
            "MemberOf" | "AddMember" | "AddSelf" | "GenericAll" | "GenericWrite" | "WriteDacl" | "WriteOwner" | "Owns" | "AllExtendedRights" | "ForceChangePassword" | "WriteSPN"
            | "AddKeyCredentialLink" | "WriteAccountRestrictions" | "HasSIDHistory" => (user, end("S-1-5-21-1-2-3-512", "DOMAIN ADMINS@CORP.LOCAL", "Group")),
            "HasSession" => (comp, user),
            "GPLink" => (end("31B2F340-016D-11D2-945F-00C04FB984F9", "DEFAULT DOMAIN POLICY@CORP.LOCAL", "GPO"), end("6A1B2C3D-0000-0000-0000-00000000000A", "SERVERS@CORP.LOCAL", "OU")),
            "GetChanges" | "GetChangesAll" | "GetChangesInFilteredSet" | "DCSync" | "WriteGPLink" => (user, end("S-1-5-21-1-2-3", "CORP.LOCAL", "Domain")),
            "ReadGMSAPassword" => (comp, end("S-1-5-21-1-2-3-1300", "GMSA_SQL$@CORP.LOCAL", "User")),
            "Enroll" => (user, end("6A1B2C3D-0000-0000-0000-00000000000B", "USERTEMPLATE@CORP.LOCAL", "CertTemplate")),
            "SyncedToEntraUser" => (user, az),
            "AZMemberOf" => (az, end("5A5A0000-0000-0000-0000-000000000002", "ADMINS@CONTOSO", "AZGroup")),
            "AZHasRole" | "AZRoleEligible" => (az, end("62E90394-69F5-4237-9190-012177145E10@6C12B0B0-0000-0000-0000-000000000000", "GLOBAL ADMINISTRATOR@CONTOSO", "AZRole")),
            "AZOwns" => (az, end("1A2B0000-0000-0000-0000-000000000000", "APP@CONTOSO", "AZApp")),
            "AZMGGrantRole" | "AZMGGrantAppRoles" => (end("7C7C0000-0000-0000-0000-000000000003", "SP@CONTOSO", "AZServicePrincipal"), end("6C12B0B0-0000-0000-0000-000000000000", "CONTOSO", "AZTenant")),
            k if k.starts_with("AZ") => (az, end("/SUBSCRIPTIONS/0B1F0000-0000-0000-0000-000000000000/RESOURCEGROUPS/RG1", "RG1", "AZResourceGroup")),
            _ => (user, comp),
        }
    }

    #[test]
    fn every_scripted_kind_produces_a_command() {
        for k in SCRIPTED {
            let (s, d) = sample(k);
            let c = fix_command(k, s, d).unwrap_or_else(|| panic!("{k}"));
            // Optional: CH_FIX_DUMP=<dir> writes each command for an external syntax check.
            if let Ok(dir) = std::env::var("CH_FIX_DUMP") {
                std::fs::write(std::path::Path::new(&dir).join(format!("{k}.ps1")), &c).unwrap();
            }
        }
    }

    #[test]
    fn every_scripted_kind_has_help() {
        for k in SCRIPTED {
            assert!(crate::edge_help(k).is_some(), "{k}");
        }
    }

}
