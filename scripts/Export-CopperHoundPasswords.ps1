<#
.SYNOPSIS
    Audit Active Directory passwords with DSInternals and export the result for CopperHound.

.DESCRIPTION
    Runs DSInternals Test-PasswordQuality over every account of a domain, read
    from a domain controller by replication (Get-ADReplAccount), and writes its
    result as JSON with the SID of each listed account, so CopperHound matches
    accounts exactly:

        {"ClearTextPassword": [...], "LMHash": [...], "EmptyPassword": [...],
         "WeakPassword": [...], "SamAccountNameAsPassword": [...],
         "DefaultComputerPassword": [...], "DuplicatePasswordGroups": [[...]],
         "CopperHound": {"Version": 1, "Collected": "...",
                         "Domains": {"CORP": "S-1-5-21-..."},
                         "Sids": {"CORP\\alice": "S-1-5-21-...-1105"}}}

    The file holds account names and SIDs only. Password hashes stay in this
    PowerShell session and are never written.

    CopperHound flags accounts with weak, empty, LM-hashed or reversibly
    stored passwords, and draws SharedPassword edges between accounts with the
    same password. Upload the file with the domain's collector data.

    Reading password hashes needs the "Replicating Directory Changes All"
    right (Domain Admins have it). Run this from an admin workstation, and
    treat the session as sensitive: Get-ADReplAccount reads every hash.

    A plain Test-PasswordQuality report works too, without SIDs:
        Get-ADReplAccount -All -Server dc01 | Test-PasswordQuality | Out-File report.txt

.PARAMETER Server
    Domain controller to replicate from.

.PARAMETER NamingContext
    Domain naming context, e.g. DC=corp,DC=local. Default: the domain of Server.

.PARAMETER WeakPasswordHashesSortedFile
    Have I Been Pwned NTLM hashes ordered by hash (pwned-passwords-ntlm-ordered-by-hash.txt).

.PARAMETER WeakPasswordsFile
    A text file of weak passwords, one per line.

.PARAMETER WeakPasswords
    Weak passwords to test, e.g. the company name with years.

.PARAMETER IncludeDisabledAccounts
    Also test disabled accounts.

.PARAMETER OutFile
    Output file. Default: copperhound-passwords-<yyyyMMddHHmmss>.json in the current directory.

.EXAMPLE
    .\Export-CopperHoundPasswords.ps1 -Server dc01.corp.local -WeakPasswordHashesSortedFile D:\pwned-passwords-ntlm-ordered-by-hash-v8.txt

.EXAMPLE
    .\Export-CopperHoundPasswords.ps1 -Server dc01 -WeakPasswords 'Corp2025!', 'Winter2025', 'Welcome1'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Server,
    [string]$NamingContext,
    [string]$WeakPasswordHashesSortedFile,
    [string]$WeakPasswordsFile,
    [string[]]$WeakPasswords,
    [switch]$IncludeDisabledAccounts,
    [string]$OutFile = ("copperhound-passwords-{0}.json" -f (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss'))
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Get-Command Test-PasswordQuality -ErrorAction SilentlyContinue)) {
    try {
        Import-Module DSInternals -ErrorAction Stop
    } catch {
        throw "DSInternals is needed: Install-Module DSInternals ($($_.Exception.Message))"
    }
}

$read = @{ All = $true; Server = $Server }
if ($NamingContext) { $read.NamingContext = $NamingContext }
$test = @{}
if ($WeakPasswordHashesSortedFile) { $test.WeakPasswordHashesSortedFile = $WeakPasswordHashesSortedFile }
if ($WeakPasswordsFile) { $test.WeakPasswordsFile = $WeakPasswordsFile }
if ($WeakPasswords) { $test.WeakPasswords = $WeakPasswords }
if ($IncludeDisabledAccounts) { $test.IncludeDisabledAccounts = $true }

# Logon name -> SID and NetBIOS name -> domain SID, collected while the
# accounts stream through; the accounts themselves (with their hashes) are
# not kept.
$sids = @{}
$domains = @{}
$count = 0
$result = Get-ADReplAccount @read | ForEach-Object {
    $count++
    if ($_.LogonName -and $_.Sid) {
        $sids[$_.LogonName] = $_.Sid.Value
        $nb = $_.LogonName.Split('\')[0]
        if (-not $domains.ContainsKey($nb) -and $_.Sid.AccountDomainSid) {
            $domains[$nb] = $_.Sid.AccountDomainSid.Value
        }
    }
    $_
} | Test-PasswordQuality @test

$lists = 'ClearTextPassword', 'LMHash', 'EmptyPassword', 'WeakPassword', 'SamAccountNameAsPassword', 'DefaultComputerPassword'
$doc = [ordered]@{}
$listed = @{}
foreach ($l in $lists) {
    $names = @($result.$l | Sort-Object)
    $doc[$l] = $names
    foreach ($n in $names) { $listed[$n] = $true }
}
$groups = @()
foreach ($g in @($result.DuplicatePasswordGroups)) {
    $names = @($g | Sort-Object)
    $groups += , $names
    foreach ($n in $names) { $listed[$n] = $true }
}
$doc.DuplicatePasswordGroups = $groups
$listedSids = [ordered]@{}
foreach ($n in ($listed.Keys | Sort-Object)) {
    if ($sids.ContainsKey($n)) { $listedSids[$n] = $sids[$n] }
}
$doc.CopperHound = [ordered]@{
    Version   = 1
    Collected = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    Domains   = $domains
    Sids      = $listedSids
}

$json = $doc | ConvertTo-Json -Depth 5 -Compress
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
# UTF-8 without a byte order mark.
[System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding $false))
Write-Host ("{0} accounts tested; {1} weak, {2} empty, {3} groups sharing a password. Written to {4}" -f `
    $count, ($doc.WeakPassword.Count + $doc.SamAccountNameAsPassword.Count + $doc.DefaultComputerPassword.Count), $doc.EmptyPassword.Count, $groups.Count, $path)
