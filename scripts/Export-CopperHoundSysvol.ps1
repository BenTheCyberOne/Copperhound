<#
.SYNOPSIS
    Export Group Policy content from SYSVOL for CopperHound.

.DESCRIPTION
    Reads the policy files CopperHound uses from \\<domain>\SYSVOL\<domain>\Policies
    and writes them into one JSON file:

        {"meta": {"type": "copperhound-sysvol", "version": 1, ...},
         "data": [{"gpo": "{31B2F340-...}", "path": "Machine/Preferences/Groups/Groups.xml",
                   "content": "..."}]}

    Files read, per GPO:
      - Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf (Restricted Groups)
      - every Preferences XML under Machine and User (local groups from
        Groups.xml; stored passwords from any of them)

    CopperHound turns local group settings into AdminTo, CanRDP, ExecuteDCOM and
    CanPSRemote edges to the computers under the linked OUs, and flags GPOs whose
    Preferences hold a password (cpassword). Upload the file with the domain's
    collector data.

    The file contains the GPO files as they are, including any cpassword values,
    which anyone can decrypt. Every domain user can already read them in SYSVOL;
    still, keep the export with your other collection data and delete it when done.

    Any domain account can run this; reading SYSVOL needs no special rights.

.PARAMETER Domain
    DNS name of the domain. Default: the current user's domain.

.PARAMETER Path
    Policies folder. Default: \\<Domain>\SYSVOL\<Domain>\Policies.

.PARAMETER OutFile
    Output file. Default: copperhound-sysvol-<yyyyMMddHHmmss>.json in the current directory.

.EXAMPLE
    .\Export-CopperHoundSysvol.ps1

.EXAMPLE
    .\Export-CopperHoundSysvol.ps1 -Domain corp.local
#>
[CmdletBinding()]
param(
    [string]$Domain = $env:USERDNSDOMAIN,
    [string]$Path,
    [string]$OutFile = ("copperhound-sysvol-{0}.json" -f (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss'))
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not $Path) {
    if (-not $Domain) { throw 'Give -Domain or -Path (this computer is not in a domain).' }
    $Path = "\\$Domain\SYSVOL\$Domain\Policies"
}
if (-not (Test-Path -LiteralPath $Path)) { throw "Cannot read $Path" }

$data = New-Object System.Collections.Generic.List[object]
$gpos = 0
foreach ($dir in Get-ChildItem -LiteralPath $Path -Directory | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' }) {
    $gpos++
    $files = @()
    $inf = Join-Path $dir.FullName 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    if (Test-Path -LiteralPath $inf) { $files += Get-Item -LiteralPath $inf }
    foreach ($side in 'Machine', 'User') {
        $prefs = Join-Path $dir.FullName "$side\Preferences"
        if (Test-Path -LiteralPath $prefs) {
            $files += Get-ChildItem -LiteralPath $prefs -Recurse -File -Filter *.xml
        }
    }
    foreach ($f in $files) {
        try {
            # Detects the byte order mark (GptTmpl.inf is UTF-16).
            $content = [System.IO.File]::ReadAllText($f.FullName)
        } catch {
            Write-Warning "$($f.FullName): $($_.Exception.Message)"
            continue
        }
        $rel = $f.FullName.Substring($dir.FullName.Length + 1).Replace('\', '/')
        $data.Add([ordered]@{ gpo = $dir.Name.ToUpperInvariant(); path = $rel; content = $content })
    }
}

$doc = [ordered]@{
    meta = [ordered]@{
        type      = 'copperhound-sysvol'
        version   = 1
        collected = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        domain    = $Domain
        count     = $data.Count
    }
    data = $data
}
$json = $doc | ConvertTo-Json -Depth 4 -Compress
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
# UTF-8 without a byte order mark.
[System.IO.File]::WriteAllText($out, $json, (New-Object System.Text.UTF8Encoding $false))
Write-Host ("{0} GPOs read, {1} files written to {2}" -f $gpos, $data.Count, $out)
