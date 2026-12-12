#Requires -Version 3.0
<#
.SYNOPSIS
    Host-level interim mitigation for NemesIIS (CVE-2026-142748) on IIS servers
    that cannot install the December 8, 2026 .NET Framework security update
    (for example Windows Server 2012 / 2012 R2, for which no fix is listed).

.DESCRIPTION
    THIS IS NOT A FIX. It only makes the vulnerable code harder to reach, using
    IIS's own features (no WAF, no firewall, no IPS). Microsoft lists no
    workaround for this CVE. Isolate the host and plan to replace or upgrade it.

    STATUS OF THIS REVISION (2026-12-12): tested on three hosts.
      - Windows Server 2019, IIS 10, already patched, hosting third-party web
        applications: -Hunt, -AuditOnly, apply of all three layers, self-test
        and -Rollback. Their own web.config files came back unchanged. One of
        them redirects every 404, so the self-test reads the real status from
        the IIS log there.
      - Windows Server 2012 R2, IIS 8.5, PowerShell 4.0, .NET 4.8 without the
        fix, stock Default Web Site: the public proof of concept
        (github.com/dinosn/CVE-2026-142748, harmless marker payload) succeeded
        before the mitigation and after every rollback, and was refused with
        Layer 1 alone, Layer 2 alone, Layer 3 alone and all three together.
        -Hunt found the traces the exploit left.
      - Windows Server 2022, IIS 10, a vendor-managed web application: -Hunt,
        -AuditOnly, apply, self-test and -Rollback (Layers 1 and 3; Layer 2
        skips that site).
    NOT tested: other exploit chains or payloads than that one proof of
    concept and simple variants of it, Windows Server 2012 and 2008 R2,
    Exchange, SharePoint, sites with their own request-filtering overrides,
    and Layer 2 on a real application (only on an empty site). Run -AuditOnly
    first, then apply on a non-production copy before production.

    CVE-2026-105519 (the IIS Forms-authentication bypass fixed by the Windows
    out-of-band updates of 2026-12-10, a different update from the .NET one):
    its public proof of concept starts with the same cookieless token and the
    same path/query confusion. On the Server 2012 R2 test host it read a
    protected page's source without the mitigation, and was refused by Layer 1
    alone and by Layer 3 alone. Layer 2 does NOT stop it. This script was not
    written for that CVE and was tested against that one request shape only;
    install the Windows update where one exists.

    Cookieless tokens: the ASP.NET ISAPI filter removes the token from the URL
    before Request Filtering, URL Rewrite and logging see it, so no URL
    pattern can block it and -Hunt cannot find it in IIS logs. The token is
    blocked through the AspFilterSessionId request header instead: a 1-byte
    Request Filtering header limit (Layer 1; HTTP 431 on IIS 10) and a second
    URL Rewrite global rule (Layer 3).

      Layer 1  Request Filtering (built into IIS), server-wide
               - Rejects non-ASCII characters in the URL path (404.12).
               - Rejects double-escaped URLs (404.11).
               - Denies URL path sequences used by the published chain (404.5):
                 any run of three dots, quote characters, Unicode quotes and line
                 separators, cookieless-session tokens, and the stock target
                 names (WinSxS, aspnet_webadmin).
               - Denies query-string sequences (404.18): Unicode quotes and line
                 separators, slash/backslash dot-run traversal, stock target
                 names. The published chain starts its payload in the query
                 string, so path-only rules are not enough.
      Layer 2  Per ASP.NET 4.x app, sets <httpRuntime targetFramework> to 4.6.2
               or higher, which turns off legacy path handling (the traversal
               stage). Researcher-reported, not listed by Microsoft, disputed as
               a complete fix. Each change is tested live and reverted if the
               app starts failing.
      Layer 3  If the URL Rewrite module is installed, a global rule aborts
               requests whose RAW URL (path and query, before any decoding or
               ISAPI filter rewrite) matches the same shapes. This is the only
               layer that sees exactly what the client sent. Validated live and
               removed automatically if normal requests start failing.

    Modes:
      -Hunt        Look for signs of past exploitation. RUN THIS FIRST: applying
                   the mitigation restarts app domains, which triggers legitimate
                   recompilation and adds noise to Temporary ASP.NET Files.
      -AuditOnly   Report what would change and which recent successful requests
                   the new rules would have blocked. Changes nothing.
      (default)    Back up, apply all layers, verify, self-test.
      -Rollback    Undo exactly what a given run changed (from its manifest).

.PARAMETER AllowHighBit
    Keep non-ASCII URL paths working (needed by sites with non-ASCII file or
    folder names, common on SharePoint and Exchange). Weakens Layer 1: the
    Unicode characters are then blocked only by the explicit deny sequences.

.PARAMETER AllowCookieless
    Do not block cookieless session / forms-auth tokens such as /(S(...))/.
    Only for apps that really use them. Both published chains (NemesIIS and
    CVE-2026-105519) need such a token. With this switch the token checks are
    gone: Layer 1 then does NOT stop CVE-2026-105519 at all, and only the
    raw-URL rule of Layer 3 (URL Rewrite) still refuses it.

.PARAMETER AllowUnicodeQuotesInQuery
    Allow curly and fullwidth quotes in query strings (for example search forms
    that receive "smart quotes"). They stay blocked in the URL path.

.PARAMETER SkipRequestFiltering
    Do not apply Layer 1. For testing one layer at a time; Layer 1 is the layer
    that stopped the public exploit on every host it was tried on.

.PARAMETER SkipTargetFramework
    Do not apply Layer 2 (no web.config is touched).

.PARAMETER SkipUrlRewrite
    Do not apply Layer 3, even if the URL Rewrite module is installed.

.PARAMETER ExcludeSite
    Site names to leave out of Layer 2. Layers 1 and 3 are always server-wide.

.PARAMETER NoAutoUndo
    Report regressions but do not automatically undo the change that caused them.

.PARAMETER Force
    Apply: continue even if ASP.NET is not detected in IIS.
    Rollback: restore web.config files even if they were edited after the run.

.PARAMETER FullRestore
    Rollback: also restore the whole IIS configuration backup taken by that run.
    This reverts EVERY IIS configuration change made since, not only this script's.

.NOTES
    - Windows PowerShell 3.0 to 5.1, 64-bit, elevated. Needs the WebAdministration
      module (Install-WindowsFeature Web-Scripting-Tools).
    - Layer 1 blocks any legitimate URL that contains a non-ASCII character,
      three consecutive dots, or a cookieless token. -AuditOnly shows which
      recent requests would be affected.
    - Sites that host Exchange, SharePoint, WSUS, RD Web or Configuration Manager
      are skipped for Layer 2 (vendor-managed web.config). Detection uses the
      site name, the physical path and web.config content, and skips the whole
      site because a root-level change is inherited by child applications.
    - .NET 3.5 (CLR v2.0) app pools cannot use Layer 2.
    - Whether Request Filtering sees a URL before or after the ASP.NET ISAPI
      filter rewrites it was not verified. The rules are written to hold either
      way, and the self-test reports what actually happens on this host.
    - State (manifest, web.config copies, transcript, hunt reports) is kept under
      %ProgramData%\NemesIIS-Mitigation, readable by Administrators and SYSTEM
      only. Nothing is left in web roots.

.EXAMPLE
    .\NemesIIS-HostMitigation.ps1 -Hunt
    .\NemesIIS-HostMitigation.ps1 -AuditOnly
    .\NemesIIS-HostMitigation.ps1
    .\NemesIIS-HostMitigation.ps1 -Rollback -BackupName nemesiis-20261209-153000
#>
[CmdletBinding(DefaultParameterSetName = 'Apply')]
param(
    [Parameter(ParameterSetName = 'Hunt', Mandatory = $true)]
    [switch]$Hunt,

    [Parameter(ParameterSetName = 'Audit', Mandatory = $true)]
    [switch]$AuditOnly,

    [Parameter(ParameterSetName = 'Rollback', Mandatory = $true)]
    [switch]$Rollback,

    [Parameter(ParameterSetName = 'Rollback')]
    [string]$BackupName,

    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$FullRestore,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$SkipRequestFiltering,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$SkipTargetFramework,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$SkipUrlRewrite,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$AllowCookieless,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$AllowHighBit,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [switch]$AllowUnicodeQuotesInQuery,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Audit')]
    [string[]]$ExcludeSite = @(),

    [Parameter(ParameterSetName = 'Apply')]
    [switch]$NoAutoUndo,

    [Parameter(ParameterSetName = 'Apply')]
    [Parameter(ParameterSetName = 'Rollback')]
    [switch]$Force,

    [Parameter(ParameterSetName = 'Hunt')]
    [datetime]$HuntSince = '2026-12-01',

    [Parameter(ParameterSetName = 'Audit')]
    [int]$ImpactDays = 14,

    [string]$StateRoot = (Join-Path $env:ProgramData 'NemesIIS-Mitigation')
)

$ErrorActionPreference = 'Stop'
$script:Warnings = 0

$AppHost  = 'MACHINE/WEBROOT/APPHOST'
$RF       = 'system.webServer/security/requestFiltering'
$GR       = 'system.webServer/rewrite/globalRules'
$RuleName = 'NemesIIS-Block'
$RulePath = "$GR/rule[@name='$RuleName']"
# The ASP.NET ISAPI filter (aspnet_filter.dll) strips a cookieless token from the
# URL before Request Filtering, URL Rewrite and logging see it, and leaves the
# token in this request header. Measured on IIS 10 / Server 2022: URL patterns
# never see the token, but both layers can act on the header.
$TokenHeader   = 'AspFilterSessionId'
$HL            = "$RF/requestLimits/headerLimits"
$TokenRuleName = 'NemesIIS-Block-CookielessToken'
$TokenRulePath = "$GR/rule[@name='$TokenRuleName']"
$Tag      ='nemesiis-' + (Get-Date -Format 'yyyyMMdd-HHmmss')

# Characters the published chain uses to break out of the generated source.
# Built from code points so this file stays pure ASCII (no encoding surprises).
$QuoteCps = @(0x201C, 0x201D, 0xFF02)      # curly and fullwidth double quotes
$LineCps  = @(0x2028, 0x2029, 0x0085)      # Unicode line terminators

# Regex fragments shared by the hunt and the impact preview (.NET syntax).
# The Unicode character classes are built at run time, so this source holds no backslash-u
# escape sequence (a transfer that decodes such escapes broke an earlier copy).
$Bs = [string][char]92      # backslash
function Get-CharClass($CodePoints) { return '[' + (-join ($CodePoints | ForEach-Object { ($Bs + 'u{0:X4}') -f $_ })) + ']' }
$UniClass   = Get-CharClass ($QuoteCps + $LineCps)
$UniEnc   = '%E2%80%9[CD]|%EF%BC%82|%E2%80%A[89]|%C2%85|%u(201[CD]|FF02|202[89]|0085)'
$QuoteClass = Get-CharClass $QuoteCps
$LineClass  = Get-CharClass $LineCps
$TokenRx  = '(\(|%28)[SXAF](\(|%28)'
$SlashDot = '([/\\]|%2F|%5C)(\.|%2E){3}'

# Physical-path markers of products whose web.config is vendor-managed.
$VendorPathRx = '\\Exchange Server\\|\\Web Server Extensions\\|\\wss\\VirtualDirectories\\|\\Update Services\\|\\Windows\\Web\\RDWeb|\\SMS_CCM\\|\\Microsoft Configuration Manager\\'

# ---- Output helpers -------------------------------------------------------------
function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow; $script:Warnings++ }
function Write-Ok($m)   { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Info($m) { Write-Host "    $m" }

# ---- Small utilities -------------------------------------------------------------
# WebAdministration returns either a bare value or a ConfigurationAttribute,
# depending on the attribute type and module version. Accept both.
function Get-Val($x) {
    if ($null -ne $x -and $x.PSObject.Properties['Value']) { return $x.Value }
    return $x
}

function Get-Attr([string]$PSPath, [string]$Filter, [string]$Name) {
    return Get-Val (Get-WebConfigurationProperty -PSPath $PSPath -Filter $Filter -Name $Name -ErrorAction SilentlyContinue)
}

# PowerShell's -in / -contains compare strings culture-sensitively, which can
# treat some of these characters as equal or ignorable. Compare ordinally.
function Test-OrdinalIn($List, [string]$Value) {
    foreach ($x in $List) {
        if ([string]::Equals([string]$x, $Value, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Printable form of a sequence for console output (non-ASCII shown as U+XXXX).
function Format-Seq([string]$s) {
    $parts = foreach ($ch in $s.ToCharArray()) {
        if ([int]$ch -gt 126 -or [int]$ch -lt 32) { 'U+{0:X4}' -f [int]$ch } else { [string]$ch }
    }
    return (-join $parts)
}

# A character plus its percent-encoded UTF-8 and %uXXXX spellings.
function Get-CharForms([int]$CodePoint) {
    $s = [string][char]$CodePoint
    $utf8 = -join ([System.Text.Encoding]::UTF8.GetBytes($s) | ForEach-Object { '%{0:X2}' -f $_ })
    return @($s, $utf8, ('%u{0:X4}' -f $CodePoint))
}

function New-Indicator([string]$Name, [string]$Field, [string]$Regex) {
    return [pscustomobject]@{ Name = $Name; Field = $Field; Regex = $Regex }
}

function New-StateDir([string]$Name) {
    $dir = Join-Path $StateRoot $Name
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {      # Administrators, SYSTEM
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $sec.AddAccessRule($rule)
    }
    [void][System.IO.Directory]::CreateDirectory($dir, $sec)
    return $dir
}

function Save-Manifest {
    if ($script:Manifest -and $script:ManifestPath) {
        $script:Manifest | Export-Clixml -Path $script:ManifestPath -Depth 6
    }
}

function Assert-Environment {
    $me = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated (Run as administrator) PowerShell session.'
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        throw 'Run this script from 64-bit PowerShell. The 32-bit host cannot see the IIS configuration correctly.'
    }
    try { Import-Module WebAdministration -ErrorAction Stop }
    catch { throw "The WebAdministration module is not available ($($_.Exception.Message)). Install it with: Install-WindowsFeature Web-Scripting-Tools" }
}

# ---- Planned rules ---------------------------------------------------------------
function Get-PlannedSequences {
    # Note: the path/query confusion both chains rely on shows up in the IIS log as a stem such as
    # /page.aspx/?\..\.., but Request Filtering never sees that text (measured: no URL or query-string
    # sequence built from it matches), so Layer 1 has no rule for it. Layer 3 does.
    $url = @('...', '"', 'WinSxS', 'aspnet_webadmin')
    if (-not $AllowCookieless) { $url += @('(S(', '(X(', '(A(', '(F(') }
    foreach ($cp in ($QuoteCps + $LineCps)) { $url += [string][char]$cp }

    $query = @('/...', '\...', 'WinSxS', 'aspnet_webadmin')
    foreach ($cp in $LineCps) { $query += Get-CharForms $cp }
    if (-not $AllowUnicodeQuotesInQuery) {
        foreach ($cp in $QuoteCps) { $query += Get-CharForms $cp }
    }
    return @{ Url = $url; Query = $query }
}

# Raw-URL pattern for the URL Rewrite rule. Deliberately limited to basic,
# ASCII-only ECMAScript constructs: an invalid pattern in a global rule would
# make every request on the server fail.
function Get-RawPattern {
    $anywhere = @(
        '%E2%80%A[89]', '%C2%85', '%u202[89]', '%u0085',      # Unicode line terminators
        '([/\\]|%2F|%5C)(\.|%2E)(\.|%2E)(\.|%2E)',            # slash or backslash + dot run
        'winsxs', 'aspnet_webadmin',                          # stock targets of the public chain
        '\?(\\|%5C)(\.|%2E)(\.|%2E)'                          # question mark + backslash-dot-dot: the path/query confusion itself
    )
    $quotes   = '%E2%80%9[CD]|%EF%BC%82|%u201[CD]|%uFF02'
    $pathOnly = @('%22', '%0[AD]', '(\.|%2E)(\.|%2E)(\.|%2E)')
    if (-not $AllowCookieless) { $pathOnly += '(\(|%28)[SXAF](\(|%28)' }
    if (-not $AllowHighBit)    { $anywhere += '[^ -~]' }      # any raw byte outside printable ASCII
    if ($AllowUnicodeQuotesInQuery) { $pathOnly += $quotes } else { $anywhere += $quotes }
    return ($anywhere -join '|') + '|^[^?]*(' + ($pathOnly -join '|') + ')'
}

function Get-HuntIndicators {
    return @(
        (New-Indicator 'unicode-quote-or-line-separator' 'any'   "$UniClass|$UniEnc"),
        (New-Indicator 'multi-dot-in-path'               'stem'  '(\.|%2E){3}'),
        (New-Indicator 'traversal-in-query'              'query' $SlashDot),
        (New-Indicator 'cookieless-token'                'stem'  $TokenRx),
        (New-Indicator 'stock-target-name'               'any'   'winsxs|aspnet_webadmin'),
        (New-Indicator 'vb-injection-keyword'            'any'   'ExternalSource|Shared(\+|%20)+Sub(\+|%20)+New|(%23|#)(If|Const)\b'),
        (New-Indicator 'quote-in-path'                   'stem'  '"|%22'),
        # CVE-2026-105519 (and NemesIIS): what the path/query confusion leaves in the logged path.
        (New-Indicator 'path-query-confusion'            'stem'  '\?(\\|%5C)'),
        (New-Indicator 'source-file-via-js-handler'      'stem'  '\.(aspx|ascx|asax|ashx|asmx|master|config|cs|vb|cshtml|vbhtml)\.js(/|$)')
    )
}

# What Layers 1 and 3 would reject, used to preview the impact on real traffic.
function Get-ImpactIndicators {
    $set = @(
        (New-Indicator 'three-dots-in-path'  'stem'  '\.{3}'),
        (New-Indicator 'quote-in-path'       'stem'  '"'),
        (New-Indicator 'line-separator'      'any'   "$LineClass|%E2%80%A[89]|%C2%85"),
        (New-Indicator 'traversal-in-query'  'query' $SlashDot),
        (New-Indicator 'stock-target-name'   'any'   'winsxs|aspnet_webadmin'),
        (New-Indicator 'path-query-confusion' 'stem' '\?(\\|%5C)\.\.')
    )
    if (-not $AllowHighBit) {
        $set += New-Indicator 'non-ascii-in-path' 'stem' '[^\x00-\x7F]'
        $set += New-Indicator 'raw-non-ascii-in-query (Layer 3 only)' 'query' '[^\x00-\x7F]'
    }
    if (-not $AllowCookieless) { $set += New-Indicator 'cookieless-token' 'stem' $TokenRx }
    if ($AllowUnicodeQuotesInQuery) { $set += New-Indicator 'unicode-quote-in-path' 'stem' $QuoteClass }
    else { $set += New-Indicator 'unicode-quote' 'any' "$QuoteClass|%E2%80%9[CD]|%EF%BC%82" }
    return $set
}

# ---- Discovery -------------------------------------------------------------------
function Test-AspNetPresent {
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
        try {
            if (Get-WindowsFeature -Name @('Web-Asp-Net45', 'Web-Asp-Net') -ErrorAction Stop | Where-Object { $_.Installed }) { return $true }
        } catch { }
    }
    try {
        if (Get-WebGlobalModule | Where-Object { $_.Name -like 'ManagedEngine*' }) { return $true }
        $filters = Get-WebConfigurationProperty -PSPath $AppHost -Filter 'system.webServer/isapiFilters' -Name Collection -ErrorAction SilentlyContinue
        if ($filters | Where-Object { $_.path -match 'aspnet_filter\.dll' }) { return $true }
    } catch { }
    return $false
}

function Get-MaxTargetFramework {
    $rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    if (-not $rel)       { return $null }
    if ($rel -ge 528040) { return '4.8' }
    if ($rel -ge 461808) { return '4.7.2' }
    if ($rel -ge 461308) { return '4.7.1' }
    if ($rel -ge 460798) { return '4.7' }
    if ($rel -ge 394802) { return '4.6.2' }
    return $null
}

function Get-AspNetApps {
    foreach ($site in Get-Website) {
        $list = @([pscustomobject]@{ Path = '/'; Pool = $site.applicationPool; Phys = $site.physicalPath })
        $list += @(Get-WebApplication -Site $site.Name | ForEach-Object {
            [pscustomobject]@{ Path = $_.path; Pool = $_.applicationPool; Phys = $_.PhysicalPath }
        })
        foreach ($a in $list) {
            $clr = Get-Val (Get-ItemProperty "IIS:\AppPools\$($a.Pool)" -Name managedRuntimeVersion -ErrorAction SilentlyContinue)
            $psPath = if ($a.Path -eq '/') { "IIS:\Sites\$($site.Name)" } else { "IIS:\Sites\$($site.Name)$($a.Path)" }
            $phys = $null
            try { $phys = (Get-WebFilePath $psPath).FullName } catch { }
            if (-not $phys -and $a.Phys) { $phys = [Environment]::ExpandEnvironmentVariables([string]$a.Phys) }
            [pscustomobject]@{ Site = $site.Name; App = $a.Path; Pool = $a.Pool; Clr = [string]$clr; PSPath = $psPath; Phys = $phys }
        }
    }
}

function Get-VendorReason($App) {
    if ($App.Site -match 'Exchange|SharePoint|WSUS Administration') { return 'site name' }
    if ($App.Phys -and $App.Phys -match $VendorPathRx) { return 'install path' }
    if ($App.Phys) {
        $wc = Join-Path $App.Phys 'web.config'
        if ((Test-Path -LiteralPath $wc) -and (Select-String -LiteralPath $wc -Pattern 'Microsoft\.SharePoint|Microsoft\.Exchange' -Quiet)) {
            return 'web.config content'
        }
    }
    return $null
}

function Get-LogFiles([datetime]$Since) {
    $dirs = @()
    foreach ($s in Get-Website) {
        $d = Get-Val $s.logFile.directory
        if ($d) { $dirs += [Environment]::ExpandEnvironmentVariables([string]$d) }
    }
    foreach ($filter in 'system.applicationHost/sites/siteDefaults/logFile', 'system.applicationHost/log/centralW3CLogFile') {
        $d = Get-Attr $AppHost $filter 'directory'
        if ($d) { $dirs += [Environment]::ExpandEnvironmentVariables([string]$d) }
    }
    $dirs = @($dirs | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $files = foreach ($d in $dirs) {
        Get-ChildItem -LiteralPath $d -Recurse -File -Filter *.log -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Since }
    }
    return @($files | Where-Object { $null -ne $_ } | Sort-Object FullName -Unique)
}

# Field-aware search of IIS W3C logs. Select-String pre-filters whole lines
# (fast); the indicators are then tested against cs-uri-stem / cs-uri-query
# only, so quotes in Referer or User-Agent do not produce false hits.
function Search-IisLogs([datetime]$Since, $IndicatorSet) {
    $pre = ($IndicatorSet | ForEach-Object { $_.Regex }) -join '|'
    $script:LogFilesSearched = 0
    foreach ($f in (Get-LogFiles $Since)) {
        $hdr = Select-String -LiteralPath $f.FullName -Pattern '^#Fields:\s*(.+)$' -List -Encoding UTF8
        if (-not $hdr) { continue }
        $names = $hdr.Matches[0].Groups[1].Value.Trim() -split '\s+'
        $ix = @{}
        for ($i = 0; $i -lt $names.Count; $i++) { $ix[$names[$i]] = $i }
        if (-not $ix.ContainsKey('cs-uri-stem')) { continue }
        $script:LogFilesSearched++

        Select-String -LiteralPath $f.FullName -Pattern $pre -Encoding UTF8 | ForEach-Object {
            $line = $_.Line
            if ($line.StartsWith('#')) { return }
            $c = $line -split ' '
            $col = { param($n) if ($ix.ContainsKey($n) -and $ix[$n] -lt $c.Count) { $c[$ix[$n]] } else { '' } }
            $stem  = & $col 'cs-uri-stem'
            $query = & $col 'cs-uri-query'
            $found = @()
            foreach ($ind in $IndicatorSet) {
                $hit = $false
                if ($ind.Field -ne 'query' -and $stem  -match $ind.Regex) { $hit = $true }
                if ($ind.Field -ne 'stem'  -and $query -match $ind.Regex) { $hit = $true }
                if ($hit) { $found += $ind.Name }
            }
            if ($found.Count) {
                [pscustomobject]@{
                    Date       = & $col 'date'
                    Time       = & $col 'time'
                    ClientIp   = & $col 'c-ip'
                    Method     = & $col 'cs-method'
                    Status     = & $col 'sc-status'
                    SubStatus  = & $col 'sc-substatus'
                    Indicators = ($found -join ';')
                    Stem       = $stem
                    Query      = $query
                    File       = $f.FullName
                    Line       = $_.LineNumber
                }
            }
        }
    }
}

# ---- Live probing ----------------------------------------------------------------
# One endpoint per started site, preferring plain HTTP. Requests go to the
# binding's own IP (or loopback) with the binding's host header.
function Get-ProbeTargets {
    foreach ($site in Get-Website) {
        if ([string]$site.state -ne 'Started') { continue }
        $pick = $null
        foreach ($b in $site.bindings.Collection) {
            $proto = [string]$b.protocol
            if ($proto -ne 'http' -and $proto -ne 'https') { continue }
            if ([string]$b.bindingInformation -notmatch '^(?<ip>\*|\[[^\]]+\]|[^:]*):(?<port>\d+):(?<name>.*)$') { continue }
            $ip = $Matches['ip']; $port = [int]$Matches['port']; $name = $Matches['name']
            if (-not $ip -or $ip -eq '*') { $ip = '127.0.0.1' }
            $hostHeader = $null
            if ($name) {
                $hostHeader = $name -replace '^\*', 'nemesiis-probe'
                $default = if ($proto -eq 'https') { 443 } else { 80 }
                if ($port -ne $default) { $hostHeader = "${hostHeader}:$port" }
            }
            $cand = [pscustomobject]@{
                Site = $site.Name; SiteId = [string]$site.id; Scheme = $proto
                Base = ('{0}://{1}:{2}' -f $proto, $ip, $port); HostHeader = $hostHeader
            }
            if (-not $pick -or ($pick.Scheme -eq 'https' -and $proto -eq 'http')) { $pick = $cand }
        }
        if ($pick) { $pick }
    }
}

# HTTPS probes target an IP, so the certificate name never matches. Accept the
# local server's certificate for these loopback probes only (per request; the
# session-wide validation callback is not touched).
function Initialize-ProbeTls {
    $script:PrevProtocol = $null
    try {
        $script:PrevProtocol = [System.Net.ServicePointManager]::SecurityProtocol
        [System.Net.ServicePointManager]::SecurityProtocol = $script:PrevProtocol -bor [System.Net.SecurityProtocolType]3072 -bor [System.Net.SecurityProtocolType]768
    } catch { }
    $script:ProbeCertCallback = $null
    try {
        if (-not ('NemesiisProbeTls' -as [type])) {
            Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class NemesiisProbeTls {
    public static bool Accept(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) { return true; }
    public static readonly RemoteCertificateValidationCallback Callback = new RemoteCertificateValidationCallback(Accept);
}
'@
        }
        $script:ProbeCertCallback = [NemesiisProbeTls]::Callback
    } catch { }
}

function Restore-ProbeTls {
    if ($null -ne $script:PrevProtocol) {
        try { [System.Net.ServicePointManager]::SecurityProtocol = $script:PrevProtocol } catch { }
    }
}

# Returns Outcome: http | aborted | noconnect | timeout | tls | error
function Invoke-Probe($Target, [string]$Path, [int]$TimeoutMs, [bool]$ReadBody) {
    $result = [pscustomobject]@{ Outcome = 'error'; Code = 0; Body = ''; Detail = '' }
    $resp = $null
    try {
        $req = [System.Net.WebRequest]::Create($Target.Base + $Path)
        $req.Method = 'GET'
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false
        $req.Proxy = $null
        $req.UserAgent = 'NemesIIS-HostMitigation-selftest'
        if ($Target.HostHeader) { $req.Host = $Target.HostHeader }
        if ($Target.Scheme -eq 'https' -and $script:ProbeCertCallback) {
            $req.ServerCertificateValidationCallback = $script:ProbeCertCallback
        }
        $resp = $req.GetResponse()
    } catch {
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        if (-not $ex) { $result.Detail = $_.Exception.Message; return $result }
        $resp = $ex.Response
        if (-not $resp) {
            $status = $ex.Status.ToString()
            $result.Detail = $status
            if     ($status -match '^(ConnectFailure|NameResolutionFailure|ProxyNameResolutionFailure)$') { $result.Outcome = 'noconnect' }
            elseif ($status -eq 'Timeout')                                { $result.Outcome = 'timeout' }
            elseif ($status -match '^(TrustFailure|SecureChannelFailure)$') { $result.Outcome = 'tls' }
            else                                                          { $result.Outcome = 'aborted' }
            return $result
        }
    }
    try {
        $result.Outcome = 'http'
        $result.Code = [int]$resp.StatusCode
        if ($ReadBody) {
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $buf = New-Object char[] 8192
            $n = $reader.Read($buf, 0, $buf.Length)
            if ($n -gt 0) { $result.Body = (New-Object System.Text.StringBuilder).Append($buf, 0, $n).ToString() }
        }
    } catch { } finally { try { $resp.Close() } catch { } }
    return $result
}

function Format-Probe($r) {
    if ($r.Outcome -eq 'http') { return "HTTP $($r.Code)" }
    if ($r.Detail) { return "$($r.Outcome) ($($r.Detail))" }
    return $r.Outcome
}

# Status of every site/app root before any change. Only endpoints that answer
# normally (an HTTP response below 500) are used to detect regressions later.
function Get-Baseline($Targets, $Apps) {
    foreach ($t in $Targets) {
        foreach ($a in @($Apps | Where-Object { $_.Site -eq $t.Site })) {
            $p = if ($a.App -eq '/') { '/' } else { $a.App.TrimEnd('/') + '/' }
            $r = Invoke-Probe $t $p 60000 $false
            [pscustomobject]@{
                Site = $t.Site; App = $a.App; Path = $p; Target = $t; Code = $r.Code
                Usable = ($r.Outcome -eq 'http' -and $r.Code -lt 500); Text = (Format-Probe $r)
            }
        }
    }
}

# Endpoints that answered normally before and now fail (5xx or no response).
function Get-Regressions([string]$SiteName, [int]$TimeoutMs) {
    foreach ($b in $script:Baseline) {
        if (-not $b.Usable) { continue }
        if ($SiteName -and $b.Site -ne $SiteName) { continue }
        $r = Invoke-Probe $b.Target $b.Path $TimeoutMs $false
        if ($r.Outcome -ne 'http' -or $r.Code -ge 500) {
            Start-Sleep -Seconds 5                      # ride out an app-domain restart
            $r = Invoke-Probe $b.Target $b.Path $TimeoutMs $false
        }
        if ($r.Outcome -ne 'http' -or $r.Code -ge 500) {
            [pscustomobject]@{ Site = $b.Site; App = $b.App; Before = $b.Text; After = (Format-Probe $r) }
        } elseif ($r.Code -ne $b.Code) {
            Write-Info "note - $($b.Site)$($b.App) now returns HTTP $($r.Code) (was $($b.Code))."
        }
    }
}

function Show-Regressions([string]$What, $Bad) {
    Write-Warn "$What made $(@($Bad).Count) endpoint(s) that worked before start failing:"
    foreach ($x in $Bad) { Write-Info "$($x.Site)$($x.App)  before: $($x.Before)  after: $($x.After)" }
}

# ---- Layer 1: Request Filtering ---------------------------------------------------
function Get-Sequences([string]$PSPath, [string]$Element) {
    $items = Get-WebConfigurationProperty -PSPath $PSPath -Filter "$RF/$Element" -Name Collection -ErrorAction SilentlyContinue
    return @($items | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_.sequence })
}

function Set-RequestFiltering($Plan) {
    $cur = Get-WebConfiguration -PSPath $AppHost -Filter $RF
    $prev = @{
        HighBit       = [bool](Get-Val $cur.allowHighBitCharacters)
        DoubleEscape  = [bool](Get-Val $cur.allowDoubleEscaping)
        UnescapeQuery = [bool](Get-Val $cur.unescapeQueryString)
    }
    Write-Step "Layer 1: Request Filtering (current allowHighBitCharacters=$($prev.HighBit), allowDoubleEscaping=$($prev.DoubleEscape))"
    $haveUrl   = Get-Sequences $AppHost 'denyUrlSequences'
    $haveQuery = Get-Sequences $AppHost 'denyQueryStringSequences'
    $addUrl    = @($Plan.Url   | Where-Object { -not (Test-OrdinalIn $haveUrl $_) })
    $addQuery  = @($Plan.Query | Where-Object { -not (Test-OrdinalIn $haveQuery $_) })
    $needHdr   = (-not $AllowCookieless) -and -not (Get-WebConfiguration -PSPath $AppHost -Filter "$HL/add[@header='$TokenHeader']")

    if ($AuditOnly) {
        if ($needHdr) { Write-Info "would add a 1-byte size limit on the $TokenHeader request header (rejects requests that carried a cookieless token)" }
        if ($AllowHighBit) { Write-Info 'would leave allowHighBitCharacters unchanged (-AllowHighBit)' }
        elseif ($prev.HighBit) { Write-Info 'would set allowHighBitCharacters=false' }
        if ($prev.DoubleEscape) { Write-Info 'would set allowDoubleEscaping=false' }
        if (-not $prev.UnescapeQuery) { Write-Info 'would set unescapeQueryString=true' }
        Write-Info "would add $($addUrl.Count) URL deny sequence(s): $(($addUrl | ForEach-Object { Format-Seq $_ }) -join '  ')"
        Write-Info "would add $($addQuery.Count) query-string deny sequence(s): $(($addQuery | ForEach-Object { Format-Seq $_ }) -join '  ')"
        return
    }

    $rec = @{
        Prev = $prev; Undone = $false
        AddedUrl = (New-Object System.Collections.ArrayList); AddedQuery = (New-Object System.Collections.ArrayList)
        AddedHeaderLimit = $false
    }
    $script:Manifest.Layer1 = $rec
    if ($AllowHighBit) { Write-Warn 'allowHighBitCharacters left unchanged (-AllowHighBit). Layer 1 relies on the explicit Unicode deny sequences.' }
    elseif ($prev.HighBit) { Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name allowHighBitCharacters -Value $false }
    if ($prev.DoubleEscape) { Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name allowDoubleEscaping -Value $false }
    if (-not $prev.UnescapeQuery) { Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name unescapeQueryString -Value $true }

    foreach ($pair in @(@('denyUrlSequences', $addUrl, $rec.AddedUrl), @('denyQueryStringSequences', $addQuery, $rec.AddedQuery))) {
        $element = $pair[0]; $todo = $pair[1]; $done = $pair[2]
        foreach ($s in $todo) {
            try {
                Add-WebConfigurationProperty -PSPath $AppHost -Filter "$RF/$element" -Name '.' -Value @{ sequence = $s }
                [void]$done.Add($s)
            } catch {
                Write-Warn "Could not add $element '$(Format-Seq $s)' - $($_.Exception.Message)"
            }
        }
    }
    if ($needHdr) {
        try {
            Add-WebConfigurationProperty -PSPath $AppHost -Filter $HL -Name '.' -Value @{ header = $TokenHeader; sizeLimit = 1 }
            $rec.AddedHeaderLimit = $true
        } catch {
            Write-Warn "Could not add the $TokenHeader header limit - $($_.Exception.Message)"
        }
    }
    Save-Manifest
    $hdrNote = if ($rec.AddedHeaderLimit) { "; $TokenHeader header limit added" } else { '' }
    Write-Ok "Server-wide request filtering applied ($($rec.AddedUrl.Count) URL and $($rec.AddedQuery.Count) query-string sequence(s) added$hdrNote)."
}

function Undo-RequestFiltering($Rec) {
    Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name allowHighBitCharacters -Value ([bool]$Rec.Prev.HighBit)
    Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name allowDoubleEscaping -Value ([bool]$Rec.Prev.DoubleEscape)
    Set-WebConfigurationProperty -PSPath $AppHost -Filter $RF -Name unescapeQueryString -Value ([bool]$Rec.Prev.UnescapeQuery)
    foreach ($pair in @(@('denyUrlSequences', @($Rec.AddedUrl)), @('denyQueryStringSequences', @($Rec.AddedQuery)))) {
        foreach ($s in $pair[1]) {
            try { Remove-WebConfigurationProperty -PSPath $AppHost -Filter "$RF/$($pair[0])" -Name '.' -AtElement @{ sequence = $s } }
            catch { Write-Warn "Could not remove $($pair[0]) '$(Format-Seq $s)' - $($_.Exception.Message)" }
        }
    }
    if ($Rec.AddedHeaderLimit) {
        try { Remove-WebConfigurationProperty -PSPath $AppHost -Filter $HL -Name '.' -AtElement @{ header = $TokenHeader } }
        catch { Write-Warn "Could not remove the $TokenHeader header limit - $($_.Exception.Message)" }
    }
}

# A site- or app-level web.config can override or remove the server-wide rules.
function Test-EffectiveFiltering($Apps, $Plan) {
    $serverUrl   = Get-Sequences $AppHost 'denyUrlSequences'
    $serverQuery = Get-Sequences $AppHost 'denyQueryStringSequences'
    $wantUrl     = @($Plan.Url   | Where-Object { Test-OrdinalIn $serverUrl $_ })
    $wantQuery   = @($Plan.Query | Where-Object { Test-OrdinalIn $serverQuery $_ })
    $clean = $true
    foreach ($a in $Apps) {
        try {
            $eff = Get-WebConfiguration -PSPath $a.PSPath -Filter $RF
            $issues = @()
            if (-not $AllowHighBit -and [bool](Get-Val $eff.allowHighBitCharacters)) { $issues += 'allowHighBitCharacters=true' }
            if ([bool](Get-Val $eff.allowDoubleEscaping)) { $issues += 'allowDoubleEscaping=true' }
            $u = Get-Sequences $a.PSPath 'denyUrlSequences'
            $q = Get-Sequences $a.PSPath 'denyQueryStringSequences'
            $missU = @($wantUrl   | Where-Object { -not (Test-OrdinalIn $u $_) })
            $missQ = @($wantQuery | Where-Object { -not (Test-OrdinalIn $q $_) })
            if ($missU.Count) { $issues += "$($missU.Count) URL deny sequence(s) removed" }
            if ($missQ.Count) { $issues += "$($missQ.Count) query deny sequence(s) removed" }
            if ($issues.Count) {
                $clean = $false
                Write-Warn "$($a.Site)$($a.App) overrides request filtering in its web.config ($($issues -join '; ')). Layer 1 is weaker or bypassed there until that is fixed."
            }
        } catch {
            $clean = $false
            Write-Warn "$($a.Site)$($a.App) - could not read effective request filtering: $($_.Exception.Message)"
        }
    }
    if ($clean) { Write-Ok 'No site or application overrides the server-wide request filtering rules.' }
}

# ---- Layer 2: legacy path handling --------------------------------------------------
# httpRuntime/@targetFramework is read and written straight in web.config with
# System.Xml. On IIS 8.x the IIS configuration schema does not know the attribute,
# so the WebAdministration cmdlets can neither see nor set it there (measured on
# Windows Server 2012 R2: "Property targetFramework is not found").
function Get-ChildElement($Parent, [string]$Name) {
    foreach ($n in $Parent.ChildNodes) {
        if ($n.NodeType -eq [System.Xml.XmlNodeType]::Element -and $n.LocalName -eq $Name) { return $n }
    }
    return $null
}

function Get-TargetFrameworkFromFile([string]$File) {
    if (-not $File -or -not (Test-Path -LiteralPath $File)) { return $null }
    try {
        $xml = New-Object System.Xml.XmlDocument
        $xml.Load($File)
        $sw = Get-ChildElement $xml.DocumentElement 'system.web'
        if ($sw) {
            $hr = Get-ChildElement $sw 'httpRuntime'
            if ($hr -and $hr.HasAttribute('targetFramework')) { return [string]$hr.GetAttribute('targetFramework') }
        }
    } catch { }
    return $null
}

# The value an application runs with: its own web.config, else the nearest parent
# application's (a child application inherits it from the site root).
function Get-EffectiveTargetFramework($App, $Apps) {
    $chain = @($Apps | Where-Object {
            $_.Site -eq $App.Site -and $_.Phys -and
            ($_.App -eq '/' -or $_.App -eq $App.App -or $App.App.StartsWith($_.App.TrimEnd('/') + '/', [System.StringComparison]::OrdinalIgnoreCase))
        } | Sort-Object -Property @{ Expression = { $_.App.Length } } -Descending)
    foreach ($p in $chain) {
        $v = Get-TargetFrameworkFromFile (Join-Path $p.Phys 'web.config')
        if ($v) { return $v }
    }
    return $null
}

function Set-TargetFrameworkInFile([string]$File, [string]$Value) {
    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $true
    if (Test-Path -LiteralPath $File) { $xml.Load($File) }
    else { $xml.LoadXml('<?xml version="1.0" encoding="utf-8"?><configuration></configuration>') }
    $root = $xml.DocumentElement
    if (-not $root -or $root.LocalName -ne 'configuration') { throw "$File has no <configuration> root element." }
    $sw = Get-ChildElement $root 'system.web'
    if (-not $sw) { $sw = $xml.CreateElement('system.web', $root.NamespaceURI); [void]$root.AppendChild($sw) }
    $hr = Get-ChildElement $sw 'httpRuntime'
    if ($hr -and $hr.HasAttribute('configSource')) { throw "<httpRuntime> in $File uses configSource. Set targetFramework in that file by hand." }
    if (-not $hr) { $hr = $xml.CreateElement('httpRuntime', $root.NamespaceURI); [void]$sw.AppendChild($hr) }
    $hr.SetAttribute('targetFramework', $Value)
    $xml.Save($File)
}

function Undo-TargetFramework($Entry, [bool]$IgnoreStamp) {
    if (-not (Test-Path -LiteralPath $Entry.File)) {
        Write-Warn "$($Entry.File) no longer exists; nothing to restore."
        return $false
    }
    $now = (Get-Item -LiteralPath $Entry.File).LastWriteTimeUtc.Ticks
    if (-not $IgnoreStamp -and $now -ne $Entry.Stamp) {
        Write-Warn "$($Entry.File) was edited after the mitigation, so it was NOT restored. Set targetFramework back to '$($Entry.Previous)' by hand, or re-run with -Force."
        return $false
    }
    if ($Entry.Existed) { Copy-Item -LiteralPath $Entry.Backup -Destination $Entry.File -Force }
    else { Remove-Item -LiteralPath $Entry.File -Force }      # the script created this file
    return $true
}

function Set-TargetFramework($Apps) {
    $tf = Get-MaxTargetFramework
    if (-not $tf) { Write-Warn 'Layer 2 skipped: .NET Framework 4.6.2 or later is not installed.'; return }
    Write-Step "Layer 2: httpRuntime targetFramework -> $tf where missing or below 4.6.2"

    # A change at a site root is inherited by its child applications, so one
    # vendor-managed application puts the whole site off limits.
    $vendorSites = @{}
    foreach ($a in $Apps) {
        $why = Get-VendorReason $a
        if ($why -and -not $vendorSites.ContainsKey($a.Site)) { $vendorSites[$a.Site] = "$($a.App) matched by $why" }
    }
    $announced = @{}
    $rootPending = @{}
    $n = 0

    foreach ($a in $Apps) {
        $label = "$($a.Site)$($a.App)"
        if ($ExcludeSite -contains $a.Site -or $vendorSites.ContainsKey($a.Site)) {
            if (-not $announced.ContainsKey($a.Site)) {
                $announced[$a.Site] = $true
                $reason = if ($vendorSites.ContainsKey($a.Site)) { "vendor-managed: $($vendorSites[$a.Site])" } else { '-ExcludeSite' }
                Write-Warn "Site '$($a.Site)' skipped for Layer 2 ($reason). It relies on Layers 1 and 3."
            }
            continue
        }
        if ($a.Clr -eq 'v2.0') { Write-Warn "$label runs .NET 3.5 (CLR v2.0): no switch available. It relies on Layers 1 and 3."; continue }
        if ($a.Clr -ne 'v4.0') { continue }      # 'No Managed Code' pool: not ASP.NET

        try {
            $file = if ($a.Phys) { Join-Path $a.Phys 'web.config' } else { $null }
            $val = [string](Get-EffectiveTargetFramework $a $Apps)
            $ok = $false
            if ($val) { try { $ok = ([version]$val -ge [version]'4.6.2') } catch { } }
            if ($file -and (Test-Path -LiteralPath $file) -and (Select-String -LiteralPath $file -Pattern 'UseLegacyPathHandling\s*=\s*true' -Quiet)) {
                Write-Warn "$label forces UseLegacyPathHandling=true in web.config. Remove that override by hand or Layer 2 has no effect there."
            }
            if ($ok) { Write-Ok "$label already has targetFramework=$val"; continue }

            if ($AuditOnly) {
                if ($a.App -eq '/') { $rootPending[$a.Site] = $true; Write-Info "$label would change targetFramework '$val' -> '$tf'" }
                elseif ($rootPending.ContainsKey($a.Site)) { Write-Info "$label would change targetFramework '$val' -> '$tf' (or inherit it from the site root)" }
                else { Write-Info "$label would change targetFramework '$val' -> '$tf'" }
                continue
            }
            if (-not $file) { Write-Warn "$label - physical path not resolved; skipped."; continue }

            $existed = Test-Path -LiteralPath $file
            $bak = $null
            if ($existed) {
                $n++
                $bak = Join-Path $script:StateDir ('webconfig-{0:D3}.bak' -f $n)
                Copy-Item -LiteralPath $file -Destination $bak -Force
            }
            Set-TargetFrameworkInFile $file $tf
            $entry = @{
                Label = $label; Site = $a.Site; App = $a.App; File = $file; Existed = $existed; Backup = $bak
                Previous = $val; New = $tf; Undone = $false
                Stamp = (Get-Item -LiteralPath $file).LastWriteTimeUtc.Ticks
            }
            [void]$script:Manifest.Layer2.Add($entry)
            Save-Manifest

            # The edit restarts the app domain. Check that the site still answers.
            $bad = @(Get-Regressions $a.Site 120000)
            if ($bad.Count) {
                Show-Regressions "The targetFramework change on $label" $bad
                if ($NoAutoUndo) { Write-Warn "Left in place (-NoAutoUndo). Undo with -Rollback -BackupName $Tag" }
                elseif (Undo-TargetFramework $entry $true) {
                    $entry.Undone = $true
                    Save-Manifest
                    Write-Warn "$label reverted to its previous web.config. It relies on Layers 1 and 3."
                }
            } else {
                Write-Ok "$label targetFramework '$val' -> '$tf'"
            }
        } catch {
            Write-Warn "$label - Layer 2 failed: $($_.Exception.Message)"
        }
    }
}

# ---- Layer 3: URL Rewrite global rule ------------------------------------------------
function Undo-RewriteRule($Rec) {
    if ($Rec.Action -eq 'added') {
        Clear-WebConfiguration -PSPath $AppHost -Filter $RulePath
    } elseif ($Rec.Action -eq 'updated') {
        Clear-WebConfiguration -PSPath $AppHost -Filter $RulePath
        Add-BlockRule $Rec.PreviousPattern
    }
}

# The rule's condition is found by reading the collection, never with an XPath
# filter on its input: a filter that contains '{UNENCODED_URL}' makes the
# WebAdministration cmdlets throw a FormatException (measured on IIS 8.5).
function Get-RulePattern {
    $conds = Get-WebConfigurationProperty -PSPath $AppHost -Filter "$RulePath/conditions" -Name Collection -ErrorAction SilentlyContinue
    foreach ($c in @($conds)) {
        if ($null -ne $c -and [string]$c.input -eq '{UNENCODED_URL}') { return [string]$c.pattern }
    }
    return $null
}

# Created disabled and enabled last, so a half-built rule never sees traffic.
function Add-BlockRule([string]$Pattern) {
    Add-WebConfigurationProperty -PSPath $AppHost -Filter $GR -Name '.' -AtIndex 0 -Value @{ name = $RuleName; patternSyntax = 'ECMAScript'; stopProcessing = 'True'; enabled = 'False' }
    Set-WebConfigurationProperty -PSPath $AppHost -Filter "$RulePath/match" -Name url -Value '.*'
    Add-WebConfigurationProperty -PSPath $AppHost -Filter "$RulePath/conditions" -Name '.' -Value @{ input = '{UNENCODED_URL}'; pattern = $Pattern; ignoreCase = 'True' }
    Set-WebConfigurationProperty -PSPath $AppHost -Filter "$RulePath/action" -Name type -Value 'AbortRequest'
    Set-WebConfigurationProperty -PSPath $AppHost -Filter $RulePath -Name enabled -Value 'True'
}

function Set-RewriteRule([string]$Pattern) {
    if (-not (Test-Path "$env:windir\System32\inetsrv\rewrite.dll")) {
        Write-Warn 'Layer 3 skipped: the URL Rewrite module is not installed. It is the only layer that inspects the raw request (path and query) before anything rewrites it, so installing it is worthwhile on a host that cannot be patched.'
        return
    }
    Write-Step 'Layer 3: URL Rewrite global abort rule on the raw URL'
    $existing = Get-WebConfiguration -PSPath $AppHost -Filter $RulePath
    $oldPattern = $null
    if ($existing) { $oldPattern = Get-RulePattern }
    if ($existing -and $oldPattern -ceq $Pattern) { Write-Ok 'Rule already present with the current pattern.'; return }

    if ($AuditOnly) {
        if ($existing) { Write-Info "would update the pattern of global rule '$RuleName'" }
        else { Write-Info "would add global rule '$RuleName' (AbortRequest) as the first global rule" }
        Write-Info "pattern on {UNENCODED_URL}: $Pattern"
        return
    }

    if ($existing -and $oldPattern) {
        # Replaced as a whole: remove the rule and build it again with the new pattern.
        $script:Manifest.Layer3 = @{ Action = 'updated'; PreviousPattern = $oldPattern; Undone = $false }
        Save-Manifest
        try {
            Clear-WebConfiguration -PSPath $AppHost -Filter $RulePath
            Add-BlockRule $Pattern
            Write-Ok "Global rule '$RuleName' updated (the previous pattern is kept in the manifest)."
        } catch {
            Write-Warn "Layer 3 could not be updated ($($_.Exception.Message)). Putting the previous rule back."
            try { Clear-WebConfiguration -PSPath $AppHost -Filter $RulePath } catch { }
            try { Add-BlockRule $oldPattern } catch { Write-Warn "The previous rule could not be restored: $($_.Exception.Message)" }
            $script:Manifest.Layer3.Undone = $true; Save-Manifest
        }
        return
    }
    if ($existing) {
        Write-Warn "A rule named '$RuleName' exists but has no {UNENCODED_URL} condition. Left untouched; Layer 3 not applied."
        return
    }

    try {
        $script:Manifest.Layer3 = @{ Action = 'added'; PreviousPattern = $null; Undone = $false }
        Save-Manifest
        Add-BlockRule $Pattern
        Write-Ok "Global rule '$RuleName' added."
    } catch {
        Write-Warn "Layer 3 could not be completed ($($_.Exception.Message)). Removing the partial rule."
        try { Clear-WebConfiguration -PSPath $AppHost -Filter $RulePath } catch { }
        if ($script:Manifest.Layer3) { $script:Manifest.Layer3.Undone = $true; Save-Manifest }
    }
}

# Second Layer 3 rule: abort any request that reaches IIS with the cookieless
# token header set. The raw-URL rule above cannot do this, because the ASP.NET
# filter has already removed the token from the URL by the time rules run.
function Set-TokenHeaderRule {
    if ($AllowCookieless) { return }
    if (-not (Test-Path "$env:windir\System32\inetsrv\rewrite.dll")) { return }
    if (Get-WebConfiguration -PSPath $AppHost -Filter $TokenRulePath) { Write-Ok "Global rule '$TokenRuleName' already present."; return }
    if ($AuditOnly) { Write-Info "would add global rule '$TokenRuleName' (AbortRequest when the $TokenHeader header is present)"; return }
    try {
        Add-WebConfigurationProperty -PSPath $AppHost -Filter $GR -Name '.' -AtIndex 0 -Value @{ name = $TokenRuleName; patternSyntax = 'ECMAScript'; stopProcessing = 'True'; enabled = 'False' }
        $script:Manifest.Layer3Token = @{ Action = 'added'; Undone = $false }
        Save-Manifest
        Set-WebConfigurationProperty -PSPath $AppHost -Filter "$TokenRulePath/match" -Name url -Value '.*'
        Add-WebConfigurationProperty -PSPath $AppHost -Filter "$TokenRulePath/conditions" -Name '.' -Value @{ input = '{HTTP_ASPFILTERSESSIONID}'; pattern = '.+' }
        Set-WebConfigurationProperty -PSPath $AppHost -Filter "$TokenRulePath/action" -Name type -Value 'AbortRequest'
        Set-WebConfigurationProperty -PSPath $AppHost -Filter $TokenRulePath -Name enabled -Value 'True'
        Write-Ok "Global rule '$TokenRuleName' added."
    } catch {
        Write-Warn "The cookieless-token rule could not be completed ($($_.Exception.Message)). Removing the partial rule."
        try { Clear-WebConfiguration -PSPath $AppHost -Filter $TokenRulePath } catch { }
        if ($script:Manifest.Layer3Token) { $script:Manifest.Layer3Token.Undone = $true; Save-Manifest }
    }
}

# Undo a server-level layer; if the targeted undo itself fails (for example the
# configuration no longer parses), fall back to the full backup taken minutes ago.
function Invoke-ServerUndo([string]$What, [scriptblock]$Action) {
    try {
        & $Action
        Write-Warn "$What was undone automatically."
    } catch {
        Write-Warn "Targeted undo of $What failed ($($_.Exception.Message)). Restoring the full IIS configuration backup '$Tag'."
        Restore-WebConfiguration -Name $Tag
        foreach ($k in 'Layer1', 'Layer3', 'Layer3Token') { if ($script:Manifest[$k]) { $script:Manifest[$k].Undone = $true } }
    }
    Save-Manifest
}

# ---- Self-test ------------------------------------------------------------------------
# Harmless requests for files that do not exist, each carrying one blocked
# shape. A plain 404 is NOT a pass: the IIS sub-status (from the error page or
# the IIS log) has to show that Request Filtering refused the request, or the
# connection has to be aborted by the URL Rewrite rule.
function Test-Mitigation($Targets) {
    Write-Step 'Self-test: blocked request shapes must be refused by the mitigation itself'
    if (-not @($Targets).Count) {
        Write-Warn 'Self-test skipped: no started site with an HTTP or HTTPS binding could be probed. Test by hand and check the IIS log sub-status.'
        return
    }
    # Judge the layers by what is in the configuration now, whichever run put it there.
    $l1 = Test-OrdinalIn (Get-Sequences $AppHost 'denyUrlSequences') 'aspnet_webadmin'
    $l3 = $false
    try {
        $l3 = [bool](Get-WebConfiguration -PSPath $AppHost -Filter $RulePath -ErrorAction SilentlyContinue) -or
              [bool](Get-WebConfiguration -PSPath $AppHost -Filter $TokenRulePath -ErrorAction SilentlyContinue)
    } catch { }
    if (-not $l1 -and -not $l3) {
        Write-Warn 'Self-test skipped: neither Layer 1 nor Layer 3 is in place. Layer 2 changes how ASP.NET resolves paths and cannot be checked with harmless probe requests.'
        return
    }
    $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
    $probes = @()
    # Ordinary non-ASCII paths are refused by Layer 1 only; Layer 3 targets the specific characters of the chain.
    if (-not $AllowHighBit -and $l1) { $probes += [pscustomobject]@{ Key = 'hb'; What = 'non-ASCII in path';       Path = '/{0}-%C3%A9.htm' } }
    $probes += [pscustomobject]@{ Key = 'uq'; What = 'Unicode quote in path';   Path = '/{0}-%E2%80%9C.htm' }
    $probes += [pscustomobject]@{ Key = 'dt'; What = 'three dots in path';      Path = '/{0}...x.htm' }      # mid-segment: a '/.../' segment is collapsed by the .NET client before it is sent
    if (-not $AllowCookieless) { $probes += [pscustomobject]@{ Key = 'ck'; What = 'cookieless token';  Path = '/(S(nemesiisprobe))/{0}.htm' } }
    $probes += [pscustomobject]@{ Key = 'qs'; What = 'line separator in query'; Path = '/{0}.htm?x=%E2%80%A8' }

    $rows = @()
    foreach ($t in $Targets) {
        foreach ($p in $probes) {
            $token = "nprobe-$id-$($t.SiteId)-$($p.Key)"
            $r = Invoke-Probe $t ($p.Path -f $token) 20000 $true
            $sub = $null
            if ($r.Outcome -eq 'http' -and $r.Body -match 'HTTP Error \d{3}\.(\d+)') { $sub = [int]$Matches[1] }
            $rows += [pscustomobject]@{ Site = $t.Site; Probe = $p.What; Token = $token; Outcome = $r.Outcome; Code = $r.Code; Sub = $sub; LogCode = $null; LogSub = $null; Text = (Format-Probe $r); Verdict = '' }
        }
    }

    # A site's own error pages can hide what happened: a custom page hides the
    # sub-status, and a site that redirects every 404 turns a refused request into
    # a 302. The IIS log keeps the real status, so every answer that is not
    # conclusive by itself is looked up there.
    $rfSubs = @(5, 10, 11, 12, 18)
    $need = @($rows | Where-Object {
            $_.Outcome -eq 'http' -and $_.Code -ne 431 -and $_.Code -ne 400 -and
            -not ($_.Code -eq 404 -and $null -ne $_.Sub -and $rfSubs -contains $_.Sub)
        })
    if ($need.Count) {
        try { & netsh http flush logbuffer | Out-Null } catch { }
        Start-Sleep -Seconds 3
        # Two days back, not minutes: a log file IIS still has open keeps a stale last-write time,
        # so a short window can skip the very file the probes were written to.
        $logRows = @(Search-IisLogs (Get-Date).AddDays(-2) @((New-Indicator 'probe' 'stem' "nprobe-$id-")))
        foreach ($row in $need) {
            $m = @($logRows | Where-Object { $_.Stem -like "*$($row.Token)*" -and $_.Status -match '^\d+$' -and $_.SubStatus -match '^\d+$' }) | Select-Object -Last 1
            if ($m) {
                $row.LogCode = [int]$m.Status; $row.LogSub = [int]$m.SubStatus
                if ($row.Code -eq 404 -and $null -eq $row.Sub) { $row.Sub = $row.LogSub }
            }
        }
    }

    $failed = 0
    foreach ($row in $rows) {
        if ($row.Outcome -eq 'aborted') {
            if ($l3) { $row.Verdict = 'BLOCKED (connection aborted by Layer 3)' }
            else { $row.Verdict = 'UNVERIFIED (connection dropped, but no Layer 3 rule)'; $failed++ }
        } elseif ($row.Outcome -ne 'http') {
            $row.Verdict = "UNVERIFIED ($($row.Text))"; $failed++
        } elseif ($row.Code -eq 431) {
            # IIS 10 answers a Request Filtering header limit with 431; older IIS uses 404.10.
            $row.Verdict = 'BLOCKED (431, Request Filtering header limit)'
        } elseif ($row.Code -eq 404 -and $null -ne $row.Sub -and $rfSubs -contains $row.Sub) {
            $row.Verdict = "BLOCKED (404.$($row.Sub), Request Filtering)"
        } elseif ($row.LogCode -eq 431 -or ($row.LogCode -eq 404 -and $rfSubs -contains $row.LogSub)) {
            $logged = if ($row.LogCode -eq 431) { '431' } else { "404.$($row.LogSub)" }
            $row.Verdict = "BLOCKED ($logged in the IIS log; the site's own error page answered HTTP $($row.Code))"
        } elseif ($row.Code -eq 404 -and $null -eq $row.Sub) {
            $row.Verdict = 'UNVERIFIED (404, sub-status not found; check the IIS log)'; $failed++
        } elseif ($row.Code -eq 400) {
            $row.Verdict = 'REJECTED earlier (HTTP 400), inconclusive for these rules'
        } else {
            $row.Verdict = "NOT BLOCKED (HTTP $($row.Code)" + $(if ($null -ne $row.Sub) { ".$($row.Sub)" } else { '' }) + ')'; $failed++
        }
    }
    $rows | Format-Table -AutoSize -Wrap -Property @('Site', 'Probe', 'Verdict') | Out-Host
    if (-not $l1) { Write-Warn 'Layer 1 is not in place, so only Layer 3 results are meaningful above.' }
    Write-Info 'The self-test sends harmless requests with the same shapes as the attack. It shows the rules fire; it does not run the exploit.'
    if ($failed) {
        Write-Warn "$failed probe(s) were not confirmed as blocked. If the cookieless-token probe is NOT BLOCKED, the $TokenHeader header checks are not working on this host and the token stage of the chain is still reachable: no URL pattern can see the token, so only those header checks or the .NET update close it. A probe can also show as NOT BLOCKED on a site whose own error pages replace the 404 when IIS logging is off, because the IIS log is then the only place the real status appears."
    } else {
        Write-Ok 'Every probe was refused by the mitigation.'
    }
}

# ---- Impact preview (AuditOnly) ---------------------------------------------------------
function Show-Impact {
    $since = (Get-Date).AddDays(-1 * $ImpactDays)
    Write-Step "Impact preview: successful requests in the last $ImpactDays day(s) that the new rules would reject"
    $rows = @(Search-IisLogs $since (Get-ImpactIndicators) | Where-Object { $_.Status -match '^[123]\d\d$' })
    if ($script:LogFilesSearched -eq 0) {
        Write-Warn "No IIS log files from the last $ImpactDays day(s) were found, so the effect of the new rules on real traffic is unknown."
        return
    }
    Write-Info "searched $($script:LogFilesSearched) log file(s)"
    if (-not $rows.Count) { Write-Ok 'No recent successful request would be blocked.'; return }
    Write-Warn "$($rows.Count) recent successful request(s) match a rule. These are either legitimate URLs that would break (use the -Allow* switches or fix the app) or attack traffic that got through (run -Hunt)."
    $rows | Group-Object Indicators | Sort-Object Count -Descending |
        Select-Object -Property @('Count', 'Name') | Format-Table -AutoSize | Out-Host
    $short = @{ Name = 'Stem (first 160 characters)'; Expression = { if ($_.Name.Length -gt 160) { $_.Name.Substring(0, 160) + ' ...' } else { $_.Name } } }
    $rows | Group-Object Stem | Sort-Object Count -Descending | Select-Object -First 15 -Property @('Count', $short) |
        Format-Table -AutoSize -Wrap | Out-Host
    Write-Info 'Double-escaped URLs cannot be recognised from the logs and are not counted here.'
}

# ---- Hunt -----------------------------------------------------------------------------------
function Invoke-Hunt {
    $reportDir = New-StateDir ('hunt-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $indicators = Get-HuntIndicators
    $since = $HuntSince.ToString('yyyy-MM-dd')

    Write-Step "IIS logs since $since : exploit-shaped URLs (path and query only)"
    # IIS buffers log lines; without a flush the most recent requests are not on disk yet.
    try { & netsh http flush logbuffer | Out-Null; Start-Sleep -Seconds 2 } catch { }
    $hits = @(Search-IisLogs $HuntSince $indicators)
    if ($script:LogFilesSearched -eq 0) {
        Write-Warn "No IIS log files dated since $since were found, so this log check proves nothing. Check that IIS logging is enabled and where the logs are kept."
    } else {
        Write-Info "searched $($script:LogFilesSearched) log file(s)"
    }
    Write-Info "note: ASP.NET strips a cookieless token such as /(S(...))/ before IIS logs the URL, so the token itself never appears in these logs; the other parts of the request do."
    if ($hits.Count) {
        $hits | Export-Csv -Path (Join-Path $reportDir 'iis-log-hits.csv') -NoTypeInformation -Encoding UTF8
        Write-Warn "$($hits.Count) suspicious request(s). By indicator and status:"
        $hits | Group-Object -Property @('Indicators', 'Status') | Sort-Object Count -Descending |
            Select-Object -First 20 -Property @('Count', 'Name') | Format-Table -AutoSize | Out-Host
        $served = @($hits | Where-Object { $_.Status -notmatch '^(400|404)$' })
        if ($served.Count) {
            Write-Warn "$($served.Count) of them were NOT answered with 400/404. A 500 does not mean the attempt failed: ASP.NET compiles the page before it throws. Treat these as possible compromise:"
            $short = @{ Name = 'Stem (first 100 characters)'; Expression = { if ($_.Stem.Length -gt 100) { $_.Stem.Substring(0, 100) + ' ...' } else { $_.Stem } } }
            $served | Select-Object -First 15 -Property @('Date', 'Time', 'ClientIp', 'Status', $short) |
                Format-Table -AutoSize -Wrap | Out-Host
            if ($served.Count -gt 15) { Write-Info "showing 15 of $($served.Count); the full list is in iis-log-hits.csv" }
        }
    } elseif ($script:LogFilesSearched) { Write-Ok 'No exploit-shaped URLs in the IIS logs.' }

    Write-Step 'HTTP.sys error log (requests rejected before IIS)'
    $errDir = Join-Path $env:windir 'System32\LogFiles\HTTPERR'
    $errHits = @()
    if (Test-Path -LiteralPath $errDir) {
        $pre = ($indicators | ForEach-Object { $_.Regex }) -join '|'
        $errHits = @(Get-ChildItem -LiteralPath $errDir -File -Filter *.log -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $HuntSince } | Select-String -Pattern $pre -Encoding UTF8)
    }
    if ($errHits.Count) {
        $errHits | ForEach-Object { "$($_.Path):$($_.LineNumber)  $($_.Line)" } | Set-Content -Path (Join-Path $reportDir 'httperr-hits.txt') -Encoding UTF8
        Write-Warn "$($errHits.Count) matching line(s) in HTTPERR (attempts that HTTP.sys rejected)."
    } else { Write-Ok 'Nothing in HTTPERR.' }

    Write-Step "Temporary ASP.NET Files created since $since"
    $tmpRoots = @(Get-Item "$env:windir\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -ErrorAction SilentlyContinue)
    $recent = @($tmpRoots | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Recurse -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.CreationTime -ge $HuntSince -and $_.Extension -match '^\.(vb|cs|dll|compiled)$' })
    if ($recent.Count) {
        $recent | Sort-Object CreationTime | Select-Object -Property @('CreationTime', 'Length', 'FullName') |
            Export-Csv -Path (Join-Path $reportDir 'temp-aspnet-files.csv') -NoTypeInformation -Encoding UTF8
        # Generated source and .compiled metadata name the file they were built
        # from. A stock target, a dot run or one of the Unicode characters there
        # is a strong sign of the chain.
        $genRx = "winsxs|aspnet_webadmin|$UniClass|\.{3}[\\/]"
        $flagged = @($recent | Where-Object { $_.Extension -ne '.dll' } | Select-String -Pattern $genRx -List)
        if ($flagged.Count) {
            Write-Warn "$($flagged.Count) generated file(s) reference a path that looks like the exploit chain. TREAT THIS HOST AS COMPROMISED until proven otherwise:"
            $flagged | ForEach-Object { "$($_.Path):$($_.LineNumber)" } | Set-Content -Path (Join-Path $reportDir 'temp-aspnet-flagged.txt') -Encoding UTF8
            $flagged | Select-Object -First 10 | ForEach-Object { Write-Info "$($_.Path):$($_.LineNumber)" }
            if ($flagged.Count -gt 10) { Write-Info "showing 10 of $($flagged.Count); the full list is in temp-aspnet-flagged.txt" }
        } else {
            Write-Ok "$($recent.Count) file(s) compiled since $since, none referencing an exploit-shaped path. Review the CSV for pages that are not yours."
        }
    } else { Write-Ok 'Nothing compiled since the hunt date.' }

    Write-Step "Web content created or modified since $since"
    $roots = @(Get-AspNetApps | ForEach-Object { $_.Phys } | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)
    $changed = @($roots | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File -ErrorAction SilentlyContinue } |
        Where-Object { $_.Extension -match '^\.(aspx|ashx|asmx|asax|ascx|cshtml|vbhtml|config)$' -and ($_.LastWriteTime -ge $HuntSince -or $_.CreationTime -ge $HuntSince) } |
        Sort-Object FullName -Unique)
    if ($changed.Count) {
        $changed | Select-Object -Property @('LastWriteTime', 'CreationTime', 'Length', 'FullName') |
            Export-Csv -Path (Join-Path $reportDir 'web-content-changes.csv') -NoTypeInformation -Encoding UTF8
        Write-Warn "$($changed.Count) file(s). Confirm each one is a known deployment:"
        $changed | Sort-Object LastWriteTime -Descending | Select-Object -First 50 -Property @('LastWriteTime', 'FullName') |
            Format-Table -AutoSize -Wrap | Out-Host
    } else { Write-Ok 'No recent changes to scripts or config under the site roots.' }

    Write-Step 'Processes started by IIS worker processes right now'
    $procs = @(Get-CimInstance Win32_Process)
    $workers = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    $kids = @($procs | Where-Object { $workers -contains $_.ParentProcessId -and $_.Name -notmatch '^(csc|vbc|cvtres|conhost|WerFault)\.exe$' })
    if ($kids.Count) {
        Write-Warn 'w3wp.exe has unexpected child processes:'
        $kids | Select-Object -Property @('ProcessId', 'ParentProcessId', 'Name', 'CommandLine') | Format-List | Out-Host
    } else { Write-Ok 'No unexpected child processes of w3wp.exe.' }

    Write-Host ''
    Write-Ok "Hunt reports saved in $reportDir"
    Write-Info 'This is a quick triage, not a forensic clearance. Logs can be incomplete or tampered with.'
}

# ---- Rollback -----------------------------------------------------------------------------------
function Invoke-Rollback {
    $known = @()
    if (Test-Path -LiteralPath $StateRoot) {
        $known = @(Get-ChildItem -LiteralPath $StateRoot -Directory -Filter 'nemesiis-*' | Sort-Object Name | ForEach-Object { $_.Name })
    }
    if (-not $BackupName) {
        if ($known.Count) { throw "Pass -BackupName. Runs recorded on this host: $($known -join ', ')" }
        throw "Pass -BackupName (shown when the mitigation was applied). No runs are recorded under $StateRoot."
    }
    $path = Join-Path (Join-Path $StateRoot $BackupName) 'manifest.xml'
    if (-not (Test-Path -LiteralPath $path)) {
        throw "No manifest at $path. If '$BackupName' was made by the original version of this script, roll back with that version."
    }
    $script:Manifest = Import-Clixml -Path $path
    $script:ManifestPath = $path

    if ($FullRestore) {
        Write-Step "Restoring the full IIS configuration backup '$BackupName' (reverts every IIS change made since)"
        Restore-WebConfiguration -Name $BackupName
        foreach ($k in 'Layer1', 'Layer3', 'Layer3Token') { if ($script:Manifest[$k]) { $script:Manifest[$k].Undone = $true } }
        Write-Ok 'IIS configuration restored.'
    } else {
        $lt = $script:Manifest.Layer3Token
        if ($lt -and -not $lt.Undone) {
            Write-Step 'Layer 3: removing the cookieless-token rule'
            try { Clear-WebConfiguration -PSPath $AppHost -Filter $TokenRulePath; $lt.Undone = $true; Write-Ok 'Cookieless-token rule removed.' }
            catch { Write-Warn "The cookieless-token rule could not be removed: $($_.Exception.Message)" }
        }
        $l3 = $script:Manifest.Layer3
        if ($l3 -and -not $l3.Undone) {
            Write-Step 'Layer 3: removing or restoring the URL Rewrite rule'
            try { Undo-RewriteRule $l3; $l3.Undone = $true; Write-Ok 'Layer 3 undone.' }
            catch { Write-Warn "Layer 3 could not be undone: $($_.Exception.Message)" }
        }
        $l1 = $script:Manifest.Layer1
        if ($l1 -and -not $l1.Undone) {
            Write-Step 'Layer 1: restoring request filtering settings and removing the added sequences'
            try { Undo-RequestFiltering $l1; $l1.Undone = $true; Write-Ok 'Layer 1 undone.' }
            catch { Write-Warn "Layer 1 could not be undone: $($_.Exception.Message). Consider -FullRestore." }
        }
    }
    Save-Manifest

    $entries = @($script:Manifest.Layer2 | Where-Object { $_ -and -not $_.Undone })
    if ($entries.Count) { Write-Step 'Layer 2: restoring web.config files' }
    foreach ($e in $entries) {
        try {
            if (Undo-TargetFramework $e ([bool]$Force)) { $e.Undone = $true; Write-Ok "Restored $($e.File)" }
        } catch { Write-Warn "$($e.File) - restore failed: $($_.Exception.Message)" }
    }
    Save-Manifest
    Write-Ok "Rollback of '$BackupName' finished with $($script:Warnings) warning(s). Unless another run's changes are still in place, THIS HOST IS NO LONGER MITIGATED."
}

# ================================ MAIN ============================================================
Assert-Environment

if ($PSCmdlet.ParameterSetName -eq 'Hunt')     { Invoke-Hunt; return }
if ($PSCmdlet.ParameterSetName -eq 'Rollback') { Invoke-Rollback; return }

try {
    $os = Get-CimInstance Win32_OperatingSystem
    if (([version]$os.Version).Major -ge 10) {
        Write-Warn "$($os.Caption): a fixed .NET Framework update exists for this Windows version. Install it and restart instead of relying on this mitigation."
    }
} catch { }

if (-not (Test-AspNetPresent)) {
    if ($AuditOnly) {
        Write-Ok 'ASP.NET does not appear to be enabled in IIS, so the published chain has nothing to reach and no mitigation is needed. The preview below shows what an apply with -Force would do.'
    } elseif (-not $Force) {
        Write-Ok 'ASP.NET does not appear to be enabled in IIS, so the published chain has nothing to reach. Nothing was changed. Use -Force to apply anyway.'
        return
    } else {
        Write-Warn 'ASP.NET was not detected in IIS; applying anyway (-Force).'
    }
}

$apps = @(Get-AspNetApps)
$plan = Get-PlannedSequences
$rawPattern = Get-RawPattern
Write-Step "Found $($apps.Count) site/application root(s)."
if (-not $AllowHighBit -and @($apps | Where-Object { Get-VendorReason $_ }).Count) {
    Write-Warn 'A vendor-managed web application (Exchange, SharePoint, WSUS, RD Web Access or Configuration Manager) is hosted here. Layer 1 is server-wide and rejects non-ASCII URL paths (file, folder and mailbox item names). Check the -AuditOnly impact preview, and use -AllowHighBit if such URLs are in use.'
}

if ($AuditOnly) {
    if (-not $SkipRequestFiltering) { Set-RequestFiltering $plan }
    if (-not $SkipTargetFramework) { Set-TargetFramework $apps }
    if (-not $SkipUrlRewrite) { Set-RewriteRule $rawPattern; Set-TokenHeaderRule }
    Show-Impact
    Write-Host ''
    Write-Ok "Audit finished with $($script:Warnings) warning(s). Nothing was changed."
    return
}

if (-not (Test-Path -LiteralPath $StateRoot) -or -not @(Get-ChildItem -LiteralPath $StateRoot -Directory -Filter 'hunt-*' -ErrorAction SilentlyContinue).Count) {
    Write-Warn 'No -Hunt report exists on this host. Applying now restarts app domains and adds noise to the evidence; consider stopping (Ctrl+C) and running -Hunt first.'
}

$script:StateDir = New-StateDir $Tag
$script:ManifestPath = Join-Path $script:StateDir 'manifest.xml'
$script:Manifest = @{
    Tag = $Tag; Created = (Get-Date).ToString('o'); Computer = $env:COMPUTERNAME
    Layer1 = $null; Layer2 = (New-Object System.Collections.ArrayList); Layer3 = $null; Layer3Token = $null
}
$transcribing = $false
try { Start-Transcript -Path (Join-Path $script:StateDir 'transcript.txt') | Out-Null; $transcribing = $true } catch { }

try {
    Backup-WebConfiguration -Name $Tag | Out-Null
    Save-Manifest
    Write-Ok "IIS configuration backed up as '$Tag'. State folder: $($script:StateDir)"

    Initialize-ProbeTls
    $targets = @(Get-ProbeTargets)
    Write-Step "Baseline: requesting each site/application root before changing anything (first hits can be slow)"
    $script:Baseline = @(Get-Baseline $targets $apps)
    $usable = @($script:Baseline | Where-Object { $_.Usable }).Count
    if ($usable) { Write-Ok "$usable of $($script:Baseline.Count) endpoint(s) answer normally and will be re-checked after each change." }
    else { Write-Warn 'No endpoint could be used as a baseline, so regressions cannot be detected automatically. Test your sites by hand after this run.' }

    # Layer 1
    $bad = @()
    if ($SkipRequestFiltering) { Write-Warn 'Layer 1 skipped (-SkipRequestFiltering).' }
    else { Set-RequestFiltering $plan; $bad = @(Get-Regressions '' 60000) }
    if ($bad.Count) {
        Show-Regressions 'Layer 1' $bad
        if ($NoAutoUndo) { Write-Warn "Left in place (-NoAutoUndo). Undo with -Rollback -BackupName $Tag" }
        else { Invoke-ServerUndo 'Layer 1' { Undo-RequestFiltering $script:Manifest.Layer1; $script:Manifest.Layer1.Undone = $true } }
    }
    if ($script:Manifest.Layer1 -and -not $script:Manifest.Layer1.Undone) { Test-EffectiveFiltering $apps $plan }

    # Layer 2
    if (-not $SkipTargetFramework) { Set-TargetFramework $apps }

    # Layer 3
    if ($SkipUrlRewrite) { Write-Warn 'Layer 3 skipped (-SkipUrlRewrite).' } else { Set-RewriteRule $rawPattern }
    if ($script:Manifest.Layer3 -and -not $script:Manifest.Layer3.Undone) {
        $bad = @(Get-Regressions '' 60000)
        if ($bad.Count) {
            Show-Regressions 'Layer 3' $bad
            if ($NoAutoUndo) { Write-Warn "Left in place (-NoAutoUndo). Undo with -Rollback -BackupName $Tag" }
            else { Invoke-ServerUndo 'Layer 3' { Undo-RewriteRule $script:Manifest.Layer3; $script:Manifest.Layer3.Undone = $true } }
        }
    }
    if (-not $SkipUrlRewrite) { Set-TokenHeaderRule }
    if ($script:Manifest.Layer3Token -and -not $script:Manifest.Layer3Token.Undone) {
        $bad = @(Get-Regressions '' 60000)
        if ($bad.Count) {
            Show-Regressions 'The cookieless-token rule' $bad
            if ($NoAutoUndo) { Write-Warn "Left in place (-NoAutoUndo). Undo with -Rollback -BackupName $Tag" }
            else { Invoke-ServerUndo 'The cookieless-token rule' { Clear-WebConfiguration -PSPath $AppHost -Filter $TokenRulePath; $script:Manifest.Layer3Token.Undone = $true } }
        }
    }

    Test-Mitigation $targets

    Write-Host ''
    Write-Ok "Finished with $($script:Warnings) warning(s). Undo this run with: -Rollback -BackupName $Tag"
    Write-Warn 'Interim mitigation only. Microsoft lists no workaround. Isolate this host and plan to replace or upgrade it.'
} finally {
    Save-Manifest
    Restore-ProbeTls
    if ($transcribing) { try { Stop-Transcript | Out-Null } catch { } }
}
