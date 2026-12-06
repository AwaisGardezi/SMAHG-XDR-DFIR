<#
.SYNOPSIS
    Make this host safe to run a Windows malware sandbox on.

.DESCRIPTION
    A detonation host must be able to write live malware to disk without the
    host antivirus eating it. Windows Defender quarantines the extracted
    sample within ~1 second of it landing in the run directory, so the upload
    to the VM fails and the platform reports:

        sample never reached the VM - transfer of <sha>.exe failed:
        scp: open local "...": Permission denied

    ...even though nothing is wrong with the sandbox. Defender also removes the
    base64 fallback, because it scans the decoded contents of base64 containers
    (detection type: containerfile:...exe.b64->(Base64)).

    This script adds the platform's working directories to the Defender
    exclusion list so the sandbox can do its job.

.PARAMETER Check
    Report the current state and exit. Makes no changes.

.PARAMETER RepoRoot
    Repository root to exclude. Defaults to two levels above this script.

.EXAMPLE
    # Elevated PowerShell
    .\harden-host.ps1
    .\harden-host.ps1 -Check

.NOTES
    Requires Administrator. Excluding a directory from antivirus is a real
    security decision: only do this on a dedicated analysis host, and never
    point these exclusions at a machine you browse the web from.
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [string]$RepoRoot
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $RepoRoot -or $RepoRoot.Trim() -eq '') {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}
$RepoRoot = (Resolve-Path $RepoRoot).Path

# Directories that legitimately hold live malware.
$targets = @(
    (Join-Path $RepoRoot 'storage')          # uploaded samples
    (Join-Path $RepoRoot 'data')             # sandbox run dirs + extraction output
    (Join-Path $RepoRoot 'data\sandbox')
) | Select-Object -Unique

Write-Host ''
Write-Host 'SMAHG XDR-DFIR - host hardening for sandbox detonation' -ForegroundColor Cyan
Write-Host ('Repo root : ' + $RepoRoot)
Write-Host ''

# --------------------------------------------------------------------------
# Report current state
# --------------------------------------------------------------------------
$isAdmin = Test-Admin
Write-Host ('Administrator : ' + $isAdmin)

$defender = $null
try { $defender = Get-MpComputerStatus } catch { }
if ($defender) {
    Write-Host ('Real-time protection : ' + $defender.RealTimeProtectionEnabled)
    Write-Host ('Tamper protection    : ' + $defender.IsTamperProtected)
    Write-Host ('Running mode         : ' + $defender.AMRunningMode)
} else {
    Write-Host 'Defender status      : unavailable (no Defender, or no permission)'
}

$existing = @()
if ($isAdmin -and $defender) {
    try { $existing = @((Get-MpPreference).ExclusionPath) } catch { }
}

if ($existing.Count -gt 0) {
    Write-Host ''
    Write-Host 'Current exclusions:' -ForegroundColor DarkGray
    $existing | ForEach-Object { Write-Host ('  - ' + $_) -ForegroundColor DarkGray }
}

$missing = @()
foreach ($t in $targets) {
    if ($existing -contains $t) {
        Write-Host ('  [ok]      ' + $t) -ForegroundColor Green
    } else {
        Write-Host ('  [missing] ' + $t) -ForegroundColor Yellow
        $missing += $t
    }
}

if ($Check) {
    Write-Host ''
    if ($missing.Count -eq 0 -and $isAdmin) {
        Write-Host 'Host is ready: every sandbox directory is excluded.' -ForegroundColor Green
        exit 0
    }
    if (-not $isAdmin) {
        Write-Host 'Cannot verify exclusions without elevation - re-run as Administrator.' -ForegroundColor Yellow
        exit 3
    }
    Write-Host ($missing.Count.ToString() + ' exclusion(s) missing - re-run without -Check to apply.') -ForegroundColor Yellow
    exit 1
}

# --------------------------------------------------------------------------
# Apply
# --------------------------------------------------------------------------
if (-not $isAdmin) {
    Write-Host ''
    Write-Host 'This script must run as Administrator.' -ForegroundColor Red
    Write-Host 'Open PowerShell with "Run as administrator", then re-run it.' -ForegroundColor Red
    exit 3
}

if (-not $defender) {
    Write-Host ''
    Write-Host 'No Defender detected - nothing to exclude. If you use a third-party' -ForegroundColor Yellow
    Write-Host 'AV, add the same directories to *its* exclusion list manually:' -ForegroundColor Yellow
    $targets | ForEach-Object { Write-Host ('  - ' + $_) -ForegroundColor Yellow }
    exit 0
}

Write-Host ''
$added = 0
$failed = @()
foreach ($t in $targets) {
    if ($existing -contains $t) {
        Write-Host ('Already excluded: ' + $t) -ForegroundColor DarkGray
        continue
    }
    try {
        Add-MpPreference -ExclusionPath $t -ErrorAction Stop
        Write-Host ('Excluded: ' + $t) -ForegroundColor Green
        $added++
    } catch {
        Write-Host ('FAILED to exclude ' + $t + ' : ' + $_.Exception.Message) -ForegroundColor Red
        $failed += $t
    }
}

# Verify
Write-Host ''
$now = @()
try { $now = @((Get-MpPreference).ExclusionPath) } catch { }
$stillMissing = @($targets | Where-Object { $now -notcontains $_ })

if ($stillMissing.Count -eq 0) {
    Write-Host ('Done - ' + $added.ToString() + ' exclusion(s) added and verified.') -ForegroundColor Green
    Write-Host 'Re-run a detonation; the sample will now survive long enough to reach the VM.' -ForegroundColor Green
    exit 0
}

Write-Host 'Some exclusions could not be applied.' -ForegroundColor Red
if ($defender.IsTamperProtected) {
    Write-Host ''
    Write-Host 'Tamper Protection is ON, which blocks programmatic changes to exclusions.' -ForegroundColor Yellow
    Write-Host 'Add these paths by hand instead:' -ForegroundColor Yellow
    Write-Host '  Windows Security -> Virus & threat protection ->' -ForegroundColor Yellow
    Write-Host '  Manage settings -> Exclusions -> Add or remove exclusions' -ForegroundColor Yellow
} else {
    Write-Host 'Add these paths by hand in Windows Security -> Exclusions:' -ForegroundColor Yellow
}
$stillMissing | ForEach-Object { Write-Host ('  - ' + $_) -ForegroundColor Yellow }
exit 2
