"""Windows 10 VirtualBox sandbox driver — the flagship enterprise detonation engine.

Lifecycle per run:

    CLEAN SNAPSHOT -> RESTORE -> START VM (headless/gui) -> DEPLOY AGENT
    -> EXECUTE SAMPLE (interactive session for real screenshots)
    -> COLLECT TELEMETRY (process/file/network/registry) -> STOP -> REVERT

Key superpowers over the basic drivers:

  * **Archive iteration** — a `malware.zip` is unpacked *on the host*, then
    every artifact is uploaded and detonated separately (shared VM boot). The
    console sees an `archive_extract` event per entry, then each artifact's own
    process/file/network/registry events, plus per-artifact verdicts — the
    equivalent of Any.run's "ZIP works the whole package" behaviour.
  * **Real screenshots** — the agent is launched through a scheduled task with
    ``/IT`` into the logged-on interactive desktop (auto-logon is configured by
    the provisioner), so ``CopyFromScreen`` captures actual malware UI both
    before and after execution. A direct-SSH fallback degrades gracefully.
  * **Evidence** — raw agent JSON + a merged `evidence.json` and each
    screenshot are persisted into the run directory so the LiveLab console can
    replay/download them; nothing is fabricated.
  * **Revert-on-teardown** — the per-run clone is deleted after every run, so
    persistence/infection never leaks into the next detonation.

Authentication: SSH key (preferred) or sshpass fallback. Uses the OpenSSH
client bundled with Windows 10 and an ed25519 keypair from provisioning
(``data/sandbox/keys/smahg-sandbox``).
"""
from __future__ import annotations

import base64
import ctypes
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable

from ...config import settings, REPO_ROOT
from . import archive as archive_service
from .driver import SandboxDriver
from .local_driver import _artifact_verdict
from .. import sysmon_collector

logger = logging.getLogger("smahg.sandbox.vbox")

# Lifecycle phases streamed to the console while a run is in flight. They are
# emitted as `phase` events so the UI can show "cloning VM / booting / deploying
# agent / executing sample / collecting / teardown" instead of a dead spinner.
PHASES = (
    "queued",
    "cloning",
    "booting",
    "deploying",
    "executing",
    "collecting",
    "teardown",
    "done",
)

# Every per-run clone is named after its run id. The prefix (note the hyphen)
# is what distinguishes a disposable clone from the base image
# ("smahg-win10-base"), and is how startup recovery finds clones orphaned by a
# crashed/killed run.
CLONE_PREFIX = "smahg-win-"

EventSink = Callable[[dict], None]

# ---------------------------------------------------------------------------
# Guest hardening, run over SSH before every detonation.
#
# A stock Windows 10 guest re-enables Defender via Windows Update's servicing
# stack and then quarantines the sample between the transfer and the launch, so
# nothing ever executes. Disabling Windows Update also strips a lot of baseline
# network noise (every DNS event in one measured run pointed at Microsoft
# update/telemetry hosts), which otherwise buries the sample's own behaviour.
#
# NOTE: no Defender cmdlets are used. Calling `Set-MpPreference` starts the
# Defender service when it is stopped (observed RTP flipping False -> True), so
# "disabling" protection that way can turn it on. Registry policy + service
# control have no such side effect.
# ---------------------------------------------------------------------------
_GUEST_HARDEN_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$report = New-Object System.Collections.ArrayList

# 1. Windows Update: the thing that turns Defender back on and floods the
#    telemetry with Microsoft traffic.
foreach ($svc in 'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'DoSvc', 'BITS') {
    try {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Set-Service  -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
        $report.Add("svc:$svc=off") | Out-Null
    } catch { $report.Add("svc:$svc=ERR") | Out-Null }
}

# 2. Defender via policy. Survives a service restart, unlike the UI toggle.
try {
    $k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
    New-Item -Path $k -Force | Out-Null
    New-ItemProperty -Path $k -Name 'DisableAntiSpyware' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $k -Name 'DisableAntiVirus'   -Value 1 -PropertyType DWord -Force | Out-Null
    $rp = Join-Path $k 'Real-Time Protection'
    New-Item -Path $rp -Force | Out-Null
    foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring',
                   'DisableIOAVProtection', 'DisableScriptScanning',
                   'DisableOnAccessProtection') {
        New-ItemProperty -Path $rp -Name $n -Value 1 -PropertyType DWord -Force | Out-Null
    }
    $report.Add('defender-policy=set') | Out-Null
} catch { $report.Add('defender-policy=ERR') | Out-Null }

# 3. Report the resulting state (Get-Service / registry only — no Defender
#    cmdlets, which would start the service we are trying to keep down).
try {
    $wd = (Get-Service -Name WinDefend).Status
    $start = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend' -Name Start).Start
    $report.Add("windefend=$wd/start=$start") | Out-Null
} catch { $report.Add('windefend=unknown') | Out-Null }
try {
    $wu = (Get-Service -Name wuauserv).StartType
    $report.Add("wuauserv=$wu") | Out-Null
} catch { $report.Add('wuauserv=unknown') | Out-Null }

# 4. Prove the sample directory is writable and that files there persist.
try {
    $probe = 'C:\smahg\.persist_probe'
    [IO.File]::WriteAllText($probe, 'x')
    Start-Sleep -Seconds 2
    $ok = Test-Path $probe
    Remove-Item $probe -Force -ErrorAction SilentlyContinue
    $report.Add("persist=$ok") | Out-Null
} catch { $report.Add('persist=ERR') | Out-Null }

($report -join '; ')
"""

# ---------------------------------------------------------------------------
# Anti-evasion: hide VirtualBox artifacts and randomise guest identity.
#
# Malware checks for VM tells (registry keys, MAC OUI, file names, drivers).
# Removing them makes the sandbox look like a real physical machine, which
# prevents the "detect VM -> sleep forever -> do nothing" evasion pattern.
# ---------------------------------------------------------------------------
# Anti-evasion: hide VirtualBox artifacts so the malware cannot detect the
# sandbox.  Every operation is fast (registry deletes, process kills) and
# wrapped in its own try/catch so a single failure never blocks the rest.
#
# Skipped operations that used to cause 120 s+ hangs:
#   * Rename-Computer — needs reboot, blocks indefinitely without one.
#   * takeown / icacls on driver files — slow on live system files.
#   * BIOS registry writes — sometimes locked by WMI.
# ---------------------------------------------------------------------------
_ANTI_EVASION_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$report = New-Object System.Collections.ArrayList

# 1. Hide VirtualBox registry artifacts (fast: just delete keys/properties).
try {
    $vboxKeys = @(
        'HKLM:\HARDWARE\ACPI\DSDT\VBOX__',
        'HKLM:\HARDWARE\ACPI\FADT\VBOX__',
        'HKLM:\HARDWARE\ACPI\RSDT\VBOX__',
        'HKLM:\SOFTWARE\Oracle\VirtualBox Guest Additions',
        'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxGuest',
        'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxMouse',
        'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxService',
        'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxSF',
        'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxTray'
    )
    foreach ($k in $vboxKeys) {
        if (Test-Path $k) {
            Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $report.Add('vbox-registry=hidden') | Out-Null
} catch { $report.Add('vbox-registry=ERR') | Out-Null }

# 2. Remove VBox driver files (try simple delete first — no takeown/icacls).
try {
    $vboxFiles = @(
        'C:\Windows\System32\drivers\VBoxMouse.sys',
        'C:\Windows\System32\drivers\VBoxGuest.sys',
        'C:\Windows\System32\drivers\VBoxSF.sys',
        'C:\Windows\System32\drivers\VBoxVideo.sys',
        'C:\Windows\System32\VBoxTray.exe',
        'C:\Windows\System32\VBoxService.exe',
        'C:\Windows\System32\VBoxControl.exe'
    )
    $removed = 0
    foreach ($f in $vboxFiles) {
        if (Test-Path $f) {
            Remove-Item $f -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path $f)) { $removed++ }
        }
    }
    $report.Add("vbox-files=removed/$removed") | Out-Null
} catch { $report.Add('vbox-files=ERR') | Out-Null }

# 3. Kill VBox processes so they don't show in tasklist.
try {
    foreach ($proc in 'VBoxTray','VBoxService') {
        Get-Process $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
    $report.Add('vbox-procs=killed') | Out-Null
} catch { $report.Add('vbox-procs=ERR') | Out-Null }

# 4. Fake machine GUID (some malware checks for the VBox GUID).
try {
    $fakeGuid = [guid]::NewGuid().ToString()
    Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -Value $fakeGuid -Force
    $report.Add("guid=$fakeGuid") | Out-Null
} catch { $report.Add('guid=ERR') | Out-Null }

($report -join '; ')
"""

# ---------------------------------------------------------------------------
# In-guest PowerShell agent (recorded via scheduled task into the interactive
# desktop session for real screenshots; direct-SSH fallback degrades safely).
# ---------------------------------------------------------------------------
_AGENT_TEMPLATE = r"""
$ErrorActionPreference = 'Continue'
$OutputEncoding = [System.Text.Encoding]::UTF8
$samplePath = '__SAMPLEPATH__'
$outPath    = 'C:\smahg\events.json'
$screenshotBefore = 'C:\smahg\screenshot_before.png'
$screenshotAfter  = 'C:\smahg\screenshot_after.png'
$timeoutMs  = [int](__TIMEOUT__ * 1000)
$events     = New-Object System.Collections.ArrayList
$sevenZip   = 'C:\smahg\7z\7z.exe'
$winrarBundled = 'C:\smahg\winrar\UnRAR.exe'
$winrarGuestPaths = @(
  'C:\Program Files\WinRAR\UnRAR.exe',
  'C:\Program Files (x86)\WinRAR\UnRAR.exe',
  'C:\Program Files\WinRAR\WinRAR.exe',
  'C:\Program Files (x86)\WinRAR\WinRAR.exe'
)
$archivePwdList = @('__ARCHIVE_PASSWORD__'.Split(',')) |
    ForEach-Object { $_.Trim() } | Where-Object { $_ }

# --- Live event stream ------------------------------------------------------
# Every event is appended to C:\smahg\events.jsonl the instant it happens and
# the host polls that file while the agent runs, so extraction and execution
# are visible live. The final events.json still carries the complete record
# (including the post-run scans) and the host deduplicates by `seq`.
$streamPath = 'C:\smahg\events.jsonl'
$script:seq = 0
try { Remove-Item -LiteralPath $streamPath -Force -ErrorAction SilentlyContinue } catch {}
function Write-StreamEvent {
    param([hashtable]$Event, [string]$Artifact = '')
    $script:seq++
    $e = [ordered]@{}
    $e['seq'] = $script:seq
    foreach ($k in @('type','process','pid','parent_pid','command_line','target','severity','confidence','detail')) {
        if ($Event.ContainsKey($k)) { $e[$k] = $Event[$k] }
    }
    if (-not $e.ContainsKey('process')) { $e['process'] = 'agent' }
    if (-not $e.ContainsKey('pid')) { $e['pid'] = 0 }
    if (-not $e.ContainsKey('parent_pid')) { $e['parent_pid'] = 0 }
    if (-not $e.ContainsKey('command_line')) { $e['command_line'] = '' }
    if (-not $e.ContainsKey('target')) { $e['target'] = '' }
    if (-not $e.ContainsKey('severity')) { $e['severity'] = 'INFO' }
    if (-not $e.ContainsKey('confidence')) { $e['confidence'] = 0.8 }
    if (-not $e.ContainsKey('detail')) { $e['detail'] = @{} }
    if ($Artifact) { $e['detail'] = @{ artifact = $Artifact } }
    Add-Content -LiteralPath $streamPath -Value ($e | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction SilentlyContinue
    $events.Add($e) | Out-Null
}
function Resolve-Extractor {
    foreach ($cand in $winrarGuestPaths) {
        if (Test-Path -LiteralPath $cand) { return $cand }
    }
    if (Test-Path -LiteralPath $winrarBundled) { return $winrarBundled }
    if (Test-Path -LiteralPath $sevenZip) { return $sevenZip }
    return ''
}
function Invoke-Extractor {
    param([string]$Extractor, [string]$Src, [string]$Dest, [string]$Password)
    if (-not $Extractor) { return -1 }
    if ($Extractor -eq $sevenZip) {
        $pwdArg = if ($Password) { "-p$Password" } else { '-p' }
        $xargs = @('x', $Src, "-o$Dest", '-y', '-bso0', '-bsp0', $pwdArg)
    } else {
        # WinRAR/UnRAR: `x -o+ -y -p<pw> archive dest\`. Exit 0 ok, 1 warnings,
        # 3 CRC mismatch (often still yields usable files) — treat as success.
        $pwdArg = if ($Password) { "-p$Password" } else { '-p-' }
        $xargs = @('x', '-o+', '-y', $pwdArg, $Src, "$Dest\")
    }
    $p = Start-Process -FilePath $Extractor -ArgumentList $xargs -Wait -NoNewWindow -PassThru
    if ($p.ExitCode -eq 0 -or $p.ExitCode -eq 1 -or $p.ExitCode -eq 3) { return 0 }
    return $p.ExitCode
}
function Start-Artifact {
    param([string]$Path, [string]$Artifact, [string]$WorkDir)
    $ext = [System.IO.Path]::GetExtension($Path).ToLower()
    $shell = $Path
    $xa = $null
    if ($ext -in '.bat','.cmd') {
        $shell = 'cmd.exe'; $xa = @('/c', ('"' + $Path + '"'))
    } elseif ($ext -in '.ps1','.psm1') {
        $shell = 'powershell.exe'; $xa = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$Path)
    } elseif ($ext -in '.js','.jse','.vbs','.vbe','.wsf','.hta') {
        $shell = 'wscript.exe'; $xa = @($Path)
    } elseif ($ext -eq '.msi') {
        $shell = 'msiexec.exe'; $xa = @('/i',$Path,'/qn')
    } elseif ($ext -in '.dll','.ocx') {
        $shell = 'rundll32.exe'; $xa = @($Path)
    } elseif ($ext -in '.doc','.docx','.xls','.xlsx','.ppt','.pptx','.pdf','.rtf','.one','.lnk') {
        $shell = $Path
    }
    try {
        $p = Start-Process -FilePath $shell -ArgumentList $xa -WorkingDirectory $WorkDir -PassThru -ErrorAction Stop
        Write-StreamEvent -Event @{ type = 'process_created'; process = $p.ProcessName; pid = $p.Id; parent_pid = 0; command_line = $Path; severity = 'MEDIUM' } -Artifact $Artifact
        $waited = $p.WaitForExit($timeoutMs)
        if (-not $waited) {
            Write-StreamEvent -Event @{ type = 'process_attempt'; process = $p.ProcessName; pid = $p.Id; target = 'TIMEOUT_KILL'; severity = 'HIGH'; command_line = $Path } -Artifact $Artifact
            try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
        }
        $code = $p.ExitCode
        Write-StreamEvent -Event @{ type = 'process_terminated'; process = $p.ProcessName; pid = $p.Id; target = "exit=$code"; severity = 'INFO'; command_line = $Path } -Artifact $Artifact
        return $code
    } catch {
        Write-StreamEvent -Event @{ type = 'process_attempt'; process = 'unknown'; pid = 0; target = ($_.Exception.Message -replace '\r?\n',' '); severity = 'HIGH'; command_line = $Path } -Artifact $Artifact
        return -1
    }
}

function Take-Screenshot {
    param([string]$Path)
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
        Add-Type -AssemblyName System.Drawing -ErrorAction SilentlyContinue
        $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
        $gfx = [System.Drawing.Graphics]::FromImage($bmp)
        $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
        $gfx.Dispose(); $bmp.Dispose()
        return $true
    } catch { return $false }
}

# --- Pre-execution state snapshot ---------------------------------------------
Take-Screenshot -Path $screenshotBefore

$regBefore = @{}
$persistRegPaths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
)
foreach ($rp in $persistRegPaths) {
  if (Test-Path $rp) {
    Get-ItemProperty -Path $rp -ErrorAction SilentlyContinue | ForEach-Object {
      $_.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
        $regBefore["$rp\$($_.Name)"] = "$($_.Value)"
      }
    }
  }
}

# Baseline auto-start services: a clean Windows already has many, so only the
# ones added (or repointed) during execution count as persistence.
$svcBefore = @{}
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
    ForEach-Object { if ($_.Name) { $svcBefore[$_.Name] = "$($_.PathName)" } }

# Baseline process list: a clean Windows already runs ~100 system processes, so
# only processes that appear *during* execution belong to the sample.
$procBefore = @{}
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    ForEach-Object { if ($null -ne $_.ProcessId) { $procBefore["$($_.ProcessId)"] = $true } }

$baseDirs = @(
  (Join-Path $env:TEMP '*'),
  'C:\Users\smahg\AppData\Roaming\*',
  'C:\Users\smahg\AppData\Local\Temp\*',
  'C:\ProgramData\*'
)
$filesBefore = @()
foreach ($d in $baseDirs) {
  try {
    $filesBefore += Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue -Depth 3 |
        Select-Object FullName, Length, LastWriteTime
  } catch {}
}
if ($filesBefore.Count -gt 2000) { $filesBefore = $filesBefore | Select-Object -First 2000 }
$beforeSet = @{}
foreach ($f in $filesBefore) { $beforeSet["$($f.FullName)"] = $true }

# --- Execute the sample (extension-aware launcher) ---------------------------
$proc = $null; $exitCode = $null
$ext = [System.IO.Path]::GetExtension($samplePath).ToLower()

# Report what is actually on disk before launching. Without this, a missing
# sample surfaces only as Start-Process's opaque "The system cannot find the
# file specified", which is indistinguishable from a launcher bug and hides
# whether the artifact ever arrived.
try {
    $present = Test-Path -LiteralPath $samplePath
    $listing = @(Get-ChildItem -Path 'C:\smahg' -File -ErrorAction SilentlyContinue |
                 ForEach-Object { "$($_.Name):$($_.Length)" }) -join ', '
    $events.Add(@{
        type = 'sample_staged'
        process = 'agent'
        pid = 0
        target = "exists=$present path=$samplePath dir=[$listing]"
        severity = $(if ($present) { 'INFO' } else { 'HIGH' })
    }) | Out-Null
} catch {}

try {
  if ($ext -in '.doc','.docx','.xls','.xlsx','.ppt','.pptx','.pdf','.rtf','.one','.lnk') {
      $proc = Start-Process -FilePath $samplePath -WorkingDirectory 'C:\smahg' -PassThru
  } elseif ($ext -eq '.bat' -or $ext -eq '.cmd') {
      $proc = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', ('"' + $samplePath + '"') -WorkingDirectory 'C:\smahg' -PassThru
  } elseif ($ext -in '.ps1','.psm1') {
      $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',$samplePath -WorkingDirectory 'C:\smahg' -PassThru
  } elseif ($ext -in '.js','.jse','.vbs','.vbe','.wsf','.hta') {
      $proc = Start-Process -FilePath 'wscript.exe' -ArgumentList $samplePath -WorkingDirectory 'C:\smahg' -PassThru
  } elseif ($ext -eq '.msi') {
      $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList '/i', $samplePath, '/qn' -WorkingDirectory 'C:\smahg' -PassThru
  } elseif ($ext -in '.zip','.rar','.7z','.tar','.gz','.tgz','.bz2','.xz','.cab') {
      # In-guest archive extraction — WinRAR/UnRAR (or bundled 7-Zip as the
      # fallback) unpacks the container *inside the VM*, then every artifact is
      # executed. Both extraction and execution are streamed live to the console
      # via Write-StreamEvent, so the analyst watches the unpack happen.
      $dest = 'C:\smahg\expanded'
      if (Test-Path $dest) { Remove-Item $dest -Recurse -Force -ErrorAction SilentlyContinue }
      New-Item -ItemType Directory -Force -Path $dest | Out-Null
      $extractor = Resolve-Extractor
      $toolName = [System.IO.Path]::GetFileName($extractor)
      Write-StreamEvent -Event @{ type = 'archive_extract_started'; process = $toolName; pid = 0; command_line = ('extract ' + $samplePath + ' -> ' + $dest); target = $samplePath; severity = 'INFO' }
      $extractRc = -1
      foreach ($pw in $archivePwdList) {
          $extractRc = Invoke-Extractor -Extractor $extractor -Src $samplePath -Dest $dest -Password $pw
          if ($extractRc -eq 0) { break }
      }
      if ($extractRc -ne 0 -and $ext -eq '.zip') {
          # Fallback to Expand-Archive for plain .zip (no password support).
          try {
              Expand-Archive -LiteralPath $samplePath -DestinationPath $dest -Force -ErrorAction Stop
              $extractRc = 0
          } catch {}
      }
      if ($extractRc -ne 0) {
          Write-StreamEvent -Event @{ type = 'archive_extract_failed'; process = $toolName; pid = 0; target = "extractor exit $extractRc (bad password or unsupported format)"; severity = 'HIGH' }
      }
      $extracted = @(Get-ChildItem -Path $dest -Recurse -File -ErrorAction SilentlyContinue)
      if ($extracted.Count -eq 0) {
          Write-StreamEvent -Event @{ type = 'archive_extract_failed'; process = 'agent'; pid = 0; target = 'archive produced zero files'; severity = 'HIGH' }
      }
      foreach ($f in $extracted) {
          $rel = $f.FullName.Substring($dest.Length + 1)
          Write-StreamEvent -Event @{ type = 'archive_extract'; process = $toolName; pid = 0; command_line = ('WinRAR x ' + $samplePath); target = $rel; severity = 'INFO' } -Artifact $rel
          $code = Start-Artifact -Path $f.FullName -Artifact $rel -WorkDir $dest
          if ($null -ne $code) { $exitCode = $code }
      }
  } else {
      $proc = Start-Process -FilePath $samplePath -WorkingDirectory 'C:\smahg' -PassThru
  }
  if ($proc) {
      Write-StreamEvent -Event @{ type = 'process_created'; process = $proc.ProcessName; pid = $proc.Id; parent_pid = 0; command_line = $samplePath; severity = 'MEDIUM' }
      if (-not $proc.WaitForExit($timeoutMs)) {
          Write-StreamEvent -Event @{ type = 'process_attempt'; process = $proc.ProcessName; pid = $proc.Id; target = 'TIMEOUT_KILL'; severity = 'HIGH'; command_line = $samplePath }
          try { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch {}
      }
      $exitCode = $proc.ExitCode
      Write-StreamEvent -Event @{ type = 'process_terminated'; process = $proc.ProcessName; pid = $proc.Id; target = "exit=$exitCode"; severity = 'INFO'; command_line = $samplePath }
  }
} catch {
  Write-StreamEvent -Event @{ type = 'process_attempt'; process = 'unknown'; pid = 0; target = ($_.Exception.Message -replace '\r?\n',' '); severity = 'HIGH' }
  $exitCode = -1
}

# --- Post-execution observation window (let dropped files / network settle) ---
Start-Sleep -Seconds 3
Take-Screenshot -Path $screenshotAfter

# --- Telemetry: running processes ---------------------------------------------
$suspNames = @('cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','bitsadmin.exe','certutil.exe','curl.exe','wmic.exe','schtasks.exe','reg.exe')
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
  Where-Object { $_.Name -ne 'System' -and $_.Name -ne 'Idle' -and -not $procBefore.ContainsKey("$($_.ProcessId)") } |
  ForEach-Object {
    $sev = if ($suspNames -contains ([string]$_.Name).ToLower()) { 'MEDIUM' } else { 'INFO' }
    $events.Add(@{ type = 'process_created'; process = $_.Name; pid = $_.ProcessId; parent_pid = $_.ParentProcessId; command_line = [string]$_.CommandLine; severity = $sev }) | Out-Null
  }

# --- Telemetry: new/changed files (dropped payloads) ---------------------------
$filesAfter = @()
foreach ($d in $baseDirs) {
  if (Test-Path $d) {
    $filesAfter += Get-ChildItem -Path $d -Recurse -File -ErrorAction SilentlyContinue -Depth 3 |
        Select-Object FullName, Length, LastWriteTime
  }
}
if ($filesAfter.Count -gt 2000) { $filesAfter = $filesAfter | Select-Object -First 2000 }
Compare-Object -ReferenceObject $filesBefore -DifferenceObject $filesAfter -Property FullName |
  ForEach-Object {
    $events.Add(@{ type = 'file_written'; process = 'system'; pid = 0; target = $_.FullName; severity = 'MEDIUM' }) | Out-Null
  }

# Startup / persistence folders
$persistPaths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup',
  "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
)
foreach ($pp in $persistPaths) {
  if (Test-Path $pp) {
    if ($pp -like 'HKLM:\*' -or $pp -like 'HKCU:\*') {
      Get-ItemProperty -Path $pp -ErrorAction SilentlyContinue | ForEach-Object {
        $_.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
          $k = "$pp\$($_.Name)"; $v = "$($_.Value)"
          if ($regBefore[$k] -ne $v) {
            $events.Add(@{ type = 'registry_write'; process = 'system'; pid = 0; target = "$k = $v"; severity = 'HIGH' }) | Out-Null
          }
        }
      }
    } else {
      Get-ChildItem -Path $pp -File -ErrorAction SilentlyContinue | ForEach-Object {
        if (-not $beforeSet.ContainsKey("$($_.FullName)")) {
          $events.Add(@{ type = 'file_written'; process = 'system'; pid = 0; target = $_.FullName; severity = 'HIGH' }) | Out-Null
        }
      }
    }
  }
}

# Newly installed Auto services (persistence vector)
Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
  $prevPath = $svcBefore[$_.Name]
  if ($_.StartMode -eq 'Auto' -and $_.PathName -and ($null -eq $prevPath -or $prevPath -ne $_.PathName)) {
      $events.Add(@{ type = 'registry_write'; process = 'system'; pid = 0; target = "SERVICE:$($_.Name) -> $($_.PathName)"; severity = 'HIGH' }) | Out-Null
  }
}

# --- Telemetry: live network + DNS ----------------------------------------------
try {
  Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | ForEach-Object {
    $events.Add(@{ type = 'network_connect'; process = 'system'; pid = $_.OwningProcess; target = "$($_.RemoteAddress):$($_.RemotePort)"; severity = 'MEDIUM' }) | Out-Null
  }
} catch {}
try {
  Get-DnsClientCache -ErrorAction SilentlyContinue | ForEach-Object {
    $events.Add(@{ type = 'network_dns'; process = 'system'; pid = 0; target = $_.Entry; severity = 'MEDIUM' }) | Out-Null
  }
} catch {}

$result = @{
  exit_code = $exitCode
  started_at = (Get-Date).ToString('o')
  events = $events
  process_count = @($events | Where-Object { $_.type -eq 'process_created' }).Count
  file_event_count = @($events | Where-Object { $_.type -in 'file_written','file_deleted','file_renamed' }).Count
  network_event_count = @($events | Where-Object { $_.type -in 'network_connect','network_send','network_dns' }).Count
  screenshots = @($screenshotBefore, $screenshotAfter) | Where-Object { Test-Path $_ }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -Path $outPath -Encoding UTF8

# --- Cleanup: remove the sample so it does not linger in the VM -----------
try {
    if (Test-Path -LiteralPath $samplePath) { Remove-Item -LiteralPath $samplePath -Force -ErrorAction SilentlyContinue }
    if (Test-Path 'C:\smahg\expanded') { Remove-Item 'C:\smahg\expanded' -Recurse -Force -ErrorAction SilentlyContinue }
} catch {}
"""


# ---------------------------------------------------------------------------
# SSH / SCP helpers (key auth preferred; sshpass fallback)
# ---------------------------------------------------------------------------
def _ssh_key_args() -> list[str]:
    """Build `-i` arguments when an SSH private key is configured."""
    key = settings.sandbox_vm_ssh_key
    if key:
        k = Path(key)
        if not k.is_absolute():
            k = REPO_ROOT / k
        if k.exists():
            return ["-i", str(k)]
    return []


def _ssh_cmd(
    user: str,
    port: int,
    host: str,
    command: str,
    *,
    timeout: int = 30,
    stdin_data: bytes | None = None,
) -> subprocess.CompletedProcess:
    """Run a remote command; key auth first, sshpass fallback.

    `stdin_data` is forwarded to the remote command's standard input, which is
    how a sample is streamed into the guest without ever existing as a file the
    host antivirus can quarantine (see `_push_bytes`).
    """
    key_args = _ssh_key_args()
    use_pass = not key_args and bool(shutil.which("sshpass"))
    base = ["sshpass", "-p", settings.sandbox_vm_guest_pass] if use_pass else []
    # NOTE: `-i` must come *before* the destination. Anything after it is taken
    # as part of the remote command, so ssh would silently fall back to the
    # default identities in ~/.ssh and authentication would fail.
    cmd = base + [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL",
        "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", "-p", str(port),
    ] + key_args + [
        f"{user}@{host}",
        command,
    ]
    return subprocess.run(cmd, capture_output=True, timeout=timeout, input=stdin_data)


def _scp_cmd(
    user: str, port: int, host: str, local: str, remote: str, *,
    upload: bool = True, timeout: int = 90,
) -> subprocess.CompletedProcess:
    """One scp transfer. `timeout` is the caller's, not a constant.

    It used to be hard-coded at 90 s and the callers' arguments were silently
    dropped, so a caller asking for 120 s still got 90 — and on a guest that is
    paging, 90 s is not enough for a transfer that is genuinely progressing.
    """
    key_args = _ssh_key_args()
    use_pass = not key_args and bool(shutil.which("sshpass"))
    base = ["scp", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=NUL", "-P", str(port)]
    if use_pass:
        base = ["sshpass", "-p", settings.sandbox_vm_guest_pass] + base
    if upload:
        return subprocess.run(base + key_args + [local, f"{user}@{host}:{remote}"], capture_output=True, timeout=timeout)
    return subprocess.run(base + key_args + [f"{user}@{host}:{remote}", local], capture_output=True, timeout=timeout)


# Beyond this, base64 staging is too memory-hungry to be a sensible fallback.
_MAX_STDIN_PUSH_BYTES = 256 * 1024 * 1024

# How many times to re-attempt pulling the in-guest telemetry file. The guest
# can reboot mid-run under memory pressure; sshd is back within ~a minute and
# the evidence is still on disk, so a few spaced retries recover the whole run.
_PULL_ATTEMPTS = 8


#: VirtualBox `VMState` values that mean the guest is still on its way up.
#: Anything else (`poweroff`, `aborted`, `gurumeditation`, `saved`) is a VM that
#: will never answer SSH, however long the boot wait is.
_VM_ALIVE_STATES = frozenset({"running", "starting", "restoring", "saving", "restoring-snapshot"})

#: How often `_wait_guest` asks VirtualBox whether the VM is still alive. One
#: `showvminfo` every 30 s is negligible next to a 420 s wait, and it turns a
#: dead VM into a diagnosis in half a minute instead of seven.
_GUEST_STATE_CHECK_SECONDS = 30.0


class _GuestPrepBudget:
    """One wall-clock budget shared by every guest-preparation step.

    Per-step caps alone cannot bound the preparation phase. On a host that is
    short of memory the guest pages, and then a *healthy* guest exceeds a
    generous constant on hardening, and again on anti-evasion, and again on each
    of seven transfers — the sum is minutes, and `reconcile_abandoned()` sees a
    run that is working perfectly and calls it abandoned.

    So: each step asks for its own generous cap, and gets whatever is left of
    the phase. A step that starts with nothing left gets a token second rather
    than a negative timeout, so it fails fast and visibly instead of raising
    `ValueError` out of `subprocess.run`.

    Not a `threading`-safe object and not meant to be: preparation is strictly
    sequential inside one run.
    """

    def __init__(self, total: float) -> None:
        self._total = float(total)
        self._t0 = time.monotonic()

    @property
    def remaining(self) -> float:
        return self._total - (time.monotonic() - self._t0)

    def step(self, cap: float | None = None) -> float:
        """The timeout for one step: `cap` seconds, or the phase remainder."""
        want = float(cap if cap is not None else self._total)
        return max(1.0, min(want, self.remaining))


def _push_file_via_base64(
    user: str, port: int, local: Path, remote_win_path: str, timeout: float,
) -> tuple[bool, str]:
    """Transfer a file by staging it as base64 text and decoding in the guest.

    `scp` has to open the local file itself, and a freshly-extracted sample can
    be refused read access ("scp: open local ...: Permission denied") even
    though Python reads it fine — host security software quarantines/locks the
    just-written executable. A base64 copy is plain text, which scp happily
    transfers, and the guest decodes it back to the original bytes.

    `timeout` bounds the *transfer*, and is passed to the staging `scp` as well
    as to the decode. It used not to be: the `_scp_cmd` call here omitted it and
    silently took the 90 s default, which is the same dropped-argument defect
    `_scp_cmd`'s own docstring describes — a caller asking for more got less,
    and the two halves of one logical push were bounded by two unrelated
    numbers.

    Returns (ok, note).
    """
    try:
        payload = base64.b64encode(local.read_bytes())
    except OSError as exc:
        return False, f"could not read {local}: {exc}"

    staged = local.with_name(local.name + ".b64")
    try:
        staged.write_bytes(payload)
    except OSError as exc:
        return False, f"could not stage base64 payload: {exc}"

    try:
        res = _scp_cmd(user, port, "127.0.0.1", str(staged), "C:/smahg/payload.b64",
                       upload=True, timeout=timeout)
        if res.returncode != 0:
            return False, f"base64 transfer failed: {_proc_err(res)}"

        ps = (
            "[IO.File]::WriteAllBytes("
            f"'{remote_win_path}',"
            "[Convert]::FromBase64String([IO.File]::ReadAllText('C:\\smahg\\payload.b64'))"
            ")"
        )
        dec = _ssh_cmd(user, port, "127.0.0.1",
                       f'powershell.exe -NoProfile -NonInteractive -Command "{ps}"',
                       timeout=timeout)
        if dec.returncode != 0:
            return False, f"base64 decode in guest failed: {_proc_err(dec)}"
        return True, "base64"
    finally:
        try:
            staged.unlink()
        except OSError:
            pass


def _push_file(
    user: str, port: int, local: Path, remote_win_path: str, timeout: float = 120,
) -> tuple[bool, str]:
    """Copy a local file into the guest, with a base64 fallback.

    Returns (ok, note). The fallback exists because `scp` can be refused read
    access to a just-written sample by host security software, which used to
    look exactly like "the sample never reached the VM".

    A **timeout** also falls through to the fallback, which it did not before:
    `subprocess.run(..., timeout=)` raises rather than returning, so the
    documented fallback was reachable only on a non-zero exit — and on a guest
    that is paging, the way scp fails is precisely by timing out. The transfer
    was then reported as a hard failure and took the run with it.

    **`timeout` bounds the whole push, not each attempt.** Two attempts at
    `timeout` seconds each is three times the budget the caller asked for, which
    made the caller's number — and therefore the run ceiling computed from it —
    meaningless. The base64 fallback now gets what is *left* after scp.
    """
    deadline = time.monotonic() + float(timeout)
    try:
        res = _scp_cmd(
            user, port, "127.0.0.1", str(local),
            remote_win_path.replace("\\", "/"), upload=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        scp_err = f"scp timed out after {timeout:g}s"
    else:
        if res.returncode == 0:
            return True, "scp"
        scp_err = _proc_err(res)

    left = max(1.0, deadline - time.monotonic())
    if local.stat().st_size > _MAX_STDIN_PUSH_BYTES:
        return False, f"scp failed ({scp_err}); file too large for the base64 fallback"

    ok, note = _push_file_via_base64(user, port, local, remote_win_path, left)
    if ok:
        logger.info("pushed %s as base64 (scp was refused: %s)", local.name, scp_err[:120])
        return True, "base64"
    return False, f"scp failed ({scp_err}); base64 fallback failed ({note})"


def _pull_file(
    user: str,
    port: int,
    remote_win_path: str,
    local: Path,
    *,
    attempts: int = 1,
    delay: float = 0.0,
) -> tuple[bool, str]:
    """Download a file from the guest, optionally retrying transient failures.

    A Windows guest under memory pressure can reboot or restart sshd mid-run,
    which surfaces as ``ssh: connect to host 127.0.0.1 port 2222: Connection
    refused``. That is transient — the telemetry file is still on the clone's
    disk and comes back when sshd does. A single attempt therefore threw away a
    whole run's evidence, so the retrieval retries with a widening gap.

    Returns (ok, last_error).
    """
    last = ""
    total = max(1, attempts)
    for attempt in range(1, total + 1):
        try:
            if local.exists():
                local.unlink()
        except OSError:
            pass
        try:
            res = _scp_cmd(user, port, "127.0.0.1", str(local), remote_win_path, upload=False)
        except Exception as exc:  # noqa: BLE001 - a timeout must not abort the retry loop
            last = str(exc)
        else:
            if res.returncode == 0 and local.exists() and local.stat().st_size > 0:
                return True, ""
            last = _proc_err(res)
        if attempt < total:
            logger.info(
                "retrieving %s failed (attempt %d/%d): %s — retrying in %.0fs",
                remote_win_path, attempt, total, last, delay * attempt,
            )
            time.sleep(delay * attempt)
    return False, last


def _ps_command(script: str) -> str:
    """Build a remote PowerShell invocation that survives the cmd.exe hop.

    Windows OpenSSH runs remote commands through ``cmd.exe``, which mangles a
    script passed with ``-Command "..."``: a script containing ``$i``/``$o``
    arrives as ``=[Console]::OpenStandardInput();...`` with every variable name
    stripped, so the command silently does nothing and the SSH call blocks until
    it times out.

    ``-EncodedCommand`` takes base64-encoded UTF-16LE and contains no shell
    metacharacters, so it passes through untouched — unless the payload exceeds
    ``cmd.exe``'s 8 191-character limit, in which case the remote side rejects
    it with "The command line is too long."

    For scripts that exceed the limit, use ``_ps_file_command`` instead: the
    script is pushed as a ``.ps1`` file and executed from disk, which has no
    command-line length constraint.
    """
    payload = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {payload}"


def _ps_file_command(script: str, remote_path: str) -> str:
    """Return the command to run a script file that was pushed to the guest.

    Use when ``_ps_command`` would exceed ``cmd.exe``'s 8 191-character limit.
    The caller must first push the script to *remote_path* via ``_push_file``.

    The path is intentionally left unquoted: SSH passes the command through
    ``cmd.exe`` which adds its own quoting layer, and the double-escaping
    produces ``''C:\\path''`` which PowerShell rejects as an invalid path.
    """
    return f"powershell.exe -NoProfile -NoLogo -ExecutionPolicy Bypass -File {remote_path}"


def _guest_file_size(user: str, port: int, remote_win_path: str) -> int | None:
    """Size of a file inside the guest, or None when it cannot be read."""
    safe = remote_win_path.replace("'", "''")
    try:
        res = _ssh_cmd(
            user, port, "127.0.0.1",
            _ps_command(f"(Get-Item -LiteralPath '{safe}' -ErrorAction Stop).Length"),
            timeout=60,
        )
    except Exception:  # noqa: BLE001
        return None
    if res.returncode != 0:
        return None
    m = re.search(r"\d+", res.stdout.decode(errors="ignore"))
    return int(m.group(0)) if m else None


# Measured throughput of the SSH-stdin transfer path on a 2 GB guest
# (~3 KB/s, dominated by the guest-side read loop). Used only to size the
# timeout; the transfer is verified by byte count, never by timing.
_STREAM_BYTES_PER_SECOND = 3000


def _push_bytes(
    user: str, port: int, data: bytes, remote_win_path: str, *, timeout: int | None = None
) -> tuple[bool, str]:
    """Stream bytes straight into the guest over SSH stdin.

    This is the fallback transfer path, used when the host antivirus has
    quarantined the extracted sample so `scp` cannot open it. Encoding the
    payload does not help: Defender inspects the decoded contents of base64
    containers and removes those too. A stream never exists as a file for the
    scanner to find, so it arrives regardless of how the host is configured.

    Two hard-won details:

    * **Read an exact byte count, not to end-of-stream.** The ssh channel on
      this host never delivers EOF to the guest process, so a `CopyTo`-style
      reader blocks forever *after* every byte has already arrived — the
      transfer succeeds and then hangs for the full timeout.
    * **Verify by size, and treat a timeout as success when the size matches.**
      The channel can fail to close even with an exact-count read, so the byte
      count is the only trustworthy signal.

    Returns (ok, note).
    """
    if not data:
        return False, "nothing to send"
    total = len(data)
    if timeout is None:
        timeout = max(90, min(1800, 60 + total // _STREAM_BYTES_PER_SECOND))

    safe = remote_win_path.replace("'", "''")
    ps = (
        "$i=[Console]::OpenStandardInput();"
        f"$n={total};"
        "$b=New-Object byte[] 65536;"
        f"$o=[IO.File]::Create('{safe}');"
        "$left=$n;"
        "while($left -gt 0){"
        "$r=$i.Read($b,0,[Math]::Min($b.Length,$left));"
        "if($r -le 0){break};"
        "$o.Write($b,0,$r);"
        "$left-=$r};"
        "$o.Flush();$o.Close()"
    )

    timed_out = False
    try:
        res = _ssh_cmd(
            user, port, "127.0.0.1", _ps_command(ps), timeout=timeout, stdin_data=data
        )
    except subprocess.TimeoutExpired:
        timed_out = True
    else:
        if res.returncode != 0:
            return False, f"streaming the sample into the guest failed: {_proc_err(res)}"

    got = _guest_file_size(user, port, remote_win_path)
    if got is None:
        if timed_out:
            return False, f"streaming {total} bytes into the guest timed out after {timeout}s"
        logger.debug("could not verify %s after streaming", remote_win_path)
        return True, "stream"
    if got != total:
        return False, f"stream truncated in the guest: sent {total} bytes, guest has {got}"
    if timed_out:
        logger.info("stream of %d bytes completed but the ssh channel did not close", total)
    return True, "stream"


def _find_vboxmanage() -> str | None:
    """Locate VBoxManage on Windows hosts (not on PATH by default)."""
    candidates = [
        shutil.which("VBoxManage"),
        r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
        r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
    ]
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


# ---------------------------------------------------------------------------
# Archive iteration (host side) — the "malware.zip works the whole package" flow.
#
# Unpacking now lives in `archive.py`, which understands password-protected
# containers (AES-256 zips with the password `infected`, 7z, rar, tar). The old
# implementation here used stdlib `zipfile` with no password, so an encrypted
# `malware.zip` — i.e. almost every sample from MalwareBazaar/VT — silently
# yielded zero artifacts and the ZIP itself was "detonated" as a file, which
# cannot execute. See `archive.extract()`.
# ---------------------------------------------------------------------------


class WindowsVBoxDriver(SandboxDriver):
    name = "vbox-win10"
    description = "Disposable Windows 10 VM (VirtualBox) with PowerShell agent telemetry, archive iteration, real screenshots"

    def available(self) -> tuple[bool, str]:
        if not _find_vboxmanage():
            return False, "VBoxManage not found on this host"
        base = self._resolve_base_vm()
        if base is None:
            return False, (
                "Windows 10 base image not provisioned yet — run "
                "infrastructure\\sandbox\\setup-win10-vm.ps1 -IsoPath <win10.iso>"
            )
        ok, reason = self._vm_provisioned(base)
        if not ok:
            return False, reason
        key_path = settings.sandbox_vm_ssh_key
        if key_path and not Path(key_path).is_absolute():
            key_path = str(REPO_ROOT / key_path)
        has_key = bool(key_path) and Path(key_path).exists()
        has_sshpass = bool(shutil.which("sshpass"))
        if not has_key and not has_sshpass:
            return False, "neither SSH key (SANDBOX_VM_SSH_KEY) nor sshpass found"
        auth = "SSH key" if has_key else "sshpass"
        return True, f"Windows 10 VBox ready ({auth}, base VM {base}, snapshot smahg-clean)"

    def _vm_provisioned(self, vm_name: str) -> tuple[bool, str]:
        """Confirm the base VM is genuinely usable for detonation.

        Guards against the status endpoint claiming a Windows backend is ready
        when the unattended install never wrote an OS to disk (a common failure
        on memory-constrained hosts): the VM must have a real multi-GB disk
        image attached *and* the ``smahg-clean`` snapshot the driver reverts to.
        Snapshot diffs are thin, so the parent chain is followed when needed.
        """
        vbox = _find_vboxmanage()
        try:
            snap = subprocess.run(
                [vbox, "snapshot", vm_name, "list", "--machinereadable"],
                capture_output=True, timeout=30, text=True,
            )
        except Exception as exc:  # noqa: BLE001
            return False, f"could not list VM snapshots: {exc}"
        if snap.returncode != 0 or "smahg-clean" not in snap.stdout:
            return False, (
                f"base VM '{vm_name}' has no 'smahg-clean' snapshot yet — the "
                "autounattend Windows install must finish and "
                "infrastructure\\sandbox\\setup-win10-vm.ps1 must take the snapshot"
            )

        disks: list[str] = []
        try:
            info = subprocess.run(
                [vbox, "showvminfo", vm_name, "--machinereadable"],
                capture_output=True, timeout=30, text=True, check=True,
            )
            for line in info.stdout.splitlines():
                m = re.search(r'="([^"]*\.(?:vdi|vhd|vhdx|vmdk|qcow2?))"\s*$', line, re.I)
                if m:
                    disks.append(m.group(1))
        except Exception:  # noqa: BLE001
            pass
        base = settings.sandbox_vm_base_image
        if base:
            p = Path(base)
            if not p.is_absolute():
                p = REPO_ROOT / p
            disks.append(str(p))
        if not disks:
            return False, f"base VM '{vm_name}' has no attached disk image"

        min_bytes = 1_500_000_000  # 1.5 GB — an installed Windows starts here
        seen: set[str] = set()
        for disk in disks:
            if disk.lower() in seen:
                continue
            seen.add(disk.lower())
            if self._disk_real_bytes(vbox, disk) >= min_bytes:
                return True, "provisioned"
        return False, (
            f"base VM '{vm_name}' has OS disks but none held a real Windows "
            "install (all placeholder-sized). Run "
            "infrastructure\\sandbox\\setup-win10-vm.ps1 to install + snapshot it."
        )

    def _disk_real_bytes(self, vbox: str, path: str) -> int:
        """Return the on-disk byte size of a VDI chain (following snapshots)."""
        visited: set[str] = set()
        cur = path
        for _ in range(6):
            try:
                size = Path(cur).stat().st_size
            except OSError:
                size = 0
            if size >= 1_500_000_000:  # big enough already — stop early
                return size
            if cur.lower() in visited:
                return 0
            visited.add(cur.lower())
            try:
                res = subprocess.run(
                    [vbox, "showhdinfo", cur], capture_output=True, timeout=30, text=True,
                )
            except Exception:  # noqa: BLE001
                return 0
            if res.returncode != 0:
                return 0
            parent_uuid = ""
            for ln in res.stdout.splitlines():
                if ln.lower().startswith("parent uuid:"):
                    val = ln.split(":", 1)[1].strip().strip('"')
                    if val.lower() not in ("", "base", "none"):
                        parent_uuid = val
                    break
            if not parent_uuid:
                return size
            try:
                mres = subprocess.run(
                    [vbox, "showmediuminfo", parent_uuid],
                    capture_output=True, timeout=30, text=True,
                )
            except Exception:  # noqa: BLE001
                return size
            loc = ""
            for ln in (mres.stdout or "").splitlines():
                if ln.lower().startswith("location:"):
                    loc = ln.split(":", 1)[1].strip().strip('"')
                    break
            if not loc:
                return size
            cur = loc
        return 0

    def _base_vm_candidates(self) -> list[str]:
        """Names the base VM might be registered under, most likely first."""
        candidates: list[str] = []
        base = settings.sandbox_vm_base_image
        if base:
            p = Path(base)
            if not p.is_absolute():
                p = REPO_ROOT / p
            candidates.append(p.stem)
            if p.exists():
                candidates.insert(0, p.stem)  # file exists — strongest signal
        if settings.sandbox_vm_name:
            candidates.append(settings.sandbox_vm_name)
        return list(dict.fromkeys(candidates))  # dedupe, keep order

    def _registered_vm_names(self) -> list[str] | None:
        """Every VM VirtualBox has registered, or `None` if it could not be asked.

        `None` and `[]` are different answers and the callers depend on it: the
        first means "no idea", the second means "genuinely nothing is
        registered". Collapsing them is how `SBX-2026-000085` came to report
        "Windows 10 base VM not registered" after **3 seconds**, while
        `VBoxManage list vms` listed it the entire time — a transient VBoxSVC
        lock from the previous run's teardown, reported as a missing VM and
        pointing the operator at a setup script that had nothing to do.
        """
        try:
            res = self._vboxmanage("list", "vms", timeout=60)
        except Exception:  # noqa: BLE001
            logger.debug("could not list registered VMs", exc_info=True)
            return None
        if res.returncode != 0:
            return None
        names: list[str] = []
        for line in res.stdout.decode(errors="ignore").splitlines():
            m = re.match(r'^"([^"]+)"\s+\{', line.strip())
            if m:
                names.append(m.group(1))
        return names

    def _resolve_base_vm(self) -> str | None:
        """Return the registered VirtualBox VM name to clone from, or None.

        The base can be expressed either as a registered VM name (preferred —
        the driver clones it with `clonevm <name>`) or as a path to its disk
        image, whose stem must match the registered VM.
        """
        candidates = self._base_vm_candidates()
        registered = self._registered_vm_names()
        if registered is not None:
            # One cheap call, and authoritative. Asking `showvminfo` about each
            # candidate in turn made an unanswerable question look like a
            # negative answer.
            for name in candidates:
                if name in registered:
                    return name
            return None
        # Could not enumerate; fall back to asking about each candidate directly.
        for name in candidates:
            try:
                res = self._vboxmanage("showvminfo", name, "--machinereadable", timeout=20)
                if res.returncode == 0 and b"VMState=" in res.stdout:
                    return name
            except Exception:  # noqa: BLE001
                continue
        return None

    def detonate(
        self,
        run_dir: Path,
        sample_path: Path,
        filename: str,
        mime_type: str,
        timeout: int,
        isolated: bool,
        on_event=None,
        on_phase=None,
    ) -> dict:
        """Full detonation lifecycle with archive iteration and live streaming.

        Archive packages are unpacked on the host — **including
        password-protected ones** (see `archive.py`) — and every artifact is
        pushed into the *same* booted Windows VM and detonated under the agent.
        The console sees `archive_extract` events, then each artifact's own
        behavior, verdict, screenshots and a screen recording.

        Live experience: lifecycle phases (`cloning` → `booting` → `deploying`
        → `executing` → `collecting` → `teardown`) are pushed through
        `on_phase`, telemetry through `on_event`, and while the sample runs a
        host-side framebuffer sampler pushes periodic `screen_frame` events so
        the analyst watches the desktop, not a spinner.
        """
        run_dir.mkdir(parents=True, exist_ok=True)
        vm_name = f"{CLONE_PREFIX}{run_dir.name}"
        port = settings.sandbox_vm_host_port
        user = settings.sandbox_vm_guest_user
        started = time.monotonic()
        all_events: list[dict] = []
        all_raw: list[str] = []
        screenshots: list[str] = []
        artifacts: list[dict] = []
        error = ""
        last_exit: int | None = None
        video = ""

        sink_failed = False

        def _emit(ev: dict) -> None:
            """Record + stream one event. A failing sink never kills the run."""
            nonlocal sink_failed
            ev.setdefault("source", "sandbox")
            ev.setdefault("timestamp", _iso_now())
            all_events.append(ev)
            if on_event is not None:
                try:
                    on_event(ev)
                except Exception:  # noqa: BLE001 - streaming must never break a run
                    # A broken sink silently degrades the whole selling point of
                    # this driver (a live console), so say so once, loudly.
                    if not sink_failed:
                        sink_failed = True
                        logger.warning(
                            "live event sink failed — telemetry will only be "
                            "persisted in a batch at the end of the run",
                            exc_info=True,
                        )

        def _phase(name: str, **extra) -> None:
            if on_phase is not None:
                try:
                    on_phase(name, **extra)
                except Exception:  # noqa: BLE001
                    logger.debug("phase sink failed", exc_info=True)

        _phase("queued", sample=filename)

        # ---- 1. Unpack the container ------------------------------------------
        # The host-side parser builds the *manifest* (artifact names / hashes /
        # sizes) that feeds the report table. In the modern path
        # (`sandbox_archive_extract_in_guest`, default) the archive itself is
        # pushed into the VM and WinRAR/UnRAR extracts it there, streaming the
        # unpack and every execution live. The host manifest is still used for
        # the per-artifact report; when the host cannot crack the container we
        # still detonate it — the guest tries the whole candidate password list.
        result = None
        manifest_units: list[dict] = []
        units: list[dict] = [
            {
                "path": sample_path,
                "rel": Path(filename).name,
                "aid": "0",
                "sha256": "",
                "size": 0,
                "data": None,
                "container": False,
            }
        ]
        is_archive = sample_path.exists() and archive_service.is_archive(sample_path)
        in_guest_extract = bool(
            settings.sandbox_archive_extract_in_guest and is_archive
        )
        if is_archive:
            result = archive_service.extract(sample_path, run_dir / "artifacts")
            if result.units:
                manifest_units = [
                    {
                        "path": u.path,
                        "rel": u.rel,
                        "aid": f"a{i}",
                        "sha256": u.sha256,
                        "size": u.size,
                        "data": u.data,
                    }
                    for i, u in enumerate(result.units, start=1)
                ]
                for u in result.units:
                    _emit(
                        {
                            "event_type": "archive_extract",
                            "process": filename,
                            "pid": None,
                            "parent_pid": None,
                            "command_line": "",
                            "target": u.rel,
                            "severity": "INFO",
                            "confidence": 1.0,
                            "detail": {
                                "container": result.container,
                                "source": u.source,
                                "size": u.size,
                                "sha256": u.sha256,
                                "encrypted": result.encrypted,
                                "password": result.password,
                                "host_extract": True,
                            },
                        }
                    )
            elif not in_guest_extract:
                # Classic failure path: the host must unpack because the guest
                # will not be asked to. An encrypted zip with no working
                # password used to yield zero artifacts and the .zip itself was
                # "executed" (which does nothing) — now it is a clear failure.
                error = f"archive extraction failed: {result.error}"
                _emit(
                    {
                        "event_type": "archive_extract_failed",
                        "process": filename,
                        "pid": None,
                        "parent_pid": None,
                        "command_line": "",
                        "target": Path(filename).name,
                        "severity": "HIGH",
                        "confidence": 1.0,
                        "detail": {
                            "container": result.container,
                            "encrypted": result.encrypted,
                            "entries_seen": result.entries_seen,
                            "entries_skipped": result.entries_skipped,
                            "error": result.error,
                            "notes": result.notes,
                            "hint": (
                                "set SANDBOX_ARCHIVE_PASSWORD to the archive password "
                                "(MalwareBazaar/VT samples use 'infected')"
                            ),
                        },
                    }
                )
                _phase("done", ok=False, error=error)
                return {
                    "exit_code": None,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                    "vm_name": "",
                    "raw_log": "",
                    "events": all_events,
                    "screenshots": [],
                    "video": "",
                    "artifacts": None,
                    "error": error,
                }

            elif not result.units:
                # The host could not read/crack the container, but the guest
                # will still try with WinRAR and its candidate password list.
                _emit(
                    {
                        "event_type": "archive_extract_failed",
                        "process": filename,
                        "pid": None,
                        "parent_pid": None,
                        "command_line": "",
                        "target": Path(filename).name,
                        "severity": "WARN",
                        "confidence": 0.5,
                        "detail": {
                            "container": result.container,
                            "encrypted": result.encrypted,
                            "error": result.error,
                            "note": "host manifest unavailable — WinRAR in the guest will attempt extraction",
                        },
                    }
                )

            if in_guest_extract:
                # Push the container as-is; the in-guest agent extracts with
                # WinRAR/UnRAR (password-aware) and executes every artifact —
                # all streamed live, satisfying the "watch the unpack happen"
                # workflow. The host manifest still feeds the report table.
                units = [
                    {
                        "path": sample_path,
                        "rel": Path(filename).name,
                        "aid": "0",
                        "sha256": "",
                        "size": sample_path.stat().st_size if sample_path.exists() else 0,
                        "data": None,
                        "container": True,
                    }
                ]
            else:
                # Classic per-artifact flow: each extracted file is pushed and
                # detonated through its own agent pass.
                units = manifest_units or units

        # ---- 2. VM lifecycle -------------------------------------------------
        sampler: "_FrameSampler | None" = None
        pcap_path = run_dir / "capture.pcap"
        memory_path = run_dir / "memory.dmp"
        vrde_port = port + 1000  # e.g. 2222 -> 3222
        try:
            _phase("cloning", vm=vm_name)
            self._clone_vm(vm_name)
            # Order matters: restoring the snapshot rewinds the VM's *settings*
            # too (snapshots capture the machine config), which would wipe the
            # NAT port-forward we are about to add. Restore first, then wire the
            # network — otherwise SSH is unreachable and every run dies after
            # the guest-wait timeout with "SSH did not come up in time".
            self._restore_snapshot(vm_name)
            # Also after the restore: a snapshot captures the machine config, so
            # any resource change made before it would simply be rewound.
            self._configure_resources(vm_name)
            self._configure_network(vm_name, port, isolated)
            self._start_vrde(vm_name, vrde_port)
            self._start_pcap(vm_name, pcap_path)
            # Before booting: a guest the host cannot back will burn the entire
            # boot timeout and then report a misleading SSH failure. The clone
            # is linked and cheap, so failing here costs seconds.
            self._preflight_host_memory(vm_name)
            _phase("booting", vm=vm_name)
            self._boot(vm_name)
            # Boot wait is decoupled from the sample execution timeout: a
            # Windows 10 clone needs 3-6 minutes to boot and bring up sshd,
            # while `timeout` is only the *sample's* execution budget (60s
            # by default). Tying them together aborted healthy boots.
            self._wait_guest(port, user, timeout=settings.sandbox_vm_boot_wait_seconds,
                             vm_name=vm_name)
            _phase("deploying", vm=vm_name)
            # One budget for the whole preparation phase. Per-step caps alone
            # cannot bound it — a paging guest can exceed a generous constant on
            # every step in turn — and `run_ceiling_seconds()` has to be able to
            # name the total without enumerating how many steps the code happens
            # to make today.
            prep = _GuestPrepBudget(settings.sandbox_guest_prep_budget_seconds)
            self._prepare_guest(port, user, prep)
            harden_report = self._harden_guest(port, user, prep)
            _emit(
                {
                    "event_type": "guest_hardened",
                    "process": "driver",
                    "pid": None,
                    "parent_pid": None,
                    "command_line": "",
                    "target": harden_report,
                    "severity": "INFO",
                    "confidence": 1.0,
                    "detail": {"stage": "pre-detonation"},
                }
            )

            # Anti-evasion: hide VM artifacts before the sample can inspect them.
            evasion_report = self._anti_evasion(port, user, prep)
            _emit(
                {
                    "event_type": "anti_evasion",
                    "process": "driver",
                    "pid": None,
                    "parent_pid": None,
                    "command_line": "",
                    "target": evasion_report,
                    "severity": "INFO",
                    "confidence": 1.0,
                    "detail": {"stage": "pre-detonation"},
                }
            )

            # Sysmon — highest-signal Windows telemetry. Installed on first boot
            # (idempotent check inside the command). On subsequent runs the service
            # already exists and this is a quick no-op.
            if sysmon_collector.is_available():
                try:
                    # Push the installer and config to the guest via SCP.
                    # The old base64-inline approach no longer works because
                    # Sysmon64.exe is >3 MB and the encoded script exceeds
                    # cmd.exe's 8 191-char limit.
                    for local_f, remote_f in [
                        (sysmon_collector._SYSMON_EXE, sysmon_collector._GUEST_SYSMON_EXE),
                        (sysmon_collector._SYSMON_CONFIG, sysmon_collector._GUEST_SYSMON_CONFIG),
                    ]:
                        # Create the destination directory *through PowerShell*.
                        # This used to be a bare `if(-not (Test-Path ...)){New-Item
                        # ...}` handed straight to `_ssh_cmd` — but Windows OpenSSH
                        # gives remote commands to cmd.exe, which cannot parse it.
                        # The command failed and, because `_ssh_cmd`'s return code
                        # was not checked, said nothing; the following scp then
                        # reported `dest open "C:/smahg/sysmon/Sysmon64.exe": No
                        # such file or directory` and the base64 fallback `Could
                        # not find a part of the path`. Both read like a missing
                        # *local* file, so Sysmon was simply never installed on a
                        # fresh guest and its telemetry was silently absent.
                        guest_dir = Path(remote_f).parent.as_posix()
                        mk = _ssh_cmd(
                            user, port, "127.0.0.1",
                            _ps_command(
                                f"New-Item -ItemType Directory -Force -Path '{guest_dir}'"
                                " | Out-Null"
                            ),
                            timeout=30,
                        )
                        if mk.returncode != 0:
                            logger.warning(
                                "sysmon: could not create %s in the guest: %s",
                                guest_dir, _proc_err(mk),
                            )
                            raise RuntimeError(f"mkdir {guest_dir}")
                        ok, note = _push_file(
                            user, port, local_f, remote_f,
                            timeout=prep.step(settings.sandbox_guest_setup_timeout_seconds),
                        )
                        if not ok:
                            logger.warning("sysmon push %s failed: %s", local_f.name, note)
                            raise RuntimeError(f"push {local_f.name}: {note}")
                    _ssh_cmd(
                        user, port, "127.0.0.1",
                        _ps_command(sysmon_collector.install_command()),
                        timeout=120,
                    )
                except Exception:
                    logger.debug("sysmon install best-effort failed", exc_info=True)

            if settings.sandbox_record_video:
                video = self._start_recording(vm_name, run_dir)

            # Sample the framebuffer host-side so the console shows the live
            # desktop and we always end up with screenshots — even if the
            # in-guest agent cannot grab them itself.
            sampler = _FrameSampler(self, vm_name, run_dir, _emit)
            sampler.start()

            _phase("executing", vm=vm_name, artifacts=len(units))
            for unit in units:
                art_events, art_raw, shots, exit_code = _detonate_unit(
                    self,
                    run_dir,
                    vm_name,
                    port,
                    user,
                    timeout,
                    unit["path"],
                    unit["aid"],
                    Path(unit["rel"]).name,
                    on_event=_emit,
                    on_phase=_phase,
                    payload=unit.get("data"),
                    archive_password=getattr(result, 'password', None) or "",
                    extract_in_guest=bool(unit.get("container")),
                    prep=prep,
                )
                all_raw.append(art_raw)
                screenshots.extend(shots)
                if exit_code is not None:
                    last_exit = exit_code
                if unit["aid"] != "0":
                    verdict, score, evidence = _artifact_verdict(
                        art_events, Path(unit["rel"]).suffix or "unknown", "", []
                    )
                    artifacts.append(
                        {
                            "name": unit["rel"],
                            "size": unit["size"] or unit["path"].stat().st_size,
                            "file_type": Path(unit["rel"]).suffix or "unknown",
                            "executable": True,
                            "skipped": False,
                            "reason": "",
                            "sha256": unit["sha256"],
                            "event_count": len(art_events),
                            "verdict": verdict,
                            "score": score,
                            "evidence": evidence,
                        }
                    )

            # In-guest archive run: the single container pass produced events
            # tagged with detail.artifact; derive the per-artifact table from
            # them, matching names against the host manifest where available.
            if in_guest_extract:
                by_name = {u["rel"]: u for u in manifest_units}
                seen: set[str] = set()
                for ev in all_events:
                    art = (ev.get("detail") or {}).get("artifact")
                    if not art or art in seen:
                        continue
                    seen.add(art)
                    rel_events = [
                        e for e in all_events
                        if (e.get("detail") or {}).get("artifact") == art
                    ]
                    munit = by_name.get(art) or {}
                    suffix = Path(art).suffix or "unknown"
                    verdict, score, evidence = _artifact_verdict(
                        rel_events, suffix, "", []
                    )
                    artifacts.append(
                        {
                            "name": art,
                            "size": munit.get("size") or 0,
                            "file_type": suffix,
                            "executable": True,
                            "skipped": False,
                            "reason": "",
                            "sha256": munit.get("sha256") or "",
                            "event_count": len(rel_events),
                            "verdict": verdict,
                            "score": score,
                            "evidence": evidence,
                        }
                    )
        except Exception as exc:  # noqa: BLE001
            logger.exception("vbox detonation failed for %s", vm_name)
            error = error or f"{type(exc).__name__}: {exc}"
            # Before teardown destroys the clone and its logs with it.
            self._capture_hypervisor_log(vm_name, run_dir)
            _emit(
                {
                    "event_type": "sandbox_error",
                    "process": "driver",
                    "target": str(exc),
                    "severity": "HIGH",
                    "confidence": 1.0,
                }
            )
        finally:
            _phase("teardown", vm=vm_name)
            if sampler is not None:
                sampler.stop()
            if video:
                self._stop_recording(vm_name)
            self._stop_pcap(vm_name)
            self._stop_vrde(vm_name)
            # Memory forensics: capture guest RAM before the clone is destroyed.
            # This is a best-effort operation — if the VM is already gone or
            # debugvm is unavailable, the run continues without a memory dump.
            try:
                self._capture_memory(vm_name, memory_path)
            except Exception:
                logger.debug("memory capture failed", exc_info=True)
            try:
                self._destroy(vm_name)
            except Exception:  # noqa: BLE001
                pass

        # Screenshot frames sampled live from the framebuffer (host side).
        screenshots = sorted(set(screenshots) | {p.name for p in run_dir.glob("frame_*.png")})
        if video and not (run_dir / video).exists():
            video = ""
        _phase("done", ok=not error, error=error)

        # Persist evidence into the run directory (replay/download later).
        try:
            (run_dir / "evidence.json").write_text(
                json.dumps(
                    {
                        "events": all_events,
                        "screenshots": screenshots,
                        "artifacts": artifacts,
                        "video": video,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception:  # noqa: BLE001
            pass

        return {
            "exit_code": last_exit,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "vm_name": vm_name,
            "raw_log": "\n".join(all_raw),
            "events": all_events,
            "screenshots": screenshots,
            "video": video,
            "artifacts": artifacts or None,
            "pcap": str(pcap_path) if pcap_path.exists() else "",
            "memory_dump": str(memory_path) if memory_path.exists() else "",
            "vrde_port": vrde_port,
            "error": error,
        }

    # ---- Screen recording + live framebuffer sampling ---------------------
    def _start_recording(self, vm_name: str, run_dir: Path) -> str:
        """Record the VM's framebuffer to `recording.webm` (the detonation video).

        VirtualBox captures the guest display host-side, so this works headless
        and needs nothing installed inside Windows. Returns the file name, or
        "" when capture could not be started.

        Note: VirtualBox 7.x replaced the old `controlvm ... videocap*` options
        with the `recording` command family (`recording filename|videofps|
        maxtime|videores|start|stop`). The legacy names now fail with
        "Invalid parameter", which is why video used to be silently missing.
        """
        target = run_dir / "recording.webm"
        # VirtualBox refuses to overwrite; clear any stale capture from a retry.
        # (`recording-screen0.webm` is what it actually writes — see
        # `_find_recording`.)
        for stale in list(run_dir.glob("recording*.webm")) + list(run_dir.glob("recording*.mp4")):
            try:
                stale.unlink()
            except OSError:
                pass
        fps = max(1, min(30, settings.sandbox_video_fps))
        maxtime = max(10, settings.sandbox_video_max_seconds)

        # Start from a known-off state so the config commands are accepted.
        self._vboxmanage("controlvm", vm_name, "recording", "off", timeout=30)

        # Configure first (these are rejected while a capture is running).
        # NOTE: `recording videores` is deliberately omitted — VirtualBox 7.2
        # rejects every argument form we could find with "Incorrect number of
        # parameters", and the capture uses the VM's own resolution anyway.
        for step in (
            ("filename", str(target)),
            ("videofps", str(fps)),
            ("maxtime", str(maxtime)),
        ):
            try:
                res = self._vboxmanage("controlvm", vm_name, "recording", *step, timeout=60)
                if res.returncode != 0:
                    logger.warning("recording %s failed: %s", step[0], _proc_err(res))
            except Exception:  # noqa: BLE001
                logger.warning("recording %s raised", step[0], exc_info=True)

        # …then actually begin capturing.
        try:
            res = self._vboxmanage("controlvm", vm_name, "recording", "start", timeout=60)
            if res.returncode != 0:
                logger.warning("recording start failed: %s", _proc_err(res))
                return ""
        except Exception:  # noqa: BLE001
            logger.warning("recording start raised", exc_info=True)
            return ""
        # Report what VirtualBox actually created, not what we asked for.
        return _find_recording(run_dir) or target.name

    def _stop_recording(self, vm_name: str) -> None:
        for cmd in (("recording", "stop"), ("recording", "off")):
            try:
                self._vboxmanage("controlvm", vm_name, *cmd, timeout=60)
            except Exception:  # noqa: BLE001
                pass

    def _capture_frame(self, vm_name: str, dest: Path) -> bool:
        """Grab one framebuffer PNG from a running VM (host side)."""
        try:
            res = self._vboxmanage("controlvm", vm_name, "screenshotpng", str(dest), timeout=30)
            return res.returncode == 0 and dest.exists() and dest.stat().st_size > 1000
        except Exception:  # noqa: BLE001
            return False

    # ---- VRDE / Remote Desktop --------------------------------------------
    def _start_vrde(self, vm_name: str, vrde_port: int) -> None:
        """Enable VirtualBox VRDE on a custom host port for live desktop viewing.

        VRDE is VirtualBox's built-in remote desktop (RDP-based via the Oracle
        Extension Pack). It needs no guest software and works headless. Analysts
        can connect any RDP client to ``localhost:<vrde_port>`` while the run is
        active for true interactive desktop control.
        """
        try:
            # Configure VRDE before the VM boots (or while running — both work).
            self._vboxmanage(
                "modifyvm", vm_name,
                "--vrde", "on",
                "--vrdeport", str(vrde_port),
                "--vrdeaddress", "0.0.0.0",
                "--vrdeauthlibrary", "default",
                "--vrdeauthtype", "null",
                timeout=30,
            )
            # Also forward the VRDE port through NAT so it's reachable from the
            # host without needing a host-only adapter.
            self._vboxmanage(
                "modifyvm", vm_name,
                "--natpf1", f"vrde,tcp,127.0.0.1,{vrde_port},,{vrde_port}",
                timeout=30,
            )
            logger.info("VRDE enabled for %s on host port %d", vm_name, vrde_port)
        except Exception:
            logger.debug("VRDE setup failed for %s", vm_name, exc_info=True)

    def _stop_vrde(self, vm_name: str) -> None:
        """Disable VRDE so the port is freed for the next run."""
        try:
            self._vboxmanage("modifyvm", vm_name, "--vrde", "off", timeout=30)
        except Exception:  # noqa: BLE001
            pass
        try:
            self._vboxmanage("modifyvm", vm_name, "--natpf1", "delete", "vrde", timeout=30)
        except Exception:  # noqa: BLE001
            pass

    # ---- PCAP + memory capture --------------------------------------------
    def _start_pcap(self, vm_name: str, dest: Path) -> None:
        """Enable VirtualBox NIC tracing so all guest traffic is written to a pcap."""
        try:
            # Clear any stale trace file so VirtualBox doesn't refuse to overwrite.
            if dest.exists():
                dest.unlink()
            self._vboxmanage(
                "modifyvm", vm_name,
                "--nictrace1", "on",
                "--nictracefile1", str(dest),
                timeout=30,
            )
        except Exception:
            logger.debug("pcap start failed", exc_info=True)

    def _stop_pcap(self, vm_name: str) -> None:
        """Disable NIC tracing. The pcap file is already on disk."""
        try:
            self._vboxmanage("modifyvm", vm_name, "--nictrace1", "off", timeout=30)
        except Exception:
            pass

    def _capture_hypervisor_log(self, vm_name: str, run_dir: Path) -> Path | None:
        """Copy the guest's own `VBox.log` into the run directory.

        The clone is deleted in teardown, and the hypervisor's log goes with it —
        the only first-hand account of *why* a guest did not boot. What is left
        is our own guess: `SBX-2026-000081` failed with "SSH did not come up in
        time" and the working theory (host RAM) was inference, because the
        evidence had already been deleted by the time anyone could read it.

        The log is the VM's own words. A run that fails should keep them.

        Best effort: returns None and logs at debug if anything is unavailable.
        """
        try:
            res = self._vboxmanage("showvminfo", vm_name, "--machinereadable", timeout=30)
            if res.returncode != 0:
                return None
            m = re.search(r'^CfgFile="?([^"\r\n]+)"?', res.stdout.decode(errors="ignore"), re.M)
            if not m:
                return None
            cfg = Path(m.group(1).strip().strip('"'))
            # `CfgFile` names the .vbox; VirtualBox keeps its logs alongside it.
            log = cfg.parent / "Logs" / "VBox.log"
            if not log.is_file():
                return None
            dest = run_dir / "vbox.log"
            dest.write_bytes(log.read_bytes())
            logger.info("captured hypervisor log for %s -> %s", vm_name, dest.name)
            return dest
        except Exception:  # noqa: BLE001 — diagnostics must never mask the failure
            logger.debug("could not capture the hypervisor log", exc_info=True)
            return None

    def _capture_memory(self, vm_name: str, dest: Path) -> None:
        """Dump guest physical memory before the VM is destroyed.

        Uses ``VBoxManage debugvm dumpvmcore`` when the VM is still running.
        If the VM has already shut down this is a no-op. The resulting file
        can be analysed with Volatility 3 (``services/memory_analysis.py``).
        """
        if dest.exists():
            dest.unlink()
        res = self._vboxmanage(
            "debugvm", vm_name, "dumpvmcore", f"--filename={dest}",
            timeout=120,
        )
        if res.returncode != 0:
            err = _proc_err(res)
            logger.debug("memory capture for %s failed: %s", vm_name, err)
            raise RuntimeError(err)
        logger.info("memory dump for %s -> %s (%d bytes)", vm_name, dest, dest.stat().st_size)

    # ---- VirtualBox lifecycle primitives ----------------------------------
    def _vboxmanage(self, *args: str, **kwargs) -> subprocess.CompletedProcess:
        vbox = _find_vboxmanage() or "VBoxManage"
        return subprocess.run(
            [vbox] + list(args),
            capture_output=True,
            timeout=kwargs.get("timeout", 300),
            check=kwargs.get("check", False),
        )

    def _vm_registered(self, vm_name: str) -> bool:
        """True when VirtualBox already knows a VM by this name.

        "Could not ask" answers **True**. The only caller uses this to skip a
        purge, and the two ways of being wrong are not symmetric: purging a VM
        that does not exist is a harmless failed command, while *skipping* the
        purge leaves a stale clone registered, so the next `clonevm --name`
        refuses with exit 1 and the run dies for a reason that looks unrelated.
        """
        registered = self._registered_vm_names()
        if registered is None:
            return True
        return vm_name in registered

    def _has_snapshot(self, vm_name: str, snapshot: str) -> bool:
        res = self._vboxmanage("snapshot", vm_name, "list", "--machinereadable", timeout=60)
        if res.returncode != 0:
            return False
        return snapshot in res.stdout.decode(errors="ignore")

    def _purge_vm(self, vm_name: str) -> None:
        """Best-effort: remove a registered VM so its name can be reused.

        A run that crashes or is killed mid-teardown leaves the clone
        registered. `clonevm --name <same>` then refuses with exit 1, and the
        detonation dies with a message that looks unrelated to the real cause
        ("the analysis never happens"). Clearing the name up front makes every
        run self-healing instead of permanently poisoned by the previous one.
        """
        if not self._vm_registered(vm_name):
            return
        logger.warning("purging stale sandbox VM %s before cloning", vm_name)
        self._vboxmanage("controlvm", vm_name, "poweroff", timeout=60)
        time.sleep(2)
        res = self._vboxmanage("unregistervm", vm_name, "--delete", timeout=180)
        if res.returncode != 0:
            # The disk may be locked by a stuck VBoxSVC session; dropping the
            # registration alone is enough to free the name for the next clone.
            logger.warning("unregistervm --delete failed (%s); unregistering only", _proc_err(res))
            self._vboxmanage("unregistervm", vm_name, timeout=120)
        time.sleep(1)

    def list_clones(self) -> list[str]:
        """Names of detonation clones currently registered (never the base)."""
        registered = self._registered_vm_names()
        if not registered:
            return []
        base = self._resolve_base_vm()
        return [
            name for name in registered
            if name.startswith(CLONE_PREFIX) and name != base
        ]

    def purge_clone(self, vm_name: str) -> bool:
        """Delete one disposable run clone, refusing anything else.

        Exposed for history deletion: when an analyst removes a stored run, the
        clone that produced it may still be registered (a crashed teardown).
        The prefix guard is what keeps a mistake from reaching the base image.
        """
        if not vm_name or not vm_name.startswith(CLONE_PREFIX):
            return False
        if not self._vm_registered(vm_name):
            return False
        self._purge_vm(vm_name)
        return True

    def reclaim_orphan_clones(self) -> list[str]:
        """Delete every registered detonation clone; return the names reclaimed.

        Runs execute on in-process threads, so any clone still registered at
        startup belongs to a run that died (crash, host reboot, killed backend).
        Left alone it keeps host port 2222 bound, and the *next* detonation then
        fails with an SSH timeout that looks unrelated to the real cause.
        """
        reclaimed: list[str] = []
        for vm_name in self.list_clones():
            logger.warning("reclaiming orphaned sandbox clone %s", vm_name)
            self._purge_vm(vm_name)
            reclaimed.append(vm_name)
        return reclaimed

    def _clone_vm(self, vm_name: str) -> None:
        base = self._resolve_base_vm()
        if not base:
            # "Not registered" and "could not be asked" are different facts and
            # used to share one message. `SBX-2026-000085` failed in 3 s claiming
            # the base VM was missing while `list vms` listed it — the previous
            # run's teardown still held VBoxSVC. Sending the operator to a setup
            # script that had nothing to do is worse than saying nothing.
            registered = self._registered_vm_names()
            if registered is None:
                raise RuntimeError(
                    "could not ask VirtualBox which VMs are registered "
                    "(`VBoxManage list vms` failed) — usually VBoxSVC still "
                    "finishing the previous run's teardown. Retry the run."
                )
            raise RuntimeError(
                f"no Windows 10 base VM among the registered VMs {registered} — "
                f"expected one of {self._base_vm_candidates()}. Run "
                f"infrastructure\\sandbox\\setup-win10-vm.ps1 first"
            )
        # Never let a leftover clone from a previous run block this one.
        self._purge_vm(vm_name)

        # Linked clone from the clean snapshot: near-instant (seconds) and
        # inherently pristine. A full `--mode machine` clone copies the whole
        # ~16 GB disk, which can exceed any sane per-run timeout — so only use
        # it as a last resort when the snapshot genuinely does not exist.
        if not self._has_snapshot(base, "smahg-clean"):
            logger.warning(
                "%s has no 'smahg-clean' snapshot — falling back to a full "
                "machine clone (slow). Run setup-win10-vm.ps1 to restore the "
                "fast path.", base,
            )
            self._vboxmanage(
                "clonevm", base, "--name", vm_name, "--register",
                "--mode", "machine", check=True, timeout=1800,
            )
            return

        res = self._vboxmanage(
            "clonevm", base, "--name", vm_name, "--register",
            "--snapshot", "smahg-clean", "--options", "Link", timeout=600,
        )
        if res.returncode == 0:
            return

        # One retry after another purge — the common transient cause is a
        # still-locked VM directory from the run that just got torn down.
        first_err = _proc_err(res)
        logger.warning("linked clone failed (%s) — purging and retrying once", first_err)
        self._purge_vm(vm_name)
        res = self._vboxmanage(
            "clonevm", base, "--name", vm_name, "--register",
            "--snapshot", "smahg-clean", "--options", "Link", timeout=600,
        )
        if res.returncode == 0:
            return
        raise RuntimeError(
            f"could not create sandbox clone {vm_name} from {base}@smahg-clean: "
            f"{_proc_err(res)} (first attempt: {first_err})"
        )

    def _nat_rules(self, vm_name: str) -> list[tuple[str, ...]]:
        """Parse NAT port-forward rules as (name, proto, hostip, hostport, guestip, guestport)."""
        info = self._vboxmanage("showvminfo", vm_name, "--machinereadable", timeout=60)
        rules: list[tuple[str, ...]] = []
        for line in info.stdout.decode(errors="ignore").splitlines():
            if not line.startswith("Forwarding("):
                continue
            parts = line.split("=", 1)[1].strip().strip('"').split(",")
            if len(parts) >= 6:
                rules.append(tuple(p.strip() for p in parts[:6]))
        return rules

    def _configure_network(self, vm_name: str, port: int, isolated: bool) -> None:
        """Bind a single, unambiguous host->guest SSH port-forward.

        A clone inherits the base VM's forwarding rules, and the base ships an
        `ssh` rule on the *same* host port. Both must be removed first: two
        rules claiming host port 2222 makes the guest unreachable, so every
        detonation used to die after the guest-wait timeout.

        VirtualBox 7.x also wants `--natpf1 delete <name>` as *two* tokens. The
        single-token form `--natpf1 "delete <name>"` fails with "Missing or
        invalid argument to '--natpf'" (rc=2), which is precisely why the
        inherited rules survived in the first place.
        """
        for rule in self._nat_rules(vm_name):
            name = rule[0]
            if not name:
                continue
            res = self._vboxmanage("modifyvm", vm_name, "--natpf1", "delete", name, timeout=60)
            if res.returncode != 0:
                logger.warning("could not delete inherited NAT rule %r: %s", name, _proc_err(res))

        res = self._vboxmanage(
            "modifyvm", vm_name, "--natpf1", f"guestssh,tcp,127.0.0.1,{port},,22", timeout=60,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"could not bind host port {port} for the sandbox guest: {_proc_err(res)}"
            )

        # A leftover rule on the *same host port* is the exact failure mode that
        # makes SSH silently unreachable, so never let it pass unnoticed. A
        # leftover on some other port (e.g. RDP) is only worth a warning.
        leftovers = [r for r in self._nat_rules(vm_name) if r and r[0] != "guestssh"]
        competing = [r for r in leftovers if len(r) > 3 and r[3] == str(port)]
        if competing:
            raise RuntimeError(
                f"sandbox VM {vm_name} still has NAT rules competing for host port "
                f"{port}: {competing} — the guest SSH port would be ambiguous"
            )
        if leftovers:
            logger.warning("sandbox %s has extra NAT rules on other ports: %s", vm_name, leftovers)

        if isolated:
            self._vboxmanage("modifyvm", vm_name, "--natdnshostresolver1", "on", check=True, timeout=60)

    def _restore_snapshot(self, vm_name: str) -> None:
        """Roll the clone back to the pristine baseline, when it has one.

        A linked clone taken *from* `smahg-clean` is already at that state and
        carries no snapshot list of its own — asking to restore then fails with
        "This machine does not have any snapshots". Only restore when a snapshot
        genuinely exists, so the log tells the truth about what happened.
        """
        if not self._has_snapshot(vm_name, "smahg-clean"):
            logger.debug(
                "%s has no snapshot to restore (linked clone is already pristine)", vm_name
            )
            return
        res = self._vboxmanage("snapshot", vm_name, "restore", "smahg-clean", timeout=120)
        if res.returncode != 0:
            logger.warning("could not restore smahg-clean on %s: %s", vm_name, _proc_err(res))

    def _boot(self, vm_name: str) -> None:
        """Start the guest, and make sure it *stayed* started.

        `startvm` returning 0 is not evidence that a guest is on its way. On a
        host that cannot back the guest's RAM, VirtualBox accepts the request,
        aborts the VM a moment later, and `startvm` still exits 0. The run then
        sits in `_wait_guest` for the whole boot timeout and dies with "SSH did
        not come up in time" — which reads as a slow guest and is really a guest
        that never existed. Measured here: `SBX-2026-000081` burned 429 s and
        reported exactly that, while `VBoxManage list runningvms` was empty the
        entire time.
        """
        mode = getattr(settings, "sandbox_vm_boot_mode", "headless") or "headless"
        self._vboxmanage("startvm", vm_name, "--type", mode, check=True, timeout=120)
        state = self._vm_state(vm_name)
        if state is not None and state.lower() not in _VM_ALIVE_STATES:
            raise RuntimeError(
                f"{vm_name} did not stay running after startvm (VirtualBox "
                f"reports '{state}'). The host could not back the guest's "
                f"{settings.sandbox_vm_memory_mb} MB — VirtualBox aborts the VM "
                f"and startvm still exits 0. Free host RAM or lower "
                f"SANDBOX_VM_MEMORY_MB; waiting for SSH would only burn the "
                f"{settings.sandbox_vm_boot_wait_seconds}s boot timeout."
            )

    def _vm_state(self, vm_name: str) -> str | None:
        """VirtualBox's own word for what the VM is doing, or None if unknown.

        ``None`` means "could not tell" and is never treated as "not running" —
        a failed measurement must not fail a run.
        """
        try:
            res = self._vboxmanage("showvminfo", vm_name, "--machinereadable", timeout=30)
        except Exception:  # noqa: BLE001
            return None
        if res.returncode != 0:
            return None
        m = re.search(r'^VMState="?([^"\r\n]+)"?', res.stdout.decode(errors="ignore"), re.M)
        return m.group(1).strip() if m else None

    def _configure_resources(self, vm_name: str) -> None:
        """Give the clone enough RAM/CPU to survive a real Windows 10 session.

        A 2 GB Windows 10 guest cannot hold Defender, a browser, the in-guest
        agent and the sample at once. It starts swapping, applications die
        ("Microsoft Edge closed unexpectedly"), and the guest can reboot
        mid-run — which surfaces much later as "SSH: Connection refused" while
        the driver is trying to retrieve ``events.json``, so the telemetry is
        lost and the run looks like an agent bug rather than a sizing problem.

        Never *lowers* what the base VM already has, and skips the raise when
        the host cannot spare the memory (over-committing the host is worse:
        the VM either refuses to start or thrashes).
        """
        want_ram = max(1024, int(getattr(settings, "sandbox_vm_memory_mb", 4096) or 4096))
        want_cpus = max(1, int(getattr(settings, "sandbox_vm_cpus", 2) or 2))
        have_ram = self._vm_memory_mb(vm_name)

        if have_ram is not None and want_ram > have_ram:
            free = _host_free_memory_mb()
            reserve = 1024  # leave the host room to breathe
            if free is not None and free < want_ram + reserve:
                logger.warning(
                    "sandbox VM %s has only %s MB RAM and the host has %s MB free; "
                    "keeping %s MB. A Windows 10 guest under ~4 GB can reboot or "
                    "drop SSH mid-run and lose its telemetry. Free memory or set "
                    "SANDBOX_VM_MEMORY_MB to what this host can spare.",
                    vm_name, have_ram, free, have_ram,
                )
            else:
                res = self._vboxmanage(
                    "modifyvm", vm_name, "--memory", str(want_ram), timeout=60
                )
                if res.returncode == 0:
                    logger.info("raised %s memory to %s MB", vm_name, want_ram)
                else:
                    logger.warning(
                        "could not set memory on %s: %s", vm_name, _proc_err(res)
                    )
        elif have_ram is not None and want_ram < have_ram:
            # The clone takes its machine config from the *snapshot*, so a base
            # VM edited downward does not shrink clones made from an older
            # snapshot. Apply the reduction anyway: without it the guest silently
            # keeps 4 GB on an 8 GB host, boots too slowly for sshd to answer,
            # and the run fails after the full boot timeout. The warning stays so
            # the operator knows the guest is under-provisioned.
            logger.warning(
                "sandbox VM %s has %s MB but SANDBOX_VM_MEMORY_MB=%s — lowering. "
                "A Windows 10 guest under ~4 GB can reboot mid-run under memory "
                "pressure; increase SANDBOX_VM_MEMORY_MB or free host RAM if "
                "detonations fail.",
                vm_name, have_ram, want_ram,
            )
            res = self._vboxmanage(
                "modifyvm", vm_name, "--memory", str(want_ram), timeout=60
            )
            if res.returncode == 0:
                logger.info("lowered %s memory to %s MB", vm_name, want_ram)
            else:
                logger.warning(
                    "could not lower memory on %s: %s", vm_name, _proc_err(res)
                )

        res = self._vboxmanage(
            "modifyvm", vm_name,
            "--cpus", str(want_cpus),
            "--vram", "128",
            "--accelerate3d", "off",
            timeout=60,
        )
        if res.returncode != 0:
            logger.warning("could not set CPU/video on %s: %s", vm_name, _proc_err(res))

    def _vm_memory_mb(self, vm_name: str) -> int | None:
        """Current RAM allocation of a registered VM, or None if unknown."""
        try:
            res = self._vboxmanage("showvminfo", vm_name, "--machinereadable", timeout=30)
        except Exception:  # noqa: BLE001
            return None
        if res.returncode != 0:
            return None
        m = re.search(r'^memory="?(\d+)"?', res.stdout.decode(errors="ignore"), re.M)
        return int(m.group(1)) if m else None

    def _preflight_host_memory(self, vm_name: str) -> None:
        """Refuse to boot a guest the host cannot back with real RAM.

        VirtualBox will happily start a 4 GB guest on a host with 1 GB free. The
        guest then boots so slowly that sshd never answers inside
        `sandbox_vm_boot_wait_seconds`, and the run dies with the opaque
        "Windows guest SSH did not come up in time" after burning the whole
        timeout — seven minutes spent to learn something that was knowable in a
        second. Call this *after* the clone is configured, so `_vm_memory_mb`
        reports the RAM the clone will really use (a clone inherits the
        snapshot's config, not the base VM's current one).

        Uses the *intended* RAM from settings (what ``_configure_resources``
        tried to set) rather than the snapshot's current value, because
        ``modifyvm`` on a VirtualBox clone may silently fail — the clone's
        memory stays at the snapshot's value (e.g. 4 GB) even after a
        ``modifyvm --memory 1024`` call, and the preflight would reject a
        perfectly hostable 1 GB guest.
        """
        want_ram = max(1024, int(getattr(settings, "sandbox_vm_memory_mb", 4096) or 4096))
        free, total = _host_memory_mb()
        if free is None:
            return  # cannot tell — never block a run on a failed measurement
        if free >= want_ram:
            return
        message = (
            f"only {free} MB of host RAM is free"
            + (f" (of {total} MB)" if total else "")
            + f" but {vm_name} needs {want_ram} MB (SANDBOX_VM_MEMORY_MB). "
            "Close memory-hungry applications and retry — a starved guest boots "
            "too slowly for sshd to answer, and the run fails after the full "
            "boot timeout."
        )
        floor = _host_memory_floor_mb(want_ram)
        if free >= floor:
            logger.warning("tight host RAM for detonation: %s", message)
            return
        # Below the floor. Free physical RAM is not the only way Windows can
        # back a guest: with a large, barely-used page file the guest pages
        # instead. That is slower, not impossible, so a host whose *commit*
        # headroom covers the guest plus the floor may take the trade — but only
        # when the operator has opted in, because the cost of being wrong is the
        # full boot timeout and an opaque SSH error.
        if getattr(settings, "sandbox_host_memory_allow_commit_override", False):
            commit = _host_commit_free_mb()
            if commit is not None and commit >= want_ram + floor:
                logger.warning(
                    "host free RAM (%s MB) is below the %s MB floor for a %s MB "
                    "guest, but commit headroom is %s MB — proceeding because "
                    "sandbox_host_memory_allow_commit_override is on. The guest "
                    "will page heavily and boot slowly: %s",
                    free, floor, want_ram, commit, message,
                )
                return
        raise RuntimeError("insufficient host RAM: " + message)

    def _wait_guest(self, port: int, user: str, timeout: int, vm_name: str | None = None) -> None:
        """Wait for the guest's sshd, or give up early if the VM is not running.

        The boot wait exists for a guest that is *slow*. A guest that is not
        running is a different thing, and it used to be reported identically:
        `SBX-2026-000081` spent the full 429 s and produced "Windows guest SSH
        did not come up in time" while `list runningvms` was empty throughout.
        The operator reads that as "needs a longer boot wait" and raises a
        setting that was never the problem.

        So the state is sampled while waiting. A VM in a terminal state raises
        at once with what VirtualBox says; a VM that is `running` but has not
        brought up sshd yet is still waited for, because that is the slow case
        the timeout is for.
        """
        deadline = time.monotonic() + timeout
        next_state_check = time.monotonic() + _GUEST_STATE_CHECK_SECONDS
        while time.monotonic() < deadline:
            try:
                res = _ssh_cmd(user, port, "127.0.0.1", "echo ready", timeout=5)
                if res.returncode == 0 and b"ready" in res.stdout:
                    return
            except Exception:  # noqa: BLE001
                pass
            now = time.monotonic()
            if vm_name and now >= next_state_check:
                next_state_check = now + _GUEST_STATE_CHECK_SECONDS
                state = self._vm_state(vm_name)
                if state is not None and state.lower() not in _VM_ALIVE_STATES:
                    raise TimeoutError(
                        f"guest {vm_name} is not running (VirtualBox reports "
                        f"'{state}') after {int(timeout - (deadline - now))}s — it "
                        f"will never answer SSH, so the remaining "
                        f"{int(deadline - now)}s of the boot wait cannot help. "
                        f"The usual cause is the host being unable to back the "
                        f"guest's {settings.sandbox_vm_memory_mb} MB."
                    )
            time.sleep(3)
        raise TimeoutError(
            f"Windows guest SSH did not come up in time ({int(timeout)}s). The VM "
            f"is still running, so this is a slow boot rather than a dead one — "
            f"raise sandbox_vm_boot_wait_seconds or free host RAM."
        )

    def _existing_guest_files(self, port: int, user: str, paths: list[str]) -> set[str]:
        """Which of `paths` already exist in the guest, in one SSH call.

        Used to make preparation idempotent *in fact*. It was documented as
        idempotent while only the `mkdir` was: `_deploy_agent()` calls
        `_prepare_guest()` a second time, so every run pushed ~3.2 MB of tools
        into the guest twice. On a paging guest each of those pushes pays a
        failing `scp` *and* a base64 retry, which is how a healthy run spends
        minutes on work it had already finished.

        Paths are used unquoted, so they must not contain spaces — they are all
        under `C:\\smahg`, which does not.
        """
        if not paths:
            return set()
        checks = " & ".join(
            f"if exist {p} echo HAVE:{i}" for i, p in enumerate(paths)
        )
        try:
            res = _ssh_cmd(user, port, "127.0.0.1", f'cmd /c "{checks}"', timeout=60)
        except Exception:  # noqa: BLE001 — a failed probe must not fail the run
            logger.debug("guest file probe failed", exc_info=True)
            return set()
        text = (res.stdout or b"").decode(errors="ignore")
        return {paths[int(m)] for m in re.findall(r"HAVE:(\d+)", text)
                if int(m) < len(paths)}

    def _prepare_guest(
        self, port: int, user: str, prep: "_GuestPrepBudget | None" = None,
    ) -> None:
        """Get the extraction tools into the guest, once.

        Safe to call more than once: files already present are skipped. That
        matters because `_deploy_agent()` calls this too, and re-uploading
        several megabytes per run is not free on a guest that is paging.
        """
        if prep is None:
            prep = _GuestPrepBudget(settings.sandbox_guest_prep_budget_seconds)
        _ssh_cmd(user, port, "127.0.0.1", 'cmd /c "if not exist C:\\smahg mkdir C:\\smahg"', timeout=30)

        # Push 7z.exe + 7z.dll so the agent can extract password-protected
        # archives and exotic formats (RAR, 7z, ...) that Expand-Archive
        # cannot handle.
        wanted: list[tuple[Path, str]] = []
        sevenz_dir = REPO_ROOT / "tools" / "7z"
        if sevenz_dir.exists():
            for fname in ("7z.exe", "7z.dll"):
                src = sevenz_dir / fname
                if src.exists():
                    wanted.append((src, rf"C:\smahg\7z\{fname}"))

        # The bundled free UnRAR, so the agent can extract archives with the
        # same tool a real user would (WinRAR). Tried *last*: a base image with
        # WinRAR installed (C:\Program Files\WinRAR\UnRAR.exe) by default wins,
        # because that is the most realistic "user drags a RAR over" scenario.
        winrar_dir = getattr(settings, "sandbox_winrar_dir", REPO_ROOT / "tools" / "winrar")
        if winrar_dir and Path(winrar_dir).exists():
            src = Path(winrar_dir) / "UnRAR.exe"
            if src.exists():
                wanted.append((src, r"C:\smahg\winrar\UnRAR.exe"))

        present = self._existing_guest_files(port, user, [r for _, r in wanted])
        for src, remote in wanted:
            if remote in present:
                logger.debug("guest already has %s; skipping push", remote)
                continue
            _push_file(user, port, src, remote, timeout=prep.step(
                settings.sandbox_guest_setup_timeout_seconds))

    def _harden_guest(
        self, port: int, user: str, prep: "_GuestPrepBudget | None" = None,
    ) -> str:
        """Stop the guest from destroying the evidence before it can run.

        A stock Windows 10 guest re-enables Windows Defender as soon as Windows
        Update's servicing stack gets going (the tell is ``TrustedInstaller.exe``
        / ``TiWorker`` / ``MusNotificationUx.exe`` in the process list). Defender
        then quarantines the sample out of ``C:\\smahg`` between the transfer and
        the launch, so the run ends with Start-Process's opaque "The system
        cannot find the file specified" — the sample never executes and the
        analyst gets an empty report that looks like a benign file.

        Disabling Windows Update also removes a large amount of baseline noise:
        in one measured run *every* DNS event the agent captured pointed at
        Microsoft update/telemetry infrastructure, which buries the sample's own
        network behaviour.

        Deliberately uses no Defender cmdlets. Invoking ``Set-MpPreference``
        *starts* the Defender service when it is not running (observed: RTP went
        ``False`` -> ``True`` after such a call), so "disabling" it that way can
        switch protection on. Registry policy and service control do not have
        that side effect.

        Best effort in its *verdict* — a non-zero exit returns a report string
        rather than raising. A **timeout is not best effort**: it propagates and
        fails the run, deliberately, because an unhardened guest can have the
        sample quarantined before it launches, and an inert container must never
        be allowed to score BENIGN. That is why the budget is generous
        (`sandbox_guest_setup_timeout_seconds`) rather than tight: the observed
        failure was a healthy guest exceeding a 180 s cap while paging, not a
        wedged one.
        """
        report = _ssh_cmd(user, port, "127.0.0.1", _ps_command(_GUEST_HARDEN_PS),
                          timeout=(prep or _GuestPrepBudget(
                              settings.sandbox_guest_prep_budget_seconds)).step(
                              settings.sandbox_guest_setup_timeout_seconds))
        text = (report.stdout or b"").decode(errors="ignore").strip()
        if report.returncode != 0:
            logger.warning("guest hardening failed: %s", _proc_err(report))
            return f"hardening failed: {_proc_err(report)}"
        summary = _strip_noise(text) or "no report"
        logger.info("guest hardened: %s", summary)
        return summary

    def _anti_evasion(
        self, port: int, user: str, prep: "_GuestPrepBudget | None" = None,
    ) -> str:
        """Hide VM artifacts and randomise guest identity so malware cannot
        detect the sandbox. Best effort: returns a report, never raises."""
        if not settings.sandbox_anti_evasion_enabled:
            return "disabled"
        report = _ssh_cmd(user, port, "127.0.0.1", _ps_command(_ANTI_EVASION_PS),
                          timeout=(prep or _GuestPrepBudget(
                              settings.sandbox_guest_prep_budget_seconds)).step(
                              settings.sandbox_guest_setup_timeout_seconds))

        text = (report.stdout or b"").decode(errors="ignore").strip()
        if report.returncode != 0:
            logger.warning("anti-evasion failed: %s", _proc_err(report))
            return f"failed: {_proc_err(report)}"
        summary = _strip_noise(text) or "no report"
        logger.info("anti-evasion: %s", summary)
        return summary

    def _deploy_agent(self, run_dir: Path, port: int, user: str, timeout: int, sample_name: str, archive_password: str = "", prep: "_GuestPrepBudget | None" = None) -> None:
        agent_script = (
            _AGENT_TEMPLATE.replace("__TIMEOUT__", str(int(timeout)))
            .replace("__SAMPLEPATH__", f"C:\\smahg\\{sample_name}")
            .replace(
                "__ARCHIVE_PASSWORD__",
                # The template splits this on commas and tries each candidate
                # password in turn. Prefer an already-cracked host-side password;
                # when the host could not crack the container we hand over the
                # full configured candidate list so the guest unpacks it itself.
                archive_password or settings.sandbox_archive_password,
            )
        )
        agent_path = run_dir / "agent.ps1"
        agent_path.write_text(agent_script, encoding="utf-8")
        # Idempotent, and now so in fact as well as in intent: the tools this
        # would re-push are already in the guest from the preparation step.
        self._prepare_guest(port, user, prep)
        if prep is None:
            prep = _GuestPrepBudget(settings.sandbox_guest_prep_budget_seconds)
        ok, note = _push_file(user, port, agent_path, "C:\\smahg\\agent.ps1",
                              timeout=prep.step(settings.sandbox_guest_setup_timeout_seconds))
        if not ok:
            raise RuntimeError(f"could not deploy the in-guest agent: {note}")

    def _push_sample(
        self,
        sample_path: Path,
        port: int,
        user: str,
        sample_name: str,
        payload: bytes | None = None,
    ) -> None:
        """Get the sample into the guest and *prove* it arrived.

        Two things used to go wrong here, both silently:

        1. The scp result was discarded, so a failed transfer looked exactly
           like a successful one: the run reported COMPLETED with zero behavior
           and the analyst had no idea the sample never landed.
        2. When the host antivirus quarantined the extracted file, the transfer
           failed for a reason that had nothing to do with the sandbox.

        Now: `scp` is tried first (it is far faster), and when the host
        antivirus has removed the on-disk copy, the bytes `archive.extract`
        already holds in memory are streamed straight into the guest
        (`_push_bytes`), which sidesteps the quarantine entirely. Either way the
        artifact aborts with an explicit reason rather than pretending to run.

        Keep the sample's real extension: the guest agent's launcher is
        extension-aware (.cmd/.ps1/.js/.msi/...), so pushing every artifact as
        "sample.bin" would stop it from ever executing.
        """
        remote = f"C:\\smahg\\{sample_name}"
        scp_err = ""

        if sample_path.exists():
            ok, note = _push_file(user, port, sample_path, remote, timeout=300)
            if ok:
                return
            scp_err = note
            logger.warning("scp transfer failed (%s); trying the in-memory stream", note)
            if not payload:
                raise RuntimeError(
                    f"sample never reached the VM — transfer of {sample_name} failed: "
                    f"{note}.{_host_av_note(sample_path)}"
                )

        if payload:
            ok, note = _push_bytes(user, port, payload, remote)
            if ok:
                return
            also = f" (scp had failed too: {scp_err})" if scp_err else ""
            raise RuntimeError(
                f"sample never reached the VM — streaming {sample_name} failed: "
                f"{note}{also}.{_host_av_note(sample_path)}"
            )

        raise RuntimeError(
            f"sample disappeared before upload: {sample_path}.{_host_av_note(sample_path)}"
        )

    def _execute_and_collect(
        self, run_dir: Path, vm_name: str, port: int, user: str, timeout: int, aid: str,
        on_event=None,
    ) -> tuple[list[dict], str, list[str], int | None]:
        """Run the agent and pull the results.

        The preferred path schedules the agent into the *interactive desktop*
        (schtasks /IT), which is the only way the in-guest agent can capture
        real desktop screenshots. Scheduled tasks are fragile though — they need
        a valid interactive session and a `/ST` time that matches the guest's
        regional format — so whenever the scheduled run leaves no telemetry we
        run the agent directly over SSH instead. The key-authenticated SSH path
        needs no password and no task scheduler, and the host-side frame sampler
        already covers screenshots, so this fallback still produces a real
        behavioural report instead of an empty one.

        When `on_event` is given, a `_LiveAgentPoller` tails the agent's
        C:\\smahg\\events.jsonl while it runs, so extraction and execution stream
        to the live console as they happen; the final events.json pull is then
        deduplicated by sequence number so nothing is persisted twice.
        """
        raw = ""
        events: list[dict] = []
        exit_code: int | None = None
        output = ""
        grace = max(60, int(getattr(settings, "sandbox_vm_agent_grace_seconds", 300)))
        poller = None
        if on_event is not None:
            poller = _LiveAgentPoller(
                port, user, on_event,
                poll_seconds=getattr(settings, "sandbox_live_event_poll_seconds", 1.5),
            )
            poller.start()
        try:
            _push_launcher(run_dir, port, user)
            output = _run_agent_interactive(port, user, timeout)
        except Exception as exc:  # noqa: BLE001
            output = f"interactive-run failed ({exc})"

        if not _guest_has_events(port, user):
            # No telemetry from the scheduled run — take the reliable path.
            logger.warning(
                "scheduled agent run produced no telemetry on %s; "
                "falling back to a direct SSH run", vm_name,
            )
            try:
                res = _ssh_cmd(
                    user, port, "127.0.0.1",
                    'cmd /c "powershell.exe -NoProfile -ExecutionPolicy Bypass '
                    '-File C:\\smahg\\agent.ps1"',
                    # The agent must be allowed to finish: it writes its
                    # telemetry file only at the very end, so timing the SSH
                    # call out kills it mid-run and yields nothing at all.
                    timeout=timeout + grace * 3,
                )
                output += f"\ndirect-ssh fallback rc={res.returncode}"
            except Exception as exc:  # noqa: BLE001
                output += f"\ndirect-ssh fallback failed ({exc})"
        raw = output
        if poller is not None:
            poller.stop()
            logger.info(
                "live agent events: %d streamed while agent ran for %s",
                poller.streamed, aid,
            )

        # Download event JSON + screenshots (per-artifact names for archives).
        # Retried: a memory-starved guest can reboot or bounce sshd right at the
        # finish line, and the telemetry file is still on the clone's disk.
        events_path = run_dir / f"events_{aid}.json"
        ok, pull_err = _pull_file(
            user, port, "C:/smahg/events.json", events_path,
            attempts=_PULL_ATTEMPTS, delay=8.0,
        )
        if not ok:
            # Zero telemetry is a FAILURE, not a clean "COMPLETED, 0 events".
            # The guest agent ran but handed back nothing — most often because
            # it never executed in the interactive desktop session. Saying so
            # is far better than an empty report that looks like a benign file.
            raise RuntimeError(
                "the in-guest agent produced no telemetry (could not retrieve "
                f"C:\\smahg\\events.json after {_PULL_ATTEMPTS} attempts): {pull_err}"
            )
        try:
            data = json.loads(events_path.read_text(encoding="utf-8-sig", errors="ignore"))
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"in-guest telemetry was unreadable: {exc}") from exc

        events = data.get("events") or []
        # The guest agent emits the short `type` key; the rest of the pipeline
        # (telemetry, risk, IOC extraction, ATT&CK) is keyed on the unified
        # `event_type` field. Normalize at the boundary so nothing silently
        # degrades to "other".
        for ev in events:
            if "event_type" not in ev and "type" in ev:
                ev["event_type"] = ev.pop("type")
        exit_code = data.get("exit_code")

        # Deduplicate against the live stream (same seqs) and push the events
        # that only appeared in the final pull (post-run scans, sysmon) through
        # the live sink so each one is persisted/streamed exactly once.
        if poller is not None:
            deduped = poller.dedupe(events)
            logger.info(
                "event sanity for %s: %d final, %d already live, %d new",
                aid, len(events), len(events) - len(deduped), len(deduped),
            )
            events = deduped
        if on_event is not None:
            for ev in events:
                try:
                    on_event(ev)
                except Exception:  # noqa: BLE001 - a broken sink never breaks a run
                    logger.debug("live sink failed for agent event", exc_info=True)

        # Sysmon EVTX collection — best effort.
        if sysmon_collector.is_available():
            try:
                # Copy EVTX to a known guest path so scp can fetch it.
                _ssh_cmd(
                    user, port, "127.0.0.1",
                    _ps_command(sysmon_collector.collect_command()),
                    timeout=60,
                )
                evtx_local = run_dir / f"sysmon{aid}.evtx"
                _pull_file(
                    user, port, "C:/smahg/sysmon.evtx", evtx_local,
                    attempts=3, delay=5.0,
                )
                if evtx_local.exists():
                    sysmon_events = sysmon_collector.parse_evtx(evtx_local)
                    if sysmon_events:
                        events.extend(sysmon_events)
                        logger.info(
                            "sysmon: %d event(s) added for %s", len(sysmon_events), aid
                        )
            except Exception:
                logger.debug("sysmon collection failed", exc_info=True)

        prefix = "" if aid == "0" else f"_{aid}"
        screenshots: list[str] = []
        for name in ("screenshot_before", "screenshot_after"):
            guest = f"C:/smahg/{name}.png"
            local = run_dir / f"{name}{prefix}.png"
            try:
                _scp_cmd(user, port, "127.0.0.1", str(local), guest, upload=False)
                if local.exists() and local.stat().st_size > 200:
                    screenshots.append(local.name)
            except Exception:  # noqa: BLE001
                pass
        return events, raw, screenshots, exit_code

    def _destroy(self, vm_name: str) -> None:
        # poweroff then purge (purge also handles a VM that was never created,
        # e.g. when the run failed before `clonevm` finished).
        self._vboxmanage("controlvm", vm_name, "poweroff", timeout=60)
        time.sleep(2)
        self._purge_vm(vm_name)


# In-guest helper: schedules SMAHG_Run ONCE at a time computed from the guest
# clock (immune to host/guest clock skew) and fires it via schtasks /Run.
class _LiveAgentPoller(threading.Thread):
    """Tails the in-guest agent's live event stream (C:\\smahg\\events.jsonl).

    The agent appends one compact JSON line to the file *the moment* an event
    happens (extraction step, process spawn, network touch, ...). This thread
    polls that file over SSH while the agent runs and pushes each new event
    through ``on_event`` — so the LiveRecorder persists it the instant it
    occurred and the console/WebSocket shows extraction and execution live.

    ``seq`` numbers let the caller deduplicate: the agent's final events.json
    contains every event (including the post-run scans), and events already
    streamed through this poller carry the same ``seq`` and are skipped.
    """

    def __init__(
        self,
        port: int,
        user: str,
        on_event,
        poll_seconds: float = 1.5,
    ) -> None:
        super().__init__(name="smahg-live-events", daemon=True)
        self.port = port
        self.user = user
        self.on_event = on_event
        self.poll_seconds = max(0.4, float(poll_seconds))
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._lines_seen = 0
        self.max_seq = 0
        self.streamed = 0
        self._ssh_failures = 0

    def stop(self) -> None:
        self._stop.set()

    def _read_guest(self) -> str:
        """Fetch the whole JSONL from the guest (returns '' when absent)."""
        script = (
            "$p='C:\\smahg\\events.jsonl';"
            "if(Test-Path $p){try{[System.IO.File]::ReadAllText($p)}catch{''}}"
        )
        res = _ssh_cmd(self.user, self.port, "127.0.0.1", _ps_command(script), timeout=25)
        if res.returncode != 0:
            raise OSError(f"ssh rc={res.returncode}")
        text = (res.stdout or b"").decode("utf-8-sig", errors="replace")
        return text.replace("\ufeff", "")

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                text = self._read_guest()
                if text:
                    lines = text.splitlines()
                    for raw in lines[self._lines_seen :]:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            ev = json.loads(raw)
                        except Exception:  # noqa: BLE001 - partial line, keep tailing
                            continue
                        if not isinstance(ev, dict) or not ev:
                            continue
                        # Normalize the guest's short `type` key at the boundary,
                        # matching what _execute_and_collect does for events.json.
                        if "event_type" not in ev and "type" in ev:
                            ev["event_type"] = ev.pop("type")
                        if "event_type" not in ev:
                            continue
                        seq = ev.get("seq")
                        with self._lock:
                            if isinstance(seq, int):
                                self.max_seq = max(self.max_seq, seq)
                            self._lines_seen += 1
                            self.streamed += 1
                        try:
                            self.on_event(ev)
                        except Exception:  # noqa: BLE001 - sink is best-effort
                            logger.debug("live poller sink failed", exc_info=True)
                        self._ssh_failures = 0
            except Exception:  # noqa: BLE001 - guest may be rebooting under load
                self._ssh_failures += 1
                if self._ssh_failures % 12 == 0:
                    logger.debug("live poller: %d consecutive SSH misses", self._ssh_failures)
            self._stop.wait(self.poll_seconds)

    def dedupe(self, events: list[dict]) -> list[dict]:
        """Drop events that were already streamed (same seq), newest first."""
        seen = self.max_seq
        if not seen:
            return events
        out: list[dict] = []
        for ev in events:
            seq = ev.get("seq")
            if isinstance(seq, int) and seq <= seen:
                continue
            out.append(ev)
        return out
_RUN_TASK_TEMPLATE = r'''$ErrorActionPreference = 'Continue'
$d = (Get-Date).AddMinutes(2)
$st = $d.ToString('HH:mm')
schtasks /Create /F /TN SMAHG_Run /TR "C:\smahg\run_interactive.bat" /SC ONCE /ST $st /RU "__USER__" /RP "__PASS__" /RL HIGHEST /IT | Out-Null
schtasks /Run /TN SMAHG_Run | Out-Null
Write-Output ("SMAHG_Run scheduled at " + $st)
'''


def _push_launcher(run_dir: Path, port: int, user: str) -> None:
    """Push the launcher that runs the agent inside the interactive session.

    Also pushes a small PowerShell helper that schedules the task with a trigger
    time computed *inside the guest* — immune to host/guest clock skew — then
    fires it immediately with ``schtasks /Run``.
    """
    launcher = run_dir / "run_interactive.bat"
    launcher.write_text(
        '@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\smahg\\agent.ps1"\r\n',
        encoding="utf-8",
    )
    _push_file(user, port, launcher, "C:\\smahg\\run_interactive.bat", timeout=60)

    task_script = _RUN_TASK_TEMPLATE.replace("__USER__", user).replace("__PASS__", settings.sandbox_vm_guest_pass)
    helper = run_dir / "run_task.ps1"
    helper.write_text(task_script, encoding="utf-8")
    _push_file(user, port, helper, "C:\\smahg\\run_task.ps1", timeout=60)


def _run_agent_interactive(port: int, user: str, timeout: int) -> str:
    """Execute C:\\smahg\\agent.ps1 in the logged-on desktop session.

    Uses a scheduled task with /IT so the agent's `CopyFromScreen` captures the
    real interactive desktop (auto-logon is configured by the provisioner).
    Falls back to boot-with-GUI flows when schtasks is unavailable.
    """
    # run_task.ps1 (pushed by _push_launcher) schedules the ONCE task with a
    # trigger time computed *inside the guest* — immune to host/guest clock
    # skew — and fires it immediately via `schtasks /Run` into the interactive
    # desktop session so the agent can capture real screenshots.
    res = _ssh_cmd(
        user, port, "127.0.0.1",
        'cmd /c "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\smahg\\run_task.ps1"',
        timeout=45,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.decode(errors="ignore") or "schtasks create failed")

    last = res.stdout.decode(errors="ignore")
    # The agent baselines the filesystem before and after execution, which can
    # take minutes on a real Windows image — so the wait budget must exceed the
    # sample timeout by a comfortable margin, or we delete the task mid-run and
    # collect nothing.
    grace = max(60, int(getattr(settings, "sandbox_vm_agent_grace_seconds", 300)))
    deadline = time.monotonic() + timeout + grace
    seen_running = False
    while time.monotonic() < deadline:
        q = _ssh_cmd(
            user, port, "127.0.0.1",
            'cmd /c "schtasks /Query /TN SMAHG_Run /FO CSV /NH"', timeout=30,
        )
        last = q.stdout.decode(errors="ignore").strip()
        # The agent's real completion signal is the telemetry file it writes.
        # Polling only the task state used to burn the whole budget whenever the
        # task finished between two polls — and reported success even when the
        # agent had produced nothing at all.
        probe = _ssh_cmd(
            user, port, "127.0.0.1",
            'cmd /c "if exist C:\\smahg\\events.json (echo YES) else (echo NO)"',
            timeout=30,
        )
        has_events = b"YES" in probe.stdout
        if "Running" in last:
            seen_running = True
        elif seen_running or has_events:
            time.sleep(3)  # agent flush window
            break
        elif not last:
            break  # task vanished without ever running — stop waiting
        time.sleep(2.5)
    _ssh_cmd(user, port, "127.0.0.1", 'cmd /c "schtasks /Delete /TN SMAHG_Run /F"', timeout=30)
    return last


def _iso_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def _guest_has_events(port: int, user: str) -> bool:
    """True when the in-guest agent has written its telemetry file."""
    try:
        probe = _ssh_cmd(
            user, port, "127.0.0.1",
            'cmd /c "if exist C:\\smahg\\events.json (echo YES) else (echo NO)"',
            timeout=30,
        )
        return b"YES" in probe.stdout
    except Exception:  # noqa: BLE001
        return False


def _find_recording(run_dir: Path) -> str:
    """Return the screen recording's real file name, or "".

    VirtualBox appends the screen index: asking for `recording.webm` actually
    produces `recording-screen0.webm`. Matching the exact name therefore finds
    nothing and the video silently never reaches the user, so always resolve by
    pattern.
    """
    for pattern in ("recording*.webm", "recording*.mp4", "*.webm", "*.mp4"):
        hits = sorted(run_dir.glob(pattern))
        if hits and hits[0].stat().st_size > 0:
            return hits[0].name
    return ""


# OpenSSH emits informational notices on stderr *before* the real error. On some
# builds every ssh/scp invocation is prefixed with a post-quantum warning banner:
#
#     ** WARNING: connection is not using a post-quantum key exchange algorithm.
#     ** This session may be vulnerable to "store now, decrypt later" attacks.
#     ** The server may need to be upgraded. See https://openssh.com/pq.html
#
# That banner used to consume the whole error budget, so a failure surfaced as
# "scp failed (** WARNING: connection is not using a post-quantum ..." with the
# actual cause ("scp: open local ...: Permission denied") cut off mid-path.
_SSH_NOISE_PATTERNS = (
    re.compile(r"^\*\*.*$"),                                    # banner body lines
    re.compile(r".*post-quantum key exchange.*", re.I),
    re.compile(r".*store now,? decrypt later.*", re.I),
    re.compile(r".*See https://openssh\.com/pq\.html.*", re.I),
    re.compile(r"^Warning: Permanently added .* to the list of known hosts\.?$", re.I),
    re.compile(r"^Warning: Identity file .* not accessible.*$", re.I),
    re.compile(r"^Warning: the .* host key .*$", re.I),
    re.compile(r"^Identity added: .*$", re.I),
    re.compile(r"^Authenticated to .*$", re.I),
)
_PROC_ERR_BUDGET = 400

# ---------------------------------------------------------------------------
# Host antivirus awareness
#
# The single most confusing failure mode of a Windows detonation host is not a
# sandbox bug at all: Defender's real-time protection quarantines the sample
# within a second or two of it being written to disk. The next open (by scp,
# or by anything else) fails with "Permission denied" / "No such file or
# directory", and the platform reports "the sample never reached the VM".
#
# Worse, the base64 transfer fallback does *not* evade it: Defender scans the
# decoded content of base64 containers (the detection is reported as
# ``containerfile:...exe.b64->(Base64)``), so it removes that too.
#
# These helpers let the driver say what actually happened and point at the fix.
# ---------------------------------------------------------------------------

_DEFENDER_LOG = "Microsoft-Windows-Windows Defender/Operational"


def _defender_recent_threat(name: str, *, max_events: int = 60) -> str:
    """Threat name if Windows Defender recently acted on a file called `name`.

    Best-effort and never raises: returns "" when the host is not Windows, the
    PowerShell CLI is missing, or the Defender log cannot be read (it normally
    requires no elevation to *read*).
    """
    if os.name != "nt" or not name:
        return ""
    ps = shutil.which("powershell.exe") or shutil.which("powershell")
    if not ps:
        return ""
    safe = name.replace("'", "''")
    script = (
        f"$n = '{safe}';"
        f"Get-WinEvent -FilterHashtable @{{LogName='{_DEFENDER_LOG}';ID=1116,1117}} "
        f"-MaxEvents {int(max_events)} -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Message -like ('*' + $n + '*') } | "
        "Select-Object -First 1 -ExpandProperty Message"
    )
    try:
        res = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=30,
        )
    except Exception:  # noqa: BLE001 - purely diagnostic
        return ""
    text = res.stdout.decode(errors="ignore")
    m = re.search(r"^\s*Name:\s*(\S+)", text, re.M)
    return m.group(1) if m else ""


def _host_av_note(path: Path) -> str:
    """Explain a vanished file: returns a sentence to append, or "".

    Called only *after* a transfer has failed and the file is gone, so the
    extra PowerShell round-trip is never paid on the happy path.
    """
    if path.exists():
        return ""
    threat = _defender_recent_threat(path.name)
    if threat:
        return (
            f" Windows Defender quarantined it (detection: {threat}) — the host "
            "antivirus is scanning the extraction directory and removing the "
            "malware before it can be uploaded."
        )
    return (
        " It was removed from disk during the transfer — most likely host "
        "antivirus real-time protection."
    )


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def _memory_status_ex():
    """Raw ``GlobalMemoryStatusEx`` snapshot, or None where unreadable."""
    if os.name != "nt":
        return None
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return None
        return status
    except Exception:  # noqa: BLE001
        return None


def _host_memory_mb() -> tuple[int | None, int | None]:
    """Host physical memory as ``(free_mb, total_mb)``; None where unreadable."""
    status = _memory_status_ex()
    if status is None:
        return None, None
    mib = 1024 * 1024
    return int(status.ullAvailPhys // mib), int(status.ullTotalPhys // mib)


def _host_commit_free_mb() -> int | None:
    """Commit headroom in MB — physical plus page file still available.

    The number that decides whether Windows can *back* an allocation, as
    distinct from whether it can back it out of free physical RAM. A host with
    a large, barely-used page file can host a guest that free physical RAM
    alone says it cannot; it is slower, not impossible. Read from the same
    snapshot as `_host_memory_mb` so the two can never disagree about a moment.
    """
    status = _memory_status_ex()
    if status is None:
        return None
    return int(status.ullAvailPageFile // (1024 * 1024))


def _host_memory_floor_mb(guest_mb: int) -> int:
    """The free-RAM floor below which the preflight refuses to boot.

    `max(absolute floor, guest * ratio)`: the ratio keeps the rule proportional
    for a large guest, the absolute floor keeps it reachable for a small one.
    Shared with `host_memory_status` so the console cannot describe a different
    rule from the one the preflight enforces.
    """
    ratio = float(getattr(settings, "sandbox_host_memory_min_free_ratio", 0.5) or 0.5)
    absolute = int(getattr(settings, "sandbox_host_memory_min_free_mb", 512) or 0)
    return max(absolute, int(guest_mb * ratio))


def _host_free_memory_mb() -> int | None:
    """Free physical memory on the host, in MB. None when it cannot be read."""
    return _host_memory_mb()[0]


def host_memory_status() -> dict:
    """Host RAM posture for the status/preflight endpoint. Never raises.

    Reported so the console can warn *before* a detonation is queued: a guest
    the host cannot back fails after the full boot timeout with an SSH error
    that says nothing about the real cause.

    `sufficient` deliberately mirrors the rule `_preflight_host_memory`
    actually enforces (free >= `_host_memory_floor_mb(guest)`, or — when the
    operator has enabled `sandbox_host_memory_allow_commit_override` — commit
    headroom that can back the guest plus that floor). If the two disagreed,
    the console would either warn about runs the driver starts happily, or stay
    silent about runs it is about to refuse. Between the floor and the guest's
    full size the run proceeds but is `tight`: VirtualBox overcommits, so the
    guest may thrash and boot slowly.

    `guest_mb` is the *configured* size. A clone inherits the snapshot's
    machine config, so if the base VM and the snapshot disagree this can
    understate what the clone will really ask for — reading the clone's real
    config would mean shelling out to VBoxManage on every status poll.
    """
    free, total = _host_memory_mb()
    if free is None or total is None:
        # Unknown, not insufficient: never warn on a failed measurement.
        return {
            "available": False,
            "free_mb": None,
            "total_mb": None,
            "guest_mb": None,
            "required_free_mb": None,
            "min_free_ratio": None,
            "commit_free_mb": None,
            "commit_override": None,
            "sufficient": None,
            "tight": None,
        }
    guest = max(1024, int(getattr(settings, "sandbox_vm_memory_mb", 4096) or 4096))
    ratio = float(getattr(settings, "sandbox_host_memory_min_free_ratio", 0.5) or 0.5)
    required = _host_memory_floor_mb(guest)
    commit = _host_commit_free_mb()
    # Report the override as active only when the preflight would really honour
    # it — the same predicate, evaluated the same way, so a console reading this
    # cannot promise a run the driver is about to refuse.
    override = bool(getattr(settings, "sandbox_host_memory_allow_commit_override", False))
    backed_by_commit = bool(override and commit is not None and commit >= guest + required)
    sufficient = free >= required or backed_by_commit
    return {
        "available": True,
        "free_mb": free,
        "total_mb": total,
        "guest_mb": guest,
        "required_free_mb": required,
        "min_free_ratio": ratio,
        "commit_free_mb": commit,
        "commit_override": backed_by_commit,
        "sufficient": sufficient,
        "tight": sufficient and free < guest,
    }


def defender_status() -> dict:
    """Best-effort host AV posture, for the preflight/status endpoint.

    Never raises. Exclusions cannot be read without elevation, so this reports
    the protections that *are* visible and lets the caller warn accordingly.
    """
    info: dict = {
        "platform": os.name,
        "available": False,
        "realtime_protection": None,
        "tamper_protection": None,
        "running_mode": "",
        "warning": "",
    }
    if os.name != "nt":
        return info
    ps = shutil.which("powershell.exe") or shutil.which("powershell")
    if not ps:
        return info
    script = (
        "try{$s=Get-MpComputerStatus;"
        "'RTP='+$s.RealTimeProtectionEnabled;"
        "'TAMPER='+$s.IsTamperProtected;"
        "'MODE='+$s.AMRunningMode"
        "}catch{}"
    )
    try:
        res = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=30,
        )
    except Exception:  # noqa: BLE001 - purely diagnostic
        return info
    text = res.stdout.decode(errors="ignore")
    values = dict(
        re.findall(r"^(RTP|TAMPER|MODE)=(.*)$", text, re.M)
    )
    if not values:
        return info
    info["available"] = True
    info["realtime_protection"] = values.get("RTP", "").strip().lower() == "true"
    info["tamper_protection"] = values.get("TAMPER", "").strip().lower() == "true"
    info["running_mode"] = values.get("MODE", "").strip()
    if info["realtime_protection"]:
        info["warning"] = (
            "Host antivirus real-time protection is ON. Unless the sandbox "
            "directories (storage/ and data/) are on its exclusion list, the "
            "extracted sample will be quarantined before it can reach the VM "
            "and every detonation will fail. Run "
            "infrastructure\\sandbox\\harden-host.ps1 as Administrator."
        )
    return info


def _strip_noise(text: str) -> str:
    """Drop OpenSSH informational lines, keeping only genuine error output."""
    kept = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not any(p.match(line.strip()) for p in _SSH_NOISE_PATTERNS)
    ]
    return " ".join(" ".join(kept).split())


def _proc_err(res: subprocess.CompletedProcess, *, budget: int = _PROC_ERR_BUDGET) -> str:
    """Human-readable reason from a failed subprocess result.

    The first characters of stderr are routinely useless (OpenSSH notices), so
    the notices are stripped and the *tail* is kept — the real error is emitted
    last. A leading ellipsis marks a truncated message.
    """
    raw = (res.stderr or b"") or (res.stdout or b"")
    text = raw.decode(errors="ignore").strip()
    cleaned = _strip_noise(text)
    if not cleaned:
        if text:
            # Everything the tool printed was an informational notice. Say so
            # rather than echoing the banner back as if it were the error.
            return (
                f"exit code {res.returncode} "
                "(the client emitted only informational notices, no error text)"
            )
        return f"exit code {res.returncode}"
    if len(cleaned) > budget:
        return "…" + cleaned[-budget:]
    return cleaned


def _detonate_unit(
    self: "WindowsVBoxDriver",
    run_dir: Path,
    vm_name: str,
    port: int,
    user: str,
    timeout: int,
    sample_path: Path,
    aid: str,
    sample_name: str = "sample.bin",
    on_event=None,
    on_phase=None,
    payload: bytes | None = None,
    archive_password: str = "",
    extract_in_guest: bool = False,
    prep: "_GuestPrepBudget | None" = None,
) -> tuple[list[dict], str, list[str], int | None]:
    """Deploy agent, push one sample, execute (interactive session), collect.

    Telemetry is streamed through `on_event` *as it happens* (a live poller
    tails the agent's events.jsonl while it runs), so the console shows the
    extraction and each execution as they occur.

    `extract_in_guest=True` means `sample_path` is an archive **container**:
    it is pushed into the guest as-is and the in-guest agent extracts it there
    with WinRAR/UnRAR (password-aware) and executes every artifact, streaming
    both steps live.

    `payload` carries the artifact's bytes in memory when the extractor kept
    them, letting the transfer bypass host antivirus quarantine (see
    `_push_bytes`).
    """
    if on_phase is not None:
        try:
            on_phase(
                "staging", artifact=sample_name, aid=aid,
                **({"extract_in_guest": True} if extract_in_guest else {}),
            )
        except Exception:  # noqa: BLE001
            pass
    self._deploy_agent(run_dir, port, user, timeout, sample_name,
                       archive_password=archive_password, prep=prep)
    # The container keeps its real extension so the agent's archive branch runs.
    self._push_sample(sample_path, port, user, sample_name, payload=payload)
    events, raw, shots, exit_code = self._execute_and_collect(
        run_dir, vm_name, port, user, timeout, aid, on_event=on_event
    )
    if on_phase is not None:
        try:
            on_phase("collected", artifact=sample_name, aid=aid, events=len(events))
        except Exception:  # noqa: BLE001
            pass
    return events, raw, shots, exit_code


class _FrameSampler(threading.Thread):
    """Streams the VM framebuffer as `screen_frame` events while a sample runs.

    `VBoxManage controlvm <vm> screenshotpng` reads the framebuffer *host side*,
    so this needs nothing installed inside Windows and works headless. It is
    what turns the console from a spinner into a live view of the desktop.
    """

    def __init__(self, driver, vm_name: str, run_dir: Path, emit, interval: int | None = None) -> None:
        super().__init__(daemon=True, name=f"smahg-frames-{vm_name}")
        self._driver = driver
        self._vm = vm_name
        self._run_dir = run_dir
        self._emit = emit
        self._interval = interval or max(1, settings.sandbox_screenshot_interval_seconds)
        self._stop = threading.Event()
        self._n = 0

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.wait(self._interval):
            self._n += 1
            dest = self._run_dir / f"frame_{self._n:04d}.png"
            try:
                if not self._driver._capture_frame(self._vm, dest):
                    continue
            except Exception:  # noqa: BLE001
                continue
            try:
                self._emit(
                    {
                        "event_type": "screen_frame",
                        "process": "vm",
                        "pid": None,
                        "parent_pid": None,
                        "command_line": "",
                        "target": dest.name,
                        "severity": "INFO",
                        "confidence": 1.0,
                        "detail": {"seq": self._n, "kind": "framebuffer"},
                    }
                )
            except Exception:  # noqa: BLE001
                pass
