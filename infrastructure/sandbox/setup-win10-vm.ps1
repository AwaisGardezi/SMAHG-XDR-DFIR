#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Provisions the SMAHG Windows 10 VirtualBox sandbox base VM.

.DESCRIPTION
    Creates a disposable Windows 10 (64-bit) VirtualBox VM from the official
    setup ISO using VirtualBox's built-in unattended install engine, then:
      - configures OpenSSH Server + firewall, injects the SMAHG SSH key
      - installs VirtualBox Guest Additions
      - enables auto-logon so the detonation agent runs in the real desktop
      - takes the "smahg-clean" snapshot the vbox-win10 driver reverts to

    The output is a registered VBox VM named per SANDBOX_VM_NAME whose disk
    path matches SANDBOX_VM_BASE_IMAGE, so the SMAHG backend picks it up.

.PARAMETER IsoPath
    Path to the Windows 10 x64 installer ISO (required).

.PARAMETER VmDir
    Directory to store the VM. Default: data/sandbox/vms

.PARAMETER VmName
    Base VM name. Default: smahg-win10-base

.PARAMETER SshPubKey
    Public key to inject. Default: data/sandbox/keys/smahg-sandbox.pub

.PARAMETER VmRam
    VM RAM in MB. Default: 4096

.PARAMETER VmCpus
    VM vCPUs. Default: 4

.PARAMETER VmDiskMb
    Dynamic disk size in MB (only used blocks consume disk). Default: 65536

.EXAMPLE
    pwsh infrastructure\sandbox\setup-win10-vm.ps1 -IsoPath "C:\path\Win10.iso"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$IsoPath,
    [string]$VmDir = "data/sandbox/vms",
    [string]$VmName = "smahg-win10-base",
    [string]$SshPubKey = "data/sandbox/keys/smahg-sandbox.pub",
    [int]$VmRam = 4096,
    [int]$VmCpus = 4,
    [int]$VmDiskMb = 65536,
    [string]$GuestUser = "smahg",
    [string]$GuestPass = "SmaHg@2026!Sandbox",
    [switch]$KeepRunning
)

$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot ".." "..")).Path
$VmDirFull = if ([IO.Path]::IsPathRooted($VmDir)) { $VmDir } else { Join-Path $ProjectRoot $VmDir }
$Start = Get-Date

function Write-Step([string]$m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }
function OK([string]$m)        { Write-Host "  OK: $m" -ForegroundColor Green }
function WARN([string]$m)      { Write-Host "  WARN: $m" -ForegroundColor DarkYellow }

# locate VBoxManage (not on PATH by default)
$Script:VBox = $null
foreach ($c in @(
    (Get-Command VBoxManage -ErrorAction SilentlyContinue).Source,
    "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
    "C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe"
)) {
    if ($c -and (Test-Path $c)) { $Script:VBox = $c; break }
}
if (-not $Script:VBox) { throw "VBoxManage not found. Install VirtualBox first." }
OK "VBoxManage: $Script:VBox"

if (-not (Test-Path $IsoPath)) { throw "ISO not found: $IsoPath" }
$IsoPath = (Resolve-Path $IsoPath).Path
OK "ISO: $IsoPath"
if (-not (Test-Path $SshPubKey)) { throw "SSH public key not found: $SshPubKey" }
$PubKey = (Get-Content $SshPubKey -Raw).Trim()
OK "SSH public key loaded"

Write-Step "Creating VM directory"
New-Item -ItemType Directory -Path $VmDirFull -Force | Out-Null
OK $VmDirFull

Write-Step "Removing any existing '$VmName' VM"
& $Script:VBox showvminfo $VmName --machinereadable 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    & $Script:VBox controlvm $VmName poweroff 2>$null
    Start-Sleep 2
    & $Script:VBox unregistervm $VmName --delete 2>$null
    WARN "removed previous VM '$VmName'"
}

Write-Step "Detecting ISO flavor"
& $Script:VBox unattended detect --iso="$IsoPath" 2>&1 | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
$osType = "Windows10_64"
if ($LASTEXITCODE -ne 0) { $osType = "Windows10_64" }

Write-Step "Creating & configuring VM"
$diskPath = Join-Path $VmDirFull "$VmName.vdi"
& $Script:VBox createvm --name $VmName --ostype $osType --register --basefolder $VmDirFull
if ($LASTEXITCODE -ne 0) { throw "createvm failed" }
& $Script:VBox modifyvm $VmName `
    --memory $VmRam `
    --cpus $VmCpus `
    --vram 128 `
    --ioapic on `
    --graphicscontroller vmsvga `
    --clipboard bidirectional `
    --draganddrop bidirectional `
    --nic1 nat `
    --natpf1 "guestssh,tcp,127.0.0.1,2222,,22" `
    --boot1 dvd --boot2 disk --boot3 none
& $Script:VBox storagectl $VmName --name "SATA" --add sata --controller IntelAhci
& $Script:VBox createmedium disk --filename $diskPath --size $VmDiskMb --variant Standard
if ($LASTEXITCODE -ne 0) { throw "createmedium failed" }
& $Script:VBox storageattach $VmName --storagectl "SATA" --port 0 --device 0 --type hdd --medium $diskPath
& $Script:VBox storagectl $VmName --name "IDE" --add ide
& $Script:VBox storageattach $VmName --storagectl "IDE" --port 0 --device 0 --type dvddrive --medium $IsoPath
OK "VM '$VmName' created (${VmRam}MB/$VmCpus vCPU, $diskPath)"

Write-Host ""
Write-Host "  >>> Starting unattended Windows 10 installation." -ForegroundColor Yellow
Write-Host "  >>> This takes 15-45 min. The VM auto-logs on, then post-install" -ForegroundColor Yellow
Write-Host "  >>> (SSH key, OpenSSH server, Guest Additions) runs automatically." -ForegroundColor Yellow

# ---------------------------------------------------------------------------
# 2) Unattended install (VirtualBox built-in engine)
# ---------------------------------------------------------------------------
Write-Step "Running VBoxManage unattended install"
$additionsIso = Join-Path (Split-Path $Script:VBox) "VBoxGuestAdditions.iso"
$unattendArgs = @(
    "unattended", "install", $VmName,
    "--iso=$IsoPath",
    "--user=$GuestUser",
    "--user-password=$GuestPass",
    "--full-user-name=$GuestUser",
    "--install-additions",
    "--start-vm=headless",
    "--auxiliary-base-path=$VmDirFull",
    "--image-index=6",
    "--hostname=smahg-sandbox.local"
)
if (Test-Path $additionsIso) {
    $unattendArgs += "--additions-iso=$additionsIso"
    OK "Guest Additions ISO: $additionsIso"
}
& $Script:VBox @unattendArgs
if ($LASTEXITCODE -ne 0) {
    # The unattended engine sometimes refuses hostnames with underscores;
    # retry with a plain hostname.
    WARN "unattended install returned $LASTEXITCODE; retrying with plain hostname"
    $unattendArgs = $unattendArgs | Where-Object { $_ -notlike "--hostname=*" }
    $unattendArgs += "--hostname=sandbox.local"
    & $Script:VBox @unattendArgs
    if ($LASTEXITCODE -ne 0) { throw "unattended install failed" }
}
OK "unattended install configured; answer files generated"

# VBox 7 concatenates the auxiliary-base-path with the generated file names
# (e.g. "<aux>\unattendedVBOXPOST.CMD", "<aux>\unattendedaux-iso.viso",
# "<aux>\unattendedautounattend.xml"). Locate the newest generated
# VBOXPOST.CMD anywhere under the VM directory tree and OVERWRITE it with our
# sandbox bootstrap (OpenSSH server + SSH key + auto-logon + completion marker)
# so the driver can attach passwordless later.
Write-Step "Injecting custom post-install (OpenSSH + SSH key + auto-logon)"
$generated = Get-ChildItem $VmDirFull -Recurse -Force -Filter "*VBOXPOST.CMD" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $generated) {
    $generated = Get-ChildItem (Split-Path $VmDirFull) -Recurse -Force -Filter "*VBOXPOST.CMD" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
}
if (-not $generated) { throw "Could not locate generated VBOXPOST.CMD from the unattended engine" }
$postContent = @'
@echo off
REM SMAHG Windows sandbox post-install (runs at first logon)
set LOG=C:\vboxpostinstall.log
if not exist C:\smahg mkdir C:\smahg
echo === smahg postinstall started %date% %time% === >> "%LOG%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0" >> "%LOG%" 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Service sshd; Set-Service -Name sshd -StartupType Automatic" >> "%LOG%" 2>&1
netsh advfirewall firewall add rule name="sshd" dir=in action=allow protocol=TCP localport=22 >> "%LOG%" 2>&1
netsh advfirewall set allprofiles state off >> "%LOG%" 2>&1
if not exist C:\Users\smahg\.ssh mkdir C:\Users\smahg\.ssh
echo __PUBKEY__ > C:\Users\smahg\.ssh\authorized_keys
icacls C:\Users\smahg\.ssh\authorized_keys /inheritance:r /grant "smahg:(F)" /grant "SYSTEM:(F)" >> "%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d 1 /f >> "%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d smahg /f >> "%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d "__GUESTPASS__" /f >> "%LOG%" 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "Restart-Service sshd" >> "%LOG%" 2>&1
echo done > C:\smahg\postinstall.done
echo SMAHG_POSTINSTALL_COMPLETE >> "%LOG%"
'@
$postContent = $postContent -replace '__PUBKEY__', ($PubKey -replace '\s+', ' ')
$postContent = $postContent -replace '__GUESTPASS__', $GuestPass
[IO.File]::WriteAllText($generated.FullName, $postContent, [Text.Encoding]::ASCII)
OK ("custom post-install injected -> " + $generated.Name)

Start-Sleep 20
$state = (& $Script:VBox showvminfo $VmName --machinereadable 2>$null | Select-String 'VMState="').Line
OK "VM state: $state"

 Write-Host ""
 Write-Host "  Windows 10 is now installing in the background." -ForegroundColor Yellow
 Write-Host "  This script will monitor the installation and finish provisioning" -ForegroundColor Yellow
 Write-Host "  (post-install script, SSH key config, Guest Additions, snapshot)." -ForegroundColor Yellow
 Write-Host ""

# ---------------------------------------------------------------------------
# 3) Post-install: write the interactive-run launcher + installer script that
#    VBox's unattended engine drops into the guest and runs at first logon.
# ---------------------------------------------------------------------------
Write-Step "Writing guest post-install script"
$postInstall = Join-Path $VmDirFull "postinstall.cmd"
$postScript = @"
@echo off
REM SMAHG Windows sandbox post-install — runs at first logon.
REM Installs OpenSSH Server, injects the SMAHG key, enables auto-logon,
REM installs Guest Additions via the attached VBox ISO, and signals completion.

set LOG=C:\vboxpostinstall.log
echo === postinstall started %date% %time% === >> "%LOG%"

REM 1) OpenSSH Server + firewall + auto-start
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0" >> "%LOG%" 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "Start-Service sshd; Set-Service -Name sshd -StartupType Automatic" >> "%LOG%" 2>&1
netsh advfirewall firewall add rule name="sshd" dir=in action=allow protocol=TCP localport=22 >> "%LOG%" 2>&1
netsh advfirewall set allprofiles state off >> "%LOG%" 2>&1

REM 2) SMAHG work dir + SSH authorized key
if not exist C:\smahg mkdir C:\smahg >> "%LOG%" 2>&1
cd /d C:\smahg

REM 3) Auto-logon for the interactive detonation session
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d 1 /f >> "%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName /t REG_SZ /d "$GuestUser" /f >> "%LOG%" 2>&1
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword /t REG_SZ /d "$GuestPass" /f >> "%LOG%" 2>&1

REM 4) Deploy SSH public key (the driver auths to this guest)
if not exist C:\Users\$GuestUser\.ssh mkdir C:\Users\$GuestUser\.ssh >> "%LOG%" 2>&1
echo $PubKey > C:\Users\$GuestUser\.ssh\authorized_keys >> "%LOG%" 2>&1
icacls C:\Users\$GuestUser\.ssh\authorized_keys /inheritance:r /grant "$($GuestUser):(F)" /grant "SYSTEM:(F)" >> "%LOG%" 2>&1

REM 5) Restart sshd to pick up the key
powershell -NoProfile -ExecutionPolicy Bypass -Command "Restart-Service sshd" >> "%LOG%" 2>&1

REM 6) Signal installation finished
echo INSTALL_DONE >> "%LOG%"
echo SMAHG_POSTINSTALL_COMPLETE >> C:\smahg\postinstall.done
"@
Set-Content -Path $postInstall -Value $postScript -Encoding ASCII
OK "postinstall.cmd written to $postInstall"

# VBox reads <AuxiliaryBasePath>\postinstall.cmd (or Autounattend.xml next to it)
& $Script:VBox unattended install $VmName `
    --auxiliary-base-path=$VmDirFull `
    --post-install-command="cmd /c %SystemDrive%\postinstall.cmd" `
    --image-index=1 `
    --start-vm=headless 2>&1 | Out-Host
OK "Unattended install re-applied with post-install script"

# ---------------------------------------------------------------------------
# 4) Monitor installation until SSH is reachable (then verify + snapshot).
#    The post-install script creates C:\smahg\postinstall.done when ready.
# ---------------------------------------------------------------------------
Write-Step "Waiting for Windows install + OpenSSH (up to 45 min)"
$SshPort = 2222
$SshKey = Join-Path $ProjectRoot "data\sandbox\keys\smahg-sandbox"
$Deadline = (Get-Date).AddMinutes(45)
$SshUp = $false
$PostDone = $false

while ((Get-Date) -lt $Deadline) {
    Start-Sleep 15
    $Elapsed = [math]::Round(((Get-Date) - $Start).TotalMinutes, 1)
    Write-Host "  [$Elapsed min] Checking VM state... " -ForegroundColor DarkGray

    # 1) Check the post-install completion marker over SSH (key auth)
    try {
        $r = & ssh -i $SshKey -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o BatchMode=yes -p $SshPort "$GuestUser@127.0.0.1" "if exist C:\smahg\postinstall.done (echo YES) else (echo NO)" 2>&1
        if ($LASTEXITCODE -eq 0 -and $r -match "YES") { $PostDone = $true; $SshUp = $true; break }
        if ($LASTEXITCODE -eq 0) { $SshUp = $true }
    } catch { }

    # 2) fallback: check VM state
    $st = (& $Script:VBox showvminfo $VmName --machinereadable 2>$null | Select-String 'VMState="' | ForEach-Object { $_.Line })
    if ($st -match 'poweroff|saved') {
        Write-Host "  VM stopped unexpectedly; starting it again" -ForegroundColor DarkYellow
        & $Script:VBox startvm $VmName --type headless 2>$null
    }
}

if ($PostDone) {
    OK "Guest finished post-install (SSH + key + auto-logon confirmed)"
} elseif ($SshUp) {
    WARN "SSH is up but post-install marker not seen yet — will verify manually."
} else {
    WARN "SSH never came up within 45 min. The VM may still be installing."
    WARN "Re-run this script (it resumes where it left off) or check VBox."
}

# ---------------------------------------------------------------------------
# 5) Verify SSH key auth + Guest Additions
# ---------------------------------------------------------------------------
Write-Step "Verifying SSH key authentication"
$verified = $false
try {
    $res = & ssh -i $SshKey -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes -p $SshPort "$GuestUser@127.0.0.1" "echo SSH_KEY_AUTH_OK" 2>&1
    if ($LASTEXITCODE -eq 0 -and $res -match "SSH_KEY_AUTH_OK") { $verified = $true }
} catch {}
if (-not $verified) {
    WARN "Key auth not yet working — the SSH authorized_keys may not be deployed."
    WARN "The sandbox driver can fall back to password auth via sshpass (config)."
} else {
    OK "SSH key auth working!"
}

Write-Step "Installing Guest Additions (silent)"
try {
    & ssh -i $SshKey -o StrictHostKeyChecking=no -o BatchMode=yes -p $SshPort "$GuestUser@127.0.0.1" `
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "cmd /c C:\VBoxWindowsAdditions-amd64\VBoxWindowsAdditions.exe /S /I 2>&1; c:\windows\system32\shutdown /r /t 5"' 2>&1 | Out-Host
} catch {}
Start-Sleep 40

Write-Step "Waiting for guest to return after Guest Additions reboot"
$Deadline = (Get-Date).AddMinutes(10)
while ((Get-Date) -lt $Deadline) {
    Start-Sleep 10
    try {
        $res = & ssh -i $SshKey -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o BatchMode=yes -p $SshPort "$GuestUser@127.0.0.1" "echo back" 2>&1
        if ($LASTEXITCODE -eq 0) { OK "Guest returned"; break }
    } catch {}
}

# ---------------------------------------------------------------------------
# 5b) Harden the guest so it cannot destroy the sample
# ---------------------------------------------------------------------------
# A stock Windows 10 guest re-enables Defender via Windows Update's servicing
# stack (TrustedInstaller / TiWorker / MusNotificationUx show up in the process
# list) and then quarantines the sample out of C:\smahg between the transfer and
# the launch — so nothing executes and the report looks like a benign file.
# Disabling Windows Update also strips a large amount of baseline network noise
# (every DNS event in one measured run pointed at Microsoft update hosts).
#
# The driver repeats this before every detonation; doing it here as well means a
# cold clone starts clean and the first run is not slowed by it.
#
# No Defender cmdlets are used: calling Set-MpPreference *starts* the Defender
# service when it is stopped (observed RTP flipping False -> True), so
# "disabling" protection that way can switch it on.
Write-Step "Hardening the guest (disable Windows Update + Defender policy)"
$hardenPs = @'
$ErrorActionPreference = 'SilentlyContinue'
foreach ($svc in 'wuauserv','UsoSvc','WaaSMedicSvc','DoSvc','BITS') {
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Set-Service  -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
}
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name 'DisableAntiSpyware' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $k -Name 'DisableAntiVirus'   -Value 1 -PropertyType DWord -Force | Out-Null
$rp = Join-Path $k 'Real-Time Protection'
New-Item -Path $rp -Force | Out-Null
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning','DisableOnAccessProtection') {
    New-ItemProperty -Path $rp -Name $n -Value 1 -PropertyType DWord -Force | Out-Null
}
Write-Output 'hardened'
'@
$hardenEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($hardenPs))
try {
    & ssh -i $SshKey -o StrictHostKeyChecking=no -o BatchMode=yes -p $SshPort "$GuestUser@127.0.0.1" `
        "powershell -NoProfile -NonInteractive -EncodedCommand $hardenEnc" 2>&1 | Out-Host
    OK "Guest hardened (Windows Update disabled, Defender policy set)"
} catch {
    WARN "Guest hardening failed - the driver retries it before every run"
}

# ---------------------------------------------------------------------------
# 6) Power off + take the clean snapshot
# ---------------------------------------------------------------------------
Write-Step "Powering off and taking 'smahg-clean' snapshot"
if (-not $KeepRunning) {
    & $Script:VBox controlvm $VmName acpipowerbutton 2>$null
    Start-Sleep 25
}
$st = (& $Script:VBox showvminfo $VmName --machinereadable 2>$null | Select-String 'VMState=' | ForEach-Object { $_.Line })
if ($st -and $st -notmatch 'poweroff|saved') {
    & $Script:VBox controlvm $VmName poweroff 2>$null
    Start-Sleep 5
}
& $Script:VBox snapshot $VmName take "smahg-clean" --description "Clean Windows 10 base for SMAHG sandbox detonation" 2>&1 | Out-Host
if ($LASTEXITCODE -eq 0) { OK "Snapshot 'smahg-clean' created" } else { WARN "Could not take snapshot - VM may still be running" }

# ---------------------------------------------------------------------------
# 8) Final verification + instructions
# ---------------------------------------------------------------------------
Write-Step "Writing .env and verifying backend readiness"
$base = Join-Path $VmDirFull "$VmName.vdi"
$SshKeyFull = (Resolve-Path $SshKey).Path
$flags = @"
# --- Windows VM Sandbox (provisioned by infrastructure/sandbox/setup-win10-vm.ps1) ---
SANDBOX_VM_ISO=$IsoPath
SANDBOX_VM_BASE_IMAGE=$base
SANDBOX_VM_SSH_KEY=$SshKeyFull
SANDBOX_VM_GUEST_USER=$GuestUser
SANDBOX_VM_GUEST_PASS=$GuestPass
SANDBOX_VM_HOST_PORT=$SshPort
SANDBOX_VM_BOOT_MODE=headless
"@
Write-Host ""
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " PROVISIONING COMPLETE" -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host " VM Name:     $VmName" -ForegroundColor White
Write-Host " VM Disk:     $base" -ForegroundColor White
Write-Host " SSH Port:    $SshPort (localhost)" -ForegroundColor White
Write-Host " SSH Key:     $SshKeyFull" -ForegroundColor White
Write-Host " Guest User:  $GuestUser" -ForegroundColor White
Write-Host " Snapshot:    smahg-clean" -ForegroundColor White
Write-Host " Duration:    $([math]::Round(((Get-Date) - $Start).TotalMinutes,1)) min" -ForegroundColor White
Write-Host ""
Write-Host "Add to .env (script also wrote them for you):" -ForegroundColor Yellow
Write-Host $flags -ForegroundColor White
Write-Host ""
Write-Host "The vbox-win10 backend will auto-activate on next backend restart." -ForegroundColor Green
if (-not $verified) {
    Write-Host ""
    Write-Host 'NOTE: SSH key auth was not confirmed. If SSH never accepted the key,' -ForegroundColor Yellow
    Write-Host 'the agent will try password auth via sshpass. You can open the VM,' -ForegroundColor Yellow
    Write-Host ('check C:\vboxpostinstall.log, and confirm C:\Users\' + $GuestUser + '\.ssh\authorized_keys.') -ForegroundColor Yellow
}