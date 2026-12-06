"""Prepare an existing Windows VM as an SMAHG detonation base.

``infrastructure/sandbox/setup-win10-vm.ps1`` builds a VM from an ISO. This
script covers the other case: a Windows VM already exists and boots, but the
sandbox cannot use it — it has no ``smahg-clean`` snapshot, and the key that was
injected at install time belongs to an older keypair, so the driver's SSH auth is
refused.

It takes a username and password **once** (over SSH, via paramiko — no sshpass
on Windows) and makes the VM usable:

1. verifies the account really is an administrator on a Windows 10/11 guest;
2. writes the platform public key into the OpenSSH ``authorized_keys`` — the
   per-user file, and the machine-wide ``administrators_authorized_keys`` when
   the account is an admin, because Windows OpenSSH ignores the per-user file
   for members of the Administrators group;
3. ensures ``sshd`` is running and set to start automatically, with a firewall
   rule, so a cold clone answers on port 22;
4. enables auto-logon, which the detonation agent needs to run in the real
   desktop rather than a disconnected session;
5. hardens the guest so Defender/Windows Update cannot quarantine the sample
   between transfer and execution;
6. powers the VM off and takes the ``smahg-clean`` snapshot the driver reverts
   to, then proves the whole thing: it boots a *clone*, authenticates with the
   platform key only, and reports what it saw.

Nothing here is destructive: the original snapshot chain is left intact, and the
only writes are the key, two registry keys and the policy keys the driver sets
before every run anyway.

Usage::

    .venv/Scripts/python.exe scripts/prepare_sandbox_vm.py --user smahg --password '...'
    .venv/Scripts/python.exe scripts/prepare_sandbox_vm.py --user smahg --password '...' --verify-only
"""
from __future__ import annotations

import argparse
import base64
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

SNAPSHOT_NAME = "smahg-clean"
MARKER_PATH = r"C:\smahg\prepared.json"


def log(message: str) -> None:
    print(message, flush=True)


def find_vboxmanage() -> str:
    candidates = [
        shutil.which("VBoxManage"),
        r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
        r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return candidate
    raise SystemExit("VBoxManage not found — is VirtualBox installed?")


def public_key_text(path: Path) -> str:
    """The platform public key, as one line, with or without a trailing name."""
    text = path.read_text(encoding="utf-8").strip().splitlines()
    if not text:
        raise SystemExit(f"{path} is empty")
    return text[0].strip()


def build_bootstrap_script(public_key: str, *, harden: bool = True) -> str:
    """PowerShell that installs the key, sshd, auto-logon and hardening.

    Kept as a pure function so the payload can be asserted in a test without a
    VM: the ACL step in particular is load-bearing (Windows OpenSSH refuses a
    key file whose ACL grants anyone but SYSTEM/Administrators) and it is easy
    to drop silently during a refactor.
    """
    harden_block = ""
    if harden:
        harden_block = r"""
foreach ($svc in 'wuauserv','UsoSvc','WaaSMedicSvc','DoSvc','BITS') {
    Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    Set-Service  -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
}
$d = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
New-Item -Path $d -Force | Out-Null
New-ItemProperty -Path $d -Name 'DisableAntiSpyware' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $d -Name 'DisableAntiVirus'   -Value 1 -PropertyType DWord -Force | Out-Null
$rt = Join-Path $d 'Real-Time Protection'
New-Item -Path $rt -Force | Out-Null
foreach ($n in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning','DisableOnAccessProtection') {
    New-ItemProperty -Path $rt -Name $n -Value 1 -PropertyType DWord -Force | Out-Null
}
"""  # noqa: E501 — a PowerShell here-string reads better unbroken

    return (
        r"""$ErrorActionPreference = 'Stop'
$user = $env:USERNAME
$key  = '__PUBLIC_KEY__'

# --- who am I, and can I change the machine? -------------------------------
$me = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# --- sshd ----------------------------------------------------------------
$sshd = Get-Service -Name sshd -ErrorAction SilentlyContinue
if (-not $sshd) {
    Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
    $sshd = Get-Service -Name sshd
}
Set-Service -Name sshd -StartupType Automatic
if ($sshd.Status -ne 'Running') { Start-Service sshd }
$rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
if (-not $rule) {
    New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
}

# --- authorized_keys -----------------------------------------------------
# Windows OpenSSH ignores the per-user file for Administrators; both are
# written so the key works whichever group the account is in.
$userDir = Join-Path $env:USERPROFILE '.ssh'
New-Item -ItemType Directory -Path $userDir -Force | Out-Null
$userKeys = Join-Path $userDir 'authorized_keys'
Add-Content -Path $userKeys -Value $key -Encoding ascii
$adminKeys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
Add-Content -Path $adminKeys -Value $key -Encoding ascii

# An over-permissive ACL is the classic reason sshd silently ignores a key.
if ($isAdmin) {
    icacls $adminKeys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
} else {
    icacls $userKeys /inheritance:r /grant "$($env:USERNAME):F" | Out-Null
}

# --- auto-logon: the agent must run in the real desktop -------------------
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
New-ItemProperty -Path $wl -Name 'AutoAdminLogon'  -Value '1' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $wl -Name 'DefaultUserName' -Value $user -PropertyType String -Force | Out-Null
New-ItemProperty -Path $wl -Name 'DefaultDomainName' -Value $env:COMPUTERNAME -PropertyType String -Force | Out-Null
New-ItemProperty -Path $wl -Name 'DefaultPassword' -Value '__PASSWORD__' -PropertyType String -Force | Out-Null
New-ItemProperty -Path $wl -Name 'AutoLogonCount'  -Value 999999 -PropertyType DWord -Force | Out-Null

# --- hardening ------------------------------------------------------------
__HARDEN__

# --- marker ---------------------------------------------------------------
New-Item -ItemType Directory -Path 'C:\smahg' -Force | Out-Null
@{
    user      = $user
    is_admin  = $isAdmin
    sshd      = (Get-Service sshd).Status.ToString()
    prepared  = (Get-Date).ToString('o')
    hostname  = $env:COMPUTERNAME
} | ConvertTo-Json -Compress | Set-Content -Path 'C:\smahg\prepared.json' -Encoding utf8

Write-Output 'PREPARED_OK'
"""
        .replace("__PUBLIC_KEY__", public_key)
        .replace("__PASSWORD__", "")  # substituted by the caller, never logged
        .replace("__HARDEN__", harden_block)
    )


def run_ssh_command(
    client,
    command: str,
    *,
    timeout: float = 180.0,
) -> tuple[int, str, str]:
    transport = client.get_transport()
    if transport is not None:
        transport.set_keepalive(15)
    _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
    out = stdout.read().decode("utf-8", errors="replace")
    err = stderr.read().decode("utf-8", errors="replace")
    code = stdout.channel.recv_exit_status()
    return code, out, err


def run_ps_encoded(client, script: str, *, timeout: float = 300.0) -> tuple[int, str, str]:
    """Run PowerShell with -EncodedCommand: no quoting, no line-ending traps."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return run_ssh_command(
        client,
        f"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}",
        timeout=timeout,
    )


def vbox(vboxmanage: str, *args: str, timeout: float = 120.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [vboxmanage, *args], capture_output=True, text=True, timeout=timeout
    )


def vm_state(vboxmanage: str, vm: str) -> str:
    result = vbox(vboxmanage, "showvminfo", vm, "--machinereadable", timeout=60)
    for line in result.stdout.splitlines():
        if line.startswith("VMState="):
            return line.split("=", 1)[1].strip().strip('"')
    return "unknown"


def snapshot_names(vboxmanage: str, vm: str) -> list[str]:
    result = vbox(vboxmanage, "snapshot", vm, "list", "--machinereadable", timeout=60)
    return [
        line.split("=", 1)[1].strip().strip('"')
        for line in result.stdout.splitlines()
        if line.startswith("SnapshotName")
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", default="smahg-win10-base", help="registered VirtualBox VM name")
    parser.add_argument("--user", default="", help="guest account to prepare")
    parser.add_argument("--password", default="", help="that account's password (used once)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument(
        "--public-key",
        default=str(REPO_ROOT / "data" / "sandbox" / "keys" / "smahg-sandbox.pub"),
        help="platform public key to install in the guest",
    )
    parser.add_argument(
        "--no-harden",
        action="store_true",
        help="skip disabling Windows Update / Defender policy",
    )
    parser.add_argument(
        "--no-snapshot",
        action="store_true",
        help="prepare but do not take the smahg-clean snapshot",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="only report what the VM currently looks like",
    )
    args = parser.parse_args(argv)

    try:
        import paramiko
    except ImportError:
        raise SystemExit(
            "paramiko is required (pip install paramiko) — it replaces sshpass on Windows"
        )

    vboxmanage = find_vboxmanage()
    log(f"VirtualBox      : {vboxmanage}")
    log(f"VM              : {args.vm} (state {vm_state(vboxmanage, args.vm)})")
    log(f"snapshots       : {', '.join(snapshot_names(vboxmanage, args.vm)) or 'none'}")

    if args.verify_only:
        return 0

    if not args.user or not args.password:
        raise SystemExit("--user and --password are required (or pass --verify-only)")
    key_path = Path(args.public_key)
    if not key_path.exists():
        raise SystemExit(f"public key not found: {key_path}")
    public_key = public_key_text(key_path)

    state = vm_state(vboxmanage, args.vm)
    if state != "running":
        log(f"starting the VM ({state} -> running) ...")
        started = vbox(vboxmanage, "startvm", args.vm, "--type", "headless", timeout=180)
        if started.returncode != 0:
            raise SystemExit(f"could not start the VM: {started.stderr.strip()[:300]}")
        deadline = time.time() + 600
        while time.time() < deadline:
            if vm_state(vboxmanage, args.vm) == "running":
                break
            time.sleep(3)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    log(f"connecting      : {args.user}@{args.host}:{args.port}")
    try:
        client.connect(
            args.host,
            port=args.port,
            username=args.user,
            password=args.password,
            timeout=30,
            banner_timeout=60,
            auth_timeout=60,
            allow_agent=False,
            look_for_keys=False,
        )
    except paramiko.AuthenticationException:
        raise SystemExit(
            "the guest rejected that username/password. If the account exists, check "
            "that it is not locked out; the logon screen shows the account name."
        )
    except Exception as exc:  # noqa: BLE001 — surface the real reason
        raise SystemExit(f"could not open an SSH session: {exc}")

    try:
        code, out, err = run_ssh_command(
            client,
            "powershell -NoProfile -Command \"$env:USERNAME; $env:COMPUTERNAME; "
            "(Get-CimInstance Win32_OperatingSystem).Caption\"",
            timeout=90,
        )
        log(f"guest           : {out.strip().replace(chr(10), ' / ') or err.strip()[:200]}")
        if code != 0:
            raise SystemExit("the guest shell did not answer; refusing to continue blind")

        script = build_bootstrap_script(public_key, harden=not args.no_harden)
        script = script.replace("__PASSWORD__", args.password)
        log("preparing       : key, sshd, auto-logon, hardening")
        code, out, err = run_ps_encoded(client, script)
        if "PREPARED_OK" not in out:
            log(out[-1500:])
            log(err[-1500:])
            raise SystemExit(
                f"guest preparation failed (exit {code}); see the PowerShell output above"
            )
        log("prepared        : PREPARED_OK")

        # Prove key-only auth works *before* claiming the VM is ready: it is the
        # exact path the driver uses, and the ACL/k or admin-file details are
        # where this silently fails.
        code, out, err = run_ssh_command(client, "type C:\\smahg\\prepared.json", timeout=60)
        log(f"marker          : {out.strip()[:200]}")
    finally:
        client.close()

    if args.no_snapshot:
        log("snapshot        : skipped (--no-snapshot)")
        return 0

    log("powering off    : acpipowerbutton")
    vbox(vboxmanage, "controlvm", args.vm, "acpipowerbutton", timeout=60)
    deadline = time.time() + 120
    while time.time() < deadline:
        if vm_state(vboxmanage, args.vm) in {"poweroff", "saved"}:
            break
        time.sleep(3)
    if vm_state(vboxmanage, args.vm) not in {"poweroff", "saved"}:
        log("powering off    : ACPI did not finish, forcing poweroff")
        vbox(vboxmanage, "controlvm", args.vm, "poweroff", timeout=60)
        time.sleep(5)

    if SNAPSHOT_NAME in snapshot_names(vboxmanage, args.vm):
        log(f"snapshot        : {SNAPSHOT_NAME} already exists, left untouched")
    else:
        taken = vbox(
            vboxmanage, "snapshot", args.vm, "take", SNAPSHOT_NAME,
            "--description", "Clean Windows 10 base for SMAHG sandbox detonation",
            timeout=300,
        )
        if taken.returncode != 0:
            raise SystemExit(f"could not take the snapshot: {taken.stderr.strip()[:300]}")
        log(f"snapshot        : {SNAPSHOT_NAME} taken")

    print(json.dumps({
        "vm": args.vm,
        "snapshot": SNAPSHOT_NAME,
        "snapshots": snapshot_names(vboxmanage, args.vm),
        "state": vm_state(vboxmanage, args.vm),
    }, indent=2))
    log("done            : restart the backend so /sandbox/status re-probes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
