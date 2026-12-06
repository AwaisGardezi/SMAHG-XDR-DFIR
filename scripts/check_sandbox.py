#!/usr/bin/env python3
"""SMAHG sandbox health check — one command to see if the Windows VM backend is live.

Usage (from the project root):
    .venv\\Scripts\\python.exe scripts\\check_sandbox.py

Checks, in order:
  1. VirtualBox presence + registered base VM ("smahg-win10-base")
  2. Sandbox settings (backend, base image, SSH key, guest credentials)
  3. The actual driver registry verdict (what the API will use)
  4. Live probes: SSH port 2222 open? (guest reachable for detonation)
Exit code 0 = everything green.
"""
from __future__ import annotations

import socket
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
GREY = "\033[90m"
END = "\033[0m"


def ok(msg: str) -> None:
    print(f"  {GREEN}OK{END}   {msg}")


def warn(msg: str) -> None:
    print(f"  {YELLOW}WARN{END} {msg}")


def fail(msg: str) -> None:
    print(f"  {RED}FAIL{END} {msg}")


def head(msg: str) -> None:
    print(f"\n== {msg} ==")


def find_vbox() -> str | None:
    import shutil

    for c in (
        "VBoxManage",
        r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe",
        r"C:\Program Files (x86)\Oracle\VirtualBox\VBoxManage.exe",
    ):
        found = c if "\\" in c else None
        if found and Path(found).exists():
            return found
    which = __import__("shutil").which("VBoxManage")
    return which


def main() -> int:
    print("SMAHG Sandbox — Windows VM Health Check")
    print("=" * 46)

    head("1. VirtualBox")
    vbox = find_vbox()
    if not vbox:
        fail("VBoxManage not found")
        return 1
    ok(f"VBoxManage: {vbox}")

    head("2. Registered base VM")
    name = "smahg-win10-base"
    try:
        res = subprocess.run(
            [vbox, "showvminfo", name, "--machinereadable"], capture_output=True, timeout=20
        )
        if res.returncode == 0:
            state = ""
            for line in res.stdout.decode(errors="ignore").splitlines():
                if line.startswith("VMState="):
                    state = line.split("=", 1)[1].strip('"')
                    break
            ok(f"VM '{name}' registered (state: {state})")
        else:
            fail(f"VM '{name}' not registered")
            return 1
    except Exception as exc:  # noqa: BLE001
        fail(f"could not query VBox: {exc}")
        return 1

    head("3. Sandbox settings (.env)")
    from backend.app.config import settings  # noqa: E402

    ok(f"backend: {settings.sandbox_backend}")
    ok(f"base image: {settings.sandbox_vm_base_image or '(unset — uses registered VM)'}")
    ok(f"ssh key: {settings.sandbox_vm_ssh_key or '(none)'}")
    ok(f"guest user: {settings.sandbox_vm_guest_user}")
    ok(f"host port: {settings.sandbox_vm_host_port}")
    key = Path(settings.sandbox_vm_ssh_key)
    if not key.is_absolute():
        key = REPO_ROOT / key
    if key.exists():
        ok(f"SSH key exists: {key.name}")
    else:
        warn(f"SSH key missing: {key}")

    head("4. Driver registry verdict")
    from backend.app.services import sandbox as sandbox_service  # noqa: E402

    for b in sandbox_service.status()["backends"]:
        if b["available"]:
            ok(f"{b['backend']}: {b['reason']}")
        else:
            print(f"  {GREY}--    {b['backend']}: {b['reason']}{END}")
    avail, reason = sandbox_service.backend_available()
    if avail:
        ok(f"detonation backend selected: {reason}")
    else:
        fail(f"no backend: {reason}")

    head("5. Live SSH probe (guest sshd answering?)")
    port = settings.sandbox_vm_host_port
    banner = b""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.settimeout(4)
            try:
                banner = s.recv(64)
            except OSError:
                banner = b""
    except OSError:
        warn(f"port {port} not reachable (normal while the base VM is powered off; "
             "the driver boots a clone per detonation)")
    if banner.startswith(b"SSH-"):
        ok(f"guest sshd answered: {banner.decode(errors='ignore').strip()}")
    elif banner:
        print(f"  {GREY}--    port {port} open but no SSH banner (guest still booting/installing){END}")
    else:
        print(f"  {GREY}--    port {port} open (VBox forwarder) but guest sshd not answering yet{END}")

    print("\n" + ("ALL GREEN — sandbox ready." if avail else "NOT READY — see WARN/FAIL above."))
    return 0 if avail else 1


if __name__ == "__main__":
    raise SystemExit(main())