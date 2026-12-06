"""VM sandbox drivers — QEMU and VirtualBox.

These implement the enterprise disposable-VM lifecycle from the brief:

    CLEAN SNAPSHOT -> START VM -> EXECUTE SAMPLE -> COLLECT TELEMETRY
    -> STOP VM -> DESTROY/REVERT -> CLEAN SNAPSHOT

A writable overlay is created on top of a clean base disk; after collection
the overlay is discarded, so every run starts pristine. Execution happens via
an in-VM agent command pushed over SSH. These drivers activate automatically
once a hypervisor and base image are provisioned on the host; until then the
pipeline uses the runnable Docker fallback.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from ...config import settings
from .driver import SandboxDriver

_AGENT_CMD = (
    "cd /home/${USER}/smahg_agent 2>/dev/null || cd /tmp; "
    "chmod +x run.sh 2>/dev/null; "
    "SAMPLENAME=${SAMPLENAME} TIMEOUT=${TIMEOUT} ./run.sh"
)


class _VMDriver(SandboxDriver):
    """Shared VM lifecycle (snapshot -> boot -> exec -> collect -> revert)."""

    def available(self) -> tuple[bool, str]:
        ok, reason = self._hypervisor_available()
        if not ok:
            return False, reason
        if not settings.sandbox_vm_base_image:
            return False, "SANDBOX_VM_BASE_IMAGE not set (path to a clean base disk image)"
        base = Path(settings.sandbox_vm_base_image)
        if not base.exists():
            return False, f"base image not found: {base}"
        return True, f"{self.name} ready with base image {base.name}"

    def _hypervisor_available(self) -> tuple[bool, str]:
        raise NotImplementedError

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
        run_dir.mkdir(parents=True, exist_ok=True)
        vm_name = f"smahg-{run_dir.name}"
        started = time.monotonic()
        try:
            self._create_snapshot(run_dir, vm_name)
            self._boot(vm_name, run_dir)
            # Boot wait decoupled from the sample execution timeout (see
            # windows_driver._wait_guest): VM boot + sshd takes minutes, while
            # `timeout` is only the sample's own execution budget.
            self._wait_ssh(timeout=settings.sandbox_vm_boot_wait_seconds)
            self._push_sample(sample_path, vm_name, run_dir)
            result = self._exec_and_collect(vm_name, run_dir, timeout)
        finally:
            try:
                self._destroy(vm_name, run_dir)
            except Exception:
                pass
        return result

    # -- lifecycle primitives (implemented per-hypervisor) -------------------
    def _create_snapshot(self, run_dir: Path, vm_name: str) -> None:
        raise NotImplementedError

    def _boot(self, vm_name: str, run_dir: Path) -> None:
        raise NotImplementedError

    def _wait_ssh(self, timeout: int) -> None:
        raise NotImplementedError

    def _push_sample(self, sample_path: Path, vm_name: str, run_dir: Path) -> None:
        raise NotImplementedError

    def _exec_and_collect(self, vm_name: str, run_dir: Path, timeout: int) -> dict:
        raise NotImplementedError

    def _destroy(self, vm_name: str, run_dir: Path) -> None:
        raise NotImplementedError


class QemuDriver(_VMDriver):
    name = "qemu"
    description = "Disposable KVM/QEMU VM via qcow2 overlays, QMP control, SSH agent"

    def _hypervisor_available(self) -> tuple[bool, str]:
        if not (shutil.which("qemu-system-x86_64") or shutil.which("qemu-system-i386")):
            return False, "qemu-system-x86_64 not found on this host"
        if not shutil.which("qemu-img"):
            return False, "qemu-img not found on this host"
        if not shutil.which("sshpass"):
            return False, "sshpass not found (needed to push the agent command)"
        return True, "qemu tooling present"

    def _create_snapshot(self, run_dir: Path, vm_name: str) -> None:
        overlay = run_dir / "overlay.qcow2"
        base = Path(settings.sandbox_vm_base_image)
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(overlay)],
            capture_output=True, check=True, timeout=120,
        )
        (run_dir / "agent").mkdir(parents=True, exist_ok=True)

    def _boot(self, vm_name: str, run_dir: Path) -> None:
        overlay = run_dir / "overlay.qcow2"
        port = settings.sandbox_vm_host_port
        cmd = [
            "qemu-system-x86_64", "-display", "none", "-enable-kvm" if False else "-accel", "tcg",
            "-m", "1024", "-smp", "1",
            "-drive", f"file={overlay},format=qcow2,if=virtio",
            "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:22",
            "-device", "virtio-net-pci,netdev=n0",
            "-daemonize", "-pidfile", str(run_dir / "qemu.pid"),
        ]
        subprocess.run(cmd, capture_output=True, check=True, timeout=60)

    def _wait_ssh(self, timeout: int) -> None:
        port = settings.sandbox_vm_host_port
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                subprocess.run(
                    ["sshpass", "-p", settings.sandbox_vm_guest_pass,
                     "ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=2",
                     "-p", str(port),
                     f"{settings.sandbox_vm_guest_user}@127.0.0.1", "true"],
                    capture_output=True, timeout=5, check=True,
                )
                return
            except Exception:
                time.sleep(2)
        raise TimeoutError("guest SSH did not come up in time")

    def _push_sample(self, sample_path: Path, vm_name: str, run_dir: Path) -> None:
        port = settings.sandbox_vm_host_port
        subprocess.run(
            ["sshpass", "-p", settings.sandbox_vm_guest_pass,
             "scp", "-o", "StrictHostKeyChecking=no", "-P", str(port),
             str(sample_path),
             f"{settings.sandbox_vm_guest_user}@127.0.0.1:/home/{settings.sandbox_vm_guest_user}/sample.bin"],
            capture_output=True, check=True, timeout=60,
        )

    def _exec_and_collect(self, vm_name: str, run_dir: Path, timeout: int) -> dict:
        port = settings.sandbox_vm_host_port
        cmd = (
            "mkdir -p /home/${USER}/smahg_agent; cd /home/${USER}/smahg_agent; "
            "cat > run.sh <<'EOF'\n" + _AGENT_CMD + "\nEOF\n"
            "chmod +x run.sh; SAMPLENAME=sample.bin TIMEOUT=%d ./run.sh; cat events.json 2>/dev/null" % timeout
        )
        try:
            res = subprocess.run(
                ["sshpass", "-p", settings.sandbox_vm_guest_pass,
                 "ssh", "-o", "StrictHostKeyChecking=no", "-p", str(port),
                 f"{settings.sandbox_vm_guest_user}@127.0.0.1", cmd],
                capture_output=True, timeout=timeout + 30,
            )
            events = self._parse_agent_events(res.stdout.decode(errors="ignore"))
        except subprocess.TimeoutExpired:
            events = []
        return {
            "exit_code": None,
            "duration_ms": 0,
            "vm_name": vm_name,
            "raw_log": res.stdout.decode(errors="ignore") if "res" in dir() else "",
            "events": events,
        }

    def _destroy(self, vm_name: str, run_dir: Path) -> None:
        pidfile = run_dir / "qemu.pid"
        if pidfile.exists():
            pid = pidfile.read_text().strip()
            if pid:
                subprocess.run(["kill", pid], capture_output=True)
        overlay = run_dir / "overlay.qcow2"
        if overlay.exists():
            overlay.unlink(missing_ok=True)

    @staticmethod
    def _parse_agent_events(text: str) -> list[dict]:
        # Agent emits one JSON object per line under an events: header.
        import json
        events = []
        started = False
        for line in text.splitlines():
            line = line.strip()
            if line == "events:":
                started = True
                continue
            if started and line.startswith("{"):
                try:
                    events.append(json.loads(line))
                except ValueError:
                    continue
        return events


class VboxDriver(_VMDriver):
    name = "vbox"
    description = "Disposable VirtualBox VM via clonevm, VRDE headless, SSH agent"

    def _hypervisor_available(self) -> tuple[bool, str]:
        if not shutil.which("VBoxManage"):
            return False, "VBoxManage not found on this host"
        if not shutil.which("sshpass"):
            return False, "sshpass not found"
        return True, "VirtualBox tooling present"

    def _create_snapshot(self, run_dir: Path, vm_name: str) -> None:
        base = Path(settings.sandbox_vm_base_image)
        subprocess.run(
            ["VBoxManage", "clonevm", base.stem, "--name", vm_name, "--register"],
            capture_output=True, check=True, timeout=300,
        )
        subprocess.run(
            ["VBoxManage", "modifyvm", vm_name, "--natpf1", f"ssh,tcp,127.0.0.1,{settings.sandbox_vm_host_port},,22"],
            capture_output=True, check=True, timeout=60,
        )

    def _boot(self, vm_name: str, run_dir: Path) -> None:
        subprocess.run(["VBoxManage", "startvm", vm_name, "--type", "headless"], capture_output=True, check=True, timeout=120)

    def _wait_ssh(self, timeout: int) -> None:
        port = settings.sandbox_vm_host_port
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                subprocess.run(
                    ["sshpass", "-p", settings.sandbox_vm_guest_pass,
                     "ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=2",
                     "-p", str(port), f"{settings.sandbox_vm_guest_user}@127.0.0.1", "true"],
                    capture_output=True, timeout=5, check=True,
                )
                return
            except Exception:
                time.sleep(2)
        raise TimeoutError("guest SSH did not come up in time")

    def _push_sample(self, sample_path: Path, vm_name: str, run_dir: Path) -> None:
        port = settings.sandbox_vm_host_port
        subprocess.run(
            ["sshpass", "-p", settings.sandbox_vm_guest_pass,
             "scp", "-o", "StrictHostKeyChecking=no", "-P", str(port),
             str(sample_path),
             f"{settings.sandbox_vm_guest_user}@127.0.0.1:/home/{settings.sandbox_vm_guest_user}/sample.bin"],
            capture_output=True, check=True, timeout=60,
        )

    def _exec_and_collect(self, vm_name: str, run_dir: Path, timeout: int) -> dict:
        port = settings.sandbox_vm_host_port
        cmd = (
            "mkdir -p /home/${USER}/smahg_agent; cd /home/${USER}/smahg_agent; "
            "cat > run.sh <<'EOF'\n" + _AGENT_CMD + "\nEOF\n"
            "chmod +x run.sh; SAMPLENAME=sample.bin TIMEOUT=%d ./run.sh; cat events.json 2>/dev/null" % timeout
        )
        try:
            res = subprocess.run(
                ["sshpass", "-p", settings.sandbox_vm_guest_pass,
                 "ssh", "-o", "StrictHostKeyChecking=no", "-p", str(port),
                 f"{settings.sandbox_vm_guest_user}@127.0.0.1", cmd],
                capture_output=True, timeout=timeout + 30,
            )
            events = QemuDriver._parse_agent_events(res.stdout.decode(errors="ignore"))
        except subprocess.TimeoutExpired:
            events = []
        return {
            "exit_code": None,
            "duration_ms": 0,
            "vm_name": vm_name,
            "raw_log": res.stdout.decode(errors="ignore") if "res" in dir() else "",
            "events": events,
        }

    def _destroy(self, vm_name: str, run_dir: Path) -> None:
        subprocess.run(["VBoxManage", "controlvm", vm_name, "poweroff"], capture_output=True)
        subprocess.run(["VBoxManage", "unregistervm", vm_name, "--delete"], capture_output=True)