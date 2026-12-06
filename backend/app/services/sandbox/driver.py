"""Sandbox driver abstraction.

A driver owns one detonation backend. The analyzer only talks to the
registry: pick the first available driver, detonate, then normalize the raw
telemetry through the shared event schema. Adding a backend (Docker, QEMU,
VirtualBox, a remote VM pool) is a matter of registering a new driver here.
"""
from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Callable


class SandboxDriver(ABC):
    name: str = "abstract"
    description: str = ""

    @abstractmethod
    def available(self) -> tuple[bool, str]:
        """Return (available, reason). The reason explains an unavailability."""

    @abstractmethod
    def detonate(
        self,
        run_dir: Path,
        sample_path: Path,
        filename: str,
        mime_type: str,
        timeout: int,
        isolated: bool,
        on_event: "Callable[[dict], None] | None" = None,
        on_phase: "Callable[[str], None] | None" = None,
    ) -> dict:
        """Execute the sample in the isolated environment and return telemetry.

        `on_event` / `on_phase` are optional progress sinks. A driver that
        supports live streaming calls them **as telemetry is produced**, so the
        console can render behavior while the sample is still running. Drivers
        that cannot stream simply ignore them; the caller falls back to
        persisting the returned `events` list at the end of the run.

        Return shape (all keys optional):
            exit_code: int | None
            duration_ms: int
            vm_name: str
            raw_log: str            # raw trace text (kept for evidence)
            events: list[dict]      # normalized event dicts (see telemetry.py)
            screenshots: list[str]  # screenshot filenames saved in run_dir
            video: str              # recording filename saved in run_dir
            artifacts: list[dict]   # per-artifact verdicts for archives
            error: str              # non-empty => the run did not fully succeed
        """


_registry: list[SandboxDriver] = []


def register(driver: SandboxDriver) -> SandboxDriver:
    _registry.append(driver)
    return driver


def drivers() -> list[SandboxDriver]:
    return list(_registry)


def probe() -> list[dict]:
    """Availability status of every registered backend (for /sandbox/status)."""
    out = []
    for d in drivers():
        ok, reason = d.available()
        out.append({"backend": d.name, "description": d.description, "available": ok, "reason": reason})
    return out


def pick(preferred: str | None = None) -> SandboxDriver | None:
    """Choose the best available driver, honoring an explicit preference.

    `preferred` is one of the driver names (docker|qemu|vbox), `none` to disable
    sandboxing entirely, or None/`auto` to let the host decide.
    """
    # `none` is a documented, explicit opt-out. Without this it fell through to
    # the `wanted or candidates` branch below — no driver is named "none", so
    # `candidates` became the full list and an installation that had deliberately
    # disabled sandboxing picked one anyway.
    if preferred == "none":
        return None
    candidates = drivers()
    if preferred and preferred != "auto":
        wanted = [d for d in candidates if d.name == preferred]
        candidates = wanted or candidates
    for d in candidates:
        ok, _ = d.available()
        if ok:
            return d
    return None


def require_tool(name: str) -> tuple[bool, str]:
    path = shutil.which(name)
    if path:
        return True, path
    return False, f"binary '{name}' not found on this host"