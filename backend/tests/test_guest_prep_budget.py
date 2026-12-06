"""Guest preparation: one budget for the phase, one budget per push.

Three defects, all the same shape — *a fixed number applied to an operation
whose real cost depends on how loaded the host is* — and all three only became
visible once the host was short of memory and the Windows guest started paging.

1. `_push_file_via_base64` called `_scp_cmd` without forwarding its `timeout`,
   so the staging half of a push silently took the 90 s default while the decode
   half took the caller's number. Two halves of one logical transfer, bounded by
   two unrelated constants.
2. `_push_file` applied its `timeout` to *each* attempt, so a push could cost
   three times what the caller asked for — which made the caller's number, and
   the run ceiling computed from it, meaningless.
3. `_prepare_guest` was documented as idempotent but only the `mkdir` was, so
   `_deploy_agent()`'s second call re-pushed ~3.2 MB of tools into a guest that
   already had them.

These are unit tests: no hypervisor, no VM, no SSH. The layer is exercised
through its own module-level functions, which is the only seam that matters —
`_push_file` is what the driver calls.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from app.services.sandbox import windows_driver as wd
from app.services.sandbox.windows_driver import (
    WindowsVBoxDriver,
    _GuestPrepBudget,
    _push_file,
    _push_file_via_base64,
)


# --------------------------------------------------------------------------- #
# The budget object
# --------------------------------------------------------------------------- #

def test_a_step_never_exceeds_its_cap():
    prep = _GuestPrepBudget(1800)
    assert prep.step(600) <= 600


def test_a_step_is_capped_by_what_is_left_of_the_phase():
    """The cap is an upper bound, not an entitlement."""
    prep = _GuestPrepBudget(0.05)
    time.sleep(0.06)
    assert prep.step(600) <= 1.0


def test_an_exhausted_budget_returns_a_positive_timeout():
    """Never 0 or negative: `subprocess.run(timeout=0)` raises immediately, and
    a negative one raises `ValueError`. A starved step must fail *visibly* as a
    timeout, not crash the run with a type error."""
    prep = _GuestPrepBudget(0.01)
    time.sleep(0.02)
    assert prep.step(600) > 0


def test_the_phase_remainder_shrinks_as_steps_are_taken():
    prep = _GuestPrepBudget(10)
    first = prep.step(600)
    time.sleep(0.05)
    assert prep.step(600) < first


# --------------------------------------------------------------------------- #
# One push, one budget
# --------------------------------------------------------------------------- #

def test_the_base64_staging_scp_is_given_the_callers_timeout(monkeypatch, tmp_path):
    """Defect 1. The staging `scp` used to take the 90 s default regardless."""
    src = tmp_path / "payload.bin"
    src.write_bytes(b"A" * 64)

    seen: dict = {}

    def fake_scp(user, port, host, local, remote, *, upload=True, timeout=90):
        seen["timeout"] = timeout
        return subprocess.CompletedProcess([], 0, b"", b"")

    monkeypatch.setattr(wd, "_scp_cmd", fake_scp)
    monkeypatch.setattr(
        wd, "_ssh_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 0, b"", b""),
    )

    ok, note = _push_file_via_base64("smahg", 2222, src, r"C:\smahg\x.bin", 240)

    assert ok, note
    assert seen["timeout"] == 240


def test_a_push_costs_its_budget_once_not_once_per_attempt(monkeypatch, tmp_path):
    """Defect 2. scp times out, and the fallback must get what is *left*.

    Before the fix the fallback got the full `timeout` again, so one push could
    burn three times the number the caller — and the run ceiling — budgeted for.
    """
    src = tmp_path / "payload.bin"
    src.write_bytes(b"B" * 64)

    def scp_times_out(*a, **k):
        raise subprocess.TimeoutExpired(cmd="scp", timeout=k.get("timeout", 90))

    monkeypatch.setattr(wd, "_scp_cmd", scp_times_out)

    seen: dict = {}

    def fake_fallback(user, port, local, remote, timeout):
        seen["timeout"] = timeout
        return False, "stubbed"

    monkeypatch.setattr(wd, "_push_file_via_base64", fake_fallback)

    budget = 2.0
    started = time.monotonic()
    ok, _ = _push_file("smahg", 2222, src, r"C:\smahg\x.bin", timeout=budget)
    elapsed = time.monotonic() - started

    assert ok is False
    # The fallback is handed the remainder, never the original budget again.
    assert seen["timeout"] <= budget
    assert seen["timeout"] < budget
    # And the whole push is still bounded by the caller's number.
    assert elapsed < budget * 2


def test_a_successful_scp_does_not_consult_the_fallback(monkeypatch, tmp_path):
    src = tmp_path / "payload.bin"
    src.write_bytes(b"C" * 64)
    monkeypatch.setattr(
        wd, "_scp_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 0, b"", b""),
    )
    monkeypatch.setattr(
        wd, "_push_file_via_base64",
        lambda *a, **k: pytest.fail("fallback must not run when scp succeeded"),
    )

    ok, note = _push_file("smahg", 2222, src, r"C:\smahg\x.bin", timeout=30)

    assert ok and note == "scp"


def test_an_oversized_file_is_not_offered_to_the_fallback(monkeypatch, tmp_path):
    """Base64 staging is memory-hungry; past the cap the push just fails."""
    src = tmp_path / "big.bin"
    src.write_bytes(b"D" * 64)
    monkeypatch.setattr(
        wd, "_scp_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 1, b"", b"refused"),
    )
    monkeypatch.setattr(wd, "_MAX_STDIN_PUSH_BYTES", 1)
    monkeypatch.setattr(
        wd, "_push_file_via_base64",
        lambda *a, **k: pytest.fail("oversized file must not be staged"),
    )

    ok, note = _push_file("smahg", 2222, src, r"C:\smahg\x.bin", timeout=30)

    assert ok is False
    assert "too large" in note


# --------------------------------------------------------------------------- #
# Idempotent preparation
# --------------------------------------------------------------------------- #

class _StubSelf:
    """Just enough of the driver for `_prepare_guest`, which only needs the
    presence probe. Constructing the real driver would reach for VirtualBox."""

    def __init__(self, present: set[str]) -> None:
        self._present = present

    def _existing_guest_files(self, port, user, paths):
        return set(self._present)


def _record_pushes(monkeypatch) -> list[str]:
    pushed: list[str] = []
    monkeypatch.setattr(wd, "_ssh_cmd", lambda *a, **k: subprocess.CompletedProcess([], 0, b"", b""))

    def fake_push(user, port, local, remote, timeout=120):
        pushed.append(remote)
        return True, "stub"

    monkeypatch.setattr(wd, "_push_file", fake_push)
    return pushed


def test_preparation_pushes_the_tools_when_the_guest_is_fresh(monkeypatch):
    pushed = _record_pushes(monkeypatch)

    WindowsVBoxDriver._prepare_guest(_StubSelf(set()), 2222, "smahg", _GuestPrepBudget(1800))

    assert any(p.endswith("7z.exe") for p in pushed)
    assert any(p.endswith("UnRAR.exe") for p in pushed)


def test_preparation_skips_tools_the_guest_already_has(monkeypatch):
    """Defect 3. `_deploy_agent` calls this a second time; re-uploading several
    megabytes into a paging guest is how a healthy run spends minutes on work it
    already finished."""
    pushed = _record_pushes(monkeypatch)
    already = {r"C:\smahg\7z\7z.exe", r"C:\smahg\7z\7z.dll", r"C:\smahg\winrar\UnRAR.exe"}

    WindowsVBoxDriver._prepare_guest(_StubSelf(already), 2222, "smahg", _GuestPrepBudget(1800))

    assert pushed == []


def test_a_failed_presence_probe_re_pushes_rather_than_assuming(monkeypatch):
    """A probe that cannot answer must not be read as "already present" — that
    would skip a tool the guest actually needs and fail the extraction later,
    far from the cause."""
    pushed = _record_pushes(monkeypatch)
    monkeypatch.setattr(
        wd, "_ssh_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 255, b"", b"ssh: connect refused"),
    )

    WindowsVBoxDriver._prepare_guest(_StubSelf(set()), 2222, "smahg", _GuestPrepBudget(1800))

    assert any(p.endswith("7z.exe") for p in pushed)


def test_the_presence_probe_reads_only_whole_markers(monkeypatch):
    """`HAVE:1` must not be matched inside `HAVE:11`."""
    monkeypatch.setattr(
        wd, "_ssh_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 0, b"HAVE:11\r\nHAVE:0\r\n", b""),
    )
    paths = [f"C:\\smahg\\f{i}.exe" for i in range(12)]

    present = WindowsVBoxDriver._existing_guest_files(_StubSelf(set()), 2222, "smahg", paths)

    assert present == {paths[0], paths[11]}
