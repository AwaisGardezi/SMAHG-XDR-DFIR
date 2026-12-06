"""A guest that never started must not be reported as a guest that boots slowly.

`SBX-2026-000081` spent the whole 420 s boot wait and produced

    TimeoutError: Windows guest SSH did not come up in time

while `VBoxManage list runningvms` was empty for the entire run. The host had
~950 MB free against a 2 048 MB guest, so VirtualBox accepted `startvm`, aborted
the VM immediately, and `startvm` still exited 0.

The message is what makes this a defect rather than bad luck. "SSH did not come
up in time" reads as *slow guest*, and the fix an operator reaches for is a
longer `sandbox_vm_boot_wait_seconds` — a setting that was never the problem.
The codebase's rule elsewhere is that one message must not mean two things; the
boot wait was the exception.

These tests use a stub VM controller, so no hypervisor is involved.
"""

from __future__ import annotations

import subprocess

import pytest

from app.services.sandbox import windows_driver as wd
from app.services.sandbox.windows_driver import WindowsVBoxDriver


class _VBoxStub:
    """Stands in for the driver's `_vboxmanage`, returning a scripted VMState.

    `_vm_state` is the *real* implementation, so its parsing is under test too;
    only the controller underneath it is scripted.
    """

    _vm_state = WindowsVBoxDriver._vm_state

    def __init__(self, state: str | None = "running", rc: int = 0) -> None:
        self.state = state
        self.rc = rc
        self.calls: list[tuple] = []

    def _vboxmanage(self, *args, **kwargs):
        self.calls.append(args)
        out = b"" if self.state is None else f'VMState="{self.state}"\n'.encode()
        return subprocess.CompletedProcess(list(args), self.rc, out, b"")


# --------------------------------------------------------------------------- #
# Reading the state
# --------------------------------------------------------------------------- #

def test_vm_state_is_parsed_from_machinereadable_output():
    assert WindowsVBoxDriver._vm_state(_VBoxStub("running"), "vm") == "running"
    assert WindowsVBoxDriver._vm_state(_VBoxStub("aborted"), "vm") == "aborted"


def test_vm_state_is_none_when_the_query_fails():
    """`None` means "could not tell", and must never be read as "not running"."""
    assert WindowsVBoxDriver._vm_state(_VBoxStub("aborted", rc=1), "vm") is None
    assert WindowsVBoxDriver._vm_state(_VBoxStub(None), "vm") is None


# --------------------------------------------------------------------------- #
# _boot: startvm returning 0 is not proof of a guest
# --------------------------------------------------------------------------- #

def test_boot_accepts_a_running_guest():
    WindowsVBoxDriver._boot(_VBoxStub("running"), "smahg-win-SBX-1")


def test_boot_rejects_a_vm_that_aborted_right_after_startvm():
    with pytest.raises(RuntimeError) as excinfo:
        WindowsVBoxDriver._boot(_VBoxStub("aborted"), "smahg-win-SBX-1")
    assert "did not stay running" in str(excinfo.value)
    assert "aborted" in str(excinfo.value)


def test_boot_still_proceeds_when_the_state_cannot_be_read():
    """A failed measurement must not fail a run — the boot wait still applies."""
    WindowsVBoxDriver._boot(_VBoxStub(None), "smahg-win-SBX-1")


@pytest.mark.parametrize("state", ["poweroff", "gurumeditation", "saved"])
def test_boot_rejects_every_terminal_state(state):
    with pytest.raises(RuntimeError):
        WindowsVBoxDriver._boot(_VBoxStub(state), "smahg-win-SBX-1")


# --------------------------------------------------------------------------- #
# _wait_guest: slow is not the same as dead
# --------------------------------------------------------------------------- #

@pytest.fixture()
def fast_wait(monkeypatch):
    """Make the wait loop cheap: no sleeping, and check state every pass."""
    monkeypatch.setattr(wd.time, "sleep", lambda _s: None)
    monkeypatch.setattr(wd, "_GUEST_STATE_CHECK_SECONDS", 0.0)
    monkeypatch.setattr(
        wd, "_ssh_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 255, b"", b"ssh: refused"),
    )


def test_a_dead_guest_fails_fast_with_the_state(monkeypatch, fast_wait):
    """The whole point: seconds, not the full boot wait."""
    with pytest.raises(TimeoutError) as excinfo:
        WindowsVBoxDriver._wait_guest(
            _VBoxStub("aborted"), 2222, "smahg", timeout=5, vm_name="smahg-win-SBX-1"
        )
    msg = str(excinfo.value)
    assert "is not running" in msg
    assert "aborted" in msg
    # It must not be the ambiguous message.
    assert "SSH did not come up in time" not in msg


def test_a_running_guest_is_still_waited_for(monkeypatch, fast_wait):
    """A guest that is up but has not started sshd is the case the wait is for,
    so it must run the full timeout and say so."""
    with pytest.raises(TimeoutError) as excinfo:
        WindowsVBoxDriver._wait_guest(
            _VBoxStub("running"), 2222, "smahg", timeout=1, vm_name="smahg-win-SBX-1"
        )
    msg = str(excinfo.value)
    assert "slow boot rather than a dead one" in msg


def test_waiting_stops_as_soon_as_sshd_answers(monkeypatch, fast_wait):
    monkeypatch.setattr(
        wd, "_ssh_cmd",
        lambda *a, **k: subprocess.CompletedProcess([], 0, b"ready\n", b""),
    )
    WindowsVBoxDriver._wait_guest(
        _VBoxStub("running"), 2222, "smahg", timeout=30, vm_name="smahg-win-SBX-1"
    )


def test_the_state_is_only_sampled_periodically(monkeypatch, fast_wait):
    """One `showvminfo` per pass would be a subprocess every 3 s for 7 minutes."""
    monkeypatch.setattr(wd, "_GUEST_STATE_CHECK_SECONDS", 3600.0)
    stub = _VBoxStub("running")

    with pytest.raises(TimeoutError):
        WindowsVBoxDriver._wait_guest(stub, 2222, "smahg", timeout=1, vm_name="vm")

    assert stub.calls == [], "state was sampled before the first interval elapsed"


def test_without_a_vm_name_the_wait_is_unchanged(monkeypatch, fast_wait):
    """Callers that cannot supply a name keep the old behaviour rather than
    getting a false 'not running' verdict."""
    with pytest.raises(TimeoutError) as excinfo:
        WindowsVBoxDriver._wait_guest(_VBoxStub("aborted"), 2222, "smahg", timeout=1)
    assert "SSH did not come up in time" in str(excinfo.value)
