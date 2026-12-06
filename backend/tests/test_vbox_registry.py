"""`list vms` is authoritative; `showvminfo` failing is not a negative answer.

`SBX-2026-000085` failed after **3 seconds** with

    RuntimeError: Windows 10 base VM not registered in VirtualBox — run
    infrastructure\\sandbox\\setup-win10-vm.ps1 first

while `VBoxManage list vms` listed `smahg-win10-base` the whole time. The run
started immediately after `SBX-2026-000084`'s teardown, which still held VBoxSVC,
so the per-candidate `showvminfo` could not be answered — and an unanswerable
question was reported as a negative answer, pointing the operator at a setup
script that had nothing to do with it.

The rule is the one this codebase applies everywhere else: a measurement that
failed must not be read as a verdict. `_registered_vm_names()` returns `None` for
"could not ask" and `[]` for "genuinely nothing is registered", and callers must
keep those apart.

No hypervisor is involved: `_vboxmanage` is scripted.
"""

from __future__ import annotations

import subprocess

import pytest

from app.services.sandbox import windows_driver as wd
from app.services.sandbox.windows_driver import WindowsVBoxDriver

BASE_NAME = "smahg-win10-base"
BASE_STEM = "smahg-win10-base"


class _RegistryStub:
    """Scripted `VBoxManage`, answering only `list vms` and `showvminfo`.

    The candidate-name derivation is the *real* one, so the tests exercise it
    against the pinned settings rather than restating it.
    """

    _base_vm_candidates = WindowsVBoxDriver._base_vm_candidates
    _registered_vm_names = WindowsVBoxDriver._registered_vm_names
    _resolve_base_vm = WindowsVBoxDriver._resolve_base_vm
    _vm_registered = WindowsVBoxDriver._vm_registered
    list_clones = WindowsVBoxDriver.list_clones

    def __init__(self, registered=None, list_raises=False, showvminfo_ok=False) -> None:
        self.registered = registered
        self.list_raises = list_raises
        self.showvminfo_ok = showvminfo_ok
        self.calls: list[tuple] = []

    def _vboxmanage(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == ("list", "vms"):
            if self.list_raises:
                raise OSError("VBoxManage exploded")
            out = b"".join(
                f'"{n}" {{{i}}}\n'.encode() for i, n in enumerate(self.registered or [])
            )
            return subprocess.CompletedProcess(list(args), 0, out, b"")
        if args and args[0] == "showvminfo":
            if self.showvminfo_ok:
                return subprocess.CompletedProcess(list(args), 0, b'VMState="poweroff"\n', b"")
            return subprocess.CompletedProcess(list(args), 1, b"", b"VBOX_E_OBJECT_NOT_FOUND")
        return subprocess.CompletedProcess(list(args), 1, b"", b"unexpected")


@pytest.fixture(autouse=True)
def _known_candidates(monkeypatch):
    """Pin the candidate names so the assertions do not depend on `.env`."""
    monkeypatch.setattr(wd.settings, "sandbox_vm_base_image", f"data/sandbox/vms/{BASE_STEM}.vdi")
    monkeypatch.setattr(wd.settings, "sandbox_vm_name", BASE_NAME)


# --------------------------------------------------------------------------- #
# Parsing the registry
# --------------------------------------------------------------------------- #

def test_the_registry_is_parsed_from_list_vms():
    stub = _RegistryStub(["Kali", BASE_NAME, "smahg-win-SBX-2026-000084"])
    assert WindowsVBoxDriver._registered_vm_names(stub) == [
        "Kali", BASE_NAME, "smahg-win-SBX-2026-000084",
    ]


def test_an_unanswerable_registry_is_none_not_empty():
    """`[]` means "nothing is registered"; `None` means "no idea". Callers act
    differently on the two."""
    assert WindowsVBoxDriver._registered_vm_names(_RegistryStub(list_raises=True)) is None


def test_an_empty_registry_is_an_empty_list():
    assert WindowsVBoxDriver._registered_vm_names(_RegistryStub([])) == []


# --------------------------------------------------------------------------- #
# Resolving the base
# --------------------------------------------------------------------------- #

def test_the_base_is_found_in_the_registry():
    stub = _RegistryStub(["Kali", BASE_NAME])
    assert WindowsVBoxDriver._resolve_base_vm(stub) == BASE_NAME


def test_a_base_absent_from_the_registry_resolves_to_none():
    stub = _RegistryStub(["Kali", "remnux-noble-amd64-virtualbox"])
    assert WindowsVBoxDriver._resolve_base_vm(stub) is None


def test_the_registry_is_preferred_over_showvminfo():
    """One call, and it cannot be confused by a per-VM hiccup."""
    stub = _RegistryStub(["Kali", BASE_NAME])
    WindowsVBoxDriver._resolve_base_vm(stub)

    assert [c[0] for c in stub.calls] == ["list"]


def test_an_unanswerable_registry_falls_back_to_asking_per_vm():
    stub = _RegistryStub(list_raises=True, showvminfo_ok=True)
    assert WindowsVBoxDriver._resolve_base_vm(stub) == BASE_NAME
    assert any(c[0] == "showvminfo" for c in stub.calls)


# --------------------------------------------------------------------------- #
# _vm_registered fails safe
# --------------------------------------------------------------------------- #

def test_an_unanswerable_registry_is_treated_as_registered():
    """The only caller uses this to decide whether to purge. Purging a VM that
    is not there is a harmless failed command; skipping the purge leaves a stale
    clone registered and poisons the next run."""
    assert WindowsVBoxDriver._vm_registered(_RegistryStub(list_raises=True), "any") is True


def test_a_known_registry_answers_precisely():
    stub = _RegistryStub(["Kali", BASE_NAME])
    assert WindowsVBoxDriver._vm_registered(stub, BASE_NAME) is True
    assert WindowsVBoxDriver._vm_registered(stub, "smahg-win-SBX-2026-000084") is False


# --------------------------------------------------------------------------- #
# list_clones
# --------------------------------------------------------------------------- #

def test_clones_exclude_the_base():
    stub = _RegistryStub([
        "Kali", BASE_NAME, "smahg-win-SBX-2026-000084", "smahg-win-SBX-2026-000085",
    ])
    assert sorted(WindowsVBoxDriver.list_clones(stub)) == [
        "smahg-win-SBX-2026-000084", "smahg-win-SBX-2026-000085",
    ]


def test_an_unanswerable_registry_yields_no_clones():
    """Best effort: claiming clones exist when we cannot tell would delete
    nothing at worst, but the caller only ever reclaims what it is told."""
    assert WindowsVBoxDriver.list_clones(_RegistryStub(list_raises=True)) == []
