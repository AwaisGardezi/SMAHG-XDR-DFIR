"""A path in the environment is relative to the repository, never to the CWD.

`ANL-2026-000052`'s post-mortem found the bundled UnRAR had never been pushed
into a guest. The cause was not in the sandbox at all: `.env` set
`SANDBOX_WINRAR_DIR=tools/winrar`, the server is launched from `backend/`, and
the setting was used verbatim — so the only consumer, an `if path.exists():`
guard, answered False and skipped the push. No error, no warning, and a report
that reads like a RAR that would not open.

Every `Path` field already had an absolute default built from `REPO_ROOT`, so
the intent was never in doubt; only the override disagreed. These tests pin the
agreement, because the failure mode is silence.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.config import REPO_ROOT, Settings


def test_a_relative_path_setting_is_anchored_to_the_repo_root():
    s = Settings(sandbox_winrar_dir="tools/winrar")
    assert s.sandbox_winrar_dir.is_absolute()
    assert s.sandbox_winrar_dir == REPO_ROOT / "tools" / "winrar"


def test_an_absolute_path_setting_is_left_alone():
    elsewhere = REPO_ROOT.parent / "somewhere-else"
    s = Settings(sandbox_winrar_dir=str(elsewhere))
    assert s.sandbox_winrar_dir == elsewhere


@pytest.mark.parametrize(
    "field, relative",
    [
        ("sandbox_vm_base_image", "data/sandbox/vms/x.vdi"),
        ("sandbox_vm_ssh_key", "data/sandbox/keys/k"),
        ("sandbox_vm_iso", "iso/win10.iso"),
    ],
)
def test_a_relative_string_path_setting_is_anchored_too(field, relative):
    """These are typed `str` so callers can test them for emptiness, which means
    the `Path` branch of the validator cannot see them."""
    s = Settings(**{field: relative})
    assert Path(getattr(s, field)).is_absolute()


def test_an_empty_string_path_setting_stays_empty():
    """`Path("")` is `Path(".")`, which is **truthy** — so these fields must not
    be coerced to `Path`, or `if not settings.sandbox_vm_base_image:` would
    start meaning the opposite of what it says."""
    s = Settings(sandbox_vm_base_image="", sandbox_vm_ssh_key="")
    assert s.sandbox_vm_base_image == ""
    assert not s.sandbox_vm_base_image
    assert s.sandbox_vm_ssh_key == ""
    assert not s.sandbox_vm_ssh_key


def test_the_shipped_config_resolves_to_files_that_exist():
    """The regression pin. Before the fix, `settings.sandbox_winrar_dir`
    resolved to a `backend/tools/winrar` that does not exist, and nothing said
    so."""
    from app.config import settings

    assert settings.sandbox_winrar_dir.exists(), (
        f"{settings.sandbox_winrar_dir} does not exist — the bundled UnRAR will "
        "be silently skipped and in-guest RAR extraction will never happen"
    )
    assert (settings.sandbox_winrar_dir / "UnRAR.exe").exists()


def test_the_bundled_tools_the_guest_needs_are_present():
    """`_prepare_guest` pushes these on every fresh guest; a missing one is a
    silently skipped push, not an error."""
    for rel in ("tools/7z/7z.exe", "tools/7z/7z.dll", "tools/winrar/UnRAR.exe"):
        assert (REPO_ROOT / rel).exists(), f"{rel} is missing from the repo"
