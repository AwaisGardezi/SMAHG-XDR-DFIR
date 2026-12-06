"""`run_tool` must bound a tool that spawns children — the real hang we hit.

One analysis stalled in ``STATIC_ANALYSIS`` for twenty minutes because FLOSS is
a launcher whose grandchildren inherit stdout: ``subprocess.run(timeout=120)``
killed the wrapper and then blocked forever draining a pipe the grandchild still
held. These tests pin the two properties that make the stage bounded:

* a timeout kills the whole tree and *returns*;
* output is captured without a pipe, so the bound is wall-clock, not
  "until every descendant exits".
"""
from __future__ import annotations

import subprocess
import sys
import time

import pytest

from app.services.tool_run import ToolTimeout, run_tool


def test_captures_stdout_and_returncode():
    result = run_tool(
        [sys.executable, "-c", "print('hello'); import sys; print('bad', file=sys.stderr)"],
        timeout=30,
    )

    assert result.returncode == 0
    assert "hello" in result.stdout
    assert "bad" in result.stderr
    assert result.seconds < 30


def test_nonzero_exit_is_returned_not_raised():
    result = run_tool([sys.executable, "-c", "raise SystemExit(3)"], timeout=30)

    assert result.returncode == 3


def test_timeout_kills_a_grandchild_that_holds_stdout(tmp_path):
    """The exact shape that used to hang: a child that outlives its parent.

    The grandchild writes nothing, sleeps far past the timeout and keeps the
    inherited handle open. With pipes this call never returns; with the file
    capture plus tree kill it must come back inside a couple of seconds.
    """
    marker = tmp_path / "grandchild.pid"
    script = (
        "import subprocess, sys, time\n"
        f"child = subprocess.Popen([sys.executable, '-c', "
        f"'import time; time.sleep(120)'])\n"
        f"open(r'{marker}', 'w').write(str(child.pid))\n"
        "time.sleep(120)\n"
    )

    started = time.perf_counter()
    with pytest.raises(ToolTimeout) as excinfo:
        run_tool([sys.executable, "-c", script], timeout=2)
    elapsed = time.perf_counter() - started

    assert excinfo.value.seconds == 2
    assert elapsed < 30, f"timeout did not bound the call: {elapsed:.1f}s"
    assert marker.exists(), "the grandchild never started; the test proved nothing"

    # The tree must be gone, not merely abandoned.
    pid = int(marker.read_text(encoding="utf-8"))
    deadline = time.time() + 20
    alive = True
    while time.time() < deadline:
        probe = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"]
            if sys.platform == "win32"
            else ["ps", "-p", str(pid)],
            capture_output=True,
            text=True,
        )
        alive = str(pid) in probe.stdout
        if not alive:
            break
        time.sleep(0.5)
    assert not alive, f"grandchild {pid} survived the tree kill"


def test_missing_binary_raises_oserror():
    with pytest.raises(OSError):
        run_tool(["definitely-not-a-real-tool-xyz", "--version"], timeout=5)
