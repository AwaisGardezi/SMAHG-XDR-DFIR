"""Run an external analysis tool with a timeout that actually holds.

``subprocess.run(cmd, capture_output=True, timeout=N)`` looks like a bound, and
it is not one. On timeout CPython kills the *direct* child and then calls
``communicate()`` again to drain the pipes — but CAPA and FLOSS are packaged
launchers that spawn their own children, and those inherit the pipe handles. The
grandchild keeps the write end open, ``communicate()`` never sees EOF, and the
call blocks forever.

That is not theoretical. A real analysis sat in ``STATIC_ANALYSIS`` for twenty
minutes on a 576 KB PE: CAPA finished in 45 s, FLOSS hit its 120 s "timeout" and
then hung past a further four minutes, so every stage after it was never
reached. A stage whose only failure mode is "never returns" cannot be part of a
platform that promises a finished report.

The fix is to stop using pipes for the heavy tools:

* output goes to **files**, so no reader can be held hostage by an inherited
  handle;
* the child gets its **own process group**, so a timeout can kill the whole
  tree rather than one wrapper process;
* the wait is bounded, and the kill itself is bounded, so ``TIMEOUT`` is a real
  answer instead of a hang.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence


class ToolTimeout(RuntimeError):
    """The tool exceeded its wall-clock budget and was killed."""

    def __init__(self, command: Sequence[str], seconds: float) -> None:
        self.command = list(command)
        self.seconds = seconds
        super().__init__(f"{Path(command[0]).name} exceeded {seconds:.0f}s and was killed")


@dataclass
class ToolResult:
    returncode: int
    stdout: str
    stderr: str
    seconds: float


def _kill_tree(proc: subprocess.Popen) -> None:
    """Kill the child *and everything it spawned*.

    ``CREATE_NEW_PROCESS_GROUP`` on Windows is not enough on its own (it only
    disables Ctrl+C propagation), so the tree kill goes through ``taskkill
    /T``. On POSIX the process was started in its own session, so the whole
    group can be signalled at once.
    """
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=20,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.kill()
    except OSError:
        pass


def run_tool(
    command: Sequence[str],
    *,
    timeout: float,
    cwd: str | Path | None = None,
) -> ToolResult:
    """Run ``command`` with a real wall-clock bound. Raises :class:`ToolTimeout`.

    Raises ``OSError`` when the executable cannot be started at all, so the
    caller can distinguish "not installed" from "ran and gave up".
    """
    import time

    started = time.monotonic()
    # A *best-effort* directory, not `TemporaryDirectory`: on Windows a killed
    # process tree can still hold its stdout handle for a moment, and the
    # context manager's cleanup then dies with `WinError 32` — which the CAPA
    # wrapper would report as "execution error" for a run that actually timed
    # out correctly. The output is read before cleanup and the directory is
    # removed on a best-effort basis.
    tmp = tempfile.mkdtemp(prefix="smahg-tool-")
    try:
        out_path = Path(tmp) / "stdout.txt"
        err_path = Path(tmp) / "stderr.txt"
        kwargs: dict = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        else:
            kwargs["start_new_session"] = True

        with out_path.open("w+b") as out_file, err_path.open("w+b") as err_file:
            proc = subprocess.Popen(
                list(command),
                stdin=subprocess.DEVNULL,
                stdout=out_file,
                stderr=err_file,
                cwd=str(cwd) if cwd else None,
                **kwargs,
            )
            timed_out = False
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_tree(proc)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    # The tree kill failed; do not let the caller hang while
                    # holding a zombie. Report the timeout either way.
                    pass

        elapsed = time.monotonic() - started
        stdout = _read(out_path)
        stderr = _read(err_path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if timed_out:
        raise ToolTimeout(command, timeout)

    return ToolResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout,
        stderr=stderr,
        seconds=elapsed,
    )


def _read(path: Path) -> str:
    """Read captured output, tolerating a handle a dying child still holds."""
    for _ in range(20):
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            import time

            time.sleep(0.05)
    return ""


__all__ = ["ToolResult", "ToolTimeout", "run_tool"]
