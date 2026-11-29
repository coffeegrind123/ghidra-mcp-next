# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""A worker stopped with SIGTERM exits cleanly at any point of its startup.

The supervisor SIGTERMs a worker whose client went away, also while the worker
is still starting its JVM.  The JVM used to own SIGTERM from its start until
``re_mcp_ghidra.session`` installed the Python handler, and in that window it
exited underneath the main thread, which was inside a JPype call: the worker
died with SIGSEGV and left an ``hs_err_pid*.log`` in its working directory.

The window is found by watching ``/proc/<pid>/maps`` for ``libjvm.so``, then
SIGTERM is sent at fixed offsets after it, so each run lands at a known point.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, pytestmark  # noqa: F401

linux_only = pytest.mark.skipif(not Path("/proc/self/maps").exists(), reason="needs /proc")

JVM_APPEAR_TIMEOUT_S = 180
EXIT_TIMEOUT_S = 30
READY_TIMEOUT_S = 300

# Seconds after libjvm.so is mapped; together they cover JVM creation, the
# pyghidra launcher's setup and the tool-module imports (0.4-2.3 s measured).
OFFSETS_S = (0.0, 0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0)

CLEAN_EXITS = (0, -signal.SIGTERM, 128 + signal.SIGTERM)


def _spawn(tmp_path: Path, stderr: Path) -> subprocess.Popen:
    env = {
        **os.environ,
        "GHIDRA_INSTALL_DIR": GHIDRA,
        "RE_MCP_LOG_LEVEL": "INFO",
    }
    return subprocess.Popen(
        [sys.executable, "-m", "re_mcp_ghidra.server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=stderr.open("wb"),
        cwd=tmp_path,
        env=env,
    )


def _jvm_loaded(pid: int) -> bool:
    try:
        return "libjvm.so" in Path(f"/proc/{pid}/maps").read_text()
    except OSError:
        return False


def _wait_for(pred, timeout: float, proc: subprocess.Popen, what: str) -> None:
    deadline = time.monotonic() + timeout
    while not pred():
        if proc.poll() is not None:
            pytest.fail(f"worker exited ({proc.returncode}) before {what}")
        if time.monotonic() > deadline:
            proc.kill()
            pytest.fail(f"worker never reached {what} in {timeout}s")
        time.sleep(0.01)


def _stop_and_check(proc: subprocess.Popen, tmp_path: Path, stderr: Path, label: str) -> None:
    proc.send_signal(signal.SIGTERM)
    try:
        rc = proc.wait(EXIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        pytest.fail(f"{label}: worker still running {EXIT_TIMEOUT_S}s after SIGTERM")
    finally:
        if proc.stdin:
            proc.stdin.close()

    crash_logs = sorted(p.name for p in tmp_path.glob("hs_err_pid*.log"))
    tail = stderr.read_text(errors="replace")[-2000:]
    assert not crash_logs, f"{label}: JVM crash log {crash_logs}; stderr tail:\n{tail}"
    assert rc in CLEAN_EXITS, f"{label}: exit {rc}; stderr tail:\n{tail}"


@linux_only
@pytest.mark.parametrize("offset", OFFSETS_S)
def test_sigterm_during_jvm_start(tmp_path, offset):
    stderr = tmp_path / "worker.stderr"
    proc = _spawn(tmp_path, stderr)
    _wait_for(lambda: _jvm_loaded(proc.pid), JVM_APPEAR_TIMEOUT_S, proc, "loading libjvm.so")
    time.sleep(offset)
    _stop_and_check(proc, tmp_path, stderr, f"SIGTERM {offset}s after libjvm.so")


@linux_only
def test_sigterm_when_ready(tmp_path):
    stderr = tmp_path / "worker.stderr"
    proc = _spawn(tmp_path, stderr)
    _wait_for(
        lambda: b"MCP server started" in stderr.read_bytes(),
        READY_TIMEOUT_S,
        proc,
        "ready",
    )
    _stop_and_check(proc, tmp_path, stderr, "SIGTERM when ready")


def _worker_child_pid() -> int:
    """The re_mcp_ghidra.server process this test spawned."""
    me = str(os.getpid())
    for status in Path("/proc").glob("[0-9]*/status"):
        try:
            fields = dict(
                line.split(":\t", 1) for line in status.read_text().splitlines() if ":\t" in line
            )
            cmdline = (status.parent / "cmdline").read_bytes()
        except OSError:
            continue
        if fields.get("PPid", "").strip() == me and b"re_mcp_ghidra.server" in cmdline:
            return int(status.parent.name)
    raise LookupError("worker process not found")


async def _rename_then_sigterm(binary: Path, tmp_path: Path) -> tuple[str, int]:
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    transport = StdioTransport(
        sys.executable, ["-m", "re_mcp_ghidra.server"], env=env, cwd=str(tmp_path)
    )
    async with Client(transport, timeout=600) as client:
        await client.call_tool("open_database", {"file_path": str(binary)})
        renamed = await client.call_tool(
            "rename_function", {"address": "entry", "new_name": "renamed_before_sigterm"}
        )
        address = renamed.structured_content["address"]
        pid = _worker_child_pid()
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + EXIT_TIMEOUT_S
        while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
            # A zombie keeps its /proc entry until the transport reaps it.
            if "zombie" in Path(f"/proc/{pid}/status").read_text(errors="replace"):
                break
            await asyncio.sleep(0.1)
        state = (
            Path(f"/proc/{pid}/status").read_text(errors="replace")
            if Path(f"/proc/{pid}").exists()
            else "gone"
        )
        assert "zombie" in state or state == "gone", f"worker alive after SIGTERM: {state[:200]}"
    return address, pid


async def _name_at(binary: Path, tmp_path: Path, address: str) -> str:
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    transport = StdioTransport(
        sys.executable, ["-m", "re_mcp_ghidra.server"], env=env, cwd=str(tmp_path)
    )
    async with Client(transport, timeout=600) as client:
        await client.call_tool("open_database", {"file_path": str(binary)})
        func = await client.call_tool("get_function", {"address": address})
        return func.structured_content["name"]


@linux_only
def test_sigterm_saves_open_database(tmp_path):
    """SIGTERM with stdin still open saves the edit and exits without a crash."""
    binary = tmp_path / "sample"
    shutil.copy(SAMPLE, binary)
    address, _pid = asyncio.run(_rename_then_sigterm(binary, tmp_path))
    assert not list(tmp_path.glob("hs_err_pid*.log"))
    assert asyncio.run(_name_at(binary, tmp_path, address)) == "renamed_before_sigterm"


async def _rename_then_supervisor_kill(binary: Path, tmp_path: Path) -> str:
    """Rename, then stop the worker the way the supervisor does (``_kill_pid``)."""
    from re_mcp.worker_provider import _kill_pid  # noqa: PLC0415

    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    transport = StdioTransport(
        sys.executable, ["-m", "re_mcp_ghidra.server"], env=env, cwd=str(tmp_path)
    )
    async with Client(transport, timeout=600) as client:
        await client.call_tool("open_database", {"file_path": str(binary)})
        renamed = await client.call_tool(
            "rename_function", {"address": "entry", "new_name": "renamed_before_kill"}
        )
        await _kill_pid(_worker_child_pid())
        return renamed.structured_content["address"]


@linux_only
def test_supervisor_kill_saves_open_database(tmp_path):
    """SIGTERM then SIGKILL 0.5 s later, stdin still open: the edit is saved.

    The worker used to wait up to 5 s for its MCP thread (blocked reading stdin)
    before saving, so the supervisor's SIGKILL always came first.
    """
    binary = tmp_path / "sample"
    shutil.copy(SAMPLE, binary)
    address = asyncio.run(_rename_then_supervisor_kill(binary, tmp_path))
    assert asyncio.run(_name_at(binary, tmp_path, address)) == "renamed_before_kill"
