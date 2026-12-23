# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Ctrl-C (or SIGTERM) to the supervisor's process group, stdin still open.

Measured before the fix on 12.2: the supervisor's handler stopped the event loop,
asyncio cancelled every task together, the worker client went before shutdown_all
could send close_database, and the edit was lost; the process then never exited
(the stdio reader is a thread blocked in read()). Now the edit is saved and the
supervisor exits with 128 + the signal.
"""

from __future__ import annotations

import asyncio
import json
import os
import select
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, Recorder, pytestmark  # noqa: F401

EXIT_TIMEOUT_S = 60
RENAME = (
    "from ghidra.program.model.symbol import SourceType\n"
    "f = program.getFunctionManager().getFunctions(True).next()\n"
    "f.setName('signal_probe', SourceType.USER_DEFINED)\n"
    "return str(f.getEntryPoint())"
)


class _Rpc:
    """Raw JSON-RPC over the supervisor's stdio, so stdin stays open on purpose."""

    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.next_id = 0

    def send(self, msg: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method: str, params: dict, timeout: float = 600) -> dict:
        self.next_id += 1
        rid = self.next_id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        end = time.monotonic() + timeout
        assert self.proc.stdout is not None
        while time.monotonic() < end:
            ready, _, _ = select.select([self.proc.stdout], [], [], 1)
            if not ready:
                continue
            line = self.proc.stdout.readline()
            if not line:
                raise AssertionError(f"supervisor closed stdout during {method}")
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg
        raise AssertionError(f"no answer to {method} in {timeout} s")

    def tool(self, name: str, args: dict) -> dict:
        msg = self.request("tools/call", {"name": name, "arguments": args})
        result = msg.get("result", {})
        assert not result.get("isError"), result
        return result.get("structuredContent") or {}


def _edit_then_signal(binary: Path, sig: signal.Signals) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    proc = subprocess.Popen(
        [str(supervisor)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        # request() waits with select(): a buffered readline() would take a second message
        # with the first, and select() then waits for bytes that are already read.
        bufsize=0,
        env=env,
        start_new_session=True,
    )
    try:
        rpc = _Rpc(proc)
        rpc.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "signals", "version": "0"},
            },
        )
        rpc.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        db = rpc.tool("open_database", {"file_path": str(binary)})["database"]
        rpc.tool("wait_for_analysis", {"database": db})
        entry = rpc.tool("execute", {"database": db, "code": RENAME})["result"]

        started = time.monotonic()
        os.killpg(os.getpgid(proc.pid), sig)
        try:
            code = proc.wait(timeout=EXIT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            code = None
        return {"entry": entry, "code": code, "seconds": time.monotonic() - started}
    finally:
        if proc.poll() is None:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait()


async def _name_after_reopen(binary: Path, entry: str) -> str:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        opened = await rec("open_database", file_path=str(binary))
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        name = (await rec.tool("get_function", address=entry))["name"]
        await rec("close_database", database=rec.database, save=False)
        return name


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM], ids=["SIGINT", "SIGTERM"])
def test_signal_to_supervisor_saves_and_exits(tmp_path, sig):
    binary = tmp_path / "sample"
    shutil.copy(SAMPLE, binary)
    outcome = _edit_then_signal(binary, sig)
    assert outcome["code"] == 128 + int(sig), outcome
    assert asyncio.run(_name_after_reopen(binary, outcome["entry"])) == "signal_probe"
