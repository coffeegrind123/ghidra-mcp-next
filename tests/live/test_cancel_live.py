# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Cancelling a call stops its job; nothing kills the worker.

The supervisor used to signal a worker with SIGUSR1 when a call to it was
cancelled, and the worker had no handler: the default action terminated it,
losing unsaved edits (measured 2026-12-01: kill -USR1, worker gone in 3 s).

The client here speaks raw JSON-RPC, as an MCP client does on Esc: tools/call,
then notifications/cancelled for that request id.
"""

from __future__ import annotations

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

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, pytestmark  # noqa: F401

SPIN = """
import time
while True:
    time.sleep(0.05)
"""

RENAME = """
from ghidra.program.model.symbol import SourceType
f = currentProgram.getFunctionManager().getFunctions(True).next()
f.setName("kept_unsaved", SourceType.USER_DEFINED)
return [str(f.getEntryPoint()), os.getpid()]
"""


class Rpc:
    """A line-delimited JSON-RPC client over the supervisor's stdio."""

    def __init__(self, env: dict[str, str], stderr: Path) -> None:
        supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
        self.stderr = stderr.open("wb")
        self.proc = subprocess.Popen(
            [str(supervisor)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.stderr,
            bufsize=0,  # select() does not see a second message a buffered readline() took
            env=env,
        )
        self.next_id = 1

    def send(self, msg: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> int:
        rid = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        return rid

    def wait(self, rid: int, timeout: float) -> dict[str, Any] | str:
        assert self.proc.stdout is not None
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            ready, _, _ = select.select([self.proc.stdout], [], [], 0.5)
            if not ready:
                if self.proc.poll() is not None:
                    return f"exited {self.proc.returncode}"
                continue
            line = self.proc.stdout.readline()
            if not line:
                return "EOF"
            msg = json.loads(line)
            if msg.get("id") == rid:
                return msg
        return "timeout"

    def call(self, name: str, args: dict[str, Any], timeout: float = 600) -> dict[str, Any]:
        msg = self.wait(self.request("tools/call", {"name": name, "arguments": args}), timeout)
        if not isinstance(msg, dict):
            return {"transport": msg}
        result = msg.get("result") or {}
        text = (result.get("content") or [{}])[0].get("text", "")
        try:
            body = json.loads(text)
        except ValueError:
            body = {"text": text}
        if isinstance(body, dict) and set(body) - {"database"} == {"result"}:
            body = {"result": body["result"]}
        return {"is_error": bool(result.get("isError")), **body} if isinstance(body, dict) else {}

    def close(self) -> None:
        self.proc.kill()
        self.proc.wait(10)
        self.stderr.close()


def _scenario(work: Path) -> dict[str, Any]:
    binary = work / "sample"
    shutil.copy(SAMPLE, binary)
    scripts = work / "scripts"
    scripts.mkdir()
    (scripts / "spin.py").write_text(SPIN)
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA, "GHIDRA_MCP_SCRIPT_DIRS": str(scripts)}
    out: dict[str, Any] = {}
    rpc = Rpc(env, work / "supervisor.stderr")
    try:
        rpc.wait(
            rpc.request(
                "initialize",
                {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "cancel-test", "version": "0"},
                },
            ),
            120,
        )
        rpc.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        rpc.call("open_database", {"file_path": str(binary), "database_id": "cx"})
        out["ready"] = rpc.call("wait_for_analysis", {"database": "cx"})

        # 1. A stray SIGUSR1 must not kill a worker holding unsaved work.
        renamed = rpc.call("execute", {"database": "cx", "code": "import os\n" + RENAME})
        out["renamed"] = renamed
        entry, pid = renamed["result"]
        os.kill(pid, signal.SIGUSR1)
        time.sleep(3)
        out["after_signal"] = rpc.call(
            "execute",
            {
                "database": "cx",
                "read_only": True,
                "code": f"import os\nf = flat.getFunctionAt(toAddr({entry!r}))\n"
                "return [str(f.getName()), os.getpid()]",
            },
            60,
        )

        # 2. Cancelling a running call stops its job, long before its own limit.
        started = time.monotonic()
        rid = rpc.request(
            "tools/call",
            {
                "name": "call",
                "arguments": {
                    "database": "cx",
                    "tool": "run_ghidra_script",
                    "arguments": {"script": "spin.py", "timeout_s": 300},
                },
            },
        )
        time.sleep(4)
        rpc.send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": rid, "reason": "user interrupt"},
            }
        )
        out["cancelled_reply"] = rpc.wait(rid, 30)
        out["next"] = rpc.call(
            "execute",
            {"database": "cx", "read_only": True, "code": "import os\nreturn os.getpid()"},
            60,
        )
        out["next_after_s"] = round(time.monotonic() - started, 1)
        out["listed"] = rpc.call("list_databases", {}, 30)
        out["pid"] = pid
    finally:
        rpc.close()
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _scenario(tmp_path_factory.mktemp("cancel"))


def test_sigusr1_does_not_kill_the_worker(run):
    after = run["after_signal"]
    assert not after.get("is_error") and "transport" not in after, after
    name, pid = after["result"]
    assert pid == run["pid"], "the worker was replaced"
    assert name == "kept_unsaved", "the unsaved edit was lost"


def test_cancel_stops_the_running_job(run):
    assert not run["next"].get("is_error") and "transport" not in run["next"], run["next"]
    # The script's own limit is 300 s; the next call is answered once the
    # cancelled job has stopped.
    assert run["next_after_s"] < 60, run["next_after_s"]
    assert run["next"]["result"] == run["pid"], "the worker was replaced"
