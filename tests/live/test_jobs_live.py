# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Two clients on one database: the waiting one is told what it waits behind.

Measured 2026-12-05 (12.2, two clients through the proxy): a call queued behind
another client's long execute did not time out, but got no progress for the whole
wait, and list_databases said nothing about the job ahead of it. Both clients
here talk to one daemon (`serve`) over streamable HTTP, as two proxies do.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, Recorder, pytestmark  # noqa: F401

LONG_S = 15
SLEEP = f"""
import time
for _ in range({LONG_S}):
    time.sleep(1)
return "slept"
"""
DAEMON_START_S = 180


def _start_daemon(state: Path, log: Path) -> tuple[subprocess.Popen, dict[str, Any]]:
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA, "XDG_STATE_HOME": str(state)}
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "re_mcp.supervisor",
            "--backend",
            "ghidra",
            "serve",
            "--idle-timeout",
            "0",
        ],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=log.open("wb"),
        start_new_session=True,
    )
    state_file = state / "re-mcp-ghidra" / "daemon.json"
    end = time.monotonic() + DAEMON_START_S
    while time.monotonic() < end:
        if state_file.exists():
            try:
                return proc, json.loads(state_file.read_text())
            except ValueError:
                pass  # written atomically, but be safe
        if proc.poll() is not None:
            break
        time.sleep(0.5)
    proc.kill()
    raise AssertionError(f"daemon did not start: {log.read_text(errors='replace')[-2000:]}")


def _stop_daemon(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(30)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(10)


async def _scenario(work: Path, daemon: dict[str, Any]) -> dict[str, Any]:
    binary = work / "true"
    shutil.copy(SAMPLE, binary)
    url = f"http://{daemon['host']}:{daemon['port']}/mcp"

    def transport() -> StreamableHttpTransport:
        return StreamableHttpTransport(url, headers={"Authorization": f"Bearer {daemon['token']}"})

    messages: list[tuple[float, str | None]] = []

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        messages.append((progress, message))

    out: dict[str, Any] = {}
    async with (
        Client(transport(), timeout=600) as a,
        Client(transport(), timeout=600, progress_handler=on_progress) as b,
    ):
        rec_a, rec_b = Recorder(a), Recorder(b)
        db = (await rec_a("open_database", file_path=str(binary)))["database"]
        out["ready"] = await rec_a("wait_for_analysis", database=db)
        out["b_open"] = await rec_b("open_database", file_path=str(binary))
        out["db"] = db

        started = time.monotonic()
        long = asyncio.create_task(rec_a("execute", database=db, code=SLEEP, timeout_s=LONG_S + 60))
        await asyncio.sleep(2)
        rec_b.database = db
        # A write-free read, but behind a write to its database: it queues on the
        # main thread rather than going to the read lane.
        waiting = asyncio.create_task(rec_b.tool("list_functions", limit=1))
        await asyncio.sleep(1)
        out["jobs_b"] = await rec_b("call", tool="list_jobs", arguments={})
        out["jobs_a"] = await rec_a("call", tool="list_jobs", arguments={"database": db})
        out["long"] = await long
        out["long_end"] = time.monotonic() - started
        out["waiting"] = await waiting
        out["waiting_end"] = time.monotonic() - started
        out["jobs_after"] = await rec_b("call", tool="list_jobs", arguments={})
    out["messages"] = messages
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    work = tmp_path_factory.mktemp("jobs")
    state = work / "state"
    state.mkdir()
    proc, daemon = _start_daemon(state, work / "daemon.log")
    try:
        return asyncio.run(_scenario(work, daemon))
    finally:
        _stop_daemon(proc)


def test_both_calls_succeed(run):
    assert run["ready"]["is_error"] is False, run["ready"]
    assert run["b_open"]["database"] == run["db"], run["b_open"]
    assert run["long"]["is_error"] is False, run["long"]
    assert run["waiting"]["is_error"] is False, run["waiting"]
    # The read waited for the execute: same main thread, a write to its database.
    assert run["waiting_end"] >= run["long_end"] - 1, (run["waiting_end"], run["long_end"])


def test_waiting_call_is_told_what_it_waits_behind(run):
    texts = [m for _, m in run["messages"] if m]
    expected = f"behind execute on '{run['db']}'"
    assert any(expected in m and "queued 1st on the main thread" in m for m in texts), run[
        "messages"
    ]
    progress = [p for p, _ in run["messages"]]
    assert progress == sorted(progress), run["messages"]


def test_list_jobs_shows_the_running_call_and_the_queue(run):
    jobs_b = run["jobs_b"]
    assert jobs_b["is_error"] is False, jobs_b
    running = [j for j in jobs_b["jobs"] if j["state"] == "running"]
    queued = [j for j in jobs_b["jobs"] if j["state"] == "queued"]
    assert [(j["tool"], j["thread"], j["mine"]) for j in running] == [("execute", "main", False)]
    assert [(j["tool"], j["position"], j["mine"]) for j in queued] == [("list_functions", 1, True)]
    assert queued[0]["behind"]["tool"] == "execute", queued[0]

    # The other client sees the same jobs from its side.
    jobs_a = run["jobs_a"]
    mine_a = {j["tool"]: j["mine"] for j in jobs_a["jobs"]}
    assert mine_a == {"execute": True, "list_functions": False}, jobs_a


def test_nothing_listed_once_both_returned(run):
    assert run["jobs_after"]["jobs"] == [], run["jobs_after"]
