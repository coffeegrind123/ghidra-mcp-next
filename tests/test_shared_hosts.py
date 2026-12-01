# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Databases of one Ghidra project share a worker process (a Host).

Pure supervisor logic: which databases share a host, when the process stops,
and how a host whose process died stops being reused. The live behaviour is in
tests/live/test_shared_project_live.py.
"""

from __future__ import annotations

import asyncio
import contextlib

from re_mcp.worker_provider import Host, Worker, WorkerPoolProvider, WorkerState
from re_mcp_ghidra.backend import GhidraBackend


class _Stack:
    def __init__(self) -> None:
        self.closed = 0

    async def aclose(self) -> None:
        self.closed += 1


def _host(pool: WorkerPoolProvider, key: str, *ids: str) -> tuple[Host, list[Worker], _Stack]:
    stack = _Stack()
    host = Host(key=key, client=object(), exit_stack=stack, pid=None, databases=set(ids))  # type: ignore[arg-type]
    pool._hosts[key] = host
    workers = []
    for db in ids:
        w = Worker(database_id=db, file_path=f"/p/{db}", host_key=key, host=host)
        w.state = WorkerState.IDLE
        pool._workers[w.file_path] = w
        pool._id_to_path[db] = w.file_path
        workers.append(w)
    return host, workers, stack


def test_host_key_raw_binary_and_its_project_agree():
    raw = GhidraBackend.host_key("/fw/bin/xz")
    gpr = GhidraBackend.host_key("/fw/bin/ghidra_projects/xz.gpr", program="/xz")
    assert raw == gpr == "/fw/bin/ghidra_projects/xz"


def test_host_key_programs_of_one_project_share():
    a = GhidraBackend.host_key("/fw/ghidra_projects/fw.gpr", program="/bin/xz")
    b = GhidraBackend.host_key("/fw/ghidra_projects/fw.gpr", program="/lib/liblzma.so.5")
    assert a == b


def test_host_key_refused_name_is_sanitized_like_the_worker():
    # The worker renames ".hidden" (Ghidra refuses it) to "_hidden-<8 hex>".
    key = GhidraBackend.host_key("/w/.hidden")
    assert key is not None and key.startswith("/w/ghidra_projects/_hidden-")


def test_host_key_server_repository():
    a = GhidraBackend.host_key("ghidra://srv/repo/a/prog1")
    b = GhidraBackend.host_key("ghidra://srv:13100/repo/b/prog2")
    assert a == b == "server:srv_13100_repo"


def test_closing_one_database_keeps_the_process():
    pool = WorkerPoolProvider(backend=GhidraBackend)
    host, (a, _b), stack = _host(pool, "/p/proj", "a", "b")

    asyncio.run(pool._close_client(a))

    assert a.state == WorkerState.DEAD and a.client is None
    assert host.databases == {"b"} and stack.closed == 0
    assert pool._hosts["/p/proj"] is host


def test_closing_the_last_database_stops_the_process():
    pool = WorkerPoolProvider(backend=GhidraBackend)
    host, (a, b), stack = _host(pool, "/p/proj", "a", "b")

    asyncio.run(pool._close_client(a))
    asyncio.run(pool._close_client(b))

    assert stack.closed == 1 and host.client is None
    assert "/p/proj" not in pool._hosts


def test_a_dead_process_is_not_reused():
    pool = WorkerPoolProvider(backend=GhidraBackend)
    host, (a, _b), _ = _host(pool, "/p/proj", "a", "b")

    asyncio.run(pool.mark_worker_dead(a, process_gone=True))

    assert "/p/proj" not in pool._hosts
    assert host.databases == {"b"}


def test_analysis_blocks_the_other_databases_of_the_process():
    pool = WorkerPoolProvider(backend=GhidraBackend)
    _, (a, b), _ = _host(pool, "/p/proj", "a", "b")
    _, (c,), _ = _host(pool, "/p/other", "c")

    async def scenario() -> tuple[str | None, str | None, str | None]:
        gate = asyncio.Event()
        a.start_analysis(gate.wait())
        try:
            return pool.analyzing_sibling(b), pool.analyzing_sibling(a), pool.analyzing_sibling(c)
        finally:
            gate.set()
            with contextlib.suppress(asyncio.CancelledError):
                await a._analysis_task  # type: ignore[misc]

    assert asyncio.run(scenario()) == ("a", None, None)


def test_cancel_asks_the_worker_and_sends_no_signal(monkeypatch):
    # SIGUSR1 had no handler in the worker: its default action killed the worker.
    sent = []
    monkeypatch.setattr("os.kill", lambda pid, sig: sent.append((pid, sig)))
    calls = []

    class _Client:
        async def call_tool_mcp(self, name, args, meta=None):
            calls.append((name, args, meta))

    shared = Host(key="/p", pid=4242, databases={"a", "b"})
    worker = Worker(database_id="a", file_path="/p/a", host=shared, pid=4242)
    worker.client = _Client()  # type: ignore[assignment]

    async def scenario() -> None:
        worker._signal_cancel()
        await asyncio.sleep(0.05)

    asyncio.run(scenario())
    assert sent == []
    assert calls == [("_cancel", {}, {"re_mcp/database": "a"})]
