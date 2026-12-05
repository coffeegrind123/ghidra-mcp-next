# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Job visibility (re_mcp.jobs): list_jobs rows, progress lines, and routed calls."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import mcp.types as types
import pytest
from re_mcp import jobs
from re_mcp import worker_provider as wp
from re_mcp.helpers import CALL_META_KEY, DATABASE_META_KEY
from re_mcp.worker_provider import RoutingTool, Worker, WorkerPoolProvider, WorkerState
from re_mcp_ghidra.backend import GhidraBackend

SNAPSHOT = {
    "running": [
        {
            "call": "c1",
            "tool": "execute",
            "database": "libssl",
            "read_only": False,
            "thread": "main",
            "seconds": 41.2,
        },
        {
            "call": "c2",
            "tool": "get_function",
            "database": "libcrypto",
            "read_only": True,
            "thread": "lane",
            "seconds": 0.4,
        },
    ],
    "queued": [
        {
            "call": "c3",
            "tool": "rename_function",
            "database": "libcrypto",
            "read_only": False,
            "thread": "main",
            "position": 1,
            "seconds": 12.0,
        },
        {
            "call": "c4",
            "tool": "set_comment",
            "database": "libssl",
            "read_only": False,
            "thread": "main",
            "position": 2,
            "seconds": 3.0,
        },
    ],
}


class TestDescribe:
    def test_queued_call_names_what_runs_on_its_thread(self):
        assert jobs.describe(SNAPSHOT, "c4") == (
            "queued 2nd on the main thread, behind execute on 'libssl' (running 41 s)"
        )

    def test_running_call(self):
        assert jobs.describe(SNAPSHOT, "c2") == "running on the lane thread (0 s)"

    def test_worker_side_of_execute_is_shown_as_execute(self):
        snap = {
            "running": [dict(SNAPSHOT["running"][0], tool="_execute")],
            "queued": [dict(SNAPSHOT["queued"][1])],
        }
        assert "behind execute on 'libssl'" in jobs.describe(snap, "c4")
        assert [r["tool"] for r in jobs.rows(snap, {}, None)] == ["execute", "set_comment"]
        assert jobs.rows(snap, {}, None)[1]["behind"]["tool"] == "execute"

    def test_unknown_call(self):
        assert jobs.describe(SNAPSHOT, "nope") is None

    def test_queued_with_nothing_running_yet(self):
        snap = {"running": [], "queued": [dict(SNAPSHOT["queued"][0])]}
        assert jobs.describe(snap, "c3") == "queued 1st on the main thread"

    @pytest.mark.parametrize(
        ("n", "word"),
        [(1, "1st"), (2, "2nd"), (3, "3rd"), (4, "4th"), (11, "11th"), (12, "12th"), (21, "21st")],
    )
    def test_ordinals(self, n, word):
        assert jobs._ordinal(n) == word


class TestRows:
    def test_marks_only_the_callers_calls_and_names_the_blocker(self):
        calls = {
            "c1": jobs.CallRecord("c1", "other", "execute", "libssl"),
            "c4": jobs.CallRecord("c4", "me", "set_comment", "libssl"),
        }
        out = jobs.rows(SNAPSHOT, calls, "me")
        assert [(r["tool"], r["state"], r["mine"]) for r in out] == [
            ("execute", "running", False),
            ("get_function", "running", False),
            ("rename_function", "queued", False),
            ("set_comment", "queued", True),
        ]
        mine = out[3]
        assert mine["position"] == 2
        assert mine["behind"] == {"tool": "execute", "database": "libssl", "seconds": 41.2}
        assert "session_id" not in mine and "call" not in mine

    def test_no_caller_means_nothing_is_mine(self):
        calls = {"c1": jobs.CallRecord("c1", None, "execute", "libssl")}
        assert not any(r["mine"] for r in jobs.rows(SNAPSHOT, calls, None))


class TestRunWithProgress:
    @pytest.mark.asyncio
    async def test_reports_messages_until_the_task_ends(self):
        reports: list[tuple[float, str | None]] = []

        async def report(progress, message):
            reports.append((progress, message))

        async def status():
            return "queued 1st"

        task = asyncio.create_task(asyncio.sleep(0.35))
        await jobs.run_with_progress(task, report, status, interval=0.1)
        assert task.done() and len(reports) >= 2
        assert all(m == "queued 1st" for _, m in reports)
        values = [p for p, _ in reports]
        assert values == sorted(values) and len(set(values)) == len(values)

    @pytest.mark.asyncio
    async def test_failing_status_and_report_never_touch_the_task(self):
        async def report(progress, message):
            raise RuntimeError("client gone")

        async def status():
            raise RuntimeError("worker busy")

        task = asyncio.create_task(asyncio.sleep(0.25, result=7))
        await jobs.run_with_progress(task, report, status, interval=0.05)
        assert task.result() == 7

    @pytest.mark.asyncio
    async def test_cancelling_the_caller_cancels_the_task(self):
        task = asyncio.create_task(asyncio.sleep(10))
        runner = asyncio.create_task(jobs.run_with_progress(task, AsyncMock(), None, interval=0.05))
        await asyncio.sleep(0.1)
        runner.cancel()
        with pytest.raises(asyncio.CancelledError):
            await runner
        assert task.cancelled()


# ---------------------------------------------------------------------------
# Supervisor wiring
# ---------------------------------------------------------------------------


def _result(data: dict) -> types.CallToolResult:
    return types.CallToolResult(content=[], structuredContent=data, isError=False)


class _FakeClient:
    """A worker client: the routed tool waits for *release*; _jobs answers at once."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.calls: list[tuple[str, dict]] = []

    async def call_tool_mcp(self, name, arguments, meta=None):
        self.calls.append((name, dict(meta or {})))
        if name == "_jobs":
            routed = next(m for n, m in self.calls if n != "_jobs")
            call = routed[CALL_META_KEY]
            return _result(
                {
                    "running": [
                        {
                            "call": "other",
                            "tool": "execute",
                            "database": "db1",
                            "read_only": False,
                            "thread": "main",
                            "seconds": 30.0,
                        }
                    ],
                    "queued": [
                        {
                            "call": call,
                            "tool": "rename_function",
                            "database": "db1",
                            "read_only": False,
                            "thread": "main",
                            "position": 1,
                            "seconds": 2.0,
                        }
                    ],
                }
            )
        await self.release.wait()
        return _result({"ok": True})


def _pool_with_worker(db: str = "db1") -> tuple[WorkerPoolProvider, Worker, _FakeClient]:
    pool = WorkerPoolProvider(backend=GhidraBackend)
    pool._bootstrapped = True
    worker = Worker(database_id=db, file_path=f"/tmp/{db}")
    worker.state = WorkerState.IDLE
    client = _FakeClient()
    worker.client = client
    pool._workers[worker.file_path] = worker
    pool._id_to_path[db] = worker.file_path
    return pool, worker, client


def _ctx(token):
    ctx = SimpleNamespace(
        request_context=SimpleNamespace(meta=SimpleNamespace(progressToken=token)),
        session_id="me",
        report_progress=AsyncMock(),
    )
    return ctx


def _tool(pool, name="rename_function") -> RoutingTool:
    schema = types.Tool.model_construct(
        name=name, description=name, inputSchema={"type": "object", "properties": {}}
    )
    return RoutingTool(provider=pool, mcp_tool=schema)


class TestRoutedCallProgress:
    @pytest.mark.asyncio
    async def test_waiting_call_reports_what_it_waits_behind(self, monkeypatch):
        pool, _worker, client = _pool_with_worker()
        ctx = _ctx("tok")
        monkeypatch.setattr(wp, "try_get_context", lambda: ctx)
        monkeypatch.setattr(wp, "try_get_session_id", lambda: "me")
        monkeypatch.setattr(jobs, "PROGRESS_INTERVAL_S", 0.05)
        tool = _tool(pool)

        run = asyncio.create_task(tool.run({"database": "db1"}))
        for _ in range(100):
            if ctx.report_progress.await_count >= 2:
                break
            await asyncio.sleep(0.02)
        assert len(pool._calls) == 1
        client.release.set()
        await run

        messages = [c.args[2] for c in ctx.report_progress.await_args_list]
        assert messages[0] == (
            "queued 1st on the main thread, behind execute on 'db1' (running 30 s)"
        )
        routed = [m for n, m in client.calls if n == "rename_function"]
        assert routed[0][DATABASE_META_KEY] == "db1" and routed[0][CALL_META_KEY]
        assert pool._calls == {}

    @pytest.mark.asyncio
    async def test_no_progress_token_means_no_progress_and_no_jobs_queries(self, monkeypatch):
        pool, _worker, client = _pool_with_worker()
        ctx = _ctx(None)
        monkeypatch.setattr(wp, "try_get_context", lambda: ctx)
        monkeypatch.setattr(jobs, "PROGRESS_INTERVAL_S", 0.05)
        run = asyncio.create_task(_tool(pool).run({"database": "db1"}))
        await asyncio.sleep(0.2)
        client.release.set()
        await run
        ctx.report_progress.assert_not_awaited()
        assert [n for n, _ in client.calls] == ["rename_function"]


class TestListJobs:
    @pytest.mark.asyncio
    async def test_one_query_per_worker_process_and_mine_marked(self, monkeypatch):
        pool, first, client = _pool_with_worker("db1")
        sibling = Worker(database_id="db2", file_path="/tmp/db2")
        sibling.state = WorkerState.IDLE
        sibling.client = client  # programs of one project share the process
        pool._workers[sibling.file_path] = sibling
        pool._id_to_path["db2"] = sibling.file_path
        monkeypatch.setattr(wp, "try_get_session_id", lambda: "me")

        routed = asyncio.create_task(pool.proxy_to_worker(first, "rename_function", {}))
        await asyncio.sleep(0.05)
        out = await pool.list_jobs(caller_session_id="me")
        client.release.set()
        await routed

        assert [n for n, _ in client.calls].count("_jobs") == 1
        assert out["job_count"] == 2
        queued = next(j for j in out["jobs"] if j["state"] == "queued")
        assert queued["mine"] is True and queued["behind"]["tool"] == "execute"
        running = next(j for j in out["jobs"] if j["state"] == "running")
        assert running["mine"] is False

    @pytest.mark.asyncio
    async def test_worker_that_does_not_answer_is_named(self, monkeypatch):
        pool, _worker, client = _pool_with_worker("db1")

        async def hang(*_a, **_k):
            await asyncio.sleep(10)

        client.call_tool_mcp = hang
        monkeypatch.setattr(wp, "JOBS_TIMEOUT_S", 0.05)
        out = await pool.list_jobs()
        assert out == {"jobs": [], "job_count": 0, "unanswered": ["db1"]}
