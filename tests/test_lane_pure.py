# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""The read lane: routing, ordering against writes, cancel, and the main-only list.

call_ghidra runs here as in a worker: the main thread runs the MainThreadExecutor
and the event loop runs on another thread. Tools are plain functions that sleep
and record which thread ran them and when.
"""

from __future__ import annotations

import ast
import asyncio
import contextvars
import pathlib
import threading
import time
from types import SimpleNamespace

import pytest
import re_mcp.helpers as core_helpers
from re_mcp.server import MainThreadExecutor
from re_mcp_ghidra import cancel
from re_mcp_ghidra import (
    session as _session,  # noqa: F401  (installs a signal handler: main thread only)
)
from re_mcp_ghidra.helpers import call_ghidra
from re_mcp_ghidra.lane import (
    LANE_ATTR,
    LANE_THREAD_NAME,
    MAIN_ONLY,
    READ_ONLY_ATTR,
    ReadLane,
    choose_lane,
)

TOOLS = pathlib.Path(__file__).parents[1] / "packages/re-mcp-ghidra/src/re_mcp_ghidra/tools"
_key: contextvars.ContextVar[str] = contextvars.ContextVar("key", default="")


def _job(database: str, read_only: bool) -> SimpleNamespace:
    return SimpleNamespace(database=database, read_only=read_only)


class TestChooseLane:
    def test_idle_main_thread_keeps_reads(self):
        assert choose_lane("a", None, []) is False

    def test_read_beside_a_read(self):
        assert choose_lane("a", _job("a", True), [_job("a", True)]) is True

    def test_never_beside_or_past_a_write_to_its_database(self):
        assert choose_lane("a", _job("a", False), []) is False
        assert choose_lane("a", _job("a", True), [_job("a", False)]) is False

    def test_writes_to_another_database_do_not_matter(self):
        assert choose_lane("a", _job("b", False), [_job("b", False)]) is True


class Tools:
    """Recording tools; each call appends (name, thread name, start, end)."""

    def __init__(self) -> None:
        self.log: list[tuple[str, str, float, float]] = []
        self.lock = threading.Lock()

    def make(self, name: str, seconds: float, read_only: bool, lane: bool | None = None):
        def tool():
            start = time.monotonic()
            time.sleep(seconds)
            with self.lock:
                self.log.append((name, threading.current_thread().name, start, time.monotonic()))
            return name

        setattr(tool, READ_ONLY_ATTR, read_only)
        setattr(tool, LANE_ATTR, read_only if lane is None else lane)
        return tool

    def entry(self, name: str) -> tuple[str, str, float, float]:
        return next(e for e in self.log if e[0] == name)


def _run(scenario) -> None:
    """Run *scenario* (an async function) on a loop thread; the main thread serves jobs."""
    executor = MainThreadExecutor()
    previous = core_helpers.main_executor()
    core_helpers.set_main_executor(executor)
    original = core_helpers.request_database
    core_helpers.request_database = _key.get
    failure: list[BaseException] = []

    def loop() -> None:
        try:
            asyncio.run(scenario())
        except BaseException as exc:
            failure.append(exc)
        finally:
            executor.shutdown()

    thread = threading.Thread(target=loop, name="loop")
    thread.start()
    try:
        executor.run_forever()
        thread.join()
    finally:
        core_helpers.request_database = original
        core_helpers.set_main_executor(previous)
    if failure:
        raise failure[0]


async def _started(tools: Tools, name: str) -> None:
    """Wait until *name* is the job running on the main thread."""
    main = threading.main_thread().ident
    for _ in range(500):
        running, _queued = cancel.main_state(main)
        if running is not None and getattr(running, "name", None) == name:
            return
        await asyncio.sleep(0.005)
    raise AssertionError(f"{name} never started")


@pytest.fixture(autouse=True)
def _clean_jobs():
    cancel._running.clear()
    cancel._pending.clear()
    yield
    cancel._running.clear()
    cancel._pending.clear()


@pytest.fixture(autouse=True)
def call(monkeypatch):
    """Give each Job the tool's name, so a test can wait for a given one to start."""
    current_tool: contextvars.ContextVar[str] = contextvars.ContextVar("tool", default="")
    original_init = cancel.Job.__init__

    def init(self, database, read_only=False):
        original_init(self, database, read_only)
        self.name = current_tool.get()

    monkeypatch.setattr(cancel.Job, "__init__", init)

    async def call(key, tool):
        _key.set(key)
        current_tool.set(tool.__name__)
        return await call_ghidra(tool)

    return call


def _named(tool, name: str):
    tool.__name__ = name
    return tool


class TestRouting:
    def test_short_read_skips_a_long_read(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.6, read_only=True), "long")
        short = _named(tools.make("short", 0.01, read_only=True), "short")

        async def scenario():
            first = asyncio.create_task(call("a", long))
            await _started(tools, "long")
            await call("a", short)
            await first

        _run(scenario)
        assert tools.entry("long")[1] == "MainThread"
        assert tools.entry("short")[1] == LANE_THREAD_NAME
        assert tools.entry("short")[3] < tools.entry("long")[3]

    def test_idle_main_thread_runs_the_read(self, call):
        tools = Tools()
        short = _named(tools.make("short", 0.01, read_only=True), "short")

        async def scenario():
            await call("a", short)

        _run(scenario)
        assert tools.entry("short")[1] == "MainThread"

    def test_read_waits_behind_a_queued_write(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.4, read_only=True), "long")
        write = _named(tools.make("write", 0.05, read_only=False), "write")
        short = _named(tools.make("short", 0.01, read_only=True), "short")

        async def scenario():
            first = asyncio.create_task(call("a", long))
            await _started(tools, "long")
            second = asyncio.create_task(call("a", write))
            await asyncio.sleep(0.02)
            await call("a", short)
            await asyncio.gather(first, second)

        _run(scenario)
        assert tools.entry("short")[1] == "MainThread"
        assert tools.entry("short")[2] >= tools.entry("write")[3]

    def test_write_waits_for_earlier_lane_reads(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.1, read_only=True), "long")
        lane_read = _named(tools.make("lane_read", 0.5, read_only=True), "lane_read")
        write = _named(tools.make("write", 0.01, read_only=False), "write")

        async def scenario():
            first = asyncio.create_task(call("a", long))
            await _started(tools, "long")
            second = asyncio.create_task(call("a", lane_read))
            await asyncio.sleep(0.02)
            await call("a", write)
            await asyncio.gather(first, second)

        _run(scenario)
        assert tools.entry("lane_read")[1] == LANE_THREAD_NAME
        # The main thread was free after 0.1 s but held the write until the read ended.
        assert tools.entry("write")[2] >= tools.entry("lane_read")[3]

    def test_read_of_another_database_passes_a_write(self, call):
        tools = Tools()
        write = _named(tools.make("write", 0.5, read_only=False), "write")
        short = _named(tools.make("short", 0.01, read_only=True), "short")

        async def scenario():
            first = asyncio.create_task(call("a", write))
            await _started(tools, "write")
            await call("b", short)
            await first

        _run(scenario)
        assert tools.entry("short")[1] == LANE_THREAD_NAME
        assert tools.entry("short")[3] < tools.entry("write")[3]

    def test_main_only_read_stays_on_the_main_thread(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.3, read_only=True), "long")
        pinned = _named(tools.make("pinned", 0.01, read_only=True, lane=False), "pinned")

        async def scenario():
            first = asyncio.create_task(call("a", long))
            await _started(tools, "long")
            await call("a", pinned)
            await first

        _run(scenario)
        assert tools.entry("pinned")[1] == "MainThread"
        assert tools.entry("pinned")[2] >= tools.entry("long")[3]


class TestDroppedJobs:
    """A queued job that never runs must not stay queued: routing reads the queue."""

    def test_client_cancel_of_a_queued_job_leaves_no_trace(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.3, read_only=False), "long")
        queued = _named(tools.make("queued", 0.01, read_only=False), "queued")

        async def scenario():
            first = asyncio.create_task(call("a", long))
            await _started(tools, "long")
            second = asyncio.create_task(call("a", queued))
            await asyncio.sleep(0.02)
            second.cancel()
            await asyncio.gather(second, return_exceptions=True)
            await first

        _run(scenario)
        assert "queued" not in [e[0] for e in tools.log]
        assert cancel._pending == []

    def test_cancel_by_database_drops_the_queued_job_from_the_queue(self, call):
        tools = Tools()
        long = _named(tools.make("long", 0.3, read_only=False), "long")
        queued = _named(tools.make("queued", 0.01, read_only=False), "queued")

        async def scenario():
            first = asyncio.create_task(call("b", long))
            await _started(tools, "long")
            second = asyncio.create_task(call("a", queued))
            await asyncio.sleep(0.02)
            assert cancel.cancel("a")["queued_dropped"] == 1
            await asyncio.gather(second, return_exceptions=True)
            await first

        _run(scenario)
        assert cancel._pending == []


class TestCancel:
    def test_cancel_reaches_jobs_on_both_threads(self):
        main_job, lane_job, other = cancel.Job("a"), cancel.Job("a", True), cancel.Job("b")
        ready = threading.Barrier(3)
        done = threading.Event()

        def hold(job):
            cancel.started(job)
            ready.wait()
            done.wait()
            cancel.finished(job)

        threads = [threading.Thread(target=hold, args=(j,)) for j in (lane_job, other)]
        for t in threads:
            t.start()
        cancel.started(main_job)
        ready.wait()
        try:
            assert cancel.current() is main_job
            outcome = cancel.cancel("a")
            assert outcome["running_cancelled"] is True
            assert main_job.cancelled and lane_job.cancelled and not other.cancelled
        finally:
            cancel.finished(main_job)
            done.set()
            for t in threads:
                t.join()
        assert cancel.current() is None


class TestLaneBookkeeping:
    def test_wait_idle_counts_a_job_until_it_ends(self):
        lane = ReadLane()
        gate = threading.Event()
        future = lane.submit("a", gate.wait)
        assert lane.busy("a") == 1
        waiter = threading.Thread(target=lane.wait_idle, args=("a",))
        waiter.start()
        waiter.join(0.1)
        assert waiter.is_alive()
        gate.set()
        future.result(timeout=5)
        waiter.join(5)
        assert not waiter.is_alive() and lane.busy("a") == 0


_RISKY_WORDS = ("startTransaction", "scratch(", "_transaction(", "atomic(")


def _risky_in_module(src: str) -> set[str]:
    """Read-only tools of one module that reach a transaction or Session.scratch in it."""
    tree = ast.parse(src)
    funcs: dict[str, list] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            funcs.setdefault(node.name, []).append(node)

    def decorators(node) -> str:
        return " ".join(ast.get_source_segment(src, d) or "" for d in node.decorator_list)

    def calls(node) -> set[str]:
        return {
            c.func.id
            for c in ast.walk(node)
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
        }

    def risky(name: str, seen: frozenset = frozenset()) -> bool:
        if name in seen:
            return False
        for node in funcs.get(name, []):
            deco = decorators(node)
            if "mcp.tool" in deco and "ANNO_READ_ONLY" not in deco:
                continue  # a write tool, not a helper of this read
            body = ast.get_source_segment(src, node) or ""
            if any(w in body for w in _RISKY_WORDS):
                return True
            if any(risky(c, seen | {name}) for c in calls(node)):
                return True
        return False

    found = set()
    for name, nodes in funcs.items():
        for node in nodes:
            if "ANNO_READ_ONLY" not in decorators(node) or not risky(name):
                continue
            explicit = next(
                (
                    kw.value.value
                    for d in node.decorator_list
                    if isinstance(d, ast.Call)
                    for kw in d.keywords
                    if kw.arg == "name" and isinstance(kw.value, ast.Constant)
                ),
                None,
            )
            found.add(explicit or name)
    return found


def _risky_read_only_tools() -> set[str]:
    found: set[str] = set()
    for path in sorted(TOOLS.glob("*.py")):
        found |= _risky_in_module(path.read_text())
    return found


def test_main_only_lists_every_risky_read():
    risky = _risky_read_only_tools()
    # Control: the scan finds the ones known to touch a cache or a transaction.
    assert {"search_decompiled", "_export_types"} <= risky, risky
    assert risky <= MAIN_ONLY, risky - MAIN_ONLY
