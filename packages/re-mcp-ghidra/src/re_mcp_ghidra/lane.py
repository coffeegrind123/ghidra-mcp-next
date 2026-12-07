# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""The read lane: a second thread for short reads while the main thread is busy.

Every tool call is a job on the worker's main thread, so a get_function sent
during a 24 s decompile_functions on the same database waited 23 s (measured on
12.2). Measured beside a long call on a second Python thread (12.2 and 12.0.3,
context/repo-survey.md "Read lane"): reads at a client's pace answered in
0.5-31 ms and did not slow the long call; reads with no pause slowed it
1.2-2.5x. A pool of readers is slower than one thread (the GIL), so there is
one lane.

A read goes to the lane only when the main thread is busy and nothing that
writes to its database runs or waits ahead of it; otherwise it queues on the
main thread as before. Before a write runs on the main thread, it waits for
the lane's jobs of the same database that were submitted before it. So a read
never overtakes a write, never runs beside a write to its program, and a
write never runs beside a read of its program.

Bootstrap-safe: no Ghidra imports.
"""

from __future__ import annotations

import concurrent.futures
import threading
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from re_mcp.server import MainThreadExecutor

LANE_THREAD_NAME = "read-lane"

# Tool attribute set at registration (GhidraServer.tool): the tool reads only.
READ_ONLY_ATTR = "_re_mcp_read_only"
# Tool attribute: the tool's registered name (the function may be a wrapper).
TOOL_ATTR = "_re_mcp_tool"
# Tool attribute: the tool may run on the lane (read-only, and nothing it uses is
# tied to the main thread or to an unlocked per-program cache).
LANE_ATTR = "_re_mcp_lane"

# Read-only tools that stay on the main thread: each reaches a per-program cache
# kept without a lock (Session.scratch) or starts a transaction of its own.
# tests/test_lane_pure.py finds such tools in the source and checks this list.
MAIN_ONLY = frozenset(
    {
        "find_vtable_callers",  # cpp call-site index (scratch)
        "search_decompiled",  # decompiled text cache (scratch)
        "_export_types",  # a transaction on a scratch program
        "version_track_sessions",  # live VT sessions (scratch)
        "version_track_matches",
        "find_capabilities",  # capa result cache (scratch); capa's context is global
        "find_similar_functions",  # function signature cache (scratch)
    }
)


class JobLike(Protocol):
    database: str
    read_only: bool


def choose_lane(key: str, running_main: JobLike | None, queued_main: Iterable[JobLike]) -> bool:
    """Whether a lane-eligible read of *key* goes to the lane.

    Only while the main thread is busy, and only if the main job running and
    every main job queued ahead are reads, or belong to another database.
    """
    if running_main is None:
        return False
    ahead = [running_main, *queued_main]
    return all(job.read_only or job.database != key for job in ahead)


def is_lane_thread() -> bool:
    return threading.current_thread().name == LANE_THREAD_NAME


class ReadLane:
    """One daemon thread running submitted reads, with per-database bookkeeping."""

    def __init__(self) -> None:
        self._executor = MainThreadExecutor()
        self._thread: threading.Thread | None = None
        self._cond = threading.Condition()
        # database -> lane jobs submitted and not yet finished (dropped ones included
        # until their future is done)
        self._open: Counter[str] = Counter()

    def submit(self, key: str, fn: Callable[[], Any]) -> concurrent.futures.Future:
        self._start()
        with self._cond:
            self._open[key] += 1
        future = self._executor.submit(fn)
        future.add_done_callback(lambda _f: self._done(key))
        return future

    def wait_idle(self, key: str) -> None:
        """Block until the lane has no unfinished job of *key*."""
        with self._cond:
            self._cond.wait_for(lambda: self._open[key] == 0)

    def busy(self, key: str) -> int:
        with self._cond:
            return self._open[key]

    def _done(self, key: str) -> None:
        with self._cond:
            self._open[key] -= 1
            if self._open[key] <= 0:
                del self._open[key]
            self._cond.notify_all()

    def _start(self) -> None:
        if self._thread is not None:
            return
        with self._cond:
            if self._thread is None:
                self._thread = threading.Thread(
                    target=self._executor.run_forever, name=LANE_THREAD_NAME, daemon=True
                )
                self._thread.start()


lane = ReadLane()
