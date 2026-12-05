# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Job cancellation by database (re_mcp_ghidra.cancel), without Ghidra."""

from __future__ import annotations

import concurrent.futures
import threading

import pytest
from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError


class _Monitor:
    def __init__(self) -> None:
        self.cancelled = False

    def cancel(self) -> None:
        self.cancelled = True


@pytest.fixture(autouse=True)
def _clean():
    cancel._running.clear()
    cancel._pending.clear()
    yield
    cancel._running.clear()
    cancel._pending.clear()


def test_cancel_hits_only_the_named_database():
    a, b = cancel.Job("a"), cancel.Job("b")
    queued_b = concurrent.futures.Future()
    cancel.submitted(b, queued_b)
    cancel.started(a)
    monitor = cancel.register(_Monitor())

    assert cancel.cancel("b") == {"running_cancelled": False, "queued_dropped": 1}
    assert queued_b.cancelled() and not a.cancelled and not monitor.cancelled

    assert cancel.cancel("a") == {"running_cancelled": True, "queued_dropped": 0}
    assert a.cancelled and monitor.cancelled
    with pytest.raises(GhidraError) as err:
        cancel.check()
    assert err.value.error_type == "Cancelled"


def test_signal_cancel_hits_whatever_runs():
    job = cancel.Job("a")
    cancel.started(job)
    assert cancel.cancel(None)["running_cancelled"]
    assert cancel.cancelled()


def test_monitor_registered_after_the_cancel_is_cancelled_at_once():
    job = cancel.Job("a")
    cancel.started(job)
    cancel.cancel("a")
    assert cancel.register(_Monitor()).cancelled


def test_finished_job_is_no_longer_current():
    job = cancel.Job("a")
    cancel.started(job)
    cancel.finished(job)
    assert cancel.current() is None
    assert cancel.cancel("a") == {"running_cancelled": False, "queued_dropped": 0}
    cancel.check()  # nothing running: no error


def _hold(job: cancel.Job, ready: threading.Barrier, done: threading.Event) -> None:
    cancel.started(job)
    ready.wait()
    done.wait()
    cancel.finished(job)


def test_snapshot_reports_each_thread_and_its_queue_in_order():
    main = threading.main_thread().ident
    long = cancel.Job("a", tool="decompile_functions", call="c1")
    lane_read = cancel.Job("b", read_only=True, tool="get_function", call="c2")
    lane_read.lane = True
    first = cancel.Job("a", tool="rename_function", call="c3")
    second = cancel.Job("b", tool="set_comment", call="c4")
    queued_lane = cancel.Job("b", read_only=True, tool="list_strings", call="c5")
    queued_lane.lane = True
    for job in (first, queued_lane, second):
        cancel.submitted(job, concurrent.futures.Future())
    ready, done = threading.Barrier(2), threading.Event()
    reader = threading.Thread(target=_hold, args=(lane_read, ready, done))
    reader.start()
    cancel.started(long)
    ready.wait()
    try:
        snap = cancel.snapshot(main)
    finally:
        cancel.finished(long)
        done.set()
        reader.join()

    running = {r["call"]: r for r in snap["running"]}
    assert running["c1"]["thread"] == "main" and running["c1"]["tool"] == "decompile_functions"
    assert running["c2"]["thread"] == "lane" and running["c2"]["read_only"] is True
    queued = [(q["call"], q["thread"], q["position"]) for q in snap["queued"]]
    assert queued == [("c3", "main", 1), ("c4", "main", 2), ("c5", "lane", 1)]
    assert all(q["seconds"] >= 0 for q in snap["queued"])


def test_snapshot_leaves_out_a_cancelled_queued_job():
    job = cancel.Job("a", tool="rename_function", call="c1")
    cancel.submitted(job, None)  # no future yet: cancel cannot drop it, only flag it
    cancel.cancel("a")
    assert cancel.snapshot(threading.main_thread().ident)["queued"] == []


def test_dropped_job_leaves_the_queue():
    job = cancel.Job("a")
    future = concurrent.futures.Future()
    cancel.submitted(job, future)
    assert cancel.cancel("a")["queued_dropped"] == 1
    assert cancel.main_state(threading.main_thread().ident) == (None, [])
