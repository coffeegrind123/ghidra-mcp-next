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


def test_dropped_job_leaves_the_queue():
    job = cancel.Job("a")
    future = concurrent.futures.Future()
    cancel.submitted(job, future)
    assert cancel.cancel("a")["queued_dropped"] == 1
    assert cancel.main_state(threading.main_thread().ident) == (None, [])
