# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""execute's deadline and cancel (re_mcp_ghidra.script_guard), without Ghidra."""

from __future__ import annotations

import sys
import threading
import time

import pytest
from re_mcp_ghidra import cancel, script_guard
from re_mcp_ghidra.exceptions import GhidraError

FILENAME = "<execute>"

SPIN = """
def spin():
    while True:
        pass
"""

COUNT = """
def count(n):
    s = 0
    for i in range(n):
        s += i
    return s
"""

CALLS_LIBRARY = """
def calls(fn):
    fn()
    while True:
        pass
"""


def _script(src: str, name: str):
    env: dict = {}
    exec(compile(src, FILENAME, "exec"), env)
    return env[name]


@pytest.fixture(autouse=True)
def _clean():
    cancel._running.clear()
    cancel._pending.clear()
    yield
    cancel._running.clear()
    cancel._pending.clear()


def _armed() -> bool:
    tool = script_guard._state.tool
    return tool is not None and sys.monitoring.get_events(tool) != 0


def test_deadline_interrupts_a_busy_loop():
    spin = _script(SPIN, "spin")
    started = time.monotonic()
    with pytest.raises(TimeoutError, match=r"timed out after 0\.3s"), script_guard.guard(0.3):
        spin()
    assert 0.3 <= time.monotonic() - started < 2
    assert not _armed()


def test_cancel_interrupts_the_running_job():
    job = cancel.Job("a")
    cancel.started(job)
    spin = _script(SPIN, "spin")
    threading.Timer(0.2, cancel.cancel, ("a",)).start()
    with pytest.raises(GhidraError) as err, script_guard.guard(30):
        spin()
    assert err.value.error_type == "Cancelled"
    assert not _armed()


def test_job_cancelled_before_the_script_stops_at_its_first_line():
    job = cancel.Job("a")
    cancel.started(job)
    cancel.cancel("a")
    count = _script(COUNT, "count")
    with pytest.raises(GhidraError) as err, script_guard.guard(30):
        count(10)
    assert err.value.error_type == "Cancelled"


def test_code_outside_the_script_is_never_interrupted():
    finished = []

    def library():
        # Our own code (and Ghidra's Python) runs to the end even past the deadline.
        end = time.monotonic() + 0.5
        while time.monotonic() < end:
            pass
        finished.append(True)

    calls = _script(CALLS_LIBRARY, "calls")
    with pytest.raises(TimeoutError), script_guard.guard(0.1):
        calls(library)
    assert finished == [True]


def test_an_armed_guard_leaves_other_threads_scripts_alone():
    count = _script(COUNT, "count")
    spin = _script(SPIN, "spin")
    result: list = []

    def other():
        with script_guard.guard(30):
            result.append(count(2_000_000))

    with pytest.raises(TimeoutError), script_guard.guard(0.05):
        thread = threading.Thread(target=other)
        thread.start()
        spin()
    thread.join(10)
    assert result == [sum(range(2_000_000))]
    assert not _armed()


def test_guard_costs_nothing_until_it_fires():
    # The settrace hook it replaces made this loop ~13x slower (context/repo-survey.md).
    count = _script(COUNT, "count")
    n = 2_000_000

    def best(guarded: bool) -> float:
        times = []
        for _ in range(3):
            start = time.perf_counter()
            if guarded:
                with script_guard.guard(30):
                    count(n)
            else:
                count(n)
            times.append(time.perf_counter() - start)
        return min(times)

    assert best(True) < best(False) * 2


def test_a_ghidra_script_is_guarded_by_its_own_path():
    # run_script guards a script file by its path instead of "<execute>".
    path = "/scripts/spin.py"
    env: dict = {}
    exec(compile(SPIN, path, "exec"), env)
    with pytest.raises(TimeoutError), script_guard.guard(0.1, filename=path):
        env["spin"]()
    assert not _armed()
