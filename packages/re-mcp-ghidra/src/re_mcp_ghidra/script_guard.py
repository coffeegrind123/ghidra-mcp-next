# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""execute's deadline and cancel: stop the script at its next line, at no cost until then.

The script runs untraced. When its deadline passes (a timer thread) or its job is
cancelled (re_mcp_ghidra.cancel calls Guard.cancel), the guard switches on
sys.monitoring LINE events; the callback raises in the script's own frame at its
next line. Lines of any other file are disabled at their first event and never
interrupted, so our code (transaction bookkeeping, finally blocks) and Ghidra's
Python run to the end. A single long Java call still runs to completion; Java
work that takes a TaskMonitor stops through the job's monitor instead.

This replaced an always-on sys.settrace hook that made a pure-Python loop 13.2x
slower (context/repo-survey.md, "Tier 2").

    script thread              timer / cancelling thread
    -------------              -------------------------
    guard(seconds) ------------> Timer(seconds) armed; cancel.register(guard)
    script runs untraced
                               fire("timeout" | "cancel")
                                 -> LINE events on (first armed guard)
    next <execute> line -> callback raises TimeoutError / Cancelled
    guard exit -----------------> timer stopped; LINE events off (last armed guard)

Bootstrap-safe: pure Python, no Ghidra imports.
"""

from __future__ import annotations

import contextlib
import logging
import sys
import threading

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError

log = logging.getLogger(__name__)

SCRIPT_FILENAME = "<execute>"

# sys.monitoring reserves 0 (debugger), 1 (coverage), 2 (profiler) and 5
# (optimizer) for well-known tools; 3 and 4 are unassigned.
_TOOL_IDS = (4, 3)
_TOOL_NAME = "ghidra-mcp-next execute guard"


class _State:
    tool: int | None = None
    # Guards that have fired and not yet exited: LINE events stay on while > 0.
    armed = 0


_lock = threading.Lock()
_state = _State()
# thread ident -> that thread's active guard (one execute per thread at a time)
_active: dict[int, Guard] = {}


class Guard:
    """One execute run's deadline and cancel state."""

    def __init__(self, seconds: float, filename: str) -> None:
        self.seconds = seconds
        self.filename = filename
        self.reason: str | None = None
        self.active = True
        self.armed = False

    def cancel(self) -> None:
        """Called by cancel.Job.cancel (registered as one of the job's monitors)."""
        self.fire("cancel")

    def fire(self, reason: str) -> None:
        with _lock:
            if not self.active or self.reason is not None:
                return
            self.reason = reason
            self.armed = True
            _state.armed += 1
            if _state.armed == 1 and _state.tool is not None:
                sys.monitoring.set_events(_state.tool, sys.monitoring.events.LINE)

    def error(self) -> BaseException:
        if self.reason == "cancel":
            return GhidraError(
                "Cancelled by the client; the call's changes were rolled back.",
                error_type="Cancelled",
            )
        return TimeoutError(f"execute timed out after {self.seconds:g}s")


def _on_line(code, line: int):
    guard = _active.get(threading.get_ident())
    if guard is not None and guard.reason is not None and code.co_filename == guard.filename:
        raise guard.error()
    if any(code.co_filename == g.filename for g in list(_active.values())):
        # A script's line on a thread whose guard has not fired: keep it live.
        return None
    return sys.monitoring.DISABLE


def _claim_tool() -> int | None:
    """Take a free sys.monitoring tool id once per process; None if all are taken."""
    if _state.tool is not None:
        return _state.tool
    for tool_id in _TOOL_IDS:
        try:
            sys.monitoring.use_tool_id(tool_id, _TOOL_NAME)
        except ValueError:
            continue
        sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, _on_line)
        _state.tool = tool_id
        return tool_id
    return None


@contextlib.contextmanager
def guard(seconds: float, filename: str = SCRIPT_FILENAME):
    """Run the body with a deadline of *seconds* and the running job's cancel.

    Only lines of *filename* (the script's code objects) are interrupted.
    """
    with _lock:
        tool = _claim_tool()
    if tool is None:
        log.warning("No sys.monitoring tool id free; execute falls back to a trace hook")
        with _traced(seconds, filename):
            yield
        return

    me = Guard(seconds, filename)
    ident = threading.get_ident()
    with _lock:
        _active[ident] = me
    timer = threading.Timer(seconds, me.fire, ("timeout",))
    timer.daemon = True
    timer.start()
    # A job cancelled before this point cancels the guard at once.
    cancel.register(me)
    try:
        yield
    finally:
        timer.cancel()
        with _lock:
            me.active = False
            _active.pop(ident, None)
            if me.armed:
                _state.armed -= 1
                if _state.armed == 0:
                    sys.monitoring.set_events(tool, 0)
                    # Re-enable the lines disabled while armed: a file that was
                    # library code this time may be the script next time.
                    sys.monitoring.restart_events()


@contextlib.contextmanager
def _traced(seconds: float, filename: str):
    """The fallback when another tool holds every free monitoring id: trace each line."""
    import time  # noqa: PLC0415

    end = time.monotonic() + seconds

    def tracer(frame, event, arg):
        if event == "line":
            cancel.check()
            if time.monotonic() > end:
                raise TimeoutError(f"execute timed out after {seconds:g}s")
        return tracer

    def global_tracer(frame, event, arg):
        if frame.f_code.co_filename == filename:
            return tracer
        return None

    old = sys.gettrace()
    sys.settrace(global_tracer)
    try:
        yield
    finally:
        sys.settrace(old)
