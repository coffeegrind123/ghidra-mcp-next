# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Cancelling the jobs of one database in a worker.

Every tool call is a job on the worker's main thread (helpers.call_ghidra), or
a read on the read lane's thread (re_mcp_ghidra.lane), tagged with its database
id. A cancel for a database:

- drops its queued jobs (their futures are cancelled before they start);
- cancels every TaskMonitor its running jobs registered (``job_monitor()``,
  ``register()``): Ghidra work that checks its monitor stops with
  CancelledException;
- sets the job's flag, which Python code polls at safe points (``check()``,
  and execute's and Python scripts' guard, ``script_guard``, which the cancel
  arms to stop the script at its next line).

Nothing is interrupted at an arbitrary point: a job ends through its own
error path, so its transaction rolls back as for any failure. Auto-analysis is
the exception, as with its deadline and with Cancel in the Ghidra GUI: what it
found stays and the program is not marked analyzed. A job of another database
in the same worker is never touched.

Engine-required: runs in a worker.
"""

from __future__ import annotations

import concurrent.futures
import logging
import threading
import time

from re_mcp_ghidra.exceptions import GhidraError

log = logging.getLogger(__name__)


class Job:
    """One tool call's work on the main thread or the read lane."""

    def __init__(
        self, database: str, read_only: bool = False, tool: str = "", call: str = ""
    ) -> None:
        self.database = database
        self.read_only = read_only
        # The tool, and the supervisor's id for the call (re_mcp.helpers.CALL_META_KEY):
        # what snapshot() reports, so a waiting client can see what it waits behind.
        self.tool = tool
        self.call = call
        self.submitted_at = time.monotonic()
        self.started_at: float | None = None
        self.lane = False
        self.cancelled = False
        self.monitors: list = []
        self.future: concurrent.futures.Future | None = None

    def cancel(self) -> None:
        with _lock:
            self.cancelled = True
            monitors = list(self.monitors)
        for monitor in monitors:
            try:
                monitor.cancel()
            except Exception:
                log.debug("monitor.cancel failed", exc_info=True)


_lock = threading.Lock()
# thread ident -> the job running on that thread (the main thread, the read lane)
_running: dict[int, Job] = {}
_pending: list[Job] = []


def submitted(job: Job, future: concurrent.futures.Future | None) -> None:
    with _lock:
        job.future = future
        _pending.append(job)


def started(job: Job) -> None:
    with _lock:
        if job in _pending:
            _pending.remove(job)
        job.started_at = time.monotonic()
        _running[threading.get_ident()] = job


def discard(job: Job) -> None:
    """Forget *job* if it is still queued: its future was cancelled, so it never runs.

    Without this a dropped job stayed queued for good, and routing (lane.choose_lane)
    kept seeing a write ahead of every read of its database.
    """
    with _lock:
        if job in _pending:
            _pending.remove(job)


def finished(job: Job) -> None:
    with _lock:
        if job in _pending:
            _pending.remove(job)
        if _running.get(threading.get_ident()) is job:
            del _running[threading.get_ident()]


def current() -> Job | None:
    """The job running on this thread."""
    return _running.get(threading.get_ident())


def main_state(main_ident: int) -> tuple[Job | None, list[Job]]:
    """The job running on the main thread and the main jobs queued, in order."""
    with _lock:
        return _running.get(main_ident), [j for j in _pending if not j.lane]


def snapshot(main_ident: int) -> dict:
    """The running and queued jobs, for the supervisor's list_jobs and progress.

    Each thread (the main thread, the read lane) runs one job at a time and
    keeps its own queue, so a queued job's position counts only the jobs ahead
    of it on its thread.
    """
    now = time.monotonic()
    with _lock:
        running = list(_running.items())
        pending = list(_pending)

    def entry(job: Job, thread: str) -> dict:
        return {
            "call": job.call,
            "tool": job.tool,
            "database": job.database,
            "read_only": job.read_only,
            "thread": thread,
        }

    out_running = [
        {
            **entry(job, "main" if ident == main_ident else "lane"),
            "seconds": round(now - (job.started_at or job.submitted_at), 1),
        }
        for ident, job in running
    ]
    out_queued = []
    for thread, lane in (("main", False), ("lane", True)):
        queue = [job for job in pending if job.lane is lane and not job.cancelled]
        for position, job in enumerate(queue, start=1):
            out_queued.append(
                {
                    **entry(job, thread),
                    "position": position,
                    "seconds": round(now - job.submitted_at, 1),
                }
            )
    return {"running": out_running, "queued": out_queued}


def cancel(database: str | None) -> dict:
    """Cancel *database*'s jobs (None: every running job, whoever's it is)."""
    with _lock:
        running = [j for j in _running.values() if database is None or j.database == database]
        queued = [j for j in _pending if database is None or j.database == database]
    dropped = 0
    for job in queued:
        job.cancelled = True
        if job.future is not None and job.future.cancel():
            discard(job)
            dropped += 1
    for job in running:
        job.cancel()
    hit = bool(running)
    if hit or dropped:
        log.info(
            "Cancel for %s: %d running job(s) cancelled, %d queued dropped",
            database or "(signal)",
            len(running),
            dropped,
        )
    return {"running_cancelled": hit, "queued_dropped": dropped}


def cancelled() -> bool:
    job = current()
    return job is not None and job.cancelled


def check() -> None:
    """Raise Cancelled if the running job was cancelled (call at safe points)."""
    if cancelled():
        raise GhidraError(
            "Cancelled by the client; the call's changes were rolled back.",
            error_type="Cancelled",
        )


def register(monitor):
    """Cancel *monitor* with this thread's running job; returns it."""
    job = current()
    if job is None:
        return monitor
    with _lock:
        job.monitors.append(monitor)
        already = job.cancelled
    if already:
        monitor.cancel()
    return monitor


def job_monitor():
    """A TaskMonitor the running job's cancel cancels (a fresh one outside a job)."""
    from ghidra.util.task import TaskMonitorAdapter  # noqa: PLC0415

    return register(TaskMonitorAdapter(True))


def install_signal_handler() -> None:
    """Make SIGUSR1 cancel the running job instead of terminating the worker.

    Without a handler SIGUSR1's default action terminates the process (measured:
    a worker holding unsaved edits was gone 3 s after ``kill -USR1``). Python
    runs signal handlers only on the main thread between bytecodes, which is
    blocked in Java during long work, so the C-level handler's wakeup fd is read
    by a thread that cancels at once. Call on the main thread.
    """
    import os  # noqa: PLC0415
    import signal  # noqa: PLC0415
    import socket  # noqa: PLC0415

    if not hasattr(signal, "SIGUSR1"):
        return
    reader, writer = socket.socketpair()
    reader.setblocking(True)
    writer.setblocking(False)
    signal.signal(signal.SIGUSR1, lambda _signum, _frame: None)
    signal.set_wakeup_fd(writer.fileno(), warn_on_full_buffer=False)

    def watch() -> None:
        while True:
            try:
                data = reader.recv(64)
            except OSError:
                return
            if not data:
                return
            if signal.SIGUSR1 in data:
                log.info("SIGUSR1: cancelling the running jobs (pid %d)", os.getpid())
                cancel(None)

    threading.Thread(target=watch, daemon=True, name="sigusr1-cancel").start()
    _keep.append((reader, writer))


_keep: list = []
