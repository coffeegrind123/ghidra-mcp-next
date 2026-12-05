# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""What a worker is running, and what a waiting call waits behind.

A worker runs one job at a time on its main thread (plus reads on its read
lane), so a call from one client can wait minutes behind another client's long
call on the same project. Measured (12.2, two clients through the proxy): the
waiting call does not time out, but for the whole wait it gets no progress, and
list_databases shows nothing about the job it waits behind.

The supervisor tags every routed call with an id (``CALL_META_KEY`` in its
``_meta``). The worker's ``_jobs`` tool lists its running and queued jobs with
those ids, answered on its MCP thread while the main thread is busy. From that:

- ``list_jobs`` shows each worker's jobs, marking the caller's own;
- a routed call that has not returned sends a progress notification every
  ``PROGRESS_INTERVAL_S`` naming what it waits behind, which also keeps a
  client whose request timeout resets on progress from giving up.

Bootstrap-safe: no backend imports.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

PROGRESS_INTERVAL_S = 5.0
# How long list_jobs and a progress tick wait for a worker's _jobs answer.
JOBS_TIMEOUT_S = 5.0


@dataclass
class CallRecord:
    """A routed call the supervisor has sent to a worker and not yet seen return."""

    call: str
    session_id: str | None
    tool: str
    database: str
    started: float = field(default_factory=time.monotonic)


# The worker side of the supervisor's batch and execute: shown by the name the client used.
_PUBLIC_NAMES = {"_execute": "execute", "_batch": "batch"}


def public_name(tool: str) -> str:
    return _PUBLIC_NAMES.get(tool, tool)


def new_call_id() -> str:
    return uuid.uuid4().hex[:12]


def _find(snapshot: dict[str, Any], call: str) -> tuple[str, dict[str, Any]] | None:
    for state in ("running", "queued"):
        for entry in snapshot.get(state, []):
            if entry.get("call") == call:
                return state, entry
    return None


def blocked_by(snapshot: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any] | None:
    """The job running on the thread a queued *entry* waits for, if any."""
    return next(
        (r for r in snapshot.get("running", []) if r.get("thread") == entry.get("thread")),
        None,
    )


def describe(snapshot: dict[str, Any], call: str) -> str | None:
    """One line for a progress notification about *call*, or None if not listed.

    Example: "queued 2nd on the main thread, behind execute on 'libssl'
    (running 41 s)".
    """
    found = _find(snapshot, call)
    if found is None:
        return None
    state, entry = found
    if state == "running":
        return f"running on the {entry['thread']} thread ({entry['seconds']:.0f} s)"
    text = f"queued {_ordinal(entry['position'])} on the {entry['thread']} thread"
    head = blocked_by(snapshot, entry)
    if head is not None:
        text += (
            f", behind {public_name(head['tool'])} on '{head['database']}' "
            f"(running {head['seconds']:.0f} s)"
        )
    return text


def _ordinal(n: int) -> str:
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def rows(
    snapshot: dict[str, Any], calls: dict[str, CallRecord], caller: str | None
) -> list[dict[str, Any]]:
    """list_jobs rows for one worker: running jobs first, then the queues in order.

    ``mine`` is true for the caller's own calls. Other clients' session ids are
    never shown. A job with no supervisor call id (background analysis, a call
    made before this supervisor tagged calls) has mine false.
    """
    out = []
    for state in ("running", "queued"):
        for entry in snapshot.get(state, []):
            record = calls.get(entry.get("call") or "")
            row = {
                "database": entry.get("database", ""),
                "tool": public_name(entry.get("tool", "")),
                "state": state,
                "thread": entry.get("thread", ""),
                "seconds": entry.get("seconds", 0.0),
                "read_only": bool(entry.get("read_only")),
                "mine": record is not None and caller is not None and record.session_id == caller,
            }
            if state == "queued":
                row["position"] = entry.get("position", 0)
                head = blocked_by(snapshot, entry)
                row["behind"] = (
                    {
                        "tool": public_name(head["tool"]),
                        "database": head["database"],
                        "seconds": head["seconds"],
                    }
                    if head
                    else None
                )
            out.append(row)
    return out


async def run_with_progress(
    task: asyncio.Task[Any],
    report: Callable[[float, str | None], Awaitable[None]],
    status: Callable[[], Awaitable[str | None]] | None,
    *,
    interval: float | None = None,
) -> None:
    """Drive *task* to completion, reporting progress every *interval* seconds
    (default PROGRESS_INTERVAL_S).

    *status* gives the message (None: send progress without one). Failures of
    *report* or *status* never touch the task. If the caller is cancelled, the
    task is cancelled too, so the worker hears of it (Worker.dispatch).
    """
    interval = PROGRESS_INTERVAL_S if interval is None else interval
    started = time.monotonic()
    try:
        while not task.done():
            done, _ = await asyncio.wait({task}, timeout=interval)
            if done:
                break
            message = None
            if status is not None:
                with contextlib.suppress(Exception):
                    message = await status()
            if task.done():
                break
            with contextlib.suppress(Exception):
                await report(round(time.monotonic() - started, 1), message)
    except asyncio.CancelledError:
        task.cancel()
        with contextlib.suppress(BaseException):
            await task
        raise
