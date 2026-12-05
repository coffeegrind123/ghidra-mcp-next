# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Decompile many functions at once with Ghidra's ParallelDecompiler.

Measured on 12.2 (libcrypto, 5000 functions): 116.8 s one at a time on the
shared interface, 17.1 s in parallel (10 threads), with identical C for every
function. Each pool thread gets its own DecompInterface (a decompiler process,
~30 MiB each), made with the shared interface's options and disposed when the
call ends; starting them costs less than the decompiles they replace (40
functions: 0.39 s cold in parallel, 1.08 s on the warm shared interface).

The pool threads are Java threads calling into Python (QCallback through
JPype). The main thread blocks inside decompileFunctions meanwhile, so no tool
code runs concurrently with them; the callbacks only decompile and read the
results, never write the program.

Pool size: Ghidra's default (CPUs + 1, at most 10), or GHIDRA_MCP_DECOMPILER_THREADS;
1 decompiles one at a time on the shared interface.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.session import current, session

log = logging.getLogger(__name__)

ENV_THREADS = "GHIDRA_MCP_DECOMPILER_THREADS"

# ParallelDecompiler.THREAD_POOL_NAME (package-private in Ghidra).
POOL_NAME = "Parallel Decompiler"

# Below this many functions the shared interface is as fast as starting a pool.
PARALLEL_MIN_FUNCTIONS = 8


@dataclass(frozen=True)
class Decompiled:
    """What extract read from one function's decompile (its C by default), or why not."""

    text: Any
    error: str = ""


def _threads() -> int | None:
    raw = os.environ.get(ENV_THREADS, "").strip()
    if not raw:
        return None
    try:
        return max(1, int(raw))
    except ValueError:
        log.warning("%s=%r is not a number; using Ghidra's default", ENV_THREADS, raw)
        return None


def c_text(res) -> str:
    """The default extract: the function's C."""
    return str(res.getDecompiledFunction().getC())


def _result(res, extract: Callable[[Any], Any]) -> Decompiled:
    if res is None:
        return Decompiled(None, "Decompilation returned no result")
    if not res.decompileCompleted():
        return Decompiled(None, str(res.getErrorMessage() or "Decompilation failed"))
    if res.getDecompiledFunction() is None:
        return Decompiled(None, "Decompilation returned no result")
    return Decompiled(extract(res))


def _sequential(funcs: list, timeout_s: int, extract) -> dict[int, Decompiled]:

    decomp = session.decompiler()
    out: dict[int, Decompiled] = {}
    for func in funcs:
        try:
            out[func.getEntryPoint().getOffset()] = _result(
                decomp.decompileFunction(func, timeout_s, job_monitor()), extract
            )
        except Exception as exc:
            out[func.getEntryPoint().getOffset()] = Decompiled(None, str(exc))
    return out


def decompile_many(
    funcs: list, timeout_s: int, extract: Callable[[Any], Any] = c_text
) -> dict[int, Decompiled]:
    """Decompile *funcs*, keyed by entry point offset; every function gets an entry.

    *extract* reads what the caller needs from each DecompileResults (on a pool
    thread, so it must only read).
    """
    threads = _threads()
    if len(funcs) < PARALLEL_MIN_FUNCTIONS or threads == 1:
        return _sequential(funcs, timeout_s, extract)

    from generic.concurrent import GThreadPool  # noqa: PLC0415
    from ghidra.app.decompiler.parallel import ParallelDecompiler  # noqa: PLC0415
    from java.lang import Thread  # noqa: PLC0415
    from java.util import ArrayList  # noqa: PLC0415
    from jpype import JImplements, JOverride  # noqa: PLC0415

    if threads is not None:
        GThreadPool.getSharedThreadPool(POOL_NAME).setMaxThreadCount(threads)

    # The session scope is per thread, and the callbacks run on Java pool threads.
    owner = current()
    lock = threading.Lock()
    ifaces: dict[int, object] = {}
    out: dict[int, Decompiled] = {}

    def _iface():
        tid = int(Thread.currentThread().getId())
        with lock:
            iface = ifaces.get(tid)
        if iface is None:
            iface = owner.new_decompiler()
            with lock:
                ifaces[tid] = iface
        return iface

    @JImplements("generic.concurrent.QCallback")
    class _Callback:
        @JOverride
        def process(self, func, monitor):
            entry = func.getEntryPoint().getOffset()
            try:
                result = _result(_iface().decompileFunction(func, timeout_s, monitor), extract)
            except Exception as exc:
                result = Decompiled(None, str(exc))
            with lock:
                out[entry] = result
            return None

    batch = ArrayList()
    for func in funcs:
        batch.add(func)
    try:
        ParallelDecompiler.decompileFunctions(_Callback(), batch, job_monitor())
    finally:
        for iface in ifaces.values():
            iface.dispose()

    for func in funcs:
        out.setdefault(func.getEntryPoint().getOffset(), Decompiled(None, "Not decompiled"))
    return out
