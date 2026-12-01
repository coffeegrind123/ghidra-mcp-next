# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Regex search over decompiled C, resumable across calls."""

from __future__ import annotations

import re
import time
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_READ_ONLY, FilterPattern, compile_filter, format_address
from re_mcp_ghidra.session import session

DECOMPILE_TIMEOUT_S = 30
MAX_SEARCH_SECONDS = 300


# Decompiled text per function entry, valid for one program revision. Any change
# to the program (a rename, a retype, an undo) bumps the revision and empties it.
# None marks a function that failed, so it is not decompiled again.
def _cache() -> dict[int, str | None]:
    """Per program (see Session.scratch): revisions of two programs can be equal."""
    return session.scratch("decompiled_search.cache", dict)


def _cache_revision() -> list[int]:
    return session.scratch("decompiled_search.revision", lambda: [-1])


# Functions decompiled in parallel per step; the search checks max_hits and
# max_seconds between functions, so it overruns by at most one step's decompiles
# (which stay cached for the next call).
PREFETCH_CHUNK = 40


class DecompiledHit(BaseModel):
    function: str = Field(description="Function name.")
    address: str = Field(description="Function entry point.")
    line: int = Field(description="Line number in the decompiled C, from 1.")
    text: str = Field(description="The matching line.")


class DecompiledSearch(BaseModel):
    items: list[DecompiledHit] = Field(description="Matches, in function address order.")
    functions_searched: int = Field(description="Functions decompiled or read from cache.")
    failed: int = Field(description="Functions that did not decompile (skipped).")
    next_cursor: str = Field(
        description="Pass as cursor to continue; empty when the search finished."
    )
    seconds: float = Field(description="Time taken.")


def _check_revision() -> None:
    rev = int(session.program.getModificationNumber())
    if _cache_revision()[0] != rev:
        _cache().clear()
        _cache_revision()[0] = rev


def _prefetch(funcs: list) -> None:
    """Decompile the uncached functions of *funcs* in parallel into the cache."""
    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    _check_revision()
    missing = [f for f in funcs if f.getEntryPoint().getOffset() not in _cache()]
    if missing:
        for entry, done in decompile_many(missing, DECOMPILE_TIMEOUT_S).items():
            _cache()[entry] = done.text


def _decompiled(func) -> str | None:
    _check_revision()
    key = func.getEntryPoint().getOffset()
    if key not in _cache():
        res = session.decompiler().decompileFunction(func, DECOMPILE_TIMEOUT_S, job_monitor())
        ok = res is not None and res.decompileCompleted()
        _cache()[key] = str(res.getDecompiledFunction().getC()) if ok else None
    return _cache()[key]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"search"})
    @session.require_open
    def search_decompiled(
        pattern: Annotated[
            str,
            Field(
                description=(
                    "Case-insensitive regex matched against each line of decompiled C. "
                    r'Example: "param_1->\w+ \+ 0x10"'
                )
            ),
        ],
        function_filter: FilterPattern = "",
        cursor: Annotated[
            str,
            Field(description='next_cursor from the previous call; empty to start. Example: ""'),
        ] = "",
        max_hits: Annotated[
            int,
            Field(
                ge=1,
                le=2000,
                description="Stop once this many matches are found (the last function's are all kept). Example: 100",
            ),
        ] = 100,
        max_seconds: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_SEARCH_SECONDS,
                description="Stop after about this long; continue with next_cursor. Example: 60",
            ),
        ] = 60,
    ) -> DecompiledSearch:
        """Search the decompiled C of every function (or a filtered set) for a regex.

        Use to find code by what it does when no string or symbol leads there
        (a magic constant in an expression, a field offset, an API pattern).
        Decompiling is slow on large programs, so the search stops at max_hits or
        max_seconds and returns next_cursor to resume; decompiled text is cached
        until the program changes. Functions that fail to decompile are counted
        in failed and skipped. Returns {items: [{function, address, line,
        text}], functions_searched, failed, next_cursor, seconds}.
        """
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise GhidraError(f"Invalid regex: {exc}", error_type="InvalidArgument") from exc
        filt = compile_filter(function_filter)
        resume = int(cursor, 16) if cursor else -1

        start = time.monotonic()
        hits: list[DecompiledHit] = []
        searched = failed = 0
        next_cursor = ""
        candidates = []
        for func in session.program.getFunctionManager().getFunctions(True):
            entry = func.getEntryPoint().getOffset()
            if entry <= resume or func.isExternal() or func.isThunk():
                continue
            if filt and not filt.search(func.getName()):
                continue
            candidates.append(func)

        for index, func in enumerate(candidates):
            cancel.check()
            entry = func.getEntryPoint().getOffset()
            if len(hits) >= max_hits or time.monotonic() - start > max_seconds:
                # Resume just before this function, so the next call starts with it.
                next_cursor = format(entry - 1, "x")
                break
            if index % PREFETCH_CHUNK == 0:
                _prefetch(candidates[index : index + PREFETCH_CHUNK])
            text = _decompiled(func)
            searched += 1
            if text is None:
                failed += 1
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if regex.search(line):
                    hits.append(
                        DecompiledHit(
                            function=str(func.getName()),
                            address=format_address(entry),
                            line=number,
                            text=line.strip()[:300],
                        )
                    )
        return DecompiledSearch(
            items=hits,
            functions_searched=searched,
            failed=failed,
            next_cursor=next_cursor,
            seconds=round(time.monotonic() - start, 2),
        )
