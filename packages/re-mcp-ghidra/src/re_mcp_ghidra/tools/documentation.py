# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Re-running analysis, and finding the functions that still need documenting."""

from __future__ import annotations

import re
import time
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
)
from re_mcp_ghidra.session import (
    analysis_log,
    analysis_monitor,
    analyze,
    capped_messages,
    session,
    timed_out,
)

# Names Ghidra invents.  A function or variable still carrying one has not
# been looked at by anyone.
DEFAULT_FUNCTION_NAME = re.compile(r"^(thunk_)?(FUN|SUB|LAB)_[0-9a-fA-F]+$")
DEFAULT_PARAM_NAME = re.compile(r"^param_\d+$")
DEFAULT_LOCAL_NAME = re.compile(
    r"^(local_[0-9a-fA-F]+|[a-z]{1,2}Var\d+|in_\w+|unaff_\w+|extraout_\w+|auStack_\w+)$"
)
UNDEFINED_TYPE = re.compile(r"^undefined\d*\b")

# Points per aspect; a fully documented function scores 100.
WEIGHTS = {"name": 25, "prototype": 15, "plate_comment": 15, "parameters": 25, "locals": 20}
DECOMPILE_TIMEOUT_S = 30


class AnalysisRun(BaseModel):
    functions_before: int = Field(description="Function count before analysis.")
    functions_after: int = Field(description="Function count after analysis.")
    seconds: float = Field(description="How long analysis took.")
    analyzers: list[str] = Field(description="Analyzers run alone; empty for full analysis.")
    completed: bool = Field(
        description=(
            "False when timeout_s stopped analysis; partial results stay and full "
            "analysis leaves the program unmarked as analyzed."
        )
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Measured problems with an analyzer that ran (see list_analyzers).",
    )
    messages: list[str] = Field(
        default_factory=list,
        description=(
            "What analyzers wrote to Ghidra's analysis log, such as an import that "
            "failed (DWARF Ghidra cannot read); empty when they reported nothing."
        ),
    )


def _enabled(program, name: str) -> bool:
    """Whether full auto-analysis will run analyzer *name* on *program*."""
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager  # noqa: PLC0415
    from ghidra.program.model.listing import Program  # noqa: PLC0415

    analyzer = AutoAnalysisManager.getAnalysisManager(program).getAnalyzer(name)
    if analyzer is None:
        return False
    default = bool(analyzer.getDefaultEnablement(program))
    return bool(program.getOptions(Program.ANALYSIS_PROPERTIES).getBoolean(name, default))


def _run_selected(program, names: list[str], timeout_s: float) -> tuple[bool, list[str]]:
    """Run the named analyzers once each over the whole program, in a transaction.

    Returns whether they completed (False when the deadline stopped them) and the
    analysis log they wrote. The Analyzed flag is never touched here.
    """
    from ghidra.app.script import GhidraScriptUtil  # noqa: PLC0415

    from re_mcp_ghidra.analysis_deadline import resolve_timeout  # noqa: PLC0415
    from re_mcp_ghidra.exceptions import GhidraError  # noqa: PLC0415
    from re_mcp_ghidra.tools.analyzers import manager  # noqa: PLC0415

    mgr = manager()
    chosen = []
    for name in names:
        analyzer = mgr.getAnalyzer(name)
        if analyzer is None:
            raise GhidraError(
                f"No analyzer {name!r}. list_analyzers shows them.", error_type="NotFound"
            )
        if not analyzer.supportsOneTimeAnalysis():
            raise GhidraError(
                f"{name} cannot run on its own; enable it and run full analysis instead.",
                error_type="InvalidArgument",
            )
        chosen.append(analyzer)

    monitor = analysis_monitor(resolve_timeout(timeout_s))
    tx = program.startTransaction("Run analyzers")
    ok = False
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        everything = program.getMemory().getLoadedAndInitializedAddressSet()
        for analyzer in chosen:
            mgr.scheduleOneTimeAnalysis(analyzer, everything)
        with analysis_log(mgr) as messages:
            mgr.startAnalysis(monitor, False)
        hit = timed_out(monitor) or bool(monitor.isCancelled())
        if hit:
            mgr.cancelQueuedTasks()
        ok = True
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        program.endTransaction(tx, ok)
    return not hit, capped_messages(messages)


class FunctionScore(BaseModel):
    address: str = Field(description="Function entry point.")
    name: str = Field(description="Current name.")
    score: int = Field(description="0-100; 100 means nothing left to document.")
    missing: list[str] = Field(
        description=(
            "What is still undone: name, prototype, plate_comment, parameters "
            "(default-named or undefined-typed), locals (decompiler-invented names)."
        )
    )


class ScoreList(BaseModel):
    items: list[FunctionScore] = Field(description="Lowest score first.")
    total: int = Field(description="Functions matching the filter and max_score.")
    offset: int = Field(description="Offset used.")
    limit: int = Field(description="Limit used.")
    has_more: bool = Field(description="More results past this page.")


def _static_gaps(func) -> list[str]:
    from ghidra.program.model.listing import CodeUnit  # noqa: PLC0415
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    gaps = []
    if DEFAULT_FUNCTION_NAME.match(func.getName()) or func.getSymbol().getSource() == (
        SourceType.DEFAULT
    ):
        gaps.append("name")
    if func.getSignatureSource() == SourceType.DEFAULT:
        gaps.append("prototype")
    listing = session.program.getListing()
    if not listing.getComment(CodeUnit.PLATE_COMMENT, func.getEntryPoint()):
        gaps.append("plate_comment")
    for param in func.getParameters():
        if DEFAULT_PARAM_NAME.match(param.getName()) or UNDEFINED_TYPE.match(
            str(param.getDataType().getName())
        ):
            gaps.append("parameters")
            break
    return gaps


def _has_default_locals(decomp, func) -> bool:

    result = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_S, job_monitor())
    high = result.getHighFunction() if result is not None else None
    if high is None:
        return False
    for sym in high.getLocalSymbolMap().getSymbols():
        if not sym.isParameter() and DEFAULT_LOCAL_NAME.match(sym.getName()):
            return True
    return False


def _score(gaps: list[str]) -> int:
    return 100 - sum(WEIGHTS[g] for g in gaps)


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def run_auto_analysis(
        analyzers: Annotated[
            list[str],
            Field(
                description=(
                    "Run only these analyzers (names from list_analyzers) over the whole "
                    'program; empty runs full auto-analysis. Example: ["Decompiler Switch '
                    'Analysis"]'
                )
            ),
        ] = [],  # noqa: B006 -- pydantic copies the default; never mutated
        timeout_s: Annotated[
            float,
            Field(
                ge=0,
                allow_inf_nan=False,
                description=(
                    "Ask analysis to stop after this many seconds; partial results stay "
                    "and completed is false. 0 uses GHIDRA_MCP_ANALYSIS_TIMEOUT_S, or no "
                    "deadline. Example: 600"
                ),
            ),
        ] = 0,
    ) -> AnalysisRun:
        """Run Ghidra's auto-analysis again on the open program, and wait.

        Use after creating functions, applying types or patching, so analysis
        picks up the change across the program (reanalyze_range is the cheaper
        choice for one range). With analyzers, only those run; each must support
        one-time runs (list_analyzers: one_time_supported). It blocks this
        database until done, which takes minutes on large binaries; timeout_s
        bounds it. Returns {functions_before, functions_after, seconds, analyzers,
        completed, warnings, messages (Ghidra's analysis log)}.
        """
        from re_mcp_ghidra.tools.analyzers import PARAM_ID, analyzer_warnings  # noqa: PLC0415

        program = session.program
        ran = list(analyzers) if analyzers else [PARAM_ID] if _enabled(program, PARAM_ID) else []
        warnings = [w for name in ran for w in analyzer_warnings(name, program)]
        before = program.getFunctionManager().getFunctionCount()
        start = time.monotonic()
        if analyzers:
            completed, messages = _run_selected(program, analyzers, timeout_s)
        else:
            outcome = analyze(program, timeout_s)
            completed, messages = outcome["completed"], outcome["messages"]
        return AnalysisRun(
            functions_before=before,
            functions_after=program.getFunctionManager().getFunctionCount(),
            seconds=round(time.monotonic() - start, 2),
            analyzers=list(analyzers),
            completed=completed,
            warnings=warnings,
            messages=messages,
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def score_documentation(
        filter_pattern: FilterPattern = "",
        max_score: Annotated[
            int,
            Field(
                ge=0,
                le=100,
                description=(
                    "Only list functions scoring at or below this; 99 hides finished "
                    "ones. Example: 60"
                ),
            ),
        ] = 99,
        include_locals: Annotated[
            bool,
            Field(
                description=(
                    "Also decompile each listed function to check for decompiler-"
                    "invented local names (local_10, uVar1). Slower: one decompile per "
                    "listed function. Example: true"
                )
            ),
        ] = False,
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> ScoreList:
        """Rank functions by how much documentation they still need, worst first.

        Use to pick what to document next. Scores 0-100 from: a real name (25),
        a set prototype (15), a plate comment (15), named and typed parameters
        (25), and, with include_locals, named locals (20; without it locals are
        not checked and not counted against the score; ranking across pages
        uses the other aspects, and each page is re-sorted once its locals are
        known). Equal scores list the functions that call the most others first:
        in a stripped static binary that puts the program's own code ahead of the
        C library. External functions and thunks are skipped. Returns {items: [{address, name, score, missing}],
        total, offset, limit, has_more}.
        """

        filt = compile_filter(filter_pattern)
        scored = []
        for func in session.program.getFunctionManager().getFunctions(True):
            if func.isExternal() or func.isThunk():
                continue
            name = func.getName()
            if filt and not filt.search(name):
                continue
            gaps = _static_gaps(func)
            if _score(gaps) <= max_score:
                scored.append((func, gaps))
        # Ties (every function of a stripped binary scores the same) go to functions
        # that call more: on a stripped static busybox, address order put 0 of its own
        # functions in the top 50 (all C library), calls made put 39 (design.md
        # "Documentation ranking").
        monitor = job_monitor()

        def rank(fg):
            func, gaps = fg
            calls = func.getCalledFunctions(monitor).size()
            return (_score(gaps), -calls, func.getEntryPoint().getOffset())

        scored.sort(key=rank)

        page = scored[offset : offset + limit]
        decomp = None
        if include_locals and page:
            decomp = session.decompiler()
            decomp.openProgram(session.program)
        try:
            items = []
            for func, static_gaps in page:
                gaps = list(static_gaps)
                if decomp is not None and _has_default_locals(decomp, func):
                    gaps.append("locals")
                items.append(
                    FunctionScore(
                        address=format_address(func.getEntryPoint().getOffset()),
                        name=func.getName(),
                        score=_score(gaps),
                        missing=gaps,
                    )
                )
        finally:
            if decomp is not None:
                decomp.dispose()
        # Locals are only known for this page, so re-sort it with them counted.
        items.sort(key=lambda item: item.score)

        return ScoreList(
            items=items,
            total=len(scored),
            offset=offset,
            limit=limit,
            has_more=offset + limit < len(scored),
        )
