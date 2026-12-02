# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Analysis control tools — reanalyze, wait for analysis, problem listing."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.analysis_deadline import timeout_warning
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    Address,
    Limit,
    Offset,
    format_address,
    paginate_iter,
    resolve_address,
)
from re_mcp_ghidra.session import analyze, session


class ReanalyzeRangeResult(BaseModel):
    """Result of reanalyzing a range."""

    start: str = Field(description="Range start address (hex).")
    end: str = Field(description="Range end address (hex).")
    status: str = Field(
        description="'analysis_complete', or 'analysis_timed_out' when timeout_s stopped it."
    )
    completed: bool = Field(description="False when the deadline stopped analysis early.")


class AnalysisCompleteResult(BaseModel):
    """Result of waiting for analysis to complete, with a database summary."""

    status: str = Field(
        description="'analysis_complete', 'analysis_timed_out' or 'analysis_cancelled'."
    )
    completed: bool = Field(
        description="False when the deadline stopped analysis; the program stays unmarked."
    )
    timeout_s: float = Field(description="Deadline that applied, in seconds; 0 for none.")
    seconds: float = Field(description="How long analysis ran.")
    warning: str = Field(default="", description="Set when the deadline stopped analysis.")
    messages: list[str] = Field(
        default_factory=list,
        description=(
            "What analyzers wrote to Ghidra's analysis log, such as an import that "
            "failed; empty when they reported nothing."
        ),
    )
    restored_functions: int = Field(
        default=0,
        description=(
            "Functions created at unwind-table (FDE) starts that analysis left as bare "
            "code (Ghidra 12.2+); GHIDRA_MCP_RESTORE_FDE_FUNCTIONS=0 turns this off."
        ),
    )
    function_count: int = Field(description="Number of functions after analysis.")
    memory_block_count: int = Field(description="Number of memory blocks.")
    entry_point_count: int = Field(description="Number of entry points.")
    min_address: str = Field(description="Minimum address (hex).")
    max_address: str = Field(description="Maximum address (hex).")


class AnalysisProblem(BaseModel):
    """An analysis problem (bookmark of type ERROR or WARNING)."""

    address: str = Field(description="Problem address (hex).")
    type: str = Field(description="Bookmark type (ERROR or WARNING).")
    category: str = Field(description="Bookmark category.")
    comment: str = Field(description="Bookmark comment.")


TimeoutS = Annotated[
    float,
    Field(
        ge=0,
        allow_inf_nan=False,
        description=(
            "Ask analysis to stop after this many seconds; the partial results stay "
            "and the program is not marked analyzed. 0 uses GHIDRA_MCP_ANALYSIS_TIMEOUT_S, "
            "or no deadline. Example: 600"
        ),
    ),
]


def _status(outcome: dict) -> str:
    if outcome["completed"]:
        return "analysis_complete"
    return "analysis_cancelled" if outcome.get("cancelled") else "analysis_timed_out"


def _warning(outcome: dict) -> str:
    if outcome["completed"]:
        return ""
    if outcome.get("cancelled"):
        return (
            "Analysis was cancelled by the client: the program is partly analyzed and not "
            "marked analyzed. run_auto_analysis finishes it."
        )
    return timeout_warning(outcome["timeout_s"])


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def reanalyze_range(
        start_address: Address,
        end_address: Address,
        timeout_s: TimeoutS = 0,
    ) -> ReanalyzeRangeResult:
        """Disassemble from start_address to end_address, then rerun auto-analysis.

        Call after patching bytes or creating code so Ghidra picks up the change. The
        disassembly is limited to the range, but the auto-analysis pass that follows
        covers the whole program, as wait_for_analysis does. Returns start, end,
        status "analysis_complete" (or "analysis_timed_out") and completed.
        """
        from ghidra.app.cmd.disassemble import DisassembleCommand  # noqa: PLC0415

        program = session.program
        start = resolve_address(start_address)
        end = resolve_address(end_address)

        # Clear and re-disassemble the range, then run full analysis
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415

        addr_set = AddressSet(start, end)

        tx_id = program.startTransaction("Reanalyze range")
        try:
            cmd = DisassembleCommand(addr_set, addr_set)
            cmd.applyTo(program, job_monitor())
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to reanalyze range: {e}", error_type="AnalysisFailed") from e

        outcome = analyze(program, timeout_s)

        return ReanalyzeRangeResult(
            start=format_address(start.getOffset()),
            end=format_address(end.getOffset()),
            status=_status(outcome),
            completed=outcome["completed"],
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def wait_for_analysis(timeout_s: TimeoutS = 0) -> AnalysisCompleteResult:
        """Run Ghidra's auto-analysis and wait for it to complete.

        Call this after opening a database or making changes (patches, type
        applications) to ensure the program is fully analyzed before querying.
        Returns a summary of database statistics after analysis finishes, with
        completed false and a warning when timeout_s stopped it.
        """

        program = session.program

        outcome = analyze(program, timeout_s)

        func_mgr = program.getFunctionManager()
        memory = program.getMemory()
        sym_table = program.getSymbolTable()

        func_count = func_mgr.getFunctionCount()
        block_count = memory.getBlocks().__len__()

        # Count entry points via the symbol table
        from ghidra.program.model.symbol import SymbolType  # noqa: PLC0415

        entry_count = 0
        sym_iter = sym_table.getAllSymbols(True)
        for sym in sym_iter:
            if sym.getSymbolType() == SymbolType.FUNCTION and sym.isExternalEntryPoint():
                entry_count += 1

        min_addr = program.getMinAddress()
        max_addr = program.getMaxAddress()

        return AnalysisCompleteResult(
            status=_status(outcome),
            completed=outcome["completed"],
            timeout_s=outcome["timeout_s"],
            seconds=outcome["seconds"],
            warning=_warning(outcome),
            messages=outcome["messages"],
            restored_functions=outcome["restored_functions"],
            function_count=func_count,
            memory_block_count=block_count,
            entry_point_count=entry_count,
            min_address=format_address(min_addr.getOffset()) if min_addr else "0x0",
            max_address=format_address(max_addr.getOffset()) if max_addr else "0x0",
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def get_analysis_problems(
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """List analysis problems found by Ghidra (ERROR and WARNING bookmarks).

        Args:
            offset: Pagination offset.
            limit: Maximum number of results.
        """
        program = session.program
        bookmark_mgr = program.getBookmarkManager()

        def _gen():
            for bm_type in ("Error", "Warning"):
                bm_iter = bookmark_mgr.getBookmarksIterator(bm_type)
                while bm_iter.hasNext():
                    bm = bm_iter.next()
                    yield AnalysisProblem(
                        address=format_address(bm.getAddress().getOffset()),
                        type=bm.getTypeString(),
                        category=bm.getCategory() or "",
                        comment=bm.getComment() or "",
                    ).model_dump()

        return paginate_iter(_gen(), offset, limit)
