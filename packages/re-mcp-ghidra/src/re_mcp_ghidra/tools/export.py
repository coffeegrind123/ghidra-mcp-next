# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Batch export tools for disassembly and pseudocode."""

from __future__ import annotations

import re

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    paginate,
)
from re_mcp_ghidra.session import session

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


# Per function, as decompile_function's default.
DECOMPILE_TIMEOUT_S = 60


class ExportedPseudocode(BaseModel):
    """Exported pseudocode for a function."""

    name: str = Field(description="Function name.")
    address: str = Field(description="Function address (hex).")
    pseudocode: str = Field(description="Decompiled pseudocode.")


class ExportError(BaseModel):
    """An error during batch export."""

    name: str = Field(description="Function name.")
    address: str = Field(description="Function address (hex).")
    error: str = Field(description="Error message.")


class ExportPseudocodeResult(BaseModel):
    """Result of batch pseudocode export."""

    functions: list[ExportedPseudocode] = Field(description="Exported functions.")
    errors: list[ExportError] = Field(description="Functions that failed.")
    total: int = Field(description="Total matching functions.")
    offset: int = Field(description="Starting offset.")
    limit: int = Field(description="Maximum functions per page.")
    has_more: bool = Field(description="Whether more functions exist.")


class ExportedDisassembly(BaseModel):
    """Exported disassembly for a function."""

    name: str = Field(description="Function name.")
    address: str = Field(description="Function address (hex).")
    instruction_count: int = Field(description="Number of instructions.")
    disassembly: str = Field(description="Disassembly text.")


class ExportDisassemblyResult(BaseModel):
    """Result of batch disassembly export."""

    functions: list[ExportedDisassembly] = Field(description="Exported functions.")
    total: int = Field(description="Total matching functions.")
    offset: int = Field(description="Starting offset.")
    limit: int = Field(description="Maximum functions per page.")
    has_more: bool = Field(description="Whether more functions exist.")


def _matching_functions(program, pattern: re.Pattern | None) -> list[tuple[object, str]]:
    """Collect (Function, name) tuples for functions matching *pattern*."""
    func_mgr = program.getFunctionManager()
    results = []
    func_iter = func_mgr.getFunctions(True)
    while func_iter.hasNext():
        func = func_iter.next()
        name = func.getName()
        if pattern and not pattern.search(name):
            continue
        results.append((func, name))
    return results


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"export", "decompiler"})
    @session.require_open
    def decompile_functions(
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> ExportPseudocodeResult:
        """Decompile MANY functions in one call, in parallel.

        Decompiles the page on several decompiler processes at once (about 7x
        faster than one at a time on a large library), but each function can
        still take seconds. Prefer list_functions with filter_pattern to find
        targets and decompile_function for single ones; use filter_pattern here
        to restrict the page (e.g. "crypto|decrypt"). Returns {functions:
        [{name, address, pseudocode}], errors: [{name, address, error}], total,
        offset, limit, has_more}.

        Args:
            filter_pattern: Optional regex to filter function names.
            offset: Pagination offset (by function index).
            limit: Maximum number of functions to decompile.
        """
        from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

        program = session.program
        pattern = compile_filter(filter_pattern)
        candidates = _matching_functions(program, pattern)
        page = paginate(candidates, offset, limit)
        decompiled = decompile_many([func for func, _ in page["items"]], DECOMPILE_TIMEOUT_S)

        results = []
        errors = []
        for func, name in page["items"]:
            address = format_address(func.getEntryPoint().getOffset())
            done = decompiled[func.getEntryPoint().getOffset()]
            if done.text is None:
                errors.append(ExportError(name=name, address=address, error=done.error))
                continue
            results.append(ExportedPseudocode(name=name, address=address, pseudocode=done.text))

        return ExportPseudocodeResult(
            functions=results,
            errors=errors,
            total=page["total"],
            offset=page["offset"],
            limit=page["limit"],
            has_more=page["has_more"],
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"export", "disassembly"})
    @session.require_open
    def disassemble_functions(
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> ExportDisassemblyResult:
        """Disassemble MANY functions in one call (paginated, regex-filterable).

        Much faster than decompile_functions (no decompilation needed),
        but still processes multiple functions. Use filter_pattern to
        restrict output to relevant function groups.

        Args:
            filter_pattern: Optional regex to filter function names.
            offset: Pagination offset (by function index).
            limit: Maximum number of functions to export.
        """
        program = session.program
        listing = program.getListing()
        pattern = compile_filter(filter_pattern)
        candidates = _matching_functions(program, pattern)
        page = paginate(candidates, offset, limit)

        results = []
        for func, name in page["items"]:
            body = func.getBody()
            entry = func.getEntryPoint()
            lines = []
            insn_iter = listing.getInstructions(body, True)
            while insn_iter.hasNext():
                insn = insn_iter.next()
                addr = insn.getAddress()
                operands = []
                for i in range(insn.getNumOperands()):
                    op_str = insn.getDefaultOperandRepresentation(i)
                    if op_str:
                        operands.append(op_str)
                op_text = ", ".join(operands)
                mnemonic = insn.getMnemonicString()
                line = f"{format_address(addr.getOffset())}  {mnemonic}"
                if op_text:
                    line += f"  {op_text}"
                lines.append(line)

            results.append(
                ExportedDisassembly(
                    name=name,
                    address=format_address(entry.getOffset()),
                    instruction_count=len(lines),
                    disassembly="\n".join(lines),
                )
            )

        return ExportDisassemblyResult(
            functions=results,
            total=page["total"],
            offset=page["offset"],
            limit=page["limit"],
            has_more=page["has_more"],
        )
