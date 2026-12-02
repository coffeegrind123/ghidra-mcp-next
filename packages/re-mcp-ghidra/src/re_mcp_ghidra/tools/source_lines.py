# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Source files and line numbers from debug information (DWARF line tables, PDB).

Ghidra keeps them in the program's SourceFileManager when the DWARF analyzer or a
PDB load adds them. Measured on 12.2: Debian libsqlite3 with its DWARF merged in
mapped 105 files and 19 of 20 sampled functions, each agreeing with addr2line;
the PDB fixture maps pdbfix.c. Ghidra cannot read dwz-compressed DWARF
(DW_UT_partial), so those binaries get no lines. Idea from
mrphrazer/ghidra-headless-mcp (source.file.list / source.map.list); implemented
from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    Address,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    paginate,
    resolve_address,
)
from re_mcp_ghidra.session import session


class SourceLine(BaseModel):
    file: str = Field(description="Source file path as the debug information names it.")
    line: int = Field(description="Line number.")
    address: str = Field(description="First address of the code for this line (hex).")
    length: int = Field(description="Bytes of code this entry covers.")
    function: str = Field(description="Function containing that code; empty if none.")


def _entry(entry, functions) -> SourceLine:
    base = entry.getBaseAddress()
    func = functions.getFunctionContaining(base)
    return SourceLine(
        file=str(entry.getSourceFile().getPath()),
        line=int(entry.getLineNumber()),
        address=format_address(base.getOffset()),
        length=int(entry.getLength()),
        function=str(func.getName()) if func is not None else "",
    )


def _mapped_files():
    files = session.program.getSourceFileManager().getMappedSourceFiles()
    return sorted(files, key=lambda f: str(f.getPath()))


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"source"})
    @session.require_open
    def list_source_files(
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """List the source files the program's debug information maps code to.

        Empty when the binary has no line information (stripped, or dwz-compressed
        DWARF, which Ghidra cannot read); load_pdb adds a PDB's. filter_pattern is
        a regex on the path. Returns a page dict (items, total, offset, limit,
        has_more) of {path, filename}.
        """
        filt = compile_filter(filter_pattern)
        items = [
            {"path": str(f.getPath()), "filename": str(f.getFilename())}
            for f in _mapped_files()
            if not filt or filt.search(str(f.getPath()))
        ]
        return paginate(items, offset, limit)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"source"})
    @session.require_open
    def get_source_lines(address: Address) -> dict:
        """Map an address to its source file and line(s), like addr2line.

        Use on a binary with debug information to read the original source next
        to the decompiled code. An address can map to several lines (inlined or
        merged code). Returns {address, lines: [{file, line, address, length,
        function}]}; lines is empty when nothing maps there.
        """
        program = session.program
        addr = resolve_address(address)
        functions = program.getFunctionManager()
        entries = program.getSourceFileManager().getSourceMapEntries(addr)
        lines = sorted((_entry(e, functions) for e in entries), key=lambda s: (s.file, s.line))
        return {
            "address": format_address(addr.getOffset()),
            "lines": [s.model_dump() for s in lines],
        }

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"source"})
    @session.require_open
    def find_source_line(
        file: Annotated[
            str,
            Field(
                description=(
                    "Source file: its full path, or a unique file name or path ending "
                    'from list_source_files. Example: "src/btree.c"'
                )
            ),
        ],
        line: Annotated[int, Field(ge=1, description="Line number. Example: 2374")],
        end_line: Annotated[
            int,
            Field(ge=0, description="Last line of a range; 0 for just line. Example: 2380"),
        ] = 0,
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Find the code generated for a source line or range of lines.

        Use to jump from a line of source to its instructions and function.
        Fails with NotFound for a file the debug information does not map and
        InvalidArgument when a short name matches several files. Returns a page
        dict (items, total, offset, limit, has_more) of {file, line, address,
        length, function}, by line then address.
        """
        program = session.program
        files = _mapped_files()
        wanted = file.replace("\\", "/")
        matches = [f for f in files if str(f.getPath()) == wanted]
        if not matches:
            matches = [
                f
                for f in files
                if str(f.getPath()).endswith("/" + wanted.lstrip("/"))
                or str(f.getFilename()) == wanted
            ]
        if not matches:
            raise GhidraError(
                f"No mapped source file {file!r}. list_source_files lists them "
                f"({len(files)} mapped).",
                error_type="NotFound",
            )
        if len(matches) > 1:
            paths = ", ".join(str(f.getPath()) for f in matches[:10])
            raise GhidraError(
                f"{file!r} matches {len(matches)} files: {paths}. Give more of the path.",
                error_type="InvalidArgument",
            )
        last = max(end_line, line)
        functions = program.getFunctionManager()
        entries = program.getSourceFileManager().getSourceMapEntries(matches[0], line, last)
        rows = sorted(
            (_entry(e, functions) for e in entries),
            key=lambda s: (s.line, int(s.address, 16)),
        )
        return paginate([r.model_dump() for r in rows], offset, limit)
