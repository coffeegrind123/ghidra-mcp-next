# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""List defined data items (globals, tables, pointers) by type, label and block, and
data ranked by how often it is referenced.

list_defined_data: idea from symgraph/GhidrAssistMCP (MIT). list_data_by_xrefs: idea
from bethington/ghidra-mcp's list_data_items_by_xrefs. Both implemented from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_location,
    paginate,
    paginate_iter,
)
from re_mcp_ghidra.session import session

# A value longer than this is cut (a big array's representation can be huge).
MAX_VALUE_CHARS = 120


class DataItem(BaseModel):
    address: str = Field(description="Address of the data item.")
    name: str = Field(description="Its label; empty when it has none.")
    type: str = Field(description="Data type name.")
    size: int = Field(description="Size in bytes.")
    value: str = Field(description="Value as Ghidra shows it, cut at 120 characters.")


class ReferencedData(BaseModel):
    address: str = Field(description="Start of the data item, or the referenced address.")
    name: str = Field(description="Its label (DAT_... on a stripped binary); empty if none.")
    type: str = Field(description="Data type name; 'undefined' when no type is applied.")
    defined: bool = Field(description="A data type is applied here (list_defined_data has it).")
    size: int = Field(description="Size in bytes of the defined item; 0 when undefined.")
    refs: int = Field(description="References to the item, its fields included.")
    field_refs: int = Field(description="Of those, references into the item past its start.")
    functions: int = Field(description="Distinct functions that reference it.")


def _block_span(program, block: str):
    """The address set of the named memory block; NotFound lists the blocks."""
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    memory = program.getMemory()
    mem_block = memory.getBlock(block)
    if mem_block is None:
        names = ", ".join(str(b.getName()) for b in memory.getBlocks())
        raise GhidraError(f"No memory block {block!r} (has: {names}).", "NotFound")
    return AddressSet(mem_block.getStart(), mem_block.getEnd())


def _data_span(program):
    """Every loaded, non-executable block: where globals, tables and strings live."""
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    span = AddressSet()
    for b in program.getMemory().getBlocks():
        if b.isLoaded() and not b.isExecute() and not b.isExternalBlock():
            span.add(b.getStart(), b.getEnd())
    return span


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"data"})
    @session.require_open
    def list_defined_data(
        type_pattern: Annotated[
            str,
            Field(
                description=(
                    "Case-insensitive regex on the data type name; empty for any. "
                    'Example: "pointer"'
                )
            ),
        ] = "",
        filter_pattern: FilterPattern = "",
        block: Annotated[
            str,
            Field(description='Only this memory block; empty for all. Example: ".data"'),
        ] = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """List defined data items: globals, tables, pointers, structures in memory.

        Use to find every instance of a type (all struct Foo globals, all pointer
        tables in .data.rel.ro); list_strings is the string-only view and
        find_data_type_uses finds a type's uses in code. filter_pattern is a regex on
        the item's label. Returns a page dict (items, total, offset, limit,
        has_more); each item has address, name, type, size and value.
        """
        program = session.program
        type_filter = compile_filter(type_pattern)
        name_filter = compile_filter(filter_pattern)
        if block:
            source = program.getListing().getDefinedData(_block_span(program, block), True)
        else:
            source = program.getListing().getDefinedData(True)

        def _gen():
            for data in source:
                type_name = str(data.getDataType().getName())
                if type_filter and not type_filter.search(type_name):
                    continue
                label = data.getLabel()
                name = str(label) if label else ""
                if name_filter and not name_filter.search(name):
                    continue
                value = str(data.getDefaultValueRepresentation() or "")
                yield DataItem(
                    address=format_location(data.getAddress()),
                    name=name,
                    type=type_name,
                    size=int(data.getLength()),
                    value=value[:MAX_VALUE_CHARS],
                ).model_dump()

        return paginate_iter(_gen(), offset, limit)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"data"})
    @session.require_open
    def list_data_by_xrefs(
        min_xrefs: Annotated[
            int, Field(ge=1, description="Leave out items with fewer references. Example: 5")
        ] = 1,
        include_undefined: Annotated[
            bool,
            Field(
                description=(
                    "Also rank referenced addresses with no data type applied (most DAT_ "
                    "globals of a stripped binary). Example: true"
                )
            ),
        ] = True,
        sort_by: Annotated[
            Literal["refs", "functions"],
            Field(
                description=(
                    "'refs': most references first; 'functions': most distinct "
                    "referencing functions first (one function hitting a table in a loop "
                    'counts once). Example: "functions"'
                )
            ),
        ] = "refs",
        type_pattern: Annotated[
            str,
            Field(
                description=(
                    "Case-insensitive regex on the data type name; empty for any. "
                    'Example: "^(?!string)"'
                )
            ),
        ] = "",
        block: Annotated[
            str,
            Field(
                description=(
                    "Only this memory block; empty for every loaded non-executable block. "
                    'Example: ".bss"'
                )
            ),
        ] = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Rank globals and other data by how often code and data reference them.

        Use to triage a stripped binary: the most referenced globals (config, locks,
        lookup tables, lists) are usually the ones worth naming and typing first. A
        reference into a defined item's fields counts for the item (field_refs);
        an undefined address counts alone, since its extent is unknown. Returns a
        page dict (items, total, offset, limit, has_more); each item has address,
        name, type, defined, size, refs, field_refs and functions.
        """
        program = session.program
        type_filter = compile_filter(type_pattern)
        span = _block_span(program, block) if block else _data_span(program)
        listing = program.getListing()
        refman = program.getReferenceManager()
        funcman = program.getFunctionManager()

        # key: item start -> [data or None, refs, field_refs, referencing functions]
        items: dict[object, list] = {}
        for dest in refman.getReferenceDestinationIterator(span, True):
            cancel.check()
            data = listing.getDefinedDataContaining(dest)
            if data is None and not include_undefined:
                continue
            key = data.getAddress() if data is not None else dest
            entry = items.setdefault(key, [data, 0, 0, set()])
            for ref in refman.getReferencesTo(dest):
                entry[1] += 1
                if dest != key:
                    entry[2] += 1
                func = funcman.getFunctionContaining(ref.getFromAddress())
                if func is not None:
                    entry[3].add(func.getEntryPoint())

        symbols = program.getSymbolTable()
        rows = []
        for key, (data, refs, field_refs, funcs) in items.items():
            if refs < min_xrefs:
                continue
            type_name = str(data.getDataType().getName()) if data is not None else "undefined"
            if type_filter and not type_filter.search(type_name):
                continue
            symbol = symbols.getPrimarySymbol(key)
            rows.append(
                ReferencedData(
                    address=format_location(key),
                    name=str(symbol.getName()) if symbol is not None else "",
                    type=type_name,
                    defined=data is not None,
                    size=int(data.getLength()) if data is not None else 0,
                    refs=refs,
                    field_refs=field_refs,
                    functions=len(funcs),
                )
            )
        if sort_by == "functions":
            rows.sort(key=lambda r: (-r.functions, -r.refs, r.address))
        else:
            rows.sort(key=lambda r: (-r.refs, -r.functions, r.address))
        return paginate([r.model_dump() for r in rows], offset, limit)
