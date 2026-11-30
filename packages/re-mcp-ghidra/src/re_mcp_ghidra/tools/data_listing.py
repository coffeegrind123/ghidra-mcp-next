# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""List defined data items (globals, tables, pointers) by type, label and block.

Idea from symgraph/GhidrAssistMCP (MIT); implemented from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_location,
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
        memory = program.getMemory()
        if block:
            mem_block = memory.getBlock(block)
            if mem_block is None:
                names = ", ".join(str(b.getName()) for b in memory.getBlocks())
                raise GhidraError(f"No memory block {block!r} (has: {names}).", "NotFound")
            from ghidra.program.model.address import AddressSet  # noqa: PLC0415

            span = AddressSet(mem_block.getStart(), mem_block.getEnd())
            source = program.getListing().getDefinedData(span, True)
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
