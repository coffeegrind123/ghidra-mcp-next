# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Typed values of defined data (read_data_value).

A defined Data item is walked through its components: a structure or union
becomes named fields, an array its elements, and each leaf its value as Ghidra
reads it with the applied type (Data.getValue): a number, a string, an address.
Pointers name what they point at, enums name their value. Depth and the number
of elements or fields per node are capped, and a cut says how much was left out.
"""

from __future__ import annotations

from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    Address,
    format_address,
    format_location,
    resolve_address,
)
from re_mcp_ghidra.session import session

STRING_CAP = 1024  # characters kept of one string value


class DataValueResult(BaseModel):
    address: str = Field(description="Where the data starts.")
    label: str | None = Field(description="Symbol at that address, if any.")
    type: str = Field(description="Its data type.")
    length: int = Field(description="Its size in bytes.")
    value: dict = Field(
        description=(
            "The value tree: {type, value} for a leaf; fields {name: node} for a "
            "structure or union; elements [node] for an array; pointers add symbol "
            "and string; enums add name; cut nodes say what was left out."
        )
    )


def _start(listing, addr):
    """The innermost defined data item that starts at addr, or None."""
    data = listing.getDataContaining(addr)
    if data is None or not data.isDefined():
        return None
    while not data.getAddress().equals(addr):
        offset = int(addr.subtract(data.getAddress()))
        child = data.getComponentContaining(offset) if data.getNumComponents() else None
        if child is None:
            return None
        data = child
    # A structure's first member starts where it does; the outer item is meant.
    return data


def _scalar(value) -> Any:
    """A Java value Data.getValue returns, as JSON."""
    from ghidra.program.model.address import Address as JAddress  # noqa: PLC0415
    from ghidra.program.model.scalar import Scalar  # noqa: PLC0415
    from java.lang import Boolean, Double, Float, Number  # noqa: PLC0415

    if value is None:
        return None
    if isinstance(value, Scalar):
        return int(value.getSignedValue() if value.isSigned() else value.getUnsignedValue())
    if isinstance(value, JAddress):
        return format_location(value)
    if isinstance(value, Boolean):
        return bool(value.booleanValue())
    if isinstance(value, Double | Float):
        return float(value.doubleValue())
    if isinstance(value, Number):
        return int(value.longValue())
    return str(value)


class _Walker:
    def __init__(self, depth: int, per_node: int) -> None:
        program = session.program
        self.symtab = program.getSymbolTable()
        self.listing = program.getListing()
        self.depth = depth
        self.per_node = per_node

    def node(self, data, depth: int) -> dict:
        from ghidra.program.model.data import Array, Composite, Enum, Pointer  # noqa: PLC0415

        dt = data.getBaseDataType()
        out: dict[str, Any] = {"type": str(data.getDataType().getName())}
        if data.hasStringValue():
            text = str(data.getValue() or "")
            out["value"] = text[:STRING_CAP]
            if len(text) > STRING_CAP:
                out["cut"] = f"{len(text) - STRING_CAP} more characters"
            return out
        count = data.getNumComponents()
        if count and isinstance(dt, Array | Composite):
            if depth >= self.depth:
                out["cut"] = f"depth {self.depth}: {count} components not shown"
                return out
            children = [data.getComponent(i) for i in range(min(count, self.per_node))]
            if isinstance(dt, Array):
                out["elements"] = [self.node(c, depth + 1) for c in children if c is not None]
            else:
                out["fields"] = {
                    (c.getFieldName() or f"field_{c.getComponentIndex()}"): self.node(c, depth + 1)
                    for c in children
                    if c is not None
                }
            if count > self.per_node:
                out["cut"] = f"{count - self.per_node} more of {count}"
            return out
        value = _scalar(data.getValue())
        out["value"] = value
        if isinstance(dt, Pointer):
            self._pointee(data.getValue(), out)
        elif isinstance(dt, Enum) and isinstance(value, int):
            out["name"] = str(data.getDefaultValueRepresentation())
        return out

    def _pointee(self, target, out: dict) -> None:
        from ghidra.program.model.address import Address as JAddress  # noqa: PLC0415

        if not isinstance(target, JAddress) or target.getOffset() == 0:
            return
        sym = self.symtab.getPrimarySymbol(target)
        if sym is not None:
            out["symbol"] = str(sym.getName(True))
        pointee = self.listing.getDataAt(target)
        if pointee is not None and pointee.hasStringValue():
            out["string"] = str(pointee.getValue() or "")[:STRING_CAP]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"data"})
    @session.require_open
    def read_data_value(
        address: Address,
        depth: Annotated[
            int,
            Field(description="Levels of nesting to open; deeper ones are cut. Example: 4", ge=0),
        ] = 4,
        max_elements: Annotated[
            int,
            Field(
                description="Elements of an array, or fields of a structure, shown per "
                "level; the rest are cut. Example: 64",
                ge=1,
            ),
        ] = 64,
    ) -> DataValueResult:
        """Read a defined data item's value as a typed tree.

        Use to see what a global holds (a config structure, a table of
        pointers, an enum) with its applied type, instead of decoding
        read_bytes by hand. The address is where the item, or one of its
        members, starts. Pointers name their target's symbol and string,
        enums their constant's name. create_data or apply_type_at_address
        defines data first. Returns {address, label, type, length, value}.
        """
        program = session.program
        listing = program.getListing()
        addr = resolve_address(address)
        data = _start(listing, addr)
        if data is None:
            where = format_address(addr.getOffset())
            near = listing.getDataContaining(addr)
            hint = (
                f" It is inside {near.getDataType().getName()} at "
                f"{format_location(near.getAddress())}, not where one of its members starts "
                "(get_structure shows member offsets)."
                if near is not None and near.isDefined()
                else " create_data or apply_type_at_address defines data; "
                "list_defined_data lists what is defined."
            )
            raise GhidraError(f"No defined data starts at {where}.{hint}", error_type="NotFound")
        sym = program.getSymbolTable().getPrimarySymbol(data.getAddress())
        return DataValueResult(
            address=format_location(data.getAddress()),
            label=str(sym.getName(True)) if sym is not None else None,
            type=str(data.getDataType().getName()),
            length=int(data.getLength()),
            value=_Walker(depth, max_elements).node(data, 0),
        )
