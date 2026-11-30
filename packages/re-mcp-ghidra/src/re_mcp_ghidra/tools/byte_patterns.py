# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Make a unique, relocation-proof byte pattern for code at an address.

The bytes of every operand that refers somewhere (a call or jump target, a data
address, a RIP-relative displacement) and every byte a relocation covers change
between builds or load addresses, so they become wildcards. Which bits belong to
an operand comes from the instruction's own prototype (getOperandValueMask), so
it works on any processor Ghidra disassembles, not by reading mnemonics. The
pattern grows one instruction at a time until Memory.findBytes finds it at
exactly one place.

Idea from symgraph/GhidrAssistMCP (MIT), whose version is an x86 text heuristic
with no uniqueness check; this is implemented from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_READ_ONLY, Address, format_address, resolve_address
from re_mcp_ghidra.session import session

DEFAULT_MAX_BYTES = 64
MAX_MAX_BYTES = 512


class BytePattern(BaseModel):
    address: str = Field(description="Where the pattern starts.")
    pattern: str = Field(description='Hex bytes with "??" wildcards, e.g. "48 8B 05 ?? ?? ?? ??".')
    length: int = Field(description="Pattern length in bytes.")
    wildcards: int = Field(description="Wildcarded bytes.")
    instructions: int = Field(description="Instructions the pattern covers.")
    unique: bool = Field(description="It matches only at address within the program.")
    matches: list[str] = Field(
        description="Where it matched when not unique (first few), else empty."
    )


def _variable_bytes(insn, relocated: set[int]) -> list[bool]:
    """Per byte of *insn*: True when it must be a wildcard."""
    length = int(insn.getLength())
    wild = [False] * length
    start = int(insn.getAddress().getOffset())
    proto = insn.getPrototype()
    for op in range(int(insn.getNumOperands())):
        refers = bool(insn.getOperandReferences(op)) or any(
            "Address" in type(obj).__name__ for obj in insn.getOpObjects(op)
        )
        if not refers:
            continue
        mask = proto.getOperandValueMask(op)
        bits = mask.getBytes() if mask is not None else None
        for i in range(min(length, len(bits) if bits is not None else 0)):
            if bits[i] & 0xFF:
                wild[i] = True
    for i in range(length):
        if start + i in relocated:
            wild[i] = True
    return wild


def _matches(memory, data: bytes, mask: bytes, limit: int) -> list:
    from ghidra.util.task import TaskMonitor  # noqa: PLC0415

    found = []
    where = memory.getMinAddress()
    while where is not None and len(found) < limit:
        hit = memory.findBytes(where, data, mask, True, TaskMonitor.DUMMY)
        if hit is None:
            break
        found.append(hit)
        where = hit.next()
    return found


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"search"})
    @session.require_open
    def make_byte_pattern(
        address: Address,
        max_bytes: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_MAX_BYTES,
                description="Longest pattern to try before giving up on uniqueness. Example: 64",
            ),
        ] = DEFAULT_MAX_BYTES,
    ) -> BytePattern:
        """Make the shortest unique byte pattern that finds the code at an address.

        Use to find the same function or patch site in another build or a running
        process (a signature for search_bytes or an external scanner). Operand bytes
        that refer to addresses and relocated bytes become ?? wildcards, so the
        pattern survives relinking and rebasing. Grows one instruction at a time
        until it matches only here, up to max_bytes. Returns address, pattern,
        length, wildcards, instructions, unique and matches.
        """
        program = session.program
        listing = program.getListing()
        memory = program.getMemory()
        start = resolve_address(address)
        insn = listing.getInstructionAt(start)
        if insn is None:
            raise GhidraError(
                f"No instruction at {format_address(start.getOffset())}; patterns start "
                "on code (disassemble_at first).",
                error_type="InvalidAddress",
            )

        relocated: set[int] = set()
        for reloc in program.getRelocationTable().getRelocations():
            base = int(reloc.getAddress().getOffset())
            relocated.update(range(base, base + max(1, int(reloc.getLength()))))

        data, wild = b"", []
        count = 0
        matches: list = []
        while insn is not None and len(data) < max_bytes:
            raw = bytes(b & 0xFF for b in insn.getBytes())
            data += raw
            wild += _variable_bytes(insn, relocated)
            count += 1
            mask = bytes(0 if w else 0xFF for w in wild)
            matches = _matches(memory, data, mask, 3)
            if len(matches) <= 1:
                break
            nxt = start.add(len(data))
            insn = listing.getInstructionAt(nxt)

        if len(data) > max_bytes:
            data, wild = data[:max_bytes], wild[:max_bytes]
            matches = _matches(memory, data, bytes(0 if w else 0xFF for w in wild), 3)
        unique = len(matches) == 1 and matches[0].equals(start)
        return BytePattern(
            address=format_address(start.getOffset()),
            pattern=" ".join("??" if w else f"{b:02X}" for b, w in zip(data, wild, strict=True)),
            length=len(data),
            wildcards=sum(wild),
            instructions=count,
            unique=unique,
            matches=[] if unique else [format_address(m.getOffset()) for m in matches],
        )
