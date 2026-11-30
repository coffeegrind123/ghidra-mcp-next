# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Instruction assembly tools."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_READ_ONLY,
    Address,
    format_address,
    read_memory,
    relocation_warnings,
    resolve_address,
)
from re_mcp_ghidra.session import session


class AssembleResult(BaseModel):
    """Result of assembling an instruction."""

    address: str = Field(description="Target address (hex).")
    instruction: str = Field(description="Assembly instruction(s).")
    old_bytes: str = Field(description="Previous bytes (hex).")
    assembled_bytes: str = Field(description="Assembled bytes (hex).")
    length: int = Field(description="Total length in bytes.")


class PatchAsmResult(BaseModel):
    """Result of patching with assembly."""

    address: str = Field(description="Target address (hex).")
    instruction: str = Field(description="Assembly instruction(s).")
    old_bytes: str = Field(description="Previous bytes (hex).")
    new_bytes: str = Field(description="New bytes (hex).")
    length: int = Field(description="Total length in bytes.")
    patched: bool = Field(description="Whether bytes were patched.")
    listing: list[str] = Field(
        default_factory=list,
        description="The instructions now in the listing, as 'address: text'.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Problems the patch did not stop, such as overlapping a relocation.",
    )


# Instructions are separated by newlines (";" starts a comment in some syntaxes).
Instructions = Annotated[
    str,
    Field(
        description=(
            "One instruction, or several separated by newlines, in the program's "
            "assembler syntax; each is placed after the previous one. The first use per "
            "processor builds Ghidra's assembler (about 30 s for x86-64). "
            "Example: 'MOV EAX,0x1\nRET'"
        )
    ),
]


def _lines(instruction: str) -> list[str]:
    lines = [line.strip() for line in instruction.splitlines() if line.strip()]
    if not lines:
        raise GhidraError("No instruction given.", error_type="InvalidArguments")
    return lines


def _assemble_lines(program, addr, lines: list[str]) -> bytes:
    """Assemble *lines* one after another from *addr* (each at its own address)."""
    out = b""
    for line in lines:
        out += _assemble_at(program, addr.add(len(out)), line)
    return out


def _read_bytes_hex(program, addr, length: int) -> str:
    """Read bytes from the program memory and return as hex string."""
    mem = program.getMemory()
    try:
        return read_memory(mem, addr, length).hex()
    except Exception:
        return ""


def _assemble_at(program, addr, instruction: str) -> bytes:
    """Assemble an instruction at the given address.

    Returns the assembled bytes. Raises :class:`GhidraError` on failure.
    """
    from ghidra.app.plugin.assembler import Assemblers  # noqa: PLC0415

    try:
        assembler = Assemblers.getAssembler(program)
        # assembleLine returns byte[] directly
        result = assembler.assembleLine(addr, instruction)
        if result is None or len(result) == 0:
            raise GhidraError(
                f"Assembly produced no bytes: {instruction!r}",
                error_type="AssemblyFailed",
            )
        # Java byte[] elements are signed; mask to unsigned
        return bytes(b & 0xFF for b in result)
    except GhidraError:
        raise
    except Exception as e:
        raise GhidraError(
            f"Failed to assemble: {instruction!r}: {e}", error_type="AssemblyFailed"
        ) from e


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"disassembly", "assembler"})
    @session.require_open
    def assemble_instruction(
        address: Address,
        instruction: Instructions,
    ) -> AssembleResult:
        """Assemble instructions for an address without writing them (dry run).

        Use it to check encoding and length before patching; patch_instruction writes
        the result, patch_bytes writes raw hex. Returns address, instruction,
        old_bytes (current bytes over the same length), assembled_bytes and length.
        """
        program = session.program
        addr = resolve_address(address)
        assembled = _assemble_lines(program, addr, _lines(instruction))
        old_bytes = _read_bytes_hex(program, addr, len(assembled))

        return AssembleResult(
            address=format_address(addr.getOffset()),
            instruction=instruction,
            old_bytes=old_bytes,
            assembled_bytes=assembled.hex(),
            length=len(assembled),
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"disassembly", "assembler"})
    @session.require_open
    def patch_instruction(
        address: Address,
        instruction: Instructions,
    ) -> PatchAsmResult:
        """Assemble instructions and overwrite the bytes at an address with them.

        Destructive: the bytes are replaced and the new instructions are
        disassembled in place (code units they overlap are cleared first). Use
        assemble_instruction for a dry run, patch_bytes for raw hex. Returns
        address, instruction, old_bytes, new_bytes, length, patched, listing
        (the instructions now there) and warnings (e.g. a relocation overlapped).
        """
        from ghidra.app.plugin.assembler import Assemblers  # noqa: PLC0415

        program = session.program
        addr = resolve_address(address)
        lines = _lines(instruction)
        assembled = _assemble_lines(program, addr, lines)
        old_bytes = _read_bytes_hex(program, addr, len(assembled))

        listing: list[str] = []
        tx = program.startTransaction("Patch assembly")
        commit = False
        try:
            placed = Assemblers.getAssembler(program).assemble(addr, lines)
            listing = [f"{format_address(i.getAddress().getOffset())}: {i}" for i in placed]
            commit = True
        except Exception as e:
            raise GhidraError(
                f"Failed to patch: {instruction!r}: {e}", error_type="AssemblyFailed"
            ) from e
        finally:
            program.endTransaction(tx, commit)

        return PatchAsmResult(
            address=format_address(addr.getOffset()),
            instruction=instruction,
            old_bytes=old_bytes,
            new_bytes=assembled.hex(),
            length=len(assembled),
            patched=True,
            listing=listing,
            warnings=relocation_warnings(program, addr, len(assembled)),
        )
