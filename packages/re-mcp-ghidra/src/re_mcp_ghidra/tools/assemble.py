# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Instruction assembly tools."""

from __future__ import annotations

import re
from typing import Annotated, Literal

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
    assembled_as: list[str] = Field(
        default_factory=list,
        description="Lines the assembler only took respelled, as 'given -> assembled'.",
    )


class PatchAsmResult(BaseModel):
    """Result of patching with assembly."""

    address: str = Field(description="Target address (hex).")
    instruction: str = Field(description="Assembly instruction(s).")
    old_bytes: str = Field(description="Previous bytes (hex).")
    new_bytes: str = Field(description="New bytes (hex).")
    length: int = Field(description="Total length in bytes.")
    patched: bool = Field(description="Whether bytes were patched.")
    padding: int = Field(
        default=0,
        description="NOP bytes added after the patch to fill the last instruction it cut into.",
    )
    assembled_as: list[str] = Field(
        default_factory=list,
        description="Lines the assembler only took respelled, as 'given -> assembled'.",
    )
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
            "assembler syntax (case and spaces after commas are adjusted when Ghidra's "
            "assembler refuses them as given); each is placed after the previous one. The "
            "first use per "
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


def _assemble_lines(program, addr, lines: list[str]) -> tuple[bytes, list[str], list[str]]:
    """Assemble *lines* one after another from *addr* (each at its own address).

    Returns the bytes, the lines as the assembler took them, and for each line
    that only assembled respelled, "given -> assembled".
    """
    out = b""
    used_lines, respelled = [], []
    for line in lines:
        code, used = _assemble_any(program, addr.add(len(out)), line)
        out += code
        used_lines.append(used)
        if used != line:
            respelled.append(f"{line} -> {used}")
    return out, used_lines, respelled


def _nop_padding(program, start, length: int) -> tuple[list[str], int]:
    """NOP lines filling *length* bytes from *start*, and how many bytes they cover."""
    nop, spelled = _assemble_any(program, start, "nop")
    count = length // len(nop)
    return [spelled] * count, count * len(nop)


# Words x86 operands use that Ghidra spells in lower case even though x86
# mnemonics and registers are upper case ("MOV RAX,qword ptr [RBX]").
_SIZE_WORDS = frozenset(
    [
        "ptr",
        "byte",
        "word",
        "dword",
        "qword",
        "tword",
        "xmmword",
        "ymmword",
        "zmmword",
        "short",
        "near",
        "far",
    ]
)
# Prefixes that come before the mnemonic and take its case.
_PREFIXES = frozenset(
    [
        "lock",
        "rep",
        "repe",
        "repz",
        "repne",
        "repnz",
        "notrack",
        "bnd",
        "xacquire",
        "xrelease",
        "data16",
        "addr32",
    ]
)
_IDENT = re.compile(r"[A-Za-z_.][A-Za-z0-9_.]*")
_COMMA_SPACE = re.compile(r",\s+")


def _respell(program, line: str) -> str:
    """*line* in the language's spelling: Ghidra's assembler is case-sensitive.

    Measured on 12.2: x86 takes "NOP" and "MOV RAX,qword ptr [RBX]" but not
    "nop" or "QWORD PTR"; ARM, AArch64 and MIPS take only lower case. Registers
    get the language's own spelling, the mnemonic (and prefixes) the case most
    register names use, size words lower case; symbols are left alone.
    """
    language = program.getLanguage()
    registers = {str(r.getName()).lower(): str(r.getName()) for r in language.getRegisters()}
    upper = sum(1 for n in registers.values() if n.isupper())
    lower = sum(1 for n in registers.values() if n.islower())
    mnemonic_case = str.upper if upper > lower else str.lower
    out, pos, in_mnemonic = [], 0, True
    for m in _IDENT.finditer(line):
        word = m.group(0)
        key = word.lower()
        if in_mnemonic:
            spelled = mnemonic_case(word)
            in_mnemonic = key in _PREFIXES
        elif key in registers:
            spelled = registers[key]
        elif key in _SIZE_WORDS:
            spelled = key
        else:
            spelled = word
        out.append(line[pos : m.start()] + spelled)
        pos = m.end()
    out.append(line[pos:])
    return "".join(out)


def _compact(line: str) -> str:
    """No space after commas, as Ghidra prints: ARM32 refuses "[r1, #4]" but takes "[r1,#4]"."""
    return _COMMA_SPACE.sub(",", line)


def _assemble_any(program, addr, line: str) -> tuple[bytes, str]:
    """Assemble *line* as given, else respelled; returns the bytes and the spelling used."""
    first_error = None
    tried = []
    respelled = _respell(program, line)
    for candidate in (line, respelled, _compact(respelled)):
        if candidate in tried:
            continue
        tried.append(candidate)
        try:
            return _assemble_at(program, addr, candidate), candidate
        except GhidraError as exc:
            first_error = first_error or exc
    raise first_error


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
        assembled, _, respelled = _assemble_lines(program, addr, _lines(instruction))
        old_bytes = _read_bytes_hex(program, addr, len(assembled))

        return AssembleResult(
            address=format_address(addr.getOffset()),
            instruction=instruction,
            old_bytes=old_bytes,
            assembled_bytes=assembled.hex(),
            length=len(assembled),
            assembled_as=respelled,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"disassembly", "assembler"})
    @session.require_open
    def patch_instruction(
        address: Address,
        instruction: Instructions,
        pad: Annotated[
            Literal["nop", "none"],
            Field(
                description=(
                    "When the patch ends inside an instruction it overwrites: 'nop' fills "
                    "the rest of that instruction with NOPs; 'none' leaves those bytes "
                    '(undecodable, so the decompiler stops there) and warns. Example: "nop"'
                )
            ),
        ] = "nop",
    ) -> PatchAsmResult:
        """Assemble instructions and overwrite the bytes at an address with them.

        Destructive: the bytes are replaced and the new instructions are
        disassembled in place (code units they overlap are cleared first). A patch
        shorter than what it overwrites ("nop" over a 5-byte call) is padded with
        NOPs to the next instruction boundary. Use assemble_instruction for a dry
        run, patch_bytes for raw hex. Returns address, instruction, old_bytes,
        new_bytes, length, patched, padding, listing (the instructions now there)
        and warnings (e.g. a relocation overlapped).
        """
        from ghidra.app.plugin.assembler import Assemblers  # noqa: PLC0415

        program = session.program
        addr = resolve_address(address)
        assembled, used, respelled = _assemble_lines(program, addr, _lines(instruction))
        warnings: list[str] = []

        # A cut instruction leaves its tail as undecodable bytes: the decompiler
        # then stops with "bad instruction data" (measured on 12.2, NOP over CALL).
        end = addr.add(len(assembled))
        cut = program.getListing().getInstructionContaining(end)
        tail = 0
        if cut is not None and cut.getAddress().compareTo(end) < 0:
            tail = int(cut.getMaxAddress().subtract(end)) + 1
        padding = 0
        if tail and pad == "nop":
            nops, padding = _nop_padding(program, end, tail)
            used = used + nops
            if padding < tail:
                warnings.append(
                    f"{tail - padding} byte(s) of {cut} at {format_address(cut.getAddress().getOffset())} "
                    "are left as they were: no whole NOP fits."
                )
        elif tail:
            warnings.append(
                f"The patch ends inside {cut} at {format_address(cut.getAddress().getOffset())}; "
                f"its last {tail} byte(s) are left undecodable (pad='nop' fills them)."
            )
        old_bytes = _read_bytes_hex(program, addr, len(assembled) + padding)

        listing: list[str] = []
        tx = program.startTransaction("Patch assembly")
        commit = False
        try:
            placed = Assemblers.getAssembler(program).assemble(addr, used)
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
            new_bytes=_read_bytes_hex(program, addr, len(assembled) + padding),
            length=len(assembled) + padding,
            patched=True,
            padding=padding,
            assembled_as=respelled,
            listing=listing,
            warnings=warnings + relocation_warnings(program, addr, len(assembled) + padding),
        )
