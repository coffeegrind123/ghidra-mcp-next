# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_image_base: where a raw image (firmware, a memory dump) is meant to load.

The search is in re_mcp_ghidra.base_search; this picks the block, reads it, takes
the pointer size and byte order from the program and gives each candidate the
delta set_image_base needs.
"""

from __future__ import annotations

import time
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.base_search import (
    DEFAULT_ALIGN,
    DEFAULT_MAX_STRINGS,
    DEFAULT_MIN_STRING,
    search,
)
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_READ_ONLY, format_address, resolve_address
from re_mcp_ghidra.session import session

# The largest block read whole; a raw image is one block, rarely this big.
MAX_BLOCK = 512 << 20


class BaseCandidate(BaseModel):
    base: str = Field(description="Address the block's first byte would have.")
    votes: int = Field(description="Pointers that land on a string start at this base.")
    delta: str = Field(description="What to pass to set_image_base to load there.")


class ImageBaseResult(BaseModel):
    block: str = Field(description="Memory block searched.")
    block_start: str = Field(description="Where that block is now.")
    candidates: list[BaseCandidate] = Field(description="Best bases first.")
    confident: bool = Field(
        description="The best base has at least 10 votes and twice the runner-up's."
    )
    byte_order: str = Field(description="Byte order the pointers were read in.")
    pointer_size: int = Field(description="Pointer width in bytes.")
    strings_found: int = Field(description="String starts found in the block.")
    strings_used: int = Field(description="String starts that voted (an even sample).")
    pointers: int = Field(description="Distinct aligned pointer-sized values.")
    elapsed_s: float = Field(description="Seconds the search took.")


def _signed_hex(value: int) -> str:
    return format_address(value) if value >= 0 else f"-{format_address(-value)}"


def _pick_block(program, address: str):
    memory = program.getMemory()
    if address:
        block = memory.getBlock(resolve_address(address))
        if block is None:
            raise GhidraError(f"No memory block contains {address}", error_type="NotFound")
        return block
    blocks = [b for b in memory.getBlocks() if b.isInitialized() and b.isLoaded()]
    if not blocks:
        raise GhidraError("The program has no initialized memory", error_type="NotFound")
    return max(blocks, key=lambda b: int(b.getSize()))


def _read(block) -> bytes:
    import jpype  # noqa: PLC0415

    size = int(block.getSize())
    if not block.isInitialized():
        raise GhidraError(
            f"Block {block.getName()} is not initialized", error_type="InvalidArgument"
        )
    if size > MAX_BLOCK:
        raise GhidraError(
            f"Block {block.getName()} is {size} bytes; the search reads at most {MAX_BLOCK}",
            error_type="InvalidArgument",
        )
    buf = jpype.JArray(jpype.JByte)(size)
    block.getBytes(block.getStart(), buf)
    return memoryview(buf).tobytes()


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"memory_blocks", "analysis"})
    @session.require_open
    def find_image_base(
        block_address: Annotated[
            str,
            Field(
                description=(
                    "Any address in the block to search; empty for the largest "
                    "initialized block. Example: '0x0'"
                )
            ),
        ] = "",
        byte_order: Annotated[
            Literal["auto", "program", "little", "big"],
            Field(
                description=(
                    "Byte order of pointers: auto tries both and keeps the one that "
                    "votes clearly; program uses the language's. Example: 'auto'"
                )
            ),
        ] = "auto",
        alignment: Annotated[
            int,
            Field(
                ge=4,
                le=1 << 20,
                description=(
                    "Bases considered are multiples of this. Smaller finds odd bases "
                    "and costs time in proportion. Example: 256"
                ),
            ),
        ] = DEFAULT_ALIGN,
        max_strings: Annotated[
            int,
            Field(
                ge=10,
                le=100_000,
                description="Most string starts that vote (an even sample). Example: 500",
            ),
        ] = DEFAULT_MAX_STRINGS,
        min_string_length: Annotated[
            int,
            Field(ge=4, le=64, description="Shortest string that counts. Example: 10"),
        ] = DEFAULT_MIN_STRING,
    ) -> ImageBaseResult:
        """Guess the load address of a raw image from pointers to its own strings.

        Use after opening firmware or a dump with loader BinaryLoader and
        run_auto_analysis=false, before analysis: analysis at the wrong base
        misreads every absolute pointer. Each aligned pointer value that lands
        on a string start at base B votes for B. Trust the top candidate when
        confident is true; then call set_image_base with its delta and run
        analysis. Not confident usually means too few strings in the block
        (a partial dump) or a base not a multiple of alignment. About 0.2-0.8 s
        per MB-sized firmware, 8 s for 22 MB. Returns {block, block_start,
        candidates: [{base, votes, delta}], confident, byte_order,
        pointer_size, strings_found, strings_used, pointers, elapsed_s}.
        """
        program = session.program
        block = _pick_block(program, block_address)
        data = _read(block)
        size = int(program.getDefaultPointerSize())
        if size not in (4, 8):
            raise GhidraError(
                f"Pointer size {size} is not supported (4 or 8)", error_type="InvalidArgument"
            )
        if byte_order == "auto":
            orders: tuple[str, ...] = ("little", "big")
        elif byte_order == "program":
            orders = ("big" if program.getLanguage().isBigEndian() else "little",)
        else:
            orders = (byte_order,)

        started = time.monotonic()
        result = search(
            data,
            pointer_size=size,
            byte_orders=orders,
            align=alignment,
            max_strings=max_strings,
            min_string=min_string_length,
            check=cancel.check,
        )
        start = int(block.getStart().getOffset())
        return ImageBaseResult(
            block=str(block.getName()),
            block_start=format_address(start),
            candidates=[
                BaseCandidate(
                    base=format_address(c.base), votes=c.votes, delta=_signed_hex(c.base - start)
                )
                for c in result.candidates
            ],
            confident=result.confident,
            byte_order=result.byte_order,
            pointer_size=size,
            strings_found=result.strings_found,
            strings_used=result.strings_used,
            pointers=result.pointers,
            elapsed_s=round(time.monotonic() - started, 2),
        )
