# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_similar_functions: functions of the same program ranked by likeness to one function.

Scores with the features and weights match_functions(algorithm="fuzzy") uses across
programs (matching.similarity over doc_transfer.function_signature). Measured on
libsqlite3 3.46.1 against name families from its dbgsym (design.md "Similar
functions"): precision@1 0.32-0.41, above BSim (0.28-0.34), a mnemonic histogram
(0.19-0.21) and size alone (0.01-0.02).
"""

from __future__ import annotations

import time
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.helpers import ANNO_READ_ONLY, format_address, resolve_function
from re_mcp_ghidra.matching import similarity
from re_mcp_ghidra.session import session


class SimilarFunction(BaseModel):
    address: str = Field(description="Function entry point.")
    name: str = Field(description="Function name.")
    is_default_name: bool = Field(description="True for an analysis name (FUN_...).")
    instructions: int = Field(description="Instruction count.")
    score: float = Field(description="Similarity, 0-1 (1 = same features).")


class SimilarFunctions(BaseModel):
    function: str = Field(description="Name of the function compared against.")
    address: str = Field(description="Its entry point.")
    instructions: int = Field(description="Its instruction count.")
    items: list[SimilarFunction] = Field(description="Most similar first.")
    candidates: int = Field(description="Functions scored (after the names filter).")
    seconds: float = Field(description="Time taken, signatures included.")


# Signatures per function entry for one program revision: a rename changes callee
# identities, so any change empties the cache.
def _cache() -> dict[int, dict]:
    """Per program (see Session.scratch)."""
    return session.scratch("similar_functions.signatures", dict)


def _cache_revision() -> list[int]:
    return session.scratch("similar_functions.revision", lambda: [-1])


def _signature(func) -> dict:
    from re_mcp_ghidra.tools.doc_transfer import function_signature  # noqa: PLC0415

    rev = int(session.program.getModificationNumber())
    if _cache_revision()[0] != rev:
        _cache().clear()
        _cache_revision()[0] = rev
    key = func.getEntryPoint().getOffset()
    sig = _cache().get(key)
    if sig is None:
        sig = function_signature(func)
        _cache()[key] = sig
    return sig


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"matching", "functions"})
    @session.require_open
    def find_similar_functions(
        address: Annotated[
            str,
            Field(description='Function to compare against: name or address. Example: "0x401000"'),
        ],
        limit: Annotated[
            int, Field(ge=1, le=100, description="How many to return. Example: 10")
        ] = 10,
        names: Annotated[
            Literal["all", "named", "unnamed"],
            Field(
                description='Which functions to rank: "named" to find a known relative '
                'of an unnamed function, "unnamed" for siblings still to name. '
                'Example: "named"'
            ),
        ] = "all",
        min_instructions: Annotated[
            int,
            Field(ge=1, description="Skip candidates shorter than this. Example: 8"),
        ] = 8,
    ) -> SimilarFunctions:
        """Rank the program's other functions by how much they look like one function.

        Use to find siblings of a function you understand (other handlers, other
        callbacks of the same table, variants of one routine), or a named relative of
        an unnamed one. Scores with match_functions' fuzzy features: instruction,
        block, edge and call counts, callees, strings, small constants and
        address-free block hashes. For the same code in ANOTHER program use
        match_functions. The first call computes every function's features (28 s for
        libsqlite3's 3,600 functions); later calls reuse them (0.1-0.2 s) until the
        program changes.
        Thunks and externals are skipped. Returns {function, address, instructions,
        items: [{address, name, is_default_name, instructions, score}], candidates,
        seconds}.
        """
        t0 = time.monotonic()
        target = resolve_function(address)
        query = _signature(target)
        own = target.getEntryPoint().getOffset()
        scored = []
        candidates = 0
        for func in session.program.getFunctionManager().getFunctions(True):
            cancel.check()
            if func.isExternal() or func.isThunk() or func.getEntryPoint().getOffset() == own:
                continue
            sig = _signature(func)
            if sig["instructions"] < min_instructions:
                continue
            if (names == "named" and sig["is_default_name"]) or (
                names == "unnamed" and not sig["is_default_name"]
            ):
                continue
            candidates += 1
            scored.append((similarity(query, sig), sig))
        scored.sort(key=lambda p: (-p[0], p[1]["address"]))
        return SimilarFunctions(
            function=str(target.getName()),
            address=format_address(own),
            instructions=query["instructions"],
            items=[
                SimilarFunction(
                    address=s["address"],
                    name=s["name"],
                    is_default_name=s["is_default_name"],
                    instructions=s["instructions"],
                    score=score,
                )
                for score, s in scored[:limit]
            ],
            candidates=candidates,
            seconds=round(time.monotonic() - t0, 3),
        )
