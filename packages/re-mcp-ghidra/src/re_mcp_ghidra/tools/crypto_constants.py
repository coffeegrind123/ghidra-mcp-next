# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Find crypto and compression constant tables in the program's memory.

The tables and the scan are in re_mcp_ghidra.crypto_tables; this reads every
initialized, loaded memory block, scans it, and adds what Ghidra knows about each
copy: the symbol at its start and the functions that refer into it.

Complements find_capabilities (capa), which works from code: on libmbedcrypto
3.6.6 capa matched AES (AES-NI, table building), DES, RC4 and HMAC but none of
SHA-256, SHA-512, ChaCha20, Camellia or ARIA, whose tables this finds
(design.md "Crypto constants").
"""

from __future__ import annotations

import time
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.crypto_tables import scan_reader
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

# Functions listed per table; references counts them all.
MAX_FUNCTIONS = 20


class CryptoTable(BaseModel):
    address: str = Field(description="Start of the copy.")
    end: str = Field(description="One past its last matched byte.")
    size: int = Field(description="Bytes from address to end.")
    algorithm: str = Field(description='Algorithm, e.g. "AES", "SHA-256", "CRC-32".')
    table: str = Field(description='Which table, e.g. "S-box", "round constants K".')
    layout: str = Field(description='How it is stored, e.g. "u32 little-endian".')
    coverage: str = Field(description='Distinct table bytes found / table length, e.g. "256/256".')
    block: str = Field(description="Memory block it is in.")
    symbol: str = Field(description="Symbol at address, or empty.")
    references: int = Field(description="References into [address, end).")
    functions: list[str] = Field(description="Functions those references come from (first 20).")


def _reader(block):
    import jpype  # noqa: PLC0415

    start = block.getStart()

    def read(at: int, n: int) -> bytes:
        buf = jpype.JArray(jpype.JByte)(n)
        block.getBytes(start.add(at), buf)
        return memoryview(buf).tobytes()

    return read


def _references(program, start, end) -> tuple[int, list[str]]:
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    ref_mgr = program.getReferenceManager()
    func_mgr = program.getFunctionManager()
    count = 0
    names: dict[str, None] = {}
    dests = ref_mgr.getReferenceDestinationIterator(AddressSet(start, end), True)
    while dests.hasNext():
        for ref in ref_mgr.getReferencesTo(dests.next()):
            count += 1
            func = func_mgr.getFunctionContaining(ref.getFromAddress())
            if func is not None:
                names.setdefault(str(func.getName()), None)
    return count, list(names)[:MAX_FUNCTIONS]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "search"})
    @session.require_open
    def find_crypto_constants(
        filter_pattern: FilterPattern = "",
        include_references: Annotated[
            bool,
            Field(
                description=(
                    "Also count references into each table and name the functions "
                    "they come from. Example: true"
                )
            ),
        ] = True,
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Find crypto and compression constant tables in initialized memory.

        Use to locate the crypto in a binary from its data, before reading code:
        each table's referencing functions are where the algorithm runs.
        Covers AES (S-box, inverse, T-tables, round constants), SHA-1/224/
        256/384/512 initial values, SHA-256/512 K, MD5's sine table, Keccak
        round constants, CRC-32/32C tables, Blowfish P and S, Camellia Sigma,
        the ChaCha20/Salsa20 constant and DEFLATE base tables, in either byte
        order and with rows or words stored twice. Not covered: DES, SM4,
        CAST and tables a program builds at run time (find_capabilities
        matches those from code). About 1 s per 6 MB. filter_pattern is a
        regex over algorithm and table. Returns {items: [{address, end, size,
        algorithm, table, layout, coverage, block, symbol, references,
        functions}], total, offset, limit, has_more, bytes_scanned,
        elapsed_s}.
        """
        pattern = compile_filter(filter_pattern)
        program = session.program
        started = time.monotonic()
        scanned = 0
        rows: list[dict] = []
        for block in program.getMemory().getBlocks():
            if not block.isInitialized() or not block.isLoaded():
                continue
            matches, size = scan_reader(_reader(block), int(block.getSize()), check=cancel.check)
            scanned += size
            rows += _rows(program, block, matches, pattern, include_references)
        page = paginate(rows, offset, limit)
        return {
            **page,
            "bytes_scanned": scanned,
            "elapsed_s": round(time.monotonic() - started, 2),
        }


def _rows(program, block, matches: list, pattern, with_refs: bool) -> list:
    symbols = program.getSymbolTable()
    base = block.getStart()
    rows = []
    for m in matches:
        if pattern and not pattern.search(f"{m.algorithm} {m.table}"):
            continue
        start = base.add(m.start)
        last = base.add(m.end - 1)
        sym = symbols.getPrimarySymbol(start)
        refs, funcs = _references(program, start, last) if with_refs else (0, [])
        rows.append(
            CryptoTable(
                address=format_address(start.getOffset()),
                end=format_address(last.getOffset() + 1),
                size=m.end - m.start,
                algorithm=m.algorithm,
                table=m.table,
                layout=m.layout,
                coverage=f"{m.covered}/{m.length}",
                block=str(block.getName()),
                symbol=str(sym.getName()) if sym is not None else "",
                references=refs,
                functions=funcs,
            ).model_dump()
        )
    return rows
