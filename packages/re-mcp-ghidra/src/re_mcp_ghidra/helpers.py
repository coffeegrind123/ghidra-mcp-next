# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Ghidra-specific utilities for address resolution, dispatching, and tool helpers.

Imports and re-exports shared helpers from :mod:`re_mcp.helpers` so that
tool modules can import everything from a single place.
"""

from __future__ import annotations

import logging
import threading

from re_mcp.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_MUTATE,
    ANNO_MUTATE_NON_IDEMPOTENT,
    ANNO_READ_ONLY,
    HEX_RE,
    Address,
    FilterPattern,
    HexBytes,
    Limit,
    Offset,
    async_paginate_iter,
    compile_filter,
    dispatch_to_main,
    format_address,
    paginate,
    paginate_iter,
    parse_address,
    set_main_executor,
)

from re_mcp_ghidra.exceptions import GhidraError

log = logging.getLogger(__name__)

__all__ = [
    "ANNO_DESTRUCTIVE",
    "ANNO_MUTATE",
    "ANNO_MUTATE_NON_IDEMPOTENT",
    "ANNO_READ_ONLY",
    "Address",
    "FilterPattern",
    "GhidraError",
    "HexBytes",
    "Limit",
    "Offset",
    "async_paginate_iter",
    "call_ghidra",
    "compile_filter",
    "format_address",
    "format_location",
    "format_permissions",
    "paginate",
    "paginate_iter",
    "parse_address",
    "read_memory",
    "resolve_address",
    "resolve_address_value",
    "resolve_function",
    "set_main_executor",
    "set_symbol_name",
    "to_ghidra_address",
    "write_memory",
]


async def call_ghidra(fn, *args, **kwargs):
    """Run *fn* on the main thread as a job of the request's database.

    The job runs in that database's session (session.scope) and can be cancelled
    by database (re_mcp_ghidra.cancel): a queued job is dropped, a running one
    has its monitors cancelled. If the awaiting request is itself cancelled, its
    job is cancelled too. A read the lane may take runs on the read lane's
    thread instead while the main thread is busy (re_mcp_ghidra.lane).
    """
    import asyncio  # noqa: PLC0415

    from re_mcp.helpers import main_executor, request_call, request_database  # noqa: PLC0415

    from re_mcp_ghidra import cancel  # noqa: PLC0415
    from re_mcp_ghidra.lane import (  # noqa: PLC0415
        LANE_ATTR,
        READ_ONLY_ATTR,
        TOOL_ATTR,
        choose_lane,
        is_lane_thread,
        lane,
    )
    from re_mcp_ghidra.session import scope  # noqa: PLC0415

    if threading.current_thread() is threading.main_thread() or is_lane_thread():
        # Already inside a job (batch, execute, a tool calling another): keep its session.
        return fn(*args, **kwargs)
    key = request_database()
    job = cancel.Job(
        key,
        read_only=bool(getattr(fn, READ_ONLY_ATTR, False)),
        tool=getattr(fn, TOOL_ATTR, None) or getattr(fn, "__name__", ""),
        call=request_call(),
    )

    def run():
        cancel.started(job)
        try:
            cancel.check()
            if not job.read_only and not job.lane:
                # Reads of this database the lane took before this write finish first.
                lane.wait_idle(key)
            with scope(key):
                return fn(*args, **kwargs)
        finally:
            cancel.finished(job)

    executor = main_executor()
    if executor is None:
        return await dispatch_to_main(run)
    if getattr(fn, LANE_ATTR, False):
        running, queued = cancel.main_state(threading.main_thread().ident)
        job.lane = choose_lane(key, running, queued)
    # Registered before it is queued, so a job that starts at once is never left
    # pending (routing reads the pending list).
    cancel.submitted(job, None)
    future = lane.submit(key, run) if job.lane else executor.submit(run)
    job.future = future
    # A future cancelled before it ran (a client's cancel, or cancel by database)
    # never reaches run(), so its job leaves the queue here.
    future.add_done_callback(lambda f: cancel.discard(job) if f.cancelled() else None)
    try:
        return await asyncio.wrap_future(future)
    except asyncio.CancelledError:
        if future.cancelled() and job.cancelled:
            # Dropped from the queue by a cancel for this database.
            raise GhidraError(
                "Cancelled by the client before it started.", error_type="Cancelled"
            ) from None
        job.cancel()
        raise


# ---------------------------------------------------------------------------
# Ghidra-specific address resolution (extends parse_address with symbol lookup)
# ---------------------------------------------------------------------------


def resolve_address_value(addr: str | int) -> int:
    """Parse an address string into an integer, checking Ghidra symbols if needed.

    This is called from within a Ghidra context where the program is available.
    Raises :class:`GhidraError` on failure.
    """
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    if isinstance(addr, int):
        return addr

    addr_str = str(addr).strip()
    if not addr_str:
        raise GhidraError("Empty address", error_type="InvalidAddress")

    program = session.program
    if _hex_looking_word(addr_str) and program is not None:
        symbol = _lookup_symbol(addr_str)
        if symbol is not None:
            return symbol.getAddress().getOffset()

    try:
        return parse_address(addr_str)
    except ValueError:
        pass

    if program is None:
        raise GhidraError("No database is open", error_type="NoDatabase")

    symbol = _lookup_symbol(addr_str)
    if symbol is not None:
        return symbol.getAddress().getOffset()

    close = close_names(addr_str)
    hint = f" Close matches: {', '.join(close)}." if close else ""
    raise GhidraError(
        f"Cannot resolve address: {addr_str!r} is not a number or a known symbol.{hint}",
        error_type="InvalidAddress",
        close_matches=close,
    )


def close_names(name: str, limit: int = 5) -> list[str]:
    """Function and label names that look like *name* (for not-found errors)."""
    import difflib  # noqa: PLC0415

    from re_mcp_ghidra.session import session  # noqa: PLC0415

    program = session.program
    if program is None:
        return []
    lowered = name.lower()
    names = set()
    for sym in program.getSymbolTable().getAllSymbols(False):
        text = str(sym.getName())
        if lowered in text.lower():
            names.add(text)
            if len(names) >= 200:
                break
    if len(names) < limit:
        names.update(str(f.getName()) for f in program.getFunctionManager().getFunctions(True))
    return difflib.get_close_matches(name, sorted(names), n=limit, cutoff=0.5)


def to_ghidra_address(offset: int):
    """Convert an integer offset to a Ghidra Address object."""
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    program = session.program
    if program is None:
        raise GhidraError("No database is open", error_type="NoDatabase")
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def resolve_address(addr: str | int):
    """Parse and validate an address, returning a Ghidra Address object.

    Accepts a number (default address space), a space-qualified address as
    :func:`format_location` writes it ("EXTERNAL:00000001", "ram:00401000"), or
    a symbol name, which resolves to the symbol's real address in whatever space
    it lives (imports are in the EXTERNAL space, not the default one).

    Raises :class:`GhidraError` with ``error_type="InvalidAddress"`` on failure.
    """
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    if isinstance(addr, str):
        text = addr.strip()
        if ":" in text and not text.lower().startswith("0x") and session.program is not None:
            space_addr = session.program.getAddressFactory().getAddress(text)
            if space_addr is not None:
                return space_addr
        if text and session.program is not None:
            try:
                parse_address(text)
                numeric = not _hex_looking_word(text)
            except ValueError:
                numeric = False
            if not numeric:
                symbol = _lookup_symbol(text)
                if symbol is not None:
                    return symbol.getAddress()
    offset = resolve_address_value(addr)
    return to_ghidra_address(offset)


def _hex_looking_word(text: str) -> bool:
    """Bare hex with a letter ("dead", "cafe12"): also a valid symbol name.

    Such a string names a symbol when one exists; the number is the fallback,
    and "0x" forces it.
    """
    return (
        not text.lower().startswith("0x") and not text.isdigit() and HEX_RE.match(text) is not None
    )


# Candidates named in an ambiguous-name refusal.
MAX_CANDIDATES = 10


def _refuse_ambiguous(name: str, symbols: list) -> None:
    """Refuse a bare name its symbols give at more than one address.

    Switch labels (caseD_14) and same-named methods of different classes share
    a bare name; picking the first one silently sends a write to the wrong place.
    """
    by_address = {}
    for sym in symbols:
        by_address.setdefault(str(sym.getAddress()), sym)
    if len(by_address) < 2:
        return
    candidates = [
        {"name": str(sym.getName(True)), "address": format_location(sym.getAddress())}
        for sym in list(by_address.values())[:MAX_CANDIDATES]
    ]
    raise GhidraError(
        f"{name!r} names {len(by_address)} different addresses; use a qualified name "
        "(Namespace::name) or an address.",
        error_type="InvalidArguments",
        candidates=candidates,
        total=len(by_address),
    )


def _lookup_symbol(name: str):
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    table = session.program.getSymbolTable()
    symbols = list(table.getGlobalSymbols(name))
    if not symbols:
        symbols = list(table.getSymbols(name))
    if symbols:
        _refuse_ambiguous(name, symbols)
        return symbols[0]
    if "::" in name:
        # Namespace-qualified ("Dog::vtable", "std::string::size").
        from ghidra.app.util import NamespaceUtils  # noqa: PLC0415

        found = NamespaceUtils.getSymbols(name, session.program)
        if found is not None and not found.isEmpty():
            return found.get(0)
    return None


def format_location(addr) -> str:
    """An address as text resolve_address reads back: hex for the default
    space, Ghidra's "SPACE:offset" form for any other space (EXTERNAL, overlays)."""
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    default = session.program.getAddressFactory().getDefaultAddressSpace()
    if addr.getAddressSpace().equals(default):
        return format_address(addr.getOffset())
    return str(addr)


def set_symbol_name(symbol, name: str) -> None:
    """Rename *symbol*; a ``::`` path also moves it into that namespace.

    "net::proto::parse" puts the symbol named "parse" in namespace net::proto,
    creating the namespaces that are missing, as Ghidra's rename dialog does.
    Ghidra's own setName would store the whole string as one name in the
    current namespace (measured on 12.2). A bare name keeps the namespace;
    "::name" or "Global::name" moves the symbol to the global namespace.
    SymbolPath strips "Global::" itself but keeps a leading "::" as part of
    the first name ("::a::b" -> namespace "::a"), so that is stripped here.
    """
    from ghidra.app.util import NamespaceUtils, SymbolPath  # noqa: PLC0415
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    rooted = name.startswith(("::", "Global::"))
    path = SymbolPath(name.removeprefix("::"))
    parent = path.getParent()
    program = symbol.getProgram()
    if parent is None and rooted:
        symbol.setNameAndNamespace(
            path.getName(), program.getGlobalNamespace(), SourceType.USER_DEFINED
        )
        return
    if parent is None:
        symbol.setName(name, SourceType.USER_DEFINED)
        return
    namespace = NamespaceUtils.createNamespaceHierarchy(
        parent.getPath(), None, program, SourceType.USER_DEFINED
    )
    symbol.setNameAndNamespace(path.getName(), namespace, SourceType.USER_DEFINED)


def resolve_function(addr: str | int):
    """Resolve an address to its containing function.

    Returns a Ghidra Function object. Raises :class:`GhidraError` if not found.
    """
    from re_mcp_ghidra.session import session  # noqa: PLC0415

    program = session.program
    if program is None:
        raise GhidraError("No database is open", error_type="NoDatabase")

    ghidra_addr = resolve_address(addr)
    fm = program.getFunctionManager()
    func = fm.getFunctionContaining(ghidra_addr) or fm.getFunctionAt(ghidra_addr)
    if func is None:
        where = format_location(ghidra_addr)
        if program.getListing().getInstructionAt(ghidra_addr) is not None:
            hint = " There is code here but no function: create_function makes one."
        else:
            hint = " list_functions or find_function_candidates shows functions."
        raise GhidraError(f"No function at {where}.{hint}", error_type="NotFound")
    return func


# ---------------------------------------------------------------------------
# Ghidra-specific permission formatting
# ---------------------------------------------------------------------------


def format_permissions(read: bool, write: bool, execute: bool) -> str:
    """Format permission flags as a string like ``"RWX"``."""
    s = "R" if read else "-"
    s += "W" if write else "-"
    s += "X" if execute else "-"
    return s


# ---------------------------------------------------------------------------
# Memory reading (jpype-safe)
# ---------------------------------------------------------------------------


def read_memory(memory, addr, size: int) -> bytes:
    """Read bytes from Ghidra memory using a proper Java byte array.

    Python bytearray is not updated in-place by jpype when passed to Java
    methods, so we must use jpype.JArray(jpype.JByte) instead.
    """
    if size <= 0:
        return b""
    import jpype  # noqa: PLC0415

    buf = jpype.JArray(jpype.JByte)(size)
    memory.getBytes(addr, buf)
    return bytes(b & 0xFF for b in buf)


# Relocations reach at most this far before the byte they cover (an 8-byte pointer).
_MAX_RELOCATION_REACH = 16


def relocation_warnings(program, addr, length: int) -> list[str]:
    """Warn about applied relocations a write of *length* bytes at *addr* overlaps.

    Ghidra's original-file export restores relocated bytes to the file's own bytes
    before writing (OriginalFileExporter, 12.0-12.2), so a patch over one is lost
    from the exported binary unless it is exported with relocations="keep".
    """
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415
    from ghidra.program.model.reloc import Relocation  # noqa: PLC0415

    applied = {Relocation.Status.APPLIED, Relocation.Status.APPLIED_OTHER}
    start = addr.getOffset()
    end = start + length
    lo = addr.subtractWrap(min(_MAX_RELOCATION_REACH, start))
    found = []
    for reloc in program.getRelocationTable().getRelocations(AddressSet(lo, addr.add(length - 1))):
        here = reloc.getAddress().getOffset()
        if reloc.getStatus() not in applied or here + max(reloc.getLength(), 1) <= start:
            continue
        if here < end:
            found.append(format_address(here))
    if not found:
        return []
    return [
        f"overlaps the relocation at {', '.join(found)}: export_program's original format "
        'restores relocated bytes, so this patch is only written with relocations="keep".'
    ]


def write_memory(program, addr, data: bytes, *, label: str = "Write bytes") -> None:
    """Write bytes to Ghidra memory within a transaction.

    Clears existing code units in the target range before writing to avoid
    conflicts with existing instructions/data definitions.

    Raises :class:`GhidraError` on failure (transaction is rolled back).
    """
    if not data:
        raise GhidraError("Cannot write empty data", error_type="InvalidArgument")
    tx_id = program.startTransaction(label)
    try:
        end_addr = addr.add(len(data) - 1)
        program.getListing().clearCodeUnits(addr, end_addr, False)
        program.getMemory().setBytes(addr, data)
        program.endTransaction(tx_id, True)
    except GhidraError:
        program.endTransaction(tx_id, False)
        raise
    except Exception as e:
        program.endTransaction(tx_id, False)
        raise GhidraError(f"Failed to write bytes: {e}", error_type="PatchFailed") from e
