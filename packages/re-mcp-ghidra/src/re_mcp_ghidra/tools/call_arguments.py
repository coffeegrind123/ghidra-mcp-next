# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Argument values at every call site of a function (get_call_arguments).

Sites come from imports_exports.use_sites: references to the function, to its
stubs, and reads of IAT/GOT slots holding it. Only the callers on the requested
page are decompiled. In each, the CALL/CALLIND op that reaches the function is
matched by its target varnode, as measured on Ghidra 12.2 (context/measure/
probes/probe_callargs.py):

    ELF PLT    CALL  input0 = (ram, <stub entry>)       getenv("TZ")
    PE IAT     CALL  input0 = (ram, <IAT slot>)         pe_add(2,3)
    GOT read   CALLIND input0 = CAST/COPY of (ram, <slot>) or LOAD of the slot

Argument varnodes are read through COPY and CAST: a constant, or PTRSUB(0, c),
is a value; a value that lands on defined data or a symbol is named. The C text
of each argument is cut from the decompiled tokens after the call's name.
"""

from __future__ import annotations

import re
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    Offset,
    format_location,
    paginate,
    resolve_function,
)
from re_mcp_ghidra.session import session

_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = set(_OPEN.values())
_NUMBER = re.compile(r"-?(0x[0-9a-fA-F]+|[0-9]+)[uUlL]*")


def _is_number(text: str | None) -> bool:
    """The decompiler printed a plain number (it prints a pointer by its name)."""
    return bool(text) and _NUMBER.fullmatch(text) is not None


class CallArgument(BaseModel):
    index: int = Field(description="Argument position, from 0.")
    param: str | None = Field(description="The callee's parameter name, when it has one.")
    kind: str = Field(
        description=(
            "constant (a number), string (points at a string), address (points at "
            "a named symbol or defined data) or expression (computed at run time)."
        )
    )
    text: str | None = Field(description="The argument as the decompiler prints it.")
    value: int | None = Field(default=None, description="The number, for any kind but expression.")
    string: str | None = Field(default=None, description="The string, for kind string.")
    symbol: str | None = Field(default=None, description="What the value points at, if named.")


class CallSite(BaseModel):
    address: str = Field(description="The referencing instruction.")
    caller: str | None = Field(description="Function containing it.")
    via: str = Field(description="direct, thunk (through a stub) or pointer (IAT/GOT slot).")
    call: str | None = Field(default=None, description="The decompiled statement of the call.")
    args: list[CallArgument] | None = Field(
        default=None, description="Arguments; null when no call was found here (see note)."
    )
    note: str | None = Field(default=None, description="Why args is missing.")


def _split_call_args(tokens: list[str]) -> list[str] | None:
    """Arguments' text from the tokens that follow a call's name.

    tokens: ['(', '"TZ"', ',', ' ', 'x', '+', '1', ')', ';'] -> ['"TZ"', 'x+1'].
    Commas inside nested brackets belong to the argument. None if the
    parenthesis never opens or never closes.
    """
    depth = 0
    args: list[str] = []
    cur: list[str] = []
    for tok in tokens:
        if depth == 0:
            if tok.strip() == "":
                continue
            if tok != "(":
                return None
            depth = 1
            continue
        if tok in _OPEN:
            depth += 1
        elif tok in _CLOSE:
            depth -= 1
            if depth == 0:
                text = "".join(cur).strip()
                if text or args:
                    args.append(text)
                return args
        elif tok == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
            continue
        cur.append(tok)
    return None


def _strip(vn):
    """The varnode under any COPY/CAST chain."""
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

    for _ in range(16):
        op = vn.getDef()
        if op is None or op.getOpcode() not in (PcodeOp.COPY, PcodeOp.CAST):
            return vn
        vn = op.getInput(0)
    return vn


def _constant(vn) -> int | None:
    """The number a varnode holds: a constant, or PTRSUB(0, c) (a global's address)."""
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

    vn = _strip(vn)
    if vn.isConstant():
        return int(vn.getOffset()) & ((1 << (8 * vn.getSize())) - 1)
    op = vn.getDef()
    if op is not None and op.getOpcode() == PcodeOp.PTRSUB:
        base, off = op.getInput(0), op.getInput(1)
        if base.isConstant() and base.getOffset() == 0 and off.isConstant():
            return int(off.getOffset()) & ((1 << (8 * off.getSize())) - 1)
    return None


def _reaches(op, keys: set[str]) -> bool:
    """The call's target is one of keys: an entry, a stub, or a slot holding it."""
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

    target = _strip(op.getInput(0))
    if target.isAddress():
        return str(target.getAddress()) in keys
    value = _constant(target)
    if value is not None:
        return _key(value) in keys
    load = target.getDef()
    if load is not None and load.getOpcode() == PcodeOp.LOAD:
        slot = _constant(load.getInput(1))
        return slot is not None and _key(slot) in keys
    return False


def _order(addr) -> tuple[str, int]:
    return str(addr.getAddressSpace().getName()), int(addr.getOffset())


def _key(value: int) -> str:
    try:
        space = session.program.getAddressFactory().getDefaultAddressSpace()
        return str(space.getAddress(value))
    except Exception:
        return ""


def _point_at(value: int) -> tuple[str | None, str | None]:
    """(string, symbol) at the address value names, when it is one."""
    program = session.program
    try:
        addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(value)
    except Exception:
        return None, None
    if not program.getMemory().contains(addr):
        return None, None
    data = program.getListing().getDataAt(addr)
    string = None
    if data is not None and data.hasStringValue():
        string = str(data.getValue())
    sym = program.getSymbolTable().getPrimarySymbol(addr)
    return string, str(sym.getName()) if sym is not None else None


def _argument(index: int, vn, param: str | None, text: str | None) -> CallArgument:
    value = _constant(vn)
    if value is None:
        return CallArgument(index=index, param=param, kind="expression", text=text)
    # A literal is a number even when it equals an address (a size of 0x100000
    # in an image based there); the decompiler prints a pointer by name.
    string, symbol = (None, None) if not value or _is_number(text) else _point_at(value)
    if string is None and text and text[:1] == '"' and symbol is not None:
        string = text[1:-1]
    kind = "string" if string is not None else "address" if symbol is not None else "constant"
    return CallArgument(
        index=index, param=param, kind=kind, text=text, value=value, string=string, symbol=symbol
    )


READ_TO_CALL_MAX = 64  # instructions scanned from a slot read to the call it feeds


def _one_site_per_call(program, sites: list) -> list:
    """Drop a slot read whose call is a site of its own; that call goes via pointer.

    mov rax,[slot]; ...; call rax: analysis often puts its own reference to the
    function on the call (measured on tests/live/fixtures/gotcall), so the read and
    the call would list one call twice.
    """
    listing = program.getListing()
    fm = program.getFunctionManager()
    at = {str(ref.getFromAddress()): i for i, (ref, _) in enumerate(sites)}
    via = [v for _, v in sites]
    drop: set[int] = set()
    for i, (ref, v) in enumerate(sites):
        src = ref.getFromAddress()
        insn = listing.getInstructionAt(src)
        func = fm.getFunctionContaining(src)
        if v != "pointer" or insn is None or func is None or insn.getFlowType().isCall():
            continue
        for _ in range(READ_TO_CALL_MAX):
            insn = insn.getNext()
            if insn is None or not func.getBody().contains(insn.getAddress()):
                break
            if insn.getFlowType().isCall():
                j = at.get(str(insn.getAddress()))
                if j is not None:
                    drop.add(i)
                    via[j] = "pointer"
                break
    # A call through a register (call rbx) is a pointer call even when analysis put a
    # reference to the import's stub on it: got_twice's second call read "thunk".
    for i, (ref, _) in enumerate(sites):
        insn = listing.getInstructionAt(ref.getFromAddress())
        if insn is not None and insn.getFlowType().isCall() and insn.getFlowType().isComputed():
            via[i] = "pointer"
    return [(ref, via[i]) for i, (ref, _) in enumerate(sites) if i not in drop]


class _Decompiled:
    """One caller's decompile: its matching call ops and their C text."""

    def __init__(self, func, keys: set[str]) -> None:
        from ghidra.app.decompiler import ClangFuncNameToken, ClangStatement  # noqa: PLC0415
        from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415
        from java.util import ArrayList  # noqa: PLC0415

        from re_mcp_ghidra.tools.decompiler import _decompile  # noqa: PLC0415

        results, high = _decompile(func)
        self.ops = sorted(
            (
                op
                for op in high.getPcodeOps()
                if op.getOpcode() in (PcodeOp.CALL, PcodeOp.CALLIND) and _reaches(op, keys)
            ),
            key=lambda op: _order(op.getSeqnum().getTarget()),
        )
        self.text: dict[str, tuple[str | None, list[str] | None]] = {}
        tokens = ArrayList()
        results.getCCodeMarkup().flatten(tokens)
        tokens = list(tokens)
        for i, tok in enumerate(tokens):
            if not isinstance(tok, ClangFuncNameToken) or tok.getPcodeOp() is None:
                continue
            stmt = tok.Parent()
            while stmt is not None and not isinstance(stmt, ClangStatement):
                stmt = stmt.Parent()
            args = _split_call_args([str(t) for t in tokens[i + 1 : i + 400]])
            self.text[str(tok.getPcodeOp().getSeqnum())] = (
                str(stmt).strip() if stmt is not None else None,
                args,
            )

    def op_for(self, site, via: str, claimed: set[str]):
        """The call op at site; for a slot read, else the first unclaimed one after it.

        mov rax,[slot]; ...; call rax: the reference is on the mov, the call later.
        """
        exact = [op for op in self.ops if op.getSeqnum().getTarget().equals(site)]
        if exact:
            return exact[0]
        if via != "pointer":
            return None
        for op in self.ops:
            if (
                op.getSeqnum().getTarget().compareTo(site) > 0
                and str(op.getSeqnum()) not in claimed
            ):
                return op
        return None


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"xrefs", "decompiler"})
    @session.require_open
    def get_call_arguments(
        function: Annotated[
            str,
            Field(
                description=(
                    'The called function: name, address, an import or its stub. Example: "getenv"'
                )
            ),
        ],
        offset: Offset = 0,
        limit: Annotated[
            int,
            Field(description="Call sites per page (each caller is decompiled). Example: 20", ge=1),
        ] = 20,
    ) -> dict:
        """List the argument values at every call of a function.

        Use to see what a function is called with across the program, e.g.
        every getenv name or every size passed to malloc, without decompiling
        each caller. Finds calls direct, through stubs and through IAT/GOT
        slots, decompiles the callers on this page, and reads each argument:
        a constant, a string, an address of a named symbol, or an expression
        (with its C text). Returns {function, name, signature, items:
        [{address, caller, via, call, args: [{index, param, kind, text, value,
        string, symbol}], note}], total, offset, limit, has_more}.
        """
        program = session.program
        fm = program.getFunctionManager()
        func = resolve_function(function)
        if func.isThunk():
            func = func.getThunkedFunction(True) or func

        from re_mcp_ghidra.tools.imports_exports import use_sites  # noqa: PLC0415

        stubs = list(func.getFunctionThunkAddresses(True) or [])
        targets = [(func.getEntryPoint(), "direct")] + [(a, "thunk") for a in stubs]
        sites, slots = use_sites(program, targets, {str(a) for a in stubs})
        keys = {str(a) for a, _ in targets} | slots
        sites.sort(key=lambda s: _order(s[0].getFromAddress()))
        sites = _one_site_per_call(program, sites)
        page = paginate(sites, offset, limit)

        params = [str(p.getName()) for p in func.getParameters()]
        decompiled: dict[str, _Decompiled | GhidraError] = {}
        claimed: set[str] = set()
        items = []
        for ref, via in page["items"]:
            src = ref.getFromAddress()
            caller = fm.getFunctionContaining(src)
            site = CallSite(
                address=format_location(src),
                caller=str(caller.getName()) if caller is not None else None,
                via=via,
            )
            items.append(site)
            if caller is None:
                site.note = "Not inside a function: create_function, then ask again."
                continue
            key = str(caller.getEntryPoint())
            if key not in decompiled:
                try:
                    decompiled[key] = _Decompiled(caller, keys)
                except GhidraError as e:
                    decompiled[key] = e
            dec = decompiled[key]
            if isinstance(dec, GhidraError):
                site.note = f"The caller did not decompile: {dec}"
                continue
            op = dec.op_for(src, via, claimed)
            if op is None:
                site.note = (
                    "No call here in the decompiled code: the address is taken, "
                    "e.g. stored or passed as a callback."
                )
                continue
            claimed.add(str(op.getSeqnum()))
            site.call, texts = dec.text.get(str(op.getSeqnum()), (None, None))
            inputs = list(op.getInputs())[1:]
            site.args = [
                _argument(
                    i,
                    vn,
                    params[i] if i < len(params) else None,
                    texts[i] if texts is not None and i < len(texts) else None,
                )
                for i, vn in enumerate(inputs)
            ]

        page["items"] = [s.model_dump() for s in items]
        return {
            "function": format_location(func.getEntryPoint()),
            "name": str(func.getName()),
            "signature": str(func.getPrototypeString(False, False)),
            **page,
        }
