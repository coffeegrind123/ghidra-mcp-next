# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""repair_got_flow: noreturn calls and tail calls through GOT slots.

The rules are pure, in ``re_mcp_ghidra.got_flow``; this module reads Ghidra's
instructions into them and applies what they decide. design.md "GOT calls and
tail calls" has the measurements.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.call_prototypes import measure
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.got_flow import PADDING, Action, Kind, Site, Target, classify, unwind_entry
from re_mcp_ghidra.helpers import ANNO_MUTATE, format_address, resolve_function
from re_mcp_ghidra.session import session

# Instructions walked back from `br xN` / `blr xN` (or `jmp rax`) for the load
# that put the target in the register: AArch64 has adrp; ldr right before it.
_LOAD_WINDOW = 4
_DECOMPILE_TIMEOUT_S = 60


class GotFlowRow(BaseModel):
    """One site the tool changed or skipped, or one function it created."""

    address: str = Field(description="The call or jump (hex).")
    function: str = Field(description="Function containing it.")
    change: str = Field(
        description="noreturn_call, tail_call, new_function, false_function or switch_override."
    )
    target: str = Field(description="Where the slot points, or the new function (hex).")
    status: str = Field(description="applied or skipped.")
    reason: str = Field(default="", description="Why skipped.")


class RepairGotFlowResult(BaseModel):
    noreturn_marked: int = Field(description="Functions marked noreturn (trap-only).")
    noreturn_calls: int = Field(description="Calls to noreturn functions overridden.")
    tail_calls: int = Field(description="Jumps through a slot made tail calls.")
    new_functions: int = Field(
        description="Functions created at slot targets, or after a noreturn call where an "
        "unwind table starts one."
    )
    false_functions: int = Field(
        description="Functions analysis had put on data, removed with the calls to them."
    )
    switch_overrides: int = Field(description="With verify: overrides written.")
    overrides_moved: int = Field(
        description="Switch overrides moved to the function that now holds their jump."
    )
    arguments_set: int = Field(
        description="AArch64 calls given their callee's arguments as a call-site prototype."
    )
    already: int = Field(description="Sites a previous run repaired.")
    skipped: int = Field(description="Sites skipped (see reason).")
    items: list[GotFlowRow] = Field(description="Skipped sites and new functions first.")
    total: int = Field(description="Items before limit.")
    has_more: bool = Field(description="More than limit.")
    failed_before: list[str] | None = Field(
        default=None, description="With verify: changed functions that did not decompile."
    )
    decompiles_now: list[str] | None = Field(default=None, description="With verify: now do.")
    still_failing: list[str] | None = Field(default=None, description="With verify: still not.")
    spliced_before: int | None = Field(
        default=None,
        description="With verify: changed functions whose decompile had code outside their body.",
    )
    spliced_after: int | None = Field(default=None, description="With verify: the same after.")


# ---------------------------------------------------------------------------
# Reading sites
# ---------------------------------------------------------------------------


def _addr(program, offset: int):
    # Java longs are signed: a slot can hold any 64-bit value.
    if offset >= 1 << 63:
        offset -= 1 << 64
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def _readonly_data(program, addr) -> bool:
    block = program.getMemory().getBlock(addr)
    return bool(
        block is not None
        and block.isInitialized()
        and not block.isExecute()
        and not block.isWrite()
    )


def _pointer(program, addr) -> int | None:
    from ghidra.program.model.mem import MemoryAccessException  # noqa: PLC0415

    mem = program.getMemory()
    try:
        if program.getDefaultPointerSize() == 8:
            return int(mem.getLong(addr)) & 0xFFFFFFFFFFFFFFFF
        return int(mem.getInt(addr)) & 0xFFFFFFFF
    except MemoryAccessException:
        return None


def _flow(ref) -> bool:
    # INDIRECTION (the slot read of `jmp [slot]`) is a flow type and indirect.
    t = ref.getReferenceType()
    return bool(t.isFlow() and not t.isIndirect())


def _data_refs(ins) -> list:
    return [r for r in ins.getReferencesFrom() if r.isMemoryReference() and not _flow(r)]


def _slot(program, ins):
    """The one memory location *ins*'s target was loaded from, or None.

    x86-64 `jmp [slot]` reads it itself. A register branch (`br x16`, `jmp rax`)
    takes it from the load that last wrote the register, a few instructions up.
    """
    from ghidra.program.model.lang import Register  # noqa: PLC0415

    own = _data_refs(ins)
    if own:
        return own[0].getToAddress() if len(own) == 1 else None
    objs = ins.getOpObjects(0) if ins.getNumOperands() > 0 else []
    regs = [o for o in objs if isinstance(o, Register)]
    if len(regs) != 1:
        return None
    reg = regs[0].getBaseRegister()
    listing = ins.getProgram().getListing()
    cur = ins
    for _ in range(_LOAD_WINDOW):
        prev = cur.getFallFrom()
        if prev is None:
            return None
        cur = listing.getInstructionAt(prev)
        if cur is None:
            return None
        written = [
            o.getBaseRegister()
            for o in cur.getResultObjects()
            if isinstance(o, Register) and o.getBaseRegister() is not None
        ]
        if reg not in written:
            continue
        refs = _data_refs(cur)
        return refs[0].getToAddress() if len(refs) == 1 else None
    return None


def _target(program, value: int) -> Target:
    if value == 0:
        return Target.ZERO
    addr = _addr(program, value)
    fm = program.getFunctionManager()
    func = fm.getFunctionAt(addr)
    if func is not None:
        real = func.getThunkedFunction(True) if func.isThunk() else None
        noret = func.hasNoReturn() or (real is not None and real.hasNoReturn())
        return Target.NORETURN if noret else Target.FUNCTION
    block = program.getMemory().getBlock(addr)
    if block is None or not block.isExecute():
        return Target.NOT_EXECUTABLE
    if program.getListing().getInstructionAt(addr) is None:
        return Target.NOT_INSTRUCTION
    if fm.getFunctionContaining(addr) is not None:
        return Target.CODE_IN_FUNCTION
    return Target.CODE_NO_FUNCTION


def _kind(ins) -> Kind | None:
    """CALL or JUMP by the instruction itself, ignoring a flow override; None if neither."""
    ft = ins.getPrototype().getFlowType(ins.getInstructionContext())
    if not ft.isComputed():
        return None
    if ft.isCall():
        return Kind.CALL
    if ft.isJump() and not ft.isConditional():
        return Kind.JUMP
    return None


def _site(program, ins, kind: Kind) -> Site:
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415
    from ghidra.program.model.symbol import RefType  # noqa: PLC0415

    refs = list(ins.getReferencesFrom())
    flows = frozenset(int(r.getToAddress().getOffset()) for r in refs if _flow(r))
    slot = _slot(program, ins)
    value = _pointer(program, slot) if slot is not None else None
    if slot is None and kind is Kind.CALL and len(flows) == 1:
        value = next(iter(flows))
    return Site(
        kind=kind,
        flows=flows,
        slot=int(slot.getOffset()) if slot is not None else None,
        slot_readonly=slot is not None and _readonly_data(program, slot),
        value=value,
        target=_target(program, value) if value is not None else None,
        tail_override=ins.getFlowOverride() == FlowOverride.CALL_RETURN,
        target_override=value is not None
        and any(
            r.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
            and int(r.getToAddress().getOffset()) == value
            for r in refs
        ),
    )


def _sites(program, view):
    it = program.getListing().getInstructions(view, True)
    while it.hasNext():
        ins = it.next()
        cancel.check()
        kind = _kind(ins)
        if kind is None:
            continue
        yield ins, _site(program, ins, kind)


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------


def _override_target(program, ins, value: int) -> None:
    from ghidra.program.model.symbol import RefType, SourceType  # noqa: PLC0415

    rm = program.getReferenceManager()
    ref = rm.addMemoryReference(
        ins.getAddress(),
        _addr(program, value),
        RefType.CALL_OVERRIDE_UNCONDITIONAL,
        SourceType.USER_DEFINED,
        0,
    )
    rm.setPrimary(ref, True)


def _tail_call(program, ins, value: int) -> None:
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415

    ins.setFlowOverride(FlowOverride.CALL_RETURN)
    _override_target(program, ins, value)


def _new_function(program, entry):
    """Create a function at *entry*, taking its code out of the body it was in.

    Returns (function or None, why not).
    """
    from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415

    fm = program.getFunctionManager()
    host = fm.getFunctionContaining(entry)
    cmd = CreateFunctionCmd(entry)
    if not cmd.applyTo(program, job_monitor()):
        return None, str(cmd.getStatusMsg() or "CreateFunctionCmd failed")
    func = fm.getFunctionAt(entry)
    if func is None:
        return None, "no function after CreateFunctionCmd"
    if host is not None and host.getEntryPoint() != entry:
        CreateFunctionCmd.fixupFunctionBody(program, host, job_monitor())
    return func, ""


def _merged_entry(program, call):
    """A function start the caller's body took in after *call*, a noreturn call.

    The next instruction (past alignment filler) when it lies in the caller's
    body, nothing but the fallthrough flows to it, and an unwind table names it.
    """
    listing = program.getListing()
    fm = program.getFunctionManager()
    nxt = listing.getInstructionAt(call.getMaxAddress().next())
    while nxt is not None and str(nxt.getMnemonicString()).lower() in PADDING:
        nxt = listing.getInstructionAt(nxt.getMaxAddress().next())
    if nxt is None:
        return None
    addr = nxt.getAddress()
    host = fm.getFunctionContaining(call.getAddress())
    if host is None or not host.getBody().contains(addr) or fm.getFunctionAt(addr) is not None:
        return None
    mem = program.getMemory()
    blocks = set()
    for ref in program.getReferenceManager().getReferencesTo(addr):
        t = ref.getReferenceType()
        if t.isFlow() and not t.isIndirect() and not t.isFallthrough():
            return None
        block = mem.getBlock(ref.getFromAddress())
        if block is not None:
            blocks.add(str(block.getName()))
    return addr if unwind_entry(blocks) else None


def _row(program, ins, change: str, value: int | None, status: str, reason: str = "") -> dict:
    func = program.getFunctionManager().getFunctionContaining(ins.getAddress())
    return {
        "address": format_address(ins.getAddress().getOffset()),
        "function": str(func.getName()) if func is not None else "",
        "change": change,
        "target": format_address(value) if value is not None else "",
        "status": status,
        "reason": reason,
    }


def _mark_noreturn(program) -> int:
    from re_mcp_ghidra.tools.fragments import _trap_functions  # noqa: PLC0415

    rows, _ = _trap_functions(program, from_noreturn=True)
    fm = program.getFunctionManager()
    n = 0
    for row in rows:
        func = fm.getFunctionAt(_addr(program, int(row.address, 16)))
        if func is not None and not func.hasNoReturn():
            func.setNoReturn(True)
            n += 1
    return n


# ---------------------------------------------------------------------------
# Verifying
# ---------------------------------------------------------------------------


def _outside_blocks(res) -> int:
    """Decompiled basic blocks that start outside the function's body."""
    body = res.getFunction().getBody()
    return sum(1 for b in res.getHighFunction().getBasicBlocks() if not body.contains(b.getStart()))


def _decompile(program, entries: set[int]) -> dict[int, int | None]:
    """entry -> blocks outside the body, None when it does not decompile."""
    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    fm = program.getFunctionManager()
    funcs = [f for f in (fm.getFunctionAt(_addr(program, e)) for e in sorted(entries)) if f]
    return {
        e: r.text for e, r in decompile_many(funcs, _DECOMPILE_TIMEOUT_S, _outside_blocks).items()
    }


def _switch_overrides(program, entries) -> list[dict]:
    """Override each multi-target jump without one in the functions *entries*."""
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415
    from java.util import ArrayList  # noqa: PLC0415

    from re_mcp_ghidra.tools.switches import (  # noqa: PLC0415
        _computed_jump,
        _new_override,
        _override_cases,
    )

    fm = program.getFunctionManager()
    rows = []
    for entry in sorted(entries):
        func = fm.getFunctionAt(_addr(program, entry))
        if func is None:
            continue
        body = func.getBody()
        for ins in program.getListing().getInstructions(body, True):
            if not _computed_jump(ins) or ins.getFlowOverride() != FlowOverride.NONE:
                continue
            targets = sorted(
                {
                    r.getToAddress()
                    for r in ins.getReferencesFrom()
                    if _flow(r) and body.contains(r.getToAddress())
                }
            )
            if len(targets) < 2 or _override_cases(program, func, ins.getAddress()) is not None:
                continue
            dests = ArrayList()
            for t in targets:
                dests.add(t)
            _new_override(func, ins.getAddress(), dests).writeOverride(func)
            rows.append(_row(program, ins, "switch_override", None, "applied"))
    return rows


# ---------------------------------------------------------------------------
# The repair
# ---------------------------------------------------------------------------


def _repair(program, scope, verify: bool) -> dict:
    fm = program.getFunctionManager()
    view = scope.getBody() if scope is not None else program.getMemory().getExecuteSet()
    counts = {"noreturn_calls": 0, "tail_calls": 0, "new_functions": 0, "already": 0}
    rows: list[dict] = []
    marked = _mark_noreturn(program)

    work = []
    for ins, site in _sites(program, view):
        verdict = classify(site)
        if verdict.action is Action.IGNORE:
            continue
        if verdict.action is Action.DONE:
            counts["already"] += 1
            continue
        if verdict.action is Action.SKIP:
            change = "noreturn_call" if site.kind is Kind.CALL else "tail_call"
            rows.append(_row(program, ins, change, site.value, "skipped", verdict.reason))
            continue
        work.append((ins, site, verdict.action))

    changed: set[int] = set()
    refix: set[int] = set()

    def touch(addr) -> None:
        func = fm.getFunctionContaining(addr)
        if func is not None:
            changed.add(int(func.getEntryPoint().getOffset()))

    for ins, _, _ in work:
        touch(ins.getAddress())
    before = _decompile(program, changed) if verify else {}

    # Tail jumps first: once they are calls, a body fixup no longer follows them
    # into the code a new function takes over.
    new_entries: dict[int, list[tuple]] = {}
    for ins, site, action in work:
        cancel.check()
        if action is Action.NORETURN_CALL:
            _override_target(program, ins, site.value)
            counts["noreturn_calls"] += 1
            continue
        _tail_call(program, ins, site.value)
        host = fm.getFunctionContaining(ins.getAddress())
        if host is not None:
            refix.add(int(host.getEntryPoint().getOffset()))
        if action is Action.NEW_FUNCTION:
            new_entries.setdefault(site.value, []).append((ins, Kind.JUMP))
            continue
        counts["tail_calls"] += 1

    # Functions the caller's body took in after a noreturn call: its fallthrough
    # reached them, and the stored overrides of their jumps stay with the caller
    # (0x62aada on ls: the decompiler process died once the call stopped there).
    for ins, _, action in work:
        if action is not Action.NORETURN_CALL:
            continue
        entry = _merged_entry(program, ins)
        if entry is not None:
            new_entries.setdefault(int(entry.getOffset()), []).append((ins, Kind.CALL))

    for value in sorted(new_entries):
        cancel.check()
        sites = new_entries[value]
        entry = _addr(program, value)
        host = fm.getFunctionContaining(entry)
        func, why = _new_function(program, entry)
        if func is None:
            for ins, kind in sites:
                if kind is Kind.JUMP:
                    _undo_tail_call(program, ins, value)
                    rows.append(_row(program, ins, "tail_call", value, "skipped", why))
                else:
                    rows.append(_row(program, ins, "new_function", value, "skipped", why))
            continue
        if host is not None:
            changed.add(int(host.getEntryPoint().getOffset()))
            refix.add(int(host.getEntryPoint().getOffset()))
        changed.add(value)
        counts["new_functions"] += 1
        counts["tail_calls"] += sum(1 for _, kind in sites if kind is Kind.JUMP)
        rows.append(_row(program, sites[0][0], "new_function", value, "applied"))

    # A caller's body that grew over a tail callee's code shrinks back.
    from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415

    moved = 0
    for entry in sorted(refix):
        func = fm.getFunctionAt(_addr(program, entry))
        if func is not None:
            CreateFunctionCmd.fixupFunctionBody(program, func, job_monitor())
            moved += _move_overrides(program, func)

    removed = _remove_functions_on_data(program, view)
    rows += removed
    out = {
        **counts,
        "false_functions": len(removed),
        "arguments_set": _set_arguments(program, view),
        "noreturn_marked": marked,
        "skipped": sum(1 for r in rows if r["status"] == "skipped"),
        "switch_overrides": 0,
        "overrides_moved": moved,
        "rows": rows,
    }
    if not verify:
        return out

    after = _decompile(program, changed)
    failing = {e for e, v in after.items() if v is None}
    if failing:
        rows += _switch_overrides(program, failing)
        out["switch_overrides"] = sum(1 for r in rows if r["change"] == "switch_override")
        if out["switch_overrides"]:
            after.update(_decompile(program, failing))
    failed_before = {e for e, v in before.items() if v is None}
    out.update(
        failed_before=sorted(failed_before),
        decompiles_now=sorted(e for e in failed_before if after.get(e) is not None),
        still_failing=sorted(e for e, v in after.items() if v is None),
        spliced_before=sum(1 for v in before.values() if v),
        spliced_after=sum(1 for v in after.values() if v),
    )
    return out


def _remove_functions_on_data(program, view) -> list[dict]:
    """Remove functions on data that calls in *view* only seem to lead to; one row each.

    Constant propagation that runs on past a call to a noreturn function carries that
    call's arguments into the next function: ``LEA RDI,[location]; CALL [panic]`` and
    then ``MOV RAX,RDI; CALL [RAX]`` "calls" the file name the location starts with.
    The calls are real, so only their references go.
    """
    from ghidra.program.model.symbol import RefType, SourceType  # noqa: PLC0415

    fm = program.getFunctionManager()
    memory = program.getMemory()
    listing = program.getListing()
    rm = program.getReferenceManager()
    rows = []
    for func in list(fm.getFunctions(True)):
        entry = func.getEntryPoint()
        block = memory.getBlock(entry)
        # Not initialized: the EXTERNAL block, which holds imports.
        if block is None or block.isExecute() or not block.isInitialized():
            continue
        if func.getSymbol().getSource() != SourceType.DEFAULT or func.isThunk():
            continue
        if listing.getInstructionAt(entry) is not None:
            continue
        flows = [r for r in rm.getReferencesTo(entry) if r.getReferenceType().isFlow()]
        guessed = all(
            r.getReferenceType() == RefType.COMPUTED_CALL and r.getSource() == SourceType.ANALYSIS
            for r in flows
        )
        if not flows or not guessed or not any(view.contains(r.getFromAddress()) for r in flows):
            continue
        site = listing.getInstructionAt(flows[0].getFromAddress())
        if site is None:
            continue
        rows.append(_row(program, site, "false_function", int(entry.getOffset()), "applied"))
        for ref in flows:
            rm.delete(ref)
        fm.removeFunction(entry)
    return rows


def _set_arguments(program, view) -> int:
    """Prototypes for the repaired AArch64 calls in *view*, earlier runs' too."""
    if str(program.getLanguage().getProcessor()) != "AARCH64":
        return 0
    return measure(
        program,
        [
            (ins, _addr(program, site.value))
            for ins, site in _sites(program, view)
            if site.target_override
        ],
    )


def _move_overrides(program, func) -> int:
    """Move *func*'s switch overrides for jumps its body lost to their new function.

    A stored override is kept per function and the decompiler gets all of them:
    one for a jump the function no longer reaches killed the decompiler process
    on ls (12.2). Returns how many it moved or dropped.
    """
    from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415
    from java.util import ArrayList  # noqa: PLC0415

    from re_mcp_ghidra.tools.switches import (  # noqa: PLC0415
        _clear_override,
        _new_override,
        _override_cases,
    )

    parent = HighFunction.findOverrideSpace(func)
    if parent is None:
        return 0
    fm = program.getFunctionManager()
    body = func.getBody()
    n = 0
    for sym in list(program.getSymbolTable().getSymbols(parent)):
        name = str(sym.getName())
        if not name.startswith("jmp_"):
            continue
        try:
            jump = _addr(program, int(name[4:], 16))
        except ValueError:
            continue
        if body.contains(jump):
            continue
        cases = _override_cases(program, func, jump)
        _clear_override(program, func, jump)
        n += 1
        owner = fm.getFunctionContaining(jump)
        if not cases or owner is None or _override_cases(program, owner, jump) is not None:
            continue
        dests = ArrayList()
        for case in cases:
            dests.add(case)
        _new_override(owner, jump, dests).writeOverride(owner)
    return n


def _undo_tail_call(program, ins, value: int) -> None:
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415
    from ghidra.program.model.symbol import RefType  # noqa: PLC0415

    ins.setFlowOverride(FlowOverride.NONE)
    rm = program.getReferenceManager()
    for ref in list(ins.getReferencesFrom()):
        if (
            ref.getReferenceType() == RefType.CALL_OVERRIDE_UNCONDITIONAL
            and int(ref.getToAddress().getOffset()) == value
        ):
            rm.delete(ref)


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "functions"})
    @session.require_open
    def repair_got_flow(
        function: Annotated[
            str,
            Field(
                description="Only the calls and jumps in this function (address or name); "
                'empty repairs the whole program. Example: "FUN_00343a60"'
            ),
        ] = "",
        verify: Annotated[
            bool,
            Field(
                description="Decompile the changed functions before and after, report "
                "which decompile now and which had code outside their body, and write "
                "switch overrides in those still failing (slow on large programs). "
                "Example: true"
            ),
        ] = False,
        limit: Annotated[
            int,
            Field(description="Most items to return; the counts cover all. Example: 100", ge=1),
        ] = 100,
    ) -> RepairGotFlowResult:
        """Repair calls and tail calls through GOT slots in code built without a PLT.

        Use when decompile_function fails with "Bad instruction count exceeded"
        or shows another function's code, in Rust or -fno-plt binaries:
        call [slot] / jmp [slot] (x86-64), adrp; ldr; blr / br (AArch64). Marks
        noreturn the functions whose every path ends in a trap or a noreturn
        call, overrides calls to noreturn functions so they stop, makes jumps
        through a read-only slot tail calls, creates a function at a slot target
        inside another body or in none, and removes functions that analysis,
        running on past such calls, put on data. On AArch64 a repaired call to a
        function without a prototype gets a call-site one with the callee's own
        arguments; set_function_prototype on the callee replaces it. One undo
        step; a second run changes nothing. Returns counts and the skipped sites
        and new functions.
        """
        program = session.program
        scope = resolve_function(function) if function else None
        tx = program.startTransaction("Repair GOT flow")
        ok = False
        try:
            out = _repair(program, scope, verify)
            ok = True
        finally:
            program.endTransaction(tx, ok)

        rows = sorted(
            out.pop("rows"),
            key=lambda r: (r["status"] != "skipped", r["change"], int(r["address"], 16)),
        )
        hexes = {
            k: [format_address(e) for e in out.pop(k)]
            for k in ("failed_before", "decompiles_now", "still_failing")
            if k in out
        }
        return RepairGotFlowResult(
            **out,
            **hexes,
            items=[GotFlowRow(**r) for r in rows[:limit]],
            total=len(rows),
            has_more=len(rows) > limit,
        )
