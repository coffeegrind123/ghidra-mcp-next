# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""repair_tail_jumps: direct jumps to other functions, and functions merged into others.

The rules are pure, in ``re_mcp_ghidra.tail_jumps``; design.md "Direct tail jumps"
has the measurements.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.eh_frame import Frames
from re_mcp_ghidra.got_flow import unwind_entry
from re_mcp_ghidra.helpers import ANNO_MUTATE, format_address, resolve_function
from re_mcp_ghidra.session import session
from re_mcp_ghidra.tail_jumps import Action, Evidence, Jump, classify, covering, evidence
from re_mcp_ghidra.tools.got_flow import (
    _addr,
    _decompile,
    _move_overrides,
    _new_function,
    _switch_overrides,
)
from re_mcp_ghidra.tools.switches import _unwind_frames

_BREAKS_TABLES = (
    "the target does not return, and as a tail call it keeps the decompiler from "
    "recovering this function's jump tables"
)
_NO_UNWIND = "No .eh_frame function starts in this program: nothing to check jumps against."


class TailJumpRow(BaseModel):
    """One jump the tool changed or skipped, or one function it created."""

    address: str = Field(description="The jump, or the new function's entry (hex).")
    function: str = Field(description="Function containing the jump, or that held the new one.")
    change: str = Field(description="tail_call, new_function or switch_override.")
    target: str = Field(description="Where the jump goes, or the new function (hex).")
    evidence: str = Field(
        default="", description="called, address_taken, shared (several functions), stack or none."
    )
    status: str = Field(description="applied or skipped.")
    reason: str = Field(default="", description="Why skipped.")


class RepairTailJumpsResult(BaseModel):
    note: str = Field(default="", description="Why nothing could be checked, if so.")
    unwind_starts: int = Field(description="Function starts the unwind table names.")
    tail_calls: int = Field(description="Jumps made tail calls.")
    conditional: int = Field(description="Of those, conditional jumps.")
    new_functions: int = Field(description="Functions created out of other functions' bodies.")
    switch_overrides: int = Field(description="With verify: overrides written.")
    overrides_moved: int = Field(
        description="Switch overrides moved to the function that now holds their jump."
    )
    already: int = Field(description="Jumps that were tail calls before.")
    skipped: int = Field(description="Jumps or starts skipped (see reason).")
    items: list[TailJumpRow] = Field(description="Skipped and new functions first.")
    total: int = Field(description="Items before limit.")
    has_more: bool = Field(description="More than limit.")
    failed_before: list[str] | None = Field(
        default=None, description="With verify: changed functions that did not decompile."
    )
    decompiles_now: list[str] | None = Field(default=None, description="With verify: now do.")
    still_failing: list[str] | None = Field(default=None, description="With verify: do not now.")
    spliced_before: int | None = Field(
        default=None,
        description="With verify: changed functions whose decompile had code outside their body.",
    )
    spliced_after: int | None = Field(default=None, description="With verify: the same after.")


def _unwind_starts(program) -> list[int]:
    """Sorted code addresses that .eh_frame_hdr (or, without one, .eh_frame) refers to."""
    mem = program.getMemory()
    rm = program.getReferenceManager()
    for name in (".eh_frame_hdr", ".eh_frame"):
        starts: set[int] = set()
        for block in mem.getBlocks():
            if str(block.getName()) != name:
                continue
            for src in rm.getReferenceSourceIterator(block.getStart(), True):
                if not block.contains(src):
                    break
                for ref in rm.getReferencesFrom(src):
                    to = ref.getToAddress()
                    target = mem.getBlock(to)
                    if target is not None and target.isExecute():
                        starts.add(int(to.getOffset()))
        if starts:
            return sorted(starts)
    return []


def _own_flow(ins):
    """The instruction's flow type without any flow override."""
    return ins.getPrototype().getFlowType(ins.getInstructionContext())


def _read_start(program, starts: list[int], frames: Frames, start: int) -> tuple[Evidence, list]:
    """(what says *start* is a function, the direct jumps to it)."""
    listing = program.getListing()
    mem = program.getMemory()
    calls = 0
    taken = False
    owners: set[int] = set()
    stack = frames.as_called(start) and not frames.maybe_cold(start)
    jumps = []
    for ref in program.getReferenceManager().getReferencesTo(_addr(program, start)):
        src = ref.getFromAddress()
        kind = ref.getReferenceType()
        if not kind.isFlow() or kind.isIndirect():
            block = mem.getBlock(src)
            name = str(block.getName()) if block is not None else ""
            if name and name != ".gcc_except_table" and not unwind_entry({name}):
                taken = True
            continue
        ins = listing.getInstructionAt(src)
        if ins is None:
            continue
        flow = _own_flow(ins)
        if flow.isCall():
            calls += 1
        elif flow.isJump():
            owner = covering(starts, int(src.getOffset()))
            if owner is not None and owner != start:
                owners.add(owner)
                stack = stack and frames.as_called(int(src.getOffset()))
            if not flow.isComputed():
                jumps.append(ins)
    return evidence(calls, taken, owners, stack=stack), jumps


def _targets(program, starts: list[int], scope) -> list[int]:
    """The starts to look at: all, or those *scope* holds or jumps to."""
    if scope is None:
        return starts
    known = set(starts)
    body = scope.getBody()
    out = {s for s in starts if body.contains(_addr(program, s))}
    for ins in program.getListing().getInstructions(body, True):
        flow = _own_flow(ins)
        if flow.isJump() and not flow.isComputed():
            out.update(int(t.getOffset()) for t in ins.getFlows())
    return sorted(out & known)


def _row(program, address: int, target: int, change: str, ev: Evidence, reason: str = "") -> dict:
    func = program.getFunctionManager().getFunctionContaining(_addr(program, address))
    return {
        "address": format_address(address),
        "function": str(func.getName()) if func is not None else "",
        "change": change,
        "target": format_address(target),
        "evidence": str(ev),
        "status": "skipped" if reason else "applied",
        "reason": reason,
    }


def _breaking(program, jumps: list) -> set[int]:
    """Which conditional tail calls in *jumps* keep their function from decompiling.

    One to a function that does not return makes the decompiler (12.0 to 12.2) give up
    with "Bad partial clone" on any table it has to recover in the caller, overridden
    or not. Such a table can lie outside the body, in code the function falls into
    (glibc's __memmove_chk), so only decompiling tells. These are left plain jumps.
    """
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415

    fm = program.getFunctionManager()
    held: dict[int, list] = {}
    for ins, start in jumps:
        callee = fm.getFunctionAt(_addr(program, start))
        caller = fm.getFunctionContaining(ins.getAddress())
        if callee is None or caller is None or not callee.hasNoReturn():
            continue
        if _own_flow(ins).isConditional():
            held.setdefault(int(caller.getEntryPoint().getOffset()), []).append(ins)
    failing = {e for e, v in _decompile(program, set(held)).items() if v is None}
    for entry in failing:
        for ins in held[entry]:
            ins.setFlowOverride(FlowOverride.NONE)
    # Failing without them too: something else is wrong, so they are not to blame.
    blameless = {e for e, v in _decompile(program, failing).items() if v is None}
    for entry in blameless:
        for ins in held[entry]:
            ins.setFlowOverride(FlowOverride.CALL_RETURN)
    return {int(i.getAddress().getOffset()) for e in failing - blameless for i in held[e]}


def _repair(program, scope, verify: bool) -> dict:
    from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415
    from ghidra.program.model.listing import FlowOverride  # noqa: PLC0415

    fm = program.getFunctionManager()
    listing = program.getListing()
    starts = _unwind_starts(program)
    frames = _unwind_frames(program)
    rows: list[dict] = []
    done = []
    work = []
    missing: dict[int, Evidence] = {}

    for start in _targets(program, starts, scope):
        cancel.check()
        entry = _addr(program, start)
        ev, jumps = _read_start(program, starts, frames, start)
        host = fm.getFunctionContaining(entry)
        merged = host is not None and fm.getFunctionAt(entry) is None
        framed = frames.framed(start)
        if (
            merged
            and not framed
            and ev is not Evidence.NONE
            and listing.getInstructionAt(entry) is not None
        ):
            missing[start] = ev
        for ins in jumps:
            source = ins.getAddress()
            func = fm.getFunctionContaining(source)
            if func is None or (scope is not None and not func.equals(scope)):
                continue
            override = ins.getFlowOverride()
            verdict = classify(
                Jump(
                    target=start,
                    own_start=covering(starts, int(source.getOffset())),
                    function=int(func.getEntryPoint().getOffset()),
                    evidence=ev,
                    framed=framed,
                    overridden=override == FlowOverride.CALL_RETURN,
                    other_override=override not in (FlowOverride.NONE, FlowOverride.CALL_RETURN),
                )
            )
            if verdict.action is Action.DONE:
                done.append((ins, start, ev))
            elif verdict.action is Action.SKIP:
                rows.append(
                    _row(program, int(source.getOffset()), start, "tail_call", ev, verdict.reason)
                )
            elif verdict.action is Action.TAIL_CALL:
                work.append((ins, start, ev))

    changed: set[int] = set()
    for addr in [i.getAddress() for i, _, _ in work] + [_addr(program, s) for s in missing]:
        func = fm.getFunctionContaining(addr)
        changed.add(int(func.getEntryPoint().getOffset()))
    refix = set(changed)
    before = _decompile(program, changed) if verify else {}

    # Jumps first: a body fixup then no longer follows them into the new functions.
    for ins, _, _ in work:
        ins.setFlowOverride(FlowOverride.CALL_RETURN)
    failed: set[int] = set()
    for start in sorted(missing):
        cancel.check()
        func, why = _new_function(program, _addr(program, start))
        rows.append(_row(program, start, start, "new_function", missing[start], why))
        if func is None:
            failed.add(start)
        else:
            changed.add(start)
    for ins, start, _ in work:
        if start in failed:
            ins.setFlowOverride(FlowOverride.NONE)

    moved = 0
    for entry in sorted(refix):
        cancel.check()
        func = fm.getFunctionAt(_addr(program, entry))
        CreateFunctionCmd.fixupFunctionBody(program, func, job_monitor())
        moved += _move_overrides(program, func)

    # Earlier runs' too: a callee can have been marked noreturn since.
    breaking = _breaking(program, [(ins, start) for ins, start, _ in work + done])
    conditional = tail_calls = already = 0
    for ins, start, ev in done:
        source = int(ins.getAddress().getOffset())
        if source in breaking:
            rows.append(_row(program, source, start, "tail_call", ev, _BREAKS_TABLES))
        else:
            already += 1
    for ins, start, ev in work:
        source = int(ins.getAddress().getOffset())
        if start in failed:
            rows.append(_row(program, source, start, "tail_call", ev, "no function at the target"))
            continue
        if source in breaking:
            rows.append(_row(program, source, start, "tail_call", ev, _BREAKS_TABLES))
            continue
        tail_calls += 1
        conditional += bool(_own_flow(ins).isConditional())
        rows.append(_row(program, source, start, "tail_call", ev))

    out = {
        "note": "" if starts else _NO_UNWIND,
        "unwind_starts": len(starts),
        "tail_calls": tail_calls,
        "conditional": conditional,
        "new_functions": len(missing) - len(failed),
        "switch_overrides": 0,
        "overrides_moved": moved,
        "already": already,
        "rows": rows,
    }
    if verify:
        after = _decompile(program, changed)
        failing = {e for e, v in after.items() if v is None}
        written = _switch_overrides(program, failing) if failing else []
        if written:
            rows += written
            out["switch_overrides"] = len(written)
            after.update(_decompile(program, failing))
        failed_before = {e for e, v in before.items() if v is None}
        out.update(
            failed_before=sorted(failed_before),
            decompiles_now=sorted(e for e in failed_before if after.get(e) is not None),
            still_failing=sorted(e for e, v in after.items() if v is None),
            spliced_before=sum(1 for v in before.values() if v),
            spliced_after=sum(1 for v in after.values() if v),
        )
    out["skipped"] = sum(1 for r in rows if r["status"] == "skipped")
    return out


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "functions"})
    @session.require_open
    def repair_tail_jumps(
        function: Annotated[
            str,
            Field(
                description="Only this function's jumps, and functions merged into its body "
                '(address or name); empty repairs the whole program. Example: "FUN_0022f0b2"'
            ),
        ] = "",
        verify: Annotated[
            bool,
            Field(
                description="Decompile the changed functions before and after, report "
                "which had code outside their body or fail, and write switch overrides "
                "in those failing (slow on large programs). Example: true"
            ),
        ] = False,
        limit: Annotated[
            int,
            Field(description="Most items to return; the counts cover all. Example: 100", ge=1),
        ] = 100,
    ) -> RepairTailJumpsResult:
        """Make direct jumps to other functions tail calls, using the unwind table.

        Use when a function's C contains another function's code and its listing
        has jcc or jmp to that function, or when a called address lies inside
        another function's body (ELF with .eh_frame; run repair_got_flow for
        jumps through GOT slots). A target must start an unwind entry whose
        stack state is that of a call, and be called, have its address taken, or
        be jumped to. A function's cold part starts inside its frame, or
        unaligned, and is skipped. Creates the missing functions. A callee
        without a prototype shows no arguments at the new call until it gets one.
        One undo step; a second run changes nothing. Returns counts and the
        skipped jumps and new functions.
        """
        program = session.program
        scope = resolve_function(function) if function else None
        tx = program.startTransaction("Repair tail jumps")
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
        return RepairTailJumpsResult(
            **out,
            **hexes,
            items=[TailJumpRow(**r) for r in rows[:limit]],
            total=len(rows),
            has_more=len(rows) > limit,
        )
