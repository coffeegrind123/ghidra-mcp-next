# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Trap-only functions (noreturn) and outlined code fragments (inline).

Both are compiler output Ghidra leaves unmarked, and both spoil the callers'
decompilation; design.md "Trap-only functions and outlined fragments" has the
measurements. The rules live in ``re_mcp_ghidra.fragment_rules``.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.fragment_rules import (
    MAX_FRAGMENT_INSTRUCTIONS,
    OUTLINED_NAME,
    fragment_reasons,
    gpr_number,
    is_fatal_trap,
)
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    paginate,
    resolve_address,
)
from re_mcp_ghidra.session import session

# Safety bound on the trap-only fixpoint: each pass adds the callers of what the
# last one found; real chains are a few deep.
_MAX_PASSES = 32
_INLINE_NOTE = (
    "The decompiler inlines a fragment that contains a branch (AArch64 csel counts) "
    "at most once per caller; later call sites print 'Could not inline here'."
)


class TrapFunction(BaseModel):
    address: str = Field(description="Function entry (hex).")
    name: str = Field(description="Function name.")
    traps: list[str] = Field(description="Trap instructions ending its paths, 'address: text'.")
    via: list[str] = Field(
        description="Noreturn functions some of its paths call or jump to instead."
    )
    callers: int = Field(description="Functions that call or jump to it.")


class OutlinedFunction(BaseModel):
    address: str = Field(description="Function entry (hex).")
    name: str = Field(description="Function name.")
    reasons: list[str] = Field(
        description="Why it was flagged: 'named OUTLINED_FUNCTION', 'reads x19', 'clobbers x21'."
    )
    instructions: int = Field(description="Instructions in its body.")
    call_sites: int = Field(description="bl sites that reach it.")
    inline: bool = Field(description="Already marked inline.")


class MarkResult(BaseModel):
    marked: list[str] = Field(description="Entries changed by this call (hex).")
    already: int = Field(description="Detected functions that already had the flag.")
    not_detected: list[str] = Field(
        description="Requested addresses the detector does not flag; left unchanged."
    )
    note: str = Field(default="", description="What to expect in the decompiler.")


# ---------------------------------------------------------------------------
# Trap-only functions
# ---------------------------------------------------------------------------


def _processor(program) -> str:
    return str(program.getLanguage().getProcessor())


def _first_scalar(ins) -> int | None:
    for i in range(ins.getNumOperands()):
        s = ins.getScalar(i)
        if s is not None:
            return int(s.getUnsignedValue())
    return None


def _is_trap(processor: str, ins) -> bool:
    return is_fatal_trap(processor, str(ins.getMnemonicString()), _first_scalar(ins))


def _resolve_thunk(func):
    if func is not None and func.isThunk():
        target = func.getThunkedFunction(True)
        return target if target is not None else func
    return func


def _trap_paths(program, processor: str, func, noreturn) -> tuple[list[str], list[str]] | None:
    """Walk *func* from its entry; None if some path returns or leaves to unknown code.

    Otherwise (traps, via): the trap instructions and the noreturn functions its
    paths end in. *noreturn(f)* says whether a callee counts as not returning.
    """
    listing = program.getListing()
    fm = program.getFunctionManager()
    body = func.getBody()
    traps: list[str] = []
    via: list[str] = []
    seen = set()
    stack = [func.getEntryPoint()]
    while stack:
        addr = stack.pop()
        key = addr.getOffset()
        if key in seen:
            continue
        seen.add(key)
        if not body.contains(addr):
            return None
        ins = listing.getInstructionAt(addr)
        if ins is None:
            return None
        if _is_trap(processor, ins):
            traps.append(f"{format_address(key)}: {ins}")
            continue

        ft = ins.getFlowType()
        flows = list(ins.getFlows())
        if ft.isCall():
            # Also a tail branch: Ghidra types `b <function>` CALL_TERMINATOR.
            callees = [_resolve_thunk(fm.getFunctionAt(t)) for t in flows]
            if callees and all(c is not None and noreturn(c) for c in callees):
                via.extend(str(c.getName()) for c in callees)
                continue
            if ft.isTerminal():
                return None
        elif ft.isTerminal():
            return None
        elif ft.isJump():
            if ft.isComputed() and not flows:
                return None
            for t in flows:
                if body.contains(t):
                    stack.append(t)
                    continue
                target = _resolve_thunk(fm.getFunctionAt(t))
                if target is None or not noreturn(target):
                    return None
                via.append(str(target.getName()))
            if not ft.isConditional():
                continue

        nxt = ins.getFallThrough()
        if nxt is None:
            # Ghidra cut the flow here (a call it knows does not return).
            continue
        stack.append(nxt)

    if not traps and not via:
        return None
    return traps, sorted(set(via))


def _flow_callers(program, entry) -> set:
    fm = program.getFunctionManager()
    out = set()
    for ref in program.getReferenceManager().getReferencesTo(entry):
        if not ref.getReferenceType().isFlow():
            continue
        g = fm.getFunctionContaining(ref.getFromAddress())
        if g is not None:
            out.add(g)
    return out


def _trap_functions(program, *, from_noreturn: bool = False) -> tuple[list[TrapFunction], int]:
    """Every function not yet noreturn whose paths all end in a fatal trap.

    Returns (found, already): *already* counts trap-only functions Ghidra or a user
    marked before. Fixpoint: a function whose paths end in found functions is found.
    *from_noreturn* also starts from the callers of functions already noreturn
    (abort, exit): Ghidra does not carry noreturn through calls via a GOT slot.
    """
    processor = _processor(program)
    fm = program.getFunctionManager()
    candidates: dict = {}
    for ins in program.getListing().getInstructions(True):
        cancel.check()
        if not _is_trap(processor, ins):
            continue
        f = fm.getFunctionContaining(ins.getAddress())
        if f is not None and not f.isThunk():
            candidates[f.getEntryPoint().getOffset()] = f
    if from_noreturn:
        for f in fm.getFunctions(True):
            cancel.check()
            if not f.hasNoReturn():
                continue
            for g in _flow_callers(program, f.getEntryPoint()):
                if not g.isThunk() and not g.hasNoReturn():
                    candidates[g.getEntryPoint().getOffset()] = g

    found: dict = {}
    already = 0

    def noreturn(f) -> bool:
        return bool(f.hasNoReturn()) or f.getEntryPoint().getOffset() in found

    pending = dict(candidates)
    checked_already = set()
    for _ in range(_MAX_PASSES):
        new: dict = {}
        for key, f in pending.items():
            cancel.check()
            if key in found:
                continue
            paths = _trap_paths(program, processor, f, noreturn)
            if paths is None:
                continue
            if f.hasNoReturn():
                if key not in checked_already:
                    checked_already.add(key)
                    already += 1
                continue
            found[key] = (f, paths)
            new[key] = f
        if not new:
            break
        pending = {}
        for f in new.values():
            for g in _flow_callers(program, f.getEntryPoint()):
                k = g.getEntryPoint().getOffset()
                if k not in found and not g.hasNoReturn():
                    pending[k] = g

    rows = []
    for key in sorted(found):
        f, (traps, via) = found[key]
        rows.append(
            TrapFunction(
                address=format_address(key),
                name=str(f.getName()),
                traps=traps,
                via=via,
                callers=len(_flow_callers(program, f.getEntryPoint())),
            )
        )
    return rows, already


# ---------------------------------------------------------------------------
# Outlined fragments
# ---------------------------------------------------------------------------


def _register_names(objs) -> list[str]:
    from ghidra.program.model.lang import Register  # noqa: PLC0415

    out = []
    for o in objs:
        if isinstance(o, Register):
            base = o.getBaseRegister() or o
            out.append(str(base.getName()).lower())
    return out


def _fragment_reasons(program, func) -> tuple[list[str], int, int] | None:
    """(reasons, instructions, call_sites) for an AArch64 fragment, else None."""
    if func.isThunk() or func.isExternal():
        return None
    st = program.getSymbolTable()
    entry = func.getEntryPoint()
    if st.isExternalEntryPoint(entry):
        return None

    call_sites = 0
    for ref in program.getReferenceManager().getReferencesTo(entry):
        t = ref.getReferenceType()
        if t.isCall():
            call_sites += 1
        elif t.isJump():
            return None
    if call_sites == 0:
        return None

    insns = []
    for ins in program.getListing().getInstructions(func.getBody(), True):
        insns.append(ins)
        if len(insns) > MAX_FRAGMENT_INSTRUCTIONS:
            return None
    if not insns:
        return None

    written: set[int] = set()
    saved: set[int] = set()
    reads: list[str] = []
    clobbers: list[str] = []
    for ins in insns:
        mnem = str(ins.getMnemonicString()).lower()
        if mnem in ("pacibsp", "paciasp"):
            return None  # signs LR: a normal prologue
        ins_regs = _register_names(ins.getInputObjects())
        out_regs = _register_names(ins.getResultObjects())
        sp_store = mnem.startswith("st") and "sp" in ins_regs
        for r in ins_regs:
            n = gpr_number(r)
            if n is None or n in written:
                continue
            if sp_store:
                saved.add(n)
                continue
            reads.append(r)
        for r in out_regs:
            n = gpr_number(r)
            if n is None:
                continue
            if n not in written and n not in saved:
                clobbers.append(r)
            written.add(n)

    reasons = fragment_reasons(reads, clobbers)
    if not reasons:
        return None
    return reasons, len(insns), call_sites


def _named_outlined(program, func) -> bool:
    return any(
        OUTLINED_NAME.search(str(s.getName()))
        for s in program.getSymbolTable().getSymbols(func.getEntryPoint())
    )


def _outlined_functions(program) -> list[OutlinedFunction]:
    aarch64 = _processor(program) == "AARCH64"
    rows = []
    for f in program.getFunctionManager().getFunctions(True):
        cancel.check()
        named = _named_outlined(program, f)
        found = _fragment_reasons(program, f) if aarch64 else None
        if not named and found is None:
            continue
        reasons = ["named OUTLINED_FUNCTION"] if named else []
        n = call_sites = 0
        if found is not None:
            reasons += found[0]
            n, call_sites = found[1], found[2]
        else:
            n = sum(1 for _ in program.getListing().getInstructions(f.getBody(), True))
            call_sites = sum(
                1
                for r in program.getReferenceManager().getReferencesTo(f.getEntryPoint())
                if r.getReferenceType().isCall()
            )
        rows.append(
            OutlinedFunction(
                address=format_address(f.getEntryPoint().getOffset()),
                name=str(f.getName()),
                reasons=reasons,
                instructions=n,
                call_sites=call_sites,
                inline=bool(f.isInline()),
            )
        )
    return rows


# ---------------------------------------------------------------------------
# Marking
# ---------------------------------------------------------------------------


def _mark(program, detected: list[str], addresses: list[str] | None, label: str, apply) -> tuple:
    """Run *apply(func)* on the detected functions (all, or those in *addresses*)."""
    fm = program.getFunctionManager()
    wanted = set(detected)
    not_detected: list[str] = []
    if addresses is not None:
        chosen = []
        for a in addresses:
            func = fm.getFunctionAt(resolve_address(a))
            key = format_address(func.getEntryPoint().getOffset()) if func else a
            if key in wanted:
                chosen.append(key)
            else:
                not_detected.append(a)
        targets = chosen
    else:
        targets = sorted(wanted)

    marked: list[str] = []
    tx = program.startTransaction(label)
    ok = False
    try:
        for key in targets:
            func = fm.getFunctionAt(resolve_address(key))
            if func is not None and apply(func):
                marked.append(key)
        ok = True
    except Exception as e:
        raise GhidraError(f"{label} failed: {e}", error_type="UpdateFailed") from e
    finally:
        program.endTransaction(tx, ok)
    return marked, not_detected


Addresses = Annotated[
    list[str] | None,
    Field(
        description="Only these functions (entries or symbol names), each still checked "
        'by the detector; null marks every one it finds. Example: ["0x180207128"]'
    ),
]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "functions"})
    @session.require_open
    def find_trap_functions(
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Find functions whose every path ends in a crash trap (brk, ud2).

        Use after analysis on clang / Apple / Swift code (assert and crash stubs,
        .cold.N split paths): Ghidra lifts brk (AArch64) and ud2 (x86) as computed
        jumps and does not mark such functions noreturn, so their callers decompile
        on past the crash path with in_ / unaff_ / extraout_ variables. Counts brk
        (except #0xf000, a resumable debug trap), udf and ud0/1/2; int3 resumes and
        does not count. A function whose paths end in calls or jumps to such
        functions is found too. mark_trap_functions sets noreturn on them.
        filter_pattern is a regex over the name. Returns {items: [{address, name,
        traps, via, callers}], total, offset, limit, has_more, already_noreturn}.
        """
        program = session.program
        rows, already = _trap_functions(program)
        pattern = compile_filter(filter_pattern)
        if pattern:
            rows = [r for r in rows if pattern.search(r.name)]
        return {
            **paginate([r.model_dump() for r in rows], offset, limit),
            "already_noreturn": already,
        }

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "functions"})
    @session.require_open
    def mark_trap_functions(addresses: Addresses = None) -> MarkResult:
        """Mark find_trap_functions' results noreturn, in one undo step.

        Re-runs the detection, so a stale address is reported in not_detected
        instead of being marked. Callers then decompile to the trap and stop; their
        listing keeps the old fallthrough until analysis runs again. Returns
        {marked, already, not_detected, note}.
        """
        program = session.program
        rows, already = _trap_functions(program)

        def apply(func) -> bool:
            if func.hasNoReturn():
                return False
            func.setNoReturn(True)
            return True

        marked, not_detected = _mark(
            program, [r.address for r in rows], addresses, "Mark trap functions", apply
        )
        return MarkResult(marked=marked, already=already, not_detected=not_detected)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "functions"})
    @session.require_open
    def find_outlined_functions(
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Find LLVM outlined code fragments that spoil callers' decompile.

        Use on AArch64 code built with -Oz or -moutline (Apple's default for
        system libraries and dyld caches) when callers show unaff_x19 / in_x20 /
        extraout_ variables or calls to tiny unnamed functions. Finds functions
        named OUTLINED_FUNCTION_N, and on AArch64 stripped ones: not exported,
        reached only by bl, at most 16 instructions, and reading a temporary or
        callee-saved register before writing or saving it, or writing a
        callee-saved one without saving it to the stack. Fragments that follow the calling
        convention are not found by the register rule. inline_outlined_functions
        marks them inline. filter_pattern is a regex over the name. Returns
        {items: [{address, name, reasons, instructions, call_sites, inline}],
        total, offset, limit, has_more}.
        """
        rows = _outlined_functions(session.program)
        pattern = compile_filter(filter_pattern)
        if pattern:
            rows = [r for r in rows if pattern.search(r.name)]
        return paginate([r.model_dump() for r in rows], offset, limit)

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "functions"})
    @session.require_open
    def inline_outlined_functions(addresses: Addresses = None) -> MarkResult:
        """Mark find_outlined_functions' results inline, in one undo step.

        The decompiler then pastes each fragment into its callers, so the real
        callee and its arguments appear where the call to the fragment was.
        Re-runs the detection; a stale address is reported in not_detected.
        Returns {marked, already, not_detected, note}.
        """
        program = session.program
        rows = _outlined_functions(program)
        already = sum(1 for r in rows if r.inline)

        def apply(func) -> bool:
            if func.isInline():
                return False
            func.setInline(True)
            return True

        marked, not_detected = _mark(
            program, [r.address for r in rows], addresses, "Inline outlined functions", apply
        )
        return MarkResult(
            marked=marked, already=already, not_detected=not_detected, note=_INLINE_NOTE
        )
