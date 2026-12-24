# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Switch/jump table analysis tools."""

from __future__ import annotations

from bisect import bisect_right
from typing import Annotated, Literal, NamedTuple

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel, jump_tables_a64
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.eh_frame import Frames
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.got_flow import unwind_entry
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    Address,
    Limit,
    Offset,
    format_address,
    paginate_iter,
    resolve_address,
    resolve_function,
)
from re_mcp_ghidra.jump_tables import (
    EXACT_RULES,
    LABELS,
    Insn,
    Mem,
    NoMatch,
    Shape,
    in_runs,
    label_set,
    run_starts,
    through_pointer,
)
from re_mcp_ghidra.jump_tables import accepted as jt_accepted
from re_mcp_ghidra.jump_tables import match as jt_match
from re_mcp_ghidra.jump_tables import table_length as jt_table_length
from re_mcp_ghidra.jump_tables import with_base as jt_with_base
from re_mcp_ghidra.session import session


class SwitchCase(BaseModel):
    """A switch case entry."""

    case_values: list[int] = Field(description="Case values mapping to this target.")
    target: str = Field(description="Target address (hex).")


class GetSwitchInfoResult(BaseModel):
    """Switch table information at a computed jump."""

    address: str = Field(description="Switch instruction address (hex).")
    num_cases: int = Field(description="Number of switch cases.")
    cases: list[SwitchCase] = Field(description="Switch cases.")


class SwitchSummary(BaseModel):
    """Brief switch info."""

    address: str = Field(description="Switch instruction address (hex).")
    function: str = Field(description="Containing function name.")
    num_cases: int = Field(description="Number of reference targets.")


class SwitchOverrideResult(BaseModel):
    """A jump-table override written or cleared."""

    address: str = Field(description="The computed jump (hex).")
    function: str = Field(description="Function containing it.")
    targets: list[str] = Field(description="Its jump targets now, in case order.")
    removed: int = Field(description="Computed-jump references it had before.")
    override: bool = Field(description="An override is stored (false after clearing).")


def _computed_jump(insn) -> bool:
    flow = insn.getFlowType()
    return bool(flow.isComputed() and flow.isJump())


def _override_space(program, func, addr):
    """The override/jmp_<addr> namespace the decompiler reads an override from, or None."""
    from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415

    parent = HighFunction.findOverrideSpace(func)
    if parent is None:
        return None
    return HighFunction.findNamespace(program.getSymbolTable(), parent, f"jmp_{addr}")


def _override_cases(program, func, addr) -> list | None:
    """The stored override's destinations in case order (labels case_0, case_1, ...)."""
    space = _override_space(program, func, addr)
    if space is None:
        return None
    cases = []
    for sym in program.getSymbolTable().getSymbols(space):
        name = str(sym.getName())
        if name.startswith("case_") and name[5:].isdigit():
            cases.append((int(name[5:]), sym.getAddress()))
    return [a for _, a in sorted(cases, key=lambda c: c[0])] or None


def _clear_override(program, func, addr) -> None:
    """Delete the override's switch and case labels; the namespace too once empty.

    A display-format label (format_hex, 12.1+) is the user's and stays.
    """
    space = _override_space(program, func, addr)
    if space is None:
        return
    symtab = program.getSymbolTable()
    for sym in list(symtab.getSymbols(space)):
        name = str(sym.getName())
        if name == "switch" or name.startswith("case"):
            sym.delete()
    if not symtab.getSymbols(space).hasNext():
        space.getSymbol().delete()


def _new_override(func, addr, dests):
    """JumpTable override; 12.1 added a trailing display-format argument, kept as it was."""
    from ghidra.program.model.pcode import JumpTable  # noqa: PLC0415

    if hasattr(JumpTable, "getFormatOverride"):
        return JumpTable(addr, dests, True, JumpTable.getFormatOverride(func, addr))
    return JumpTable(addr, dests, True)


def _replace_targets(program, func, insn, dests: list, *, override: bool) -> int:
    """Make *dests* the computed jump's targets, inside the caller's transaction.

    Replaces its COMPUTED_JUMP references, clears any stored override and, with
    *override*, writes a new one; grows the function's body over the targets.
    Empty *dests* only clears. Returns how many references it had before.
    """
    from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415
    from ghidra.program.model.symbol import RefType, SourceType  # noqa: PLC0415
    from java.util import ArrayList  # noqa: PLC0415

    refs = program.getReferenceManager()
    addr = insn.getAddress()
    old = [r for r in insn.getReferencesFrom() if r.getReferenceType() == RefType.COMPUTED_JUMP]
    for ref in old:
        refs.delete(ref)
    _clear_override(program, func, addr)
    if dests:
        for dest in dests:
            insn.addOperandReference(0, dest, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED)
        if override:
            jdests = ArrayList()
            for dest in dests:
                jdests.add(dest)
            _new_override(func, addr, jdests).writeOverride(func)
        CreateFunctionCmd.fixupFunctionBody(program, func, job_monitor())
    return len(old)


# ---------------------------------------------------------------------------
# Relative jump tables (recover_jump_tables). The shape and length rules are pure,
# in re_mcp_ghidra.jump_tables; this part reads Ghidra instructions into them,
# checks each table entry and applies the targets. design.md "Relative jump tables".
# ---------------------------------------------------------------------------

_FLAG_REGISTERS = frozenset({"CF", "PF", "AF", "ZF", "SF", "OF", "NG", "ZR", "CY", "OV"})
_A64 = "AARCH64"
# Instructions walked back from a jump for its table load, base and bound.
_PATH_LIMIT = 64
# New code from one round's targets can hold more tables; ls needed one more round.
_MAX_ROUNDS = 4
# A case target farther than this from its jump is not one of its cases.
_MAX_SPAN = 1 << 20
_SAMPLE = 50
# drcov coverage is stored per label in this property map (tools/coverage.py).
_COVERAGE_MAP_PREFIX = "coverage:"
_DECOMPILE_TIMEOUT_S = 60
_OUTSIDE_ENTRY = "outside the jump's unwind entry"
_COLD_NAME = ".cold"  # GCC's suffix for a function's cold part
# Constant propagation follows every edge. ls's computed goto has 7,896 of them; python3.11's
# (248 jumps to 183 labels) ran out of Java heap.
_MAX_PROPAGATED_EDGES = 10_000
_POINTER_SIZE = 8
_PADDED_TO = 8  # the most a table is padded to
_ZERO_REGISTERS = frozenset({"wzr", "xzr"})
_CSEL = "CSEL"
# The relocation of a pointer in PIC data: x86-64 psABI table 4.9, AArch64 ELF ABI 5.7.
_R_RELATIVE = {"x86": 8, _A64: 1027}
_EH_FRAME_BLOCKS = frozenset({".eh_frame", "__eh_frame"})
# Instructions followed from a case to find what its code collides with.
_DECODE_LIMIT = 256


class JumpTableRow(BaseModel):
    """One jump table or computed goto found incomplete."""

    address: str = Field(description="The jump (hex).")
    function: str = Field(description="Its function.")
    table: str = Field(description="Table start, or the first label pointer (hex).")
    entries: int = Field(description="Entries taken.")
    length_rule: str = Field(
        description="bound, enum_fold, classes, mask, next_reference or labels."
    )
    rule_at: str | None = Field(description="Instruction that gave the length (hex).")
    refs_before: int = Field(description="Jump references it had before.")
    disassembled: int = Field(description="Targets made code.")
    override: bool = Field(description="Override written.")
    decompiler: str = Field(
        description="Before: recovered, not_recovered, over_read, failed, not_checked."
    )
    executed: int | None = Field(description="Targets the coverage label ran.")
    status: str = Field(description="applied or skipped.")
    reason: str = Field(default="", description="Why skipped, or where a guess was cut.")
    round: int = Field(description="Round that found it.")


class RecoverJumpTablesResult(BaseModel):
    supported: bool = Field(description="False unless x86-64 or AArch64.")
    note: str = Field(default="", description="Why unsupported.")
    scanned: int = Field(description="Jumps examined.")
    not_tables: int = Field(description="Of those, neither a relative table nor a computed goto.")
    complete: int = Field(description="Tables already complete.")
    applied: int = Field(description="Tables applied.")
    skipped: int = Field(description="Tables skipped (see reason).")
    overrides: int = Field(description="Overrides written.")
    disassembled: int = Field(description="Targets made code.")
    rounds: int = Field(description="Rounds that found tables.")
    items: list[JumpTableRow] = Field(description="Applied and skipped tables, by address.")
    total: int = Field(description="Items before limit.")
    has_more: bool = Field(description="More than limit.")
    executed_unreached: list[str] | None = Field(
        default=None,
        description=f"With label: executed blocks no flow reaches (first {_SAMPLE}).",
    )
    executed_unreached_count: int | None = Field(default=None, description="All of them.")
    failed_before: list[str] | None = Field(default=None, description="Did not decompile before.")
    decompiles_now: list[str] | None = Field(default=None, description="With verify: now do.")
    still_failing: list[str] | None = Field(default=None, description="With verify: still not.")


def _supported(program) -> bool:
    lang = program.getLanguage()
    known = str(lang.getProcessor()) in _R_RELATIVE and not lang.isBigEndian()
    return known and int(lang.getLanguageDescription().getSize()) == 64


def _is_a64(program) -> bool:
    return str(program.getLanguage().getProcessor()) == _A64


def _top(reg) -> str:
    while reg.getParentRegister() is not None:
        reg = reg.getParentRegister()
    return str(reg.getName())


def _signed64(v: int) -> int:
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >> 63 else v


def _add_terms(a: dict | None, b: dict | None, sign: int = 1) -> dict | None:
    if a is None or b is None:
        return None
    out = dict(a)
    for k, v in b.items():
        out[k] = out.get(k, 0) + sign * v
    return {k: v for k, v in out.items() if v or k is None}


def _scale(a: dict | None, c: dict | None) -> dict | None:
    if a is None or c is None or set(c) != {None}:
        return None
    return {k: v * c[None] for k, v in a.items()}


class _Pcode(NamedTuple):
    """What the p-code of one instruction does; the fields are those of Insn."""

    writes: frozenset[str]
    sets_flags: bool
    const: int | None
    mem: Mem | None
    values: dict[str, dict]
    loads: dict[str, tuple[int, bool]]
    exts: dict[str, tuple[int, bool]]


def _pcode_shape(program, ins) -> _Pcode:
    """Read the instruction's p-code.

    Each value is tracked as a sum of register terms and a constant, which is all
    an address computation or a LEA needs.
    """
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

    temps: dict[int, dict | None] = {}
    writes: set[str] = set()
    flags = False
    const = None
    mem = None
    values: dict[str, dict] = {}
    exts: dict[str, tuple[int, bool]] = {}
    # What was loaded into a temporary or a register: (size, sign-extended).
    loaded: dict[int, tuple[int, bool]] = {}
    loads: dict[str, tuple[int, bool]] = {}

    def term(vn) -> dict | None:
        if vn.isConstant():
            return {None: int(vn.getOffset())}
        if vn.isRegister():
            reg = program.getRegister(vn)
            return None if reg is None else {_top(reg): 1}
        if vn.isUnique():
            return temps.get(int(vn.getOffset()))
        return None

    conditional = False
    for op in ins.getPcode():
        code = op.getOpcode()
        conditional = conditional or code == PcodeOp.CBRANCH
        ins_ = [op.getInput(k) for k in range(op.getNumInputs())]
        if code in (PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT):
            value = term(ins_[0])
        elif code == PcodeOp.INT_ADD:
            value = _add_terms(term(ins_[0]), term(ins_[1]))
        elif code == PcodeOp.INT_SUB:
            value = _add_terms(term(ins_[0]), term(ins_[1]), -1)
        elif code == PcodeOp.INT_MULT:
            a, b = term(ins_[0]), term(ins_[1])
            value = _scale(a, b) if b is not None and set(b) == {None} else _scale(b, a)
        elif code == PcodeOp.INT_LEFT:
            b = term(ins_[1])
            shift = b[None] if b is not None and set(b) == {None} else -1
            value = _scale(term(ins_[0]), {None: 1 << shift}) if 0 <= shift < 64 else None
        else:
            value = None
        if conditional:  # a CSEL or CMOV: one of two values
            value = None
        if code == PcodeOp.LOAD and mem is None:
            mem = _mem(term(ins_[1]))
        if code in (PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT) and value is not None:
            regs = [k for k in value if k is not None]
            if len(regs) == 1 and value == {regs[0]: 1}:
                exts.setdefault(regs[0], (int(ins_[0].getSize()), code == PcodeOp.INT_SEXT))

        out = op.getOutput()
        if out is None:
            continue
        got = None
        if code == PcodeOp.LOAD:
            got = (int(out.getSize()), False)
        elif code in (PcodeOp.COPY, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT) and ins_[0].isUnique():
            got = loaded.get(int(ins_[0].getOffset()))
            if got is not None and code == PcodeOp.INT_SEXT:
                got = (got[0], True)
        if out.isUnique():
            loaded.pop(int(out.getOffset()), None)
            if got is not None:
                loaded[int(out.getOffset())] = got
            temps[int(out.getOffset())] = value
            continue
        if not out.isRegister():
            continue
        reg = program.getRegister(out)
        if reg is None:
            continue
        if str(reg.getName()) in _FLAG_REGISTERS:
            flags = True
            continue
        name = _top(reg)
        writes.add(name)
        values.pop(name, None)
        loads.pop(name, None)
        if got is not None:
            loads[name] = got
        if value is not None and set(value) == {None}:
            const = _signed64(value[None]) & ((1 << 64) - 1)
        elif value is not None:
            values[name] = {k: _signed64(v) for k, v in value.items()}
    return _Pcode(frozenset(writes), flags, const, mem, values, loads, exts)


def _mem(expr: dict | None) -> Mem | None:
    if expr is None:
        return None
    regs = [(k, v) for k, v in expr.items() if k is not None]
    disp = _signed64(expr.get(None, 0))
    if len(regs) == 1:
        reg, coef = regs[0]
        return Mem(base=reg, disp=disp) if coef == 1 else Mem(index=reg, scale=coef, disp=disp)
    if len(regs) == 2:
        (r1, c1), (r2, c2) = regs
        if c1 != 1 and c2 == 1:
            (r1, c1), (r2, c2) = (r2, c2), (r1, c1)
        if c1 == 1:
            return Mem(base=r1, index=r2, scale=c2, disp=disp)
    return None


def _to_insn(program, ins, edge: str) -> Insn:
    from ghidra.program.model.lang import OperandType  # noqa: PLC0415

    regs: list[str | None] = []
    sizes: list[int] = []
    imms: list[int | None] = []
    for k in range(ins.getNumOperands()):
        kind = ins.getOperandType(k)
        reg = ins.getRegister(k) if OperandType.isRegister(kind) else None
        if reg is not None and not OperandType.isDynamic(kind):
            regs.append(_top(reg))
            sizes.append(int(reg.getMinimumByteSize()))
        else:
            regs.append(None)
            sizes.append(0)
        if str(ins.getDefaultOperandRepresentation(k)) in _ZERO_REGISTERS:
            regs[-1] = jump_tables_a64.ZERO
        scalar = ins.getScalar(k) if OperandType.isScalar(kind) else None
        imms.append(None if scalar is None else int(scalar.getUnsignedValue()))
    pcode = _pcode_shape(program, ins)
    mnemonic = str(ins.getMnemonicString()).upper()
    return Insn(
        address=int(ins.getAddress().getOffset()),
        mnemonic=mnemonic,
        regs=tuple(regs),
        sizes=tuple(sizes),
        imms=tuple(imms),
        edge=edge,
        cond=str(ins.getDefaultOperandRepresentation(3)).upper() if mnemonic == _CSEL else "",
        **pcode._asdict(),
    )


def _predecessor(listing, refs, ins, ignore=lambda ref: False):
    """The one instruction that runs before *ins*, and how ("fall" / "taken"), or None.

    Stops where paths merge: a jump into an instruction its neighbour falls into,
    or more than one jump into it. A reference *ignore* is true for does not count.
    """
    addr = ins.getAddress()
    into = [
        r
        for r in refs.getReferencesTo(addr)
        if r.getReferenceType().isFlow() and not r.getReferenceType().isCall() and not ignore(r)
    ]
    prev = listing.getInstructionBefore(addr)
    falls = prev is not None and prev.getFallThrough() is not None
    falls = falls and prev.getFallThrough().equals(addr)
    if falls and not into:
        return prev, "fall"
    if not falls and len(into) == 1:
        src = listing.getInstructionAt(into[0].getFromAddress())
        if src is not None:
            return src, "taken"
    return None, None


def _path(program, jump, unwind: Frames) -> list[Insn]:
    listing = program.getListing()
    refs = program.getReferenceManager()
    path = [_to_insn(program, jump, "fall")]
    seen = {int(jump.getAddress().getOffset())}
    cur = jump

    def ignore(ref) -> bool:
        return _leftover(unwind, jump, ref)

    for _ in range(_PATH_LIMIT):
        prev, edge = _predecessor(listing, refs, cur, ignore)
        if prev is None or int(prev.getAddress().getOffset()) in seen:
            break
        seen.add(int(prev.getAddress().getOffset()))
        path.append(_to_insn(program, prev, edge))
        cur = prev
    return path


def _propagated_base(program, func, load_addr, reg_name: str, cache: dict) -> int | None:
    """The table base register's constant value at the load, by constant propagation.

    For a LEA hoisted out of a loop or set before a merge, where the path stops.
    """
    from ghidra.app.plugin.core.analysis import (  # noqa: PLC0415
        ConstantPropagationContextEvaluator,
    )
    from ghidra.program.util import SymbolicPropogator  # noqa: PLC0415

    if func is None:
        return None
    key = int(func.getEntryPoint().getOffset())
    if key not in cache and _computed_edges(program, func) > _MAX_PROPAGATED_EDGES:
        cache[key] = None
    prop = cache.get(key)
    if prop is None and key in cache:
        return None
    if prop is None:
        prop = SymbolicPropogator(program)
        evaluator = ConstantPropagationContextEvaluator(job_monitor(), True)
        prop.flowConstants(func.getEntryPoint(), func.getBody(), evaluator, False, job_monitor())
        cache[key] = prop
    reg = program.getRegister(reg_name)
    value = prop.getRegisterValue(load_addr, reg) if reg is not None else None
    if value is None or value.isRegisterRelativeValue():
        return None
    return int(value.getValue()) & ((1 << 64) - 1)


def _computed_edges(program, func) -> int:
    return sum(len(_computed_refs(ins)) for ins in _computed_jumps(program, func.getBody()))


def _unwind_frames(program) -> Frames:
    """The unwind entries of the program; empty without an .eh_frame."""
    import jpype  # noqa: PLC0415

    found = []
    for block in program.getMemory().getBlocks():
        if str(block.getName()) not in _EH_FRAME_BLOCKS or not block.isInitialized():
            continue
        if not block.getStart().isLoadedMemoryAddress():
            continue
        buf = jpype.JByte[int(block.getSize())]
        block.getBytes(block.getStart(), buf)
        found.append((bytes(buf), int(block.getStart().getOffset())))
    return Frames(found)


def _outside_entry(unwind: Frames, jump, target) -> bool:
    """Whether *target* lies outside the unwind entry *jump* is in (False if it has none)
    and outside its function's cold part.

    The compiler gives each function one entry, and one more to the cold part GCC splits
    off, so another one's code is not a case of this jump: none of the 1,284 tables in
    ls crosses its entry, and 14 in libc lead into the cold part.
    """
    at = int(jump.getAddress().getOffset())
    return unwind.covering(at) is not None and not unwind.one_function(at, int(target.getOffset()))


def _leftover(unwind: Frames, jump, ref) -> bool:
    """Whether *ref*, at code in *jump*'s function, comes from a table read past its end:
    a computed jump in another function's code, or *jump* itself."""
    src = ref.getFromAddress()
    return bool(ref.getReferenceType().isComputed()) and (
        src.equals(jump.getAddress()) or _outside_entry(unwind, jump, src)
    )


def _false_function(program, unwind: Frames, jump, owner, case) -> bool:
    """Whether *owner*, which holds *case*, is only a piece of *jump*'s function that
    analysis made a function of.

    It starts inside the jump's unwind entry but not at its start, or in the entry of
    the function's cold part, has an automatic name (or is called ``foo.cold`` by the
    symbol table, which settles it for foo) and no switch override, and nothing calls
    it, takes its address or jumps straight to it from another entry.
    """
    from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    entry = owner.getEntryPoint()
    at = int(entry.getOffset())
    own = unwind.covering(int(jump.getAddress().getOffset()))
    if own is None:
        return False
    source = owner.getSymbol().getSource()
    split_off = source == SourceType.IMPORTED and _COLD_NAME in str(owner.getName())
    parent = program.getFunctionManager().getFunctionContaining(jump.getAddress())
    ours = (
        split_off
        and parent is not None
        and str(owner.getName()).startswith(f"{parent.getName()}{_COLD_NAME}")
    )
    if not ours and _outside_entry(unwind, jump, case):
        return False
    piece = unwind.covering(int(case.getOffset()))
    if unwind.covering(at) != piece or (piece == own and at == own[0]):
        return False
    if source not in (SourceType.DEFAULT, SourceType.ANALYSIS) and not split_off:
        return False
    if owner.getSignatureSource() == SourceType.USER_DEFINED:
        return False
    if HighFunction.findOverrideSpace(owner) is not None:
        return False
    memory = program.getMemory()
    for ref in program.getReferenceManager().getReferencesTo(entry):
        kind = ref.getReferenceType()
        block = memory.getBlock(ref.getFromAddress())
        if block is not None and unwind_entry({str(block.getName())}):
            continue  # a cold part's own entry
        if not kind.isFlow() or kind.isCall() or kind.isIndirect():
            return False
        if not kind.isComputed() and unwind.covering(int(ref.getFromAddress().getOffset())) not in (
            own,
            piece,
        ):
            return False
    return True


def _overrun(unwind: Frames, jump, func, owner, case) -> tuple[int, int] | None:
    """The unwind entry of *case* when it is *func*'s, and *owner*'s body ran into it.

    Flow followed past a call that does not return ends up in whatever comes next
    (libc: from one cold part into fnmatch's). *func* must start where the jump's entry
    does, so that it is the function the entry describes.
    """
    own = unwind.covering(int(jump.getAddress().getOffset()))
    if own is None or func is None or int(func.getEntryPoint().getOffset()) != own[0]:
        return None
    piece = unwind.covering(int(case.getOffset()))
    if piece is None or _outside_entry(unwind, jump, case):
        return None
    start = unwind.covering(int(owner.getEntryPoint().getOffset()))
    return None if start is None or start in (own, piece) else piece


def _junk_run(program, unwind: Frames, jump, ins, jumps: set[int], cases: set[int]) -> tuple | None:
    """(first, last) address of the code *ins* belongs to, if nothing leads to it.

    Code decoded from a wrong address (a target since taken from another jump) stays
    in the listing and blocks the real case it overlaps. The run goes back over
    fallthroughs, up to a call (what follows a call that does not return is not its
    code), and on to where something else refers to it. None unless it is inside the
    jump's unwind entry, nothing refers to its instructions up to *ins* (a reference
    from *jump* counts only at one of *cases*, what its table says), and it holds
    none of *jumps*, the matched table jumps: a case Ghidra missed has no reference
    to it either, and those are the ones that would be lost.
    """
    if _outside_entry(unwind, jump, ins.getAddress()):
        return None
    if unwind.covering(int(jump.getAddress().getOffset())) is None:
        return None
    listing = program.getListing()
    refs = program.getReferenceManager()
    fm = program.getFunctionManager()

    def referred(at) -> bool:
        if int(at.getOffset()) in cases or fm.getFunctionAt(at) is not None:
            return True
        return any(not _leftover(unwind, jump, r) for r in refs.getReferencesTo(at))

    first = ins
    while True:
        if referred(first.getAddress()):
            return None
        prev = listing.getInstructionBefore(first.getAddress())
        if prev is None or prev.getFallThrough() is None or prev.getFlowType().isCall():
            break
        if not prev.getFallThrough().equals(first.getAddress()):
            break
        first = prev
    last = ins
    while last.getFallThrough() is not None:
        after = listing.getInstructionAt(last.getFallThrough())
        if after is None or referred(after.getAddress()):
            break
        last = after
    lo, hi = int(first.getAddress().getOffset()), int(last.getAddress().getOffset())
    if any(lo <= at <= hi for at in jumps):
        return None
    return first.getAddress(), last.getMaxAddress()


def _collision(program, target):
    """The first existing instruction the code at *target* overlaps, or None.

    Follows the fallthroughs of the true decode until it ends or meets existing
    code at an instruction start.
    """
    from ghidra.app.util import PseudoDisassembler  # noqa: PLC0415

    listing = program.getListing()
    pseudo = PseudoDisassembler(program)
    at = target
    for _ in range(_DECODE_LIMIT):
        here = listing.getInstructionContaining(at)
        if here is not None:
            return None if here.getAddress().equals(at) else here
        try:
            code = pseudo.disassemble(at)
        except Exception:
            return None
        if code is None:
            return None
        nxt = listing.getInstructionAfter(at)
        if nxt is not None and nxt.getAddress().subtract(at) < code.getLength():
            return nxt
        if not code.hasFallthrough():
            return None
        at = at.add(code.getLength())
    return None


def _clear_junk(program, unwind: Frames, jump, target, jumps: set[int], cases) -> tuple | None:
    """Clear the first junk code in *target*'s way; its (first, last), None without any."""
    ins = _collision(program, target)
    run = None if ins is None else _junk_run(program, unwind, jump, ins, jumps, cases)
    if run is None:
        return None
    first, last = run
    program.getListing().clearCodeUnits(first, last, False, job_monitor())
    return int(first.getOffset()), int(last.getOffset())


def _bad_target(
    program, target, jump, func, exact: bool, unwind: Frames, jumps=frozenset(), cases=frozenset()
) -> str | None:
    """Why *target* cannot be a case of *jump* in *func*, or None.

    A case inside another function's body is wrong. One at another function's
    entry is a case Ghidra made a function of (2 of 5,163 bounded-table targets in
    ls, both caseD_ labels), so it passes for an exact length only, or when the
    unwind table shows the function is false.
    """
    from ghidra.app.util import PseudoDisassembler  # noqa: PLC0415

    block = program.getMemory().getBlock(target)
    if block is None or not block.isExecute() or not block.isInitialized():
        return "not in executable memory"
    if abs(int(target.getOffset()) - int(jump.getAddress().getOffset())) > _MAX_SPAN:
        return "too far from the jump"
    if not exact and _outside_entry(unwind, jump, target):
        return _OUTSIDE_ENTRY
    owner = program.getFunctionManager().getFunctionContaining(target)
    other = owner is not None and func is not None and not owner.equals(func)
    if (
        other
        and not _false_function(program, unwind, jump, owner, target)
        and _overrun(unwind, jump, func, owner, target) is None
    ):
        if not owner.getEntryPoint().equals(target):
            return f"inside {owner.getName()}"
        if not exact:
            return f"at the entry of {owner.getName()}"
    listing = program.getListing()
    ins = listing.getInstructionContaining(target)
    if ins is not None:
        if ins.getAddress().equals(target):
            return None
        if _junk_run(program, unwind, jump, ins, jumps, cases) is None:
            return f"inside the instruction at {format_address(ins.getAddress().getOffset())}"
    if listing.getDefinedDataContaining(target) is not None:
        return "defined data"
    try:
        if PseudoDisassembler(program).disassemble(target) is None:
            return "does not decode"
    except Exception:
        return "does not decode"
    return None


def _holds_address(ins, offset: int) -> bool:
    """Whether *offset* is written in the instruction (absolute or RIP-relative)."""
    return any(
        (vn.isConstant() or vn.isAddress()) and int(vn.getOffset()) == offset
        for op in ins.getPcode()
        for vn in op.getInputs()
    )


def _next_reference(program, table, size: int, formed: list[int] | None) -> int | None:
    """The next address after *table* that something refers to as data.

    Two kinds of reference do not mark the next object and are passed over (both
    stopped real ls tables after one entry): a flow reference (Ghidra's own wrong
    switch guesses jump into tables), and one from an instruction that does not hold
    the address itself: constant propagation worked it out from a register, right for
    one path (the element a table load reads with a known index) or wrong altogether
    (LEA R12,[RDI + 0x50] "into" 0x800d03). On AArch64 no instruction holds an address
    whole, so those from code are *formed*, sorted. None past *size* bytes.
    """
    refs = program.getReferenceManager()
    listing = program.getListing()
    start = int(table.getOffset())
    end = start + size
    if formed is not None:
        k = bisect_right(formed, start)
        end = min(end, formed[k]) if k < len(formed) else end
    found = end if end < start + size else None
    it = refs.getReferenceDestinationIterator(table.add(1), True)
    while it.hasNext():
        dest = it.next()
        if int(dest.getOffset()) >= end:
            return found
        for ref in refs.getReferencesTo(dest):
            if ref.getReferenceType().isFlow():
                continue
            src = listing.getInstructionAt(ref.getFromAddress())
            if src is not None and (
                formed is not None or not _holds_address(src, int(dest.getOffset()))
            ):
                continue
            return int(dest.getOffset())
    return found


def _holds_code(block, unwind: Frames) -> bool:
    """Whether *block* is code. Linkers can put .rodata into the segment of .text, and
    Ghidra then calls it executable; only code has unwind entries."""
    if not block.isExecute() or not len(unwind):
        return bool(block.isExecute())
    return unwind.meets(int(block.getStart().getOffset()), int(block.getEnd().getOffset()) + 1)


def _formed_addresses(program, unwind: Frames) -> list[int] | None:
    """The addresses AArch64 code forms, sorted; None on x86-64."""
    import jpype  # noqa: PLC0415

    if not _is_a64(program):
        return None
    out: set[int] = set()
    for block in program.getMemory().getBlocks():
        if not _holds_code(block, unwind) or not block.isInitialized():
            continue
        cancel.check()
        buf = jpype.JByte[int(block.getSize())]
        block.getBytes(block.getStart(), buf)
        out |= jump_tables_a64.addresses(bytes(buf), int(block.getStart().getOffset()))
    return sorted(out)


def _next_base(bases: set[int], table: int) -> int | None:
    return min((b for b in bases if b > table), default=None)


def _earliest(*ends: int | None) -> int | None:
    return min((e for e in ends if e is not None), default=None)


def _data_pointers(program, unwind: Frames) -> dict[int, list[tuple[int, int]]]:
    """Pointers in data into the middle of an unwind entry, by the entry's start:
    (pointer's address, where it leads), sorted.

    The linker leaves a relocation for each in position-independent code; without any,
    every aligned word is looked at, and only those beside another one count: a table of
    labels is a run, and one stray word would spoil the whole set.
    """
    import jpype  # noqa: PLC0415

    relative = _R_RELATIVE[str(program.getLanguage().getProcessor())]
    held = {
        int(r.getAddress().getOffset())
        for r in program.getRelocationTable().getRelocations()
        if int(r.getType()) == relative
    }
    out: dict[int, list[tuple[int, int]]] = {}
    for block in program.getMemory().getBlocks():
        start = block.getStart()
        if _holds_code(block, unwind) or not block.isInitialized():
            continue
        if not start.isLoadedMemoryAddress():
            continue
        if unwind_entry({str(block.getName())}):
            continue
        cancel.check()
        buf = jpype.JByte[int(block.getSize())]
        block.getBytes(start, buf)
        first = int(start.getOffset())
        skip = -first % _POINTER_SIZE
        size = (len(buf) - skip) // _POINTER_SIZE * _POINTER_SIZE
        if size <= 0:
            continue
        words = memoryview(bytes(buf))[skip : skip + size].cast("Q")
        for k, value in enumerate(words):
            at = first + skip + k * _POINTER_SIZE
            if held and at not in held:
                continue
            own = unwind.covering(value)
            if own is not None and value != own[0]:
                out.setdefault(own[0], []).append((at, value))
    if held:
        return out
    return {start: run for start, found in out.items() if (run := in_runs(found))}


def _labels(unwind: Frames, jump, pointers, table: int | None = None) -> list[tuple[int, int]]:
    """The *pointers* a computed goto at *jump* can follow: those into its own entry, at
    the same stack state (a tail call through a pointer has popped its frame). With a
    *table* the jump indexes, only the unbroken run of them that starts there."""
    at = int(jump.getAddress().getOffset())
    own = unwind.covering(at)
    if own is None:
        return []
    state = unwind.row(at)
    found = [p for p in pointers.get(own[0], []) if state is not None and unwind.row(p[1]) == state]
    if table is None:
        return found
    by_address = dict(found)
    run = []
    while table in by_address:
        run.append((table, by_address[table]))
        table += _POINTER_SIZE
    return run


def _entry_target(program, jump, shape: Shape, k: int):
    """Where entry *k* of *shape*'s table leads; raises when it is not readable."""
    import jpype  # noqa: PLC0415

    memory = program.getMemory()
    at = jump.getAddress().getNewAddress(shape.table).add(k * shape.entry_size)
    if shape.origin_reg is None:
        return jump.getAddress().getNewAddress(shape.base).add(int(memory.getInt(at)))
    buf = jpype.JByte[shape.entry_size]
    if memory.getBytes(at, buf) != shape.entry_size:
        raise ValueError(f"{at} is not initialized")
    return jump.getAddress().getNewAddress(jump_tables_a64.target(shape, bytes(buf)))


def _padding(program, jump, shape: Shape, listed: list) -> int:
    """How many entries at the end of a guessed AArch64 table are only padding.

    A zero leads to the origin, which is right after the jump in GCC's code and need not
    be a case. If something else leads there, it is not one that would be lost.
    """
    targets = [None if t is None else int(t.getOffset()) for t in listed]
    count = jump_tables_a64.padding(shape, targets)
    if not count:
        return 0
    refs = program.getReferenceManager().getReferencesTo(_addr(program, shape.origin))
    reached = any(
        r.getReferenceType().isFlow() and not r.getFromAddress().equals(jump.getAddress())
        for r in refs
    )
    return count if reached else 0


def _read_table(
    program,
    jump,
    func,
    shape: Shape,
    unwind: Frames,
    bases: set[int],
    jumps: set[int],
    pointers,
    formed: list[int] | None,
):
    """(targets, first bad entry or None, its reason) for *shape*'s table.

    *bases* are the starts of the matched tables, *jumps* their jumps, *pointers* what
    _data_pointers found, *formed* what _formed_addresses did.
    """
    table = jump.getAddress().getNewAddress(shape.table)
    exact = shape.rule in EXACT_RULES
    listed = []
    if shape.rule == LABELS:
        indexed = shape.table if shape.index else None
        found = dict.fromkeys(label for _, label in _labels(unwind, jump, pointers, indexed))
        listed = [_addr(program, label) for label in found]
    else:
        end = _earliest(
            _next_reference(program, table, shape.cap * shape.entry_size, formed),
            _next_base(bases, shape.table),
        )
        for k in range(jt_table_length(shape, end)):
            try:
                listed.append(_entry_target(program, jump, shape, k))
            except Exception:
                listed.append(None)
        if not exact and shape.origin_reg is not None:
            listed = listed[: len(listed) - _padding(program, jump, shape, listed)]
    cases = {int(t.getOffset()) for t in listed if t is not None}
    targets = []
    valid = []
    reasons = []
    for target in listed:
        reason = "unreadable entry"
        if target is not None:
            reason = _bad_target(program, target, jump, func, exact, unwind, jumps, cases)
        targets.append(target)
        valid.append(reason is None)
        reasons.append(reason)
        if reason is not None:
            break
    take, bad = jt_accepted(valid, shape.rule)
    return targets[:take], bad, (reasons[bad] if bad is not None else "")


def _stopped_at(program, target):
    """Where the disassembly of the case at *target* stopped short, or None.

    An earlier wrong decode can leave the case's first instruction with code
    missing further on (ls 0x2a1428: after five instructions).
    """
    listing = program.getListing()
    at = target
    for _ in range(_DECODE_LIMIT):
        ins = listing.getInstructionAt(at)
        if ins is None:
            return at
        at = ins.getFallThrough()
        # After a call there can rightly be nothing: it may not return.
        if at is None or ins.getFlowType().isCall():
            return None
    return None


class _Made(NamedTuple):
    """What _make_code did for one table."""

    entries: int  # how many entries the table has after all
    lost: int | None  # the first of them that could not be made code
    targets: set[int]  # offsets of the targets made code
    cleared: list[tuple[int, int]]  # first and last address of the junk code cleared


def _length_proven(
    program, unwind: Frames, jump, shape: Shape, entries: int, bounds: set[int]
) -> bool:
    """Whether the word after *entries* cannot be one more entry: it leads out of the
    jump's unwind entry, or something else (one of *bounds*) starts there or after
    padding. Then a target the table does not list is a leftover."""
    try:
        after = _entry_target(program, jump, shape, entries)
        end = shape.table + entries * shape.entry_size
        while end not in bounds and shape.origin_reg is not None:
            if int(after.getOffset()) != shape.origin or end % _PADDED_TO == 0:
                break  # not padding
            entries += 1
            end += shape.entry_size
            after = _entry_target(program, jump, shape, entries)
    except Exception:
        return False
    if end in bounds:
        return True
    return _outside_entry(unwind, jump, after)


def _make_code(
    program, unwind: Frames, jump, shape: Shape, targets, body, bases, jumps, formed
) -> _Made:
    """Make *targets* code one by one, in table order, following flow.

    A guessed table is measured again after every one: the next table's LEA may only
    become code with this one's cases (fixture mixed: a bounded switch runs after the
    unbounded one's cases). Entries past the end point into the middle of real code,
    so none may be disassembled, or have code cleared for it, before that is known.
    """
    from ghidra.app.cmd.disassemble import DisassembleCommand  # noqa: PLC0415

    listing = program.getListing()
    exact = shape.rule in EXACT_RULES
    table = jump.getAddress().getNewAddress(shape.table)
    size = shape.cap * shape.entry_size
    end = None
    if not exact:
        end = _earliest(
            _next_reference(program, table, size, formed),
            _next_base(bases, shape.table),
            None if formed is not None else _constant_into(program, body, shape.table, size),
        )

    def entries() -> int:
        return len(targets) if exact else min(len(targets), jt_table_length(shape, end))

    made: set[int] = set()
    cleared: list[tuple[int, int]] = []
    cases = {int(t.getOffset()) for t in targets}
    k = 0
    seen = 0
    while True:
        if k >= entries():
            # Junk can be kept by a reference from junk cleared after it (ls 0x2a1439).
            if len(cleared) == seen:
                break
            k, seen = 0, len(cleared)
        at = _stopped_at(program, targets[k])
        if at is None:
            k += 1
            continue
        while run := _clear_junk(program, unwind, jump, at, jumps, cases):
            cleared.append(run)
        if listing.getInstructionContaining(at) is not None and at.equals(targets[k]):
            return _Made(entries(), k, made, cleared)
        cmd = DisassembleCommand(at, None, True)
        cmd.applyTo(program, job_monitor())
        new = cmd.getDisassembledAddressSet()
        if listing.getInstructionAt(at) is None:
            # Past the first instruction the case itself is there: not a lost entry.
            if at.equals(targets[k]):
                return _Made(entries(), k, made, cleared)
            k += 1
            continue
        made.add(int(targets[k].getOffset()))
        # On AArch64 *formed* covers the code not disassembled yet as well.
        if new is not None and not exact and formed is None:
            end = _earliest(end, _constant_into(program, new, shape.table, size))
    return _Made(entries(), None, made, cleared)


def _wrong_owners(program, unwind: Frames, jump, func, targets) -> list[tuple]:
    """The functions holding *targets* that the unwind table says are *func*'s, *jump*'s
    function: (function, None) when it is only a piece of it, else with the unwind
    entry its body ran into."""
    fm = program.getFunctionManager()
    found = {}
    for target in targets:
        owner = fm.getFunctionContaining(target)
        if owner is None or owner.equals(func):
            continue
        piece = None
        if not _false_function(program, unwind, jump, owner, target):
            piece = _overrun(unwind, jump, func, owner, target)
            if piece is None:
                continue
        found[int(owner.getEntryPoint().getOffset()), piece] = (owner, piece)
    return list(found.values())


def _take_back(program, owners: list[tuple]) -> list[str]:
    """Give the code of _wrong_owners' *owners* free; what was done, for the row."""
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    notes = []
    for owner, piece in owners:
        name = str(owner.getName())
        if piece is None:
            program.getFunctionManager().removeFunction(owner.getEntryPoint())
            notes.append(f"removed false function {name}")
            continue
        code = AddressSet(_addr(program, piece[0]), _addr(program, piece[1] - 1))
        owner.setBody(owner.getBody().subtract(code))
        notes.append(f"took {format_address(piece[0])} out of {name}, which ran into it")
    return notes


def _constant_into(program, code, table: int, size: int) -> int | None:
    """The lowest address in (table, table + size) that code in *code* writes
    as a constant (a LEA of the next table).

    Disassembly alone creates no data references (analysis does), so the next table
    a new LEA points at is invisible to _next_reference; the function's own body is
    included, so a second run sees the LEA the first one made code.
    """
    end = table + size
    best = None
    it = program.getListing().getInstructions(code, True)
    while it.hasNext():
        const = _pcode_shape(program, it.next()).const
        if const is not None and table < const < end and (best is None or const < best):
            best = const
    return best


def _dropped(program, ins, func, known, targets, unwind: Frames) -> list:
    """Good targets the jump already has that *targets* leaves out.

    One in another unwind entry is not good, whatever Ghidra read there.

    From a guessed length they mean the guess is short, so the table is left alone.
    """
    want = {int(t.getOffset()) for t in targets}
    return [
        a
        for a in known
        if int(a.getOffset()) not in want
        and not _outside_entry(unwind, ins, a)
        and _bad_target(program, a, ins, func, True, unwind) is None
    ]


def _computed_refs(ins) -> list:
    from ghidra.program.model.symbol import RefType  # noqa: PLC0415

    return [
        r.getToAddress()
        for r in ins.getReferencesFrom()
        if r.getReferenceType() == RefType.COMPUTED_JUMP
    ]


def _computed_jumps(program, view):
    it = program.getListing().getInstructions(view, True)
    while it.hasNext():
        ins = it.next()
        if _computed_jump(ins) and ins.getNumOperands() == 1:
            yield ins


def _through_register(ins) -> bool:
    from ghidra.program.model.lang import OperandType  # noqa: PLC0415

    kind = ins.getOperandType(0)
    return OperandType.isRegister(kind) and not OperandType.isDynamic(kind)


def _decompiled_tables(res) -> dict[int, list[int]]:
    """Switches the decompiler recovered in one function: jump offset -> case offsets.

    Without the default, which getCases() lists last and getLabelValues() leaves out:
    it is not a table entry, and a tail jump there puts it in another function.
    """
    out: dict[int, list[int]] = {}
    for table in res.getHighFunction().getJumpTables():
        cases = [int(a.getOffset()) for a in table.getCases()]
        labels = len(table.getLabelValues())
        out[int(table.getSwitchAddress().getOffset())] = cases[:labels] if labels else cases
    return out


def _over_read(program, ins, func, cases: list[int], targets, unwind: Frames) -> bool:
    """Whether the decompiler read past the table's end: a case that is not one of
    *targets* and cannot be a case of this jump (data, another function's code)."""
    extra = set(cases) - {int(t.getOffset()) for t in targets}
    return any(
        _bad_target(program, _addr(program, c), ins, func, False, unwind) is not None for c in extra
    )


def _executed_unreached(program, covered, view) -> list[str]:
    """Starts of covered ranges in *view* that no instruction or flow reaches."""
    listing = program.getListing()
    refs = program.getReferenceManager()
    fm = program.getFunctionManager()
    out = []
    for rng in covered.intersect(view).getAddressRanges():
        start = rng.getMinAddress()
        if fm.getFunctionAt(start) is not None:
            continue
        ins = listing.getInstructionAt(start)
        if ins is not None:
            prev, _ = _predecessor(listing, refs, ins)
            reached = prev is not None or any(
                r.getReferenceType().isFlow() for r in refs.getReferencesTo(start)
            )
            if reached:
                continue
        out.append(format_address(start.getOffset()))
    return out


def _addr(program, offset: int):
    return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset)


def _row(ins, func, shape: Shape, round_: int, **kw) -> dict:
    row = {
        "address": format_address(ins.getAddress().getOffset()),
        "function": str(func.getName()) if func is not None else "",
        "table": format_address(shape.table) if shape.table is not None else "",
        "entries": 0,
        "length_rule": shape.rule,
        "rule_at": format_address(shape.rule_at) if shape.rule_at is not None else None,
        "refs_before": len(_computed_refs(ins)),
        "disassembled": 0,
        "override": False,
        "decompiler": "not_checked",
        "executed": None,
        "status": "skipped",
        "reason": "",
        "round": round_,
    }
    row.update(kw)
    return row


def _scan(
    program, view, handled: set, stats: dict, prop_cache: dict, unwind: Frames, pointers
) -> list:
    """Matched tables and computed gotos among the jumps in *view* not handled yet."""
    fm = program.getFunctionManager()
    found = []
    for ins in _computed_jumps(program, view):
        cancel.check()
        key = int(ins.getAddress().getOffset())
        if key in handled:
            continue
        labels = _labels(unwind, ins, pointers)
        # A jump through memory can only be a computed goto; most are virtual calls.
        if not labels and not _through_register(ins):
            continue
        handled.add(key)
        stats["scanned"] += 1
        path = _path(program, ins, unwind)
        func = fm.getFunctionContaining(ins.getAddress())
        shape = _match(program, func, path, labels, prop_cache)
        if isinstance(shape, NoMatch):
            stats["not_tables"] += 1
            continue
        found.append((ins, func, shape))
    return found


def _match(program, func, path: list[Insn], labels, prop_cache: dict) -> Shape | NoMatch:
    """The table or computed goto at the jump ``path[0]``, its registers' values filled
    in from the function where the path does not give them."""
    key = path[0].address

    def value(at: int, reg: str) -> int | None:
        return _propagated_base(program, func, _addr(program, at), reg, prop_cache)

    if _is_a64(program):
        shape = jump_tables_a64.match(path, _reader(program), value)
        if not isinstance(shape, NoMatch):
            return shape
        indexed = jump_tables_a64.pointer_table(path, value) if labels else None
        if indexed is not None:
            if indexed.table in dict(labels):
                return indexed
            if indexed.table is not None or len(run_starts(labels)) > 1:
                return NoMatch(key, "not known which of the function's label tables")
        through = jump_tables_a64.through_pointer(path)
    else:
        shape = jt_match(path)
        through = through_pointer(path)
    if isinstance(shape, NoMatch):
        return label_set(key, labels) if labels and through else shape
    if shape.base is None:
        base = value(shape.load, shape.base_reg)
        if base is not None:
            shape = jt_with_base(shape, base)
    return shape


def _reader(program):
    """Reads initialized memory: (offset, size) -> bytes, or None."""
    import jpype  # noqa: PLC0415

    def read(offset: int, size: int) -> bytes | None:
        buf = jpype.JByte[size]
        try:
            got = program.getMemory().getBytes(_addr(program, offset), buf)
        except Exception:
            return None
        return bytes(buf) if got == size else None

    return read


def _override_complete(
    program, complete: list[tuple], round_: int, unwind: Frames, rows: list[dict]
) -> list:
    """Override the tables in *complete* that the decompiler misses or reads too far.

    Their references are right by now, but the decompiler ignores references and
    measures an unbounded table itself: on ls it took the next table's entries for
    cases and decompiled other functions' code into the switch. Writes only the
    override; an existing one is left alone, and so is a jump the decompiler does not
    reach (an override for one kills its process). Of a computed goto's jumps only one
    in a function gets one: it reaches every label already, and all of them (94 jumps
    with 84 labels in ls) keep the decompiler busy for minutes. *complete* holds (jump, shape,
    targets, its row if this run applied it); *rows* gets the others' rows. Returns
    the functions it changed.
    """
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415
    from java.util import ArrayList  # noqa: PLC0415

    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    fm = program.getFunctionManager()
    held: dict[int, list[tuple]] = {}
    funcs = {}
    goto_done: set[int] = set()
    for ins, shape, targets, row in complete:
        func = fm.getFunctionContaining(ins.getAddress())
        if func is None:
            continue
        entry = int(func.getEntryPoint().getOffset())
        if _override_cases(program, func, ins.getAddress()) is not None:
            if shape.rule == LABELS:
                goto_done.add(entry)
            continue
        funcs[entry] = func
        held.setdefault(entry, []).append((ins, shape, targets, row))
    for entry in goto_done & set(held):
        if all(shape.rule == LABELS for _, shape, _, _ in held[entry]):
            del held[entry], funcs[entry]
    if not funcs:
        return []

    def read(res) -> tuple[dict[int, list[int]], set[int]]:
        """(recovered tables, jumps the decompiler reached and made a call)."""
        missed = set()
        for ins, *_ in held[int(res.getFunction().getEntryPoint().getOffset())]:
            ops = res.getHighFunction().getPcodeOps(ins.getAddress())
            if any(op.getOpcode() == PcodeOp.CALLIND for op in ops):
                missed.add(int(ins.getAddress().getOffset()))
        return _decompiled_tables(res), missed

    changed = []
    for entry, res in decompile_many(list(funcs.values()), _DECOMPILE_TIMEOUT_S, read).items():
        func = funcs[entry]
        for ins, shape, targets, row in held[entry]:
            cancel.check()
            if shape.rule == LABELS and entry in goto_done:
                continue
            if res.text is None:
                state = "failed"
            else:
                tables, missed = res.text
                jump = int(ins.getAddress().getOffset())
                if jump in missed:
                    state = "not_recovered"
                elif _over_read(program, ins, func, tables.get(jump, []), targets, unwind):
                    state = "over_read"
                else:
                    continue
            dests = ArrayList()
            for target in targets:
                dests.add(target)
            _new_override(func, ins.getAddress(), dests).writeOverride(func)
            if shape.rule == LABELS:
                goto_done.add(entry)
            if func not in changed:
                changed.append(func)
            if row is not None:
                row["override"] = True
                if row["decompiler"] in ("recovered", "not_checked"):
                    row["decompiler"] = state
                continue
            rows.append(
                _row(
                    ins,
                    func,
                    shape,
                    round_,
                    entries=len(targets),
                    decompiler=state,
                    override=True,
                    status="applied",
                )
            )
    return changed


def _recover(program, scope_func, override: str, covered, verify: bool) -> dict:
    """recover_jump_tables' work, inside the caller's transaction."""
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    fm = program.getFunctionManager()
    stats = {"scanned": 0, "not_tables": 0, "complete": 0}
    rows: list[dict] = []
    handled: set[int] = set()
    touched: set[int] = set()
    failed_before: set[int] = set()
    prop_cache: dict = {}
    complete: list[tuple] = []
    unwind = _unwind_frames(program)
    pointers = _data_pointers(program, unwind)
    formed = _formed_addresses(program, unwind)
    # Starts of the tables matched so far: each ends the one before it.
    bases: set[int] = set()
    table_jumps: set[int] = set()
    known_ends = frozenset(formed or ())
    # Tables whose jump is in no function: another table's cases can bring it into one.
    homeless: dict[int, dict] = {}
    disassembled = 0
    rounds = 0

    def view():
        if scope_func is not None:
            return scope_func.getBody()
        if rounds == 1:
            return program.getMemory().getExecuteSet()
        out = AddressSet()
        for entry in touched:
            func = fm.getFunctionAt(_addr(program, entry))
            if func is not None:
                out.add(func.getBody())
        return out

    while rounds < _MAX_ROUNDS:
        rounds += 1
        work = []
        prop_cache.clear()  # the functions the last round changed have grown
        found = _scan(program, view(), handled, stats, prop_cache, unwind, pointers)
        bases |= {shape.table for _, _, shape in found if shape.table is not None}
        table_jumps |= {shape.jump for _, _, shape in found}
        ends = known_ends | bases if formed is not None else known_ends
        for ins, func, shape in found:
            if not shape.resolved:
                rows.append(_row(ins, func, shape, rounds, reason="table base is not a constant"))
                continue
            targets, bad, why = _read_table(
                program, ins, func, shape, unwind, bases, table_jumps, pointers, formed
            )
            if not targets:
                rows.append(_row(ins, func, shape, rounds, reason=f"entry {bad}: {why}"))
                continue
            homeless.pop(shape.jump, None)
            if func is None:
                homeless[shape.jump] = _row(
                    ins,
                    func,
                    shape,
                    rounds,
                    entries=len(targets),
                    reason="not in a function: create_function first",
                )
                handled.discard(shape.jump)
                stats["scanned"] -= 1
                continue
            known = _computed_refs(ins)
            have = [int(a.getOffset()) for a in known]
            want = [int(a.getOffset()) for a in targets]
            same = sorted(set(have)) == sorted(set(want)) and len(have) == len(set(want))
            whole = not _wrong_owners(program, unwind, ins, func, targets)
            if same and whole and all(_stopped_at(program, t) is None for t in targets):
                stats["complete"] += 1
                complete.append((ins, shape, targets, None))
                continue
            dropped = _dropped(program, ins, func, known, targets, unwind)
            proven = shape.rule in EXACT_RULES or _length_proven(
                program, unwind, ins, shape, len(targets), ends
            )
            if dropped and not proven:
                rows.append(
                    _row(
                        ins,
                        func,
                        shape,
                        rounds,
                        entries=len(targets),
                        reason=f"would drop {format_address(dropped[0].getOffset())}, a target "
                        "it already has",
                    )
                )
                continue
            ended = f"ends at entry {bad}: {why}" if bad is not None else ""
            work.append((ins, func, shape, targets, ended))
        if not work:
            break

        decompiled: dict[int, dict[int, list[int]] | None] = {}
        if override == "auto" or verify:
            funcs = {int(f.getEntryPoint().getOffset()): f for _, f, *_ in work}
            for entry, res in decompile_many(
                list(funcs.values()), _DECOMPILE_TIMEOUT_S, _decompiled_tables
            ).items():
                decompiled[entry] = res.text
                if res.text is None:
                    failed_before.add(entry)

        for ins, _, shape, table_targets, ended in work:
            cancel.check()
            targets = table_targets
            # An earlier table's body fixup can move this jump to another function.
            func = fm.getFunctionContaining(ins.getAddress())
            if func is None:  # the next round looks again: another table can take it in
                homeless[shape.jump] = _row(
                    ins,
                    func,
                    shape,
                    rounds,
                    entries=len(table_targets),
                    reason="no longer in a function after an earlier fixup",
                )
                handled.discard(shape.jump)
                stats["scanned"] -= 1
                continue
            entry = int(func.getEntryPoint().getOffset())
            jump = int(ins.getAddress().getOffset())
            exact = shape.rule in EXACT_RULES
            result = _make_code(
                program, unwind, ins, shape, targets, func.getBody(), bases, table_jumps, formed
            )
            made, lost = result.targets, result.lost
            disassembled += len(made)
            notes = [
                f"cleared junk code {format_address(first)}-{format_address(last)}"
                for first, last in result.cleared
            ]
            # A jump there was judged by the wrong code before it: look at it again.
            handled -= {
                at for at in handled for first, last in result.cleared if first <= at <= last
            }
            cut = ended
            if lost is None and result.entries < len(targets):
                cut = f"cut at entry {result.entries}: the next table starts there"
                targets = targets[: result.entries]
            if lost is not None:
                where = format_address(targets[lost].getOffset())
                short = f"entry {lost}: {where} is not an instruction start after disassembly"
                if exact or lost == 0:
                    rows.append(
                        _row(
                            ins,
                            func,
                            shape,
                            rounds,
                            entries=len(targets),
                            disassembled=len(made),
                            reason="; ".join([short, *notes]),
                        )
                    )
                    continue
                cut = f"cut at {short}"
                targets = targets[:lost]
            if len(targets) < len(table_targets):
                dropped = _dropped(program, ins, func, _computed_refs(ins), targets, unwind)
                if dropped:
                    rows.append(
                        _row(
                            ins,
                            func,
                            shape,
                            rounds,
                            entries=len(targets),
                            disassembled=len(made),
                            reason=f"{cut}, which would drop "
                            f"{format_address(dropped[0].getOffset())}, a target it already has",
                        )
                    )
                    continue
            if entry not in decompiled:
                state = "not_checked"
            elif decompiled[entry] is None:
                state = "failed"
            elif jump not in decompiled[entry]:
                state = "not_recovered"
            elif _over_read(program, ins, func, decompiled[entry][jump], targets, unwind):
                state = "over_read"
            else:
                state = "recovered"
            # With auto, _override_complete decides once every table is right: an
            # override numbers the cases by entry, so one the decompiler does not need
            # costs their real values (mixed: case 0..9 for 'a'..'j').
            write = override == "always"
            # A cut table can come out as what the jump already has (a second run). If its
            # code changed all the same, the function still has to take that in.
            have = sorted({int(a.getOffset()) for a in _computed_refs(ins)})
            untouched = not made and not result.cleared
            if (
                untouched
                and not _wrong_owners(program, unwind, ins, func, targets)
                and have == sorted({int(t.getOffset()) for t in targets})
                and (
                    not write
                    or [
                        int(a.getOffset())
                        for a in _override_cases(program, func, ins.getAddress()) or []
                    ]
                    == [int(t.getOffset()) for t in targets]
                )
            ):
                if lost is None:
                    stats["complete"] += 1
                    complete.append((ins, shape, targets, None))
                else:  # short, and nothing here can make it longer: say so
                    rows.append(_row(ins, func, shape, rounds, entries=len(targets), reason=cut))
                continue
            notes += _take_back(program, _wrong_owners(program, unwind, ins, func, targets))
            row = _row(
                ins,
                func,
                shape,
                rounds,
                entries=len(targets),
                decompiler=state,
                reason="; ".join([cut, *notes] if cut else notes),
            )
            _replace_targets(program, func, ins, targets, override=write)
            touched.add(entry)
            row.update(
                disassembled=len({int(t.getOffset()) for t in targets} & made),
                override=write,
                status="applied",
            )
            if covered is not None:
                row["executed"] = len({int(t.getOffset()) for t in targets if covered.contains(t)})
            rows.append(row)
            if not write:
                complete.append((ins, shape, targets, row))

    rows += homeless.values()
    stats["scanned"] += len(homeless)

    # Overrides are decided on what the decompiler makes of the tables now. One makes
    # code reachable that can hold another table to check.
    pending = complete if override == "auto" else []
    while pending:
        changed = _override_complete(program, pending, rounds, unwind, rows)
        pending = [c for c in pending if fm.getFunctionContaining(c[0].getAddress()) in changed]

    out = {
        **stats,
        "applied": sum(1 for r in rows if r["status"] == "applied"),
        "skipped": sum(1 for r in rows if r["status"] == "skipped"),
        "overrides": sum(1 for r in rows if r["override"]),
        "disassembled": disassembled,
        "rounds": max((r["round"] for r in rows), default=0),
        "rows": sorted(rows, key=lambda r: int(r["address"], 16)),
    }
    if override == "auto" or verify:
        out["failed_before"] = sorted(failed_before)
    if verify and failed_before:
        funcs = [fm.getFunctionAt(_addr(program, e)) for e in sorted(failed_before)]
        after = decompile_many(
            [f for f in funcs if f is not None], _DECOMPILE_TIMEOUT_S, _decompiled_tables
        )
        out["decompiles_now"] = sorted(e for e, r in after.items() if r.text is not None)
        out["still_failing"] = sorted(e for e, r in after.items() if r.text is None)
    elif verify:
        out["decompiles_now"] = []
        out["still_failing"] = []
    if covered is not None:
        if scope_func is not None:
            body = scope_func.getBody()
            area = AddressSet(body.getMinAddress(), body.getMaxAddress())
        else:
            area = program.getMemory().getExecuteSet()
        out["unreached"] = _executed_unreached(program, covered, area)
    return out


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def get_switch_info(address: Address) -> GetSwitchInfoResult:
        """Get switch/jump table structure at a computed jump instruction.

        Examines the instruction at the given address for a computed jump
        (indirect jump) and returns the reference targets that form the
        switch table.

        Args:
            address: Address of the switch/indirect jump instruction.
        """
        program = session.program
        listing = program.getListing()
        ref_mgr = program.getReferenceManager()
        addr = resolve_address(address)

        insn = listing.getInstructionAt(addr)
        if insn is None:
            raise GhidraError(
                f"No instruction at {format_address(addr.getOffset())}",
                error_type="NotFound",
            )

        # Check if this instruction has a computed jump flow type
        flow = insn.getFlowType()
        if not flow.isComputed() or not flow.isJump():
            raise GhidraError(
                f"Instruction at {format_address(addr.getOffset())} is not a computed jump",
                error_type="NotFound",
            )

        # Collect reference targets from this instruction
        refs = ref_mgr.getReferencesFrom(addr)
        targets: dict[int, list[int]] = {}
        for ref in refs:
            to_addr = ref.getToAddress()
            offset = to_addr.getOffset()
            # Group by target address; case values are not directly available
            # in Ghidra's reference model, so we use sequential indices
            if offset not in targets:
                targets[offset] = []

        cases = []
        for i, (target_offset, _) in enumerate(sorted(targets.items())):
            cases.append(
                SwitchCase(
                    case_values=[i],
                    target=format_address(target_offset),
                )
            )

        return GetSwitchInfoResult(
            address=format_address(addr.getOffset()),
            num_cases=len(cases),
            cases=cases,
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def list_switches(
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Scan every function for computed-jump instructions (switch/jump tables), paginated.

        Slow on large binaries; use get_switch_info on one returned address to list its
        targets. Returns items (each with address, function, num_cases = reference
        targets), total, offset, limit and has_more.
        """
        program = session.program
        listing = program.getListing()
        func_mgr = program.getFunctionManager()
        ref_mgr = program.getReferenceManager()

        def _gen():
            func_iter = func_mgr.getFunctions(True)
            while func_iter.hasNext():
                func = func_iter.next()
                body = func.getBody()
                insn_iter = listing.getInstructions(body, True)
                while insn_iter.hasNext():
                    insn = insn_iter.next()
                    flow = insn.getFlowType()
                    if flow.isComputed() and flow.isJump():
                        addr = insn.getAddress()
                        refs = ref_mgr.getReferencesFrom(addr)
                        num_targets = sum(1 for _ in refs)
                        yield SwitchSummary(
                            address=format_address(addr.getOffset()),
                            function=func.getName(),
                            num_cases=num_targets,
                        ).model_dump()

        return paginate_iter(_gen(), offset, limit)

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def set_switch_override(
        address: Annotated[
            str,
            Field(
                description=(
                    'The computed jump instruction (jmp rax, br x8, ...). Example: "0x401a2c"'
                )
            ),
        ],
        targets: Annotated[
            list[str],
            Field(
                description=(
                    "Every case's destination, in case order (case 0 first); each must "
                    "be an instruction. [] removes the override. "
                    'Example: ["0x401a40", "0x401a58", "0x401a70"]'
                ),
                examples=[["0x401a40", "0x401a58", "0x401a70"]],
            ),
        ],
    ) -> SwitchOverrideResult:
        """Tell the decompiler where a computed jump goes when it cannot work it out.

        Use when decompile_function shows "Could not recover jumptable" or a
        switch with wrong or missing cases. Replaces the jump's computed-jump
        references with targets, stores a jump-table override the decompiler
        reads (Ghidra's SwitchOverride script does the same), and grows the
        function's body over the targets. Returns {address, function, targets,
        removed, override}; decompile_function then shows the switch.
        """
        from ghidra.program.model.symbol import RefType  # noqa: PLC0415

        program = session.program
        listing = program.getListing()
        addr = resolve_address(address)
        where = format_address(addr.getOffset())
        insn = listing.getInstructionAt(addr)
        if insn is None or not _computed_jump(insn):
            raise GhidraError(
                f"No computed jump at {where}. list_switches lists them.",
                error_type="InvalidArguments",
            )
        func = program.getFunctionManager().getFunctionContaining(addr)
        if func is None:
            raise GhidraError(
                f"{where} is not in a function: create_function first.", error_type="NotFound"
            )
        dests = []
        for target in targets:
            dest = resolve_address(target)
            if listing.getInstructionAt(dest) is None:
                raise GhidraError(
                    f"No instruction at target {format_address(dest.getOffset())}: "
                    "disassemble_at it first.",
                    error_type="InvalidArguments",
                )
            dests.append(dest)

        tx_id = program.startTransaction("Set switch override")
        try:
            removed = _replace_targets(program, func, insn, dests, override=True)
            program.endTransaction(tx_id, True)
        except GhidraError:
            program.endTransaction(tx_id, False)
            raise
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(
                f"Could not set the override at {where}: {e}", error_type="InvalidArguments"
            ) from e

        cases = _override_cases(program, func, addr)
        if cases is None:
            cases = [
                r.getToAddress()
                for r in insn.getReferencesFrom()
                if r.getReferenceType() == RefType.COMPUTED_JUMP
            ]
        return SwitchOverrideResult(
            address=where,
            function=str(func.getName()),
            targets=[format_address(a.getOffset()) for a in cases],
            removed=removed,
            override=_override_cases(program, func, addr) is not None,
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def recover_jump_tables(
        function: Annotated[
            str,
            Field(
                description="Only the jumps in this function (address or name); "
                'empty scans the whole program. Example: "FUN_00335e80"'
            ),
        ] = "",
        override: Annotated[
            Literal["auto", "always", "never"],
            Field(
                description="When to write a decompiler override: auto decompiles each "
                "affected function and overrides the jumps it misses or over-reads (all if "
                "it fails; one per computed goto); always; never. "
                'Example: "auto"'
            ),
        ] = "auto",
        label: Annotated[
            str,
            Field(
                description="Coverage label (import_coverage): counts each table's "
                'executed targets, lists executed blocks still unreached. Example: "run-a"'
            ),
        ] = "",
        verify: Annotated[
            bool,
            Field(
                description="Decompile the functions that failed before again afterwards "
                "and report which decompile now (slow on large programs). Example: true"
            ),
        ] = False,
        limit: Annotated[
            int,
            Field(description="Most items to return; the counts cover all. Example: 100", ge=1),
        ] = 100,
    ) -> RecoverJumpTablesResult:
        """Recover x86-64 and AArch64 jump tables and computed gotos Ghidra missed.

        Use when decompile_function fails or shows "Could not recover jumptable",
        or coverage shows undisassembled bytes after an indirect jmp or br: PIC switches
        (Rust enum switches have no bounds check) and interpreters that jump
        through label addresses.
        Length from a bounds check, Rust's niche fold, an AND mask or the next
        referenced address, never past the jump's unwind entry and cold part.
        Makes the targets code and the jump's references, clears junk code and
        false functions in their way, overrides where needed, grows the function;
        one undo step. Then run repair_got_flow. Others: supported=false.
        Preview with batch dry_run. Returns counts and one item per jump.
        """
        program = session.program
        if not _supported(program):
            return RecoverJumpTablesResult(
                supported=False,
                note="Only x86-64 and AArch64 jump tables are recognised; this program is "
                f"{program.getLanguage().getLanguageID()}.",
                scanned=0,
                not_tables=0,
                complete=0,
                applied=0,
                skipped=0,
                overrides=0,
                disassembled=0,
                rounds=0,
                items=[],
                total=0,
                has_more=False,
            )
        covered = None
        if label:
            pmap = program.getAddressSetPropertyMap(_COVERAGE_MAP_PREFIX + label)
            if pmap is None:
                raise GhidraError(
                    f"No coverage label {label!r}: list_coverage_labels lists them.",
                    error_type="NotFound",
                )
            covered = pmap.getAddressSet()
        scope = resolve_function(function) if function else None

        tx = program.startTransaction("Recover jump tables")
        ok = False
        try:
            out = _recover(program, scope, override, covered, verify)
            ok = True
        finally:
            program.endTransaction(tx, ok)

        rows = out.pop("rows")
        unreached = out.pop("unreached", None)
        hexes = {
            k: [format_address(e) for e in out.pop(k)]
            for k in ("failed_before", "decompiles_now", "still_failing")
            if k in out
        }
        return RecoverJumpTablesResult(
            supported=True,
            **out,
            **hexes,
            items=[JumpTableRow(**r) for r in rows[:limit]],
            total=len(rows),
            has_more=len(rows) > limit,
            executed_unreached=None if unreached is None else unreached[:_SAMPLE],
            executed_unreached_count=None if unreached is None else len(unreached),
        )
