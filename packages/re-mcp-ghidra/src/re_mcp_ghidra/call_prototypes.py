# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Prototypes at single call sites, and those repair_got_flow measures on AArch64.

A repaired ``adrp x8; ldr x8,[x8,#slot]; blr x8`` is a direct call to the decompiler, so
nothing uses x8 any more and it counts as an argument (x8 passes the address of a
returned struct; tail calls load into the next free one of x0-x7). A prototype on the
callee would settle it, but its own calls then get its parameters as arguments too: on
Lua that broke more calls than it repaired (design.md "Arguments of repaired AArch64
calls"). One at the call touches nothing else. It outranks the callee's prototype,
though, so ours are marked and dropped as soon as the callee has a real one.
"""

from __future__ import annotations

from re_mcp_ghidra import cancel

# Ghidra keeps a call-site override as a label named "prt..." at the call, in the
# calling function's "override" namespace (OverridePrototypeAction.getSymbol).
OVERRIDE_PREFIX = "prt"
# Property map: call address -> the label of the override written here. The label holds a
# hash of the prototype, so one set by hand since does not match. Ghidra keeps neither a
# comment nor a name given to the prototype itself.
_MEASURED_MAP = "measured call prototypes"
# AAPCS64: x0-x7 pass arguments, x8 the address of a returned struct.
_ARGUMENT_REGISTERS = frozenset(f"x{k}" for k in range(9))
# A function that reads all eight saves them for va_arg: its count says nothing.
_ALL_REGISTERS = 8
# External, so there is no code to measure.
_WITHOUT_ARGUMENTS = frozenset({"__stack_chk_fail"})
_DECOMPILE_TIMEOUT_S = 60


def override_symbol(func, call):
    """The label that holds *func*'s prototype override at *call*, or None."""
    from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415
    from ghidra.program.model.symbol import SymbolType  # noqa: PLC0415

    space = HighFunction.findOverrideSpace(func)
    if space is None:
        return None
    for sym in func.getProgram().getSymbolTable().getSymbols(call):
        if (
            sym.getSymbolType() == SymbolType.LABEL
            and sym.getParentNamespace().equals(space)
            and str(sym.getName()).startswith(OVERRIDE_PREFIX)
        ):
            return sym
    return None


def drop_measured(program, callee) -> int:
    """Delete the measured prototypes at calls to *callee*; how many there were."""
    from ghidra.program.model.symbol import RefType  # noqa: PLC0415

    fm = program.getFunctionManager()
    n = 0
    for ref in program.getReferenceManager().getReferencesTo(callee.getEntryPoint()):
        if ref.getReferenceType() != RefType.CALL_OVERRIDE_UNCONDITIONAL:
            continue
        func = fm.getFunctionContaining(ref.getFromAddress())
        sym = None if func is None else override_symbol(func, ref.getFromAddress())
        if sym is not None and _is_measured(sym):
            sym.delete()
            n += 1
    return n


def measure(program, sites: list[tuple]) -> int:
    """Give the repaired calls *sites*, (instruction, callee's address), the callee's own
    arguments as the decompiler sees them; how many got a prototype.

    Only where the callee has no prototype and the call none of its own. A callee that
    cannot be measured (external, variadic) gets what the call shows without its target,
    if the target's register can pass an argument. All are read before the first is
    written.
    """
    from ghidra.program.model.data import (  # noqa: PLC0415
        Undefined8DataType,
        VoidDataType,
    )
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    fm = program.getFunctionManager()
    todo = []
    settled = {}
    doubtful = set()  # calls that can show their own target as an argument
    for ins, target in sites:
        cancel.check()
        caller = fm.getFunctionContaining(ins.getAddress())
        callee = fm.getFunctionAt(target)
        if callee is None or caller is None:
            continue
        real = callee.getThunkedFunction(True) if callee.isThunk() else callee
        if real.getSignatureSource() != SourceType.DEFAULT:
            settled[_offset(callee)] = callee
            continue
        if override_symbol(caller, ins.getAddress()) is None:
            todo.append((ins.getAddress(), caller, callee, real))
            if str(ins.getRegister(0)) in _ARGUMENT_REGISTERS:
                doubtful.add(int(ins.getAddress().getOffset()))

    for callee in settled.values():
        drop_measured(program, callee)

    own = {_offset(real): real for *_, real in todo if not real.isExternal()}
    known = {
        entry: res.text
        for entry, res in decompile_many(
            list(own.values()), _DECOMPILE_TIMEOUT_S, _prototype
        ).items()
        if res.text is not None and len(res.text[1]) < _ALL_REGISTERS
    }
    unknown = {
        int(call.getOffset()): (caller, _offset(callee))
        for call, caller, callee, real in todo
        if int(call.getOffset()) in doubtful
        and _offset(real) not in known
        and str(real.getName()) not in _WITHOUT_ARGUMENTS
    }
    counts = _counts_at_calls(program, unknown)

    word = Undefined8DataType.dataType
    n = 0
    for call, caller, callee, real in todo:
        at = int(call.getOffset())
        if not real.isExternal() and _offset(real) in known:
            returns, params = known[_offset(real)]
        elif at in counts:
            returns, params = word, [word] * counts[at]
        elif at not in unknown and at in doubtful:
            returns, params = VoidDataType.dataType, []
        else:
            continue
        _write(caller, call, callee, returns, params)
        n += 1
    return n


def _offset(func) -> int:
    return int(func.getEntryPoint().getOffset())


def _is_measured(sym) -> bool:
    marks = sym.getProgram().getUsrPropertyManager().getStringPropertyMap(_MEASURED_MAP)
    return marks is not None and str(marks.getString(sym.getAddress())) == str(sym.getName())


def _prototype(res) -> tuple:
    """(return type, parameter types) the decompiler gives a function."""
    proto = res.getHighFunction().getFunctionPrototype()
    count = int(proto.getNumParams())
    return proto.getReturnType(), [proto.getParam(k).getDataType() for k in range(count)]


def _counts_at_calls(program, calls: dict[int, tuple]) -> dict[int, int]:
    """How many arguments the decompiler shows at *calls* (offset -> (caller, callee's
    offset)), without the one that is the callee's address itself."""
    from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

    from re_mcp_ghidra.parallel_decompile import decompile_many  # noqa: PLC0415

    memory = program.getMemory()

    def is_target(node, value: int) -> bool:
        made_by = node.getDef()
        if made_by is not None and made_by.getOpcode() in (PcodeOp.CAST, PcodeOp.COPY):
            node = made_by.getInput(0)
        try:
            return node.isAddress() and int(memory.getLong(node.getAddress())) == value
        except Exception:  # not in initialized memory
            return False

    def read(res) -> dict[int, int]:
        out = {}
        for op in res.getHighFunction().getPcodeOps():
            at = int(op.getSeqnum().getTarget().getOffset())
            if op.getOpcode() == PcodeOp.CALL and at in calls:
                args = [op.getInput(k) for k in range(1, op.getNumInputs())]
                out[at] = sum(1 for a in args if not is_target(a, calls[at][1]))
        return out

    callers = {_offset(caller): caller for caller, _ in calls.values()}
    out: dict[int, int] = {}
    for res in decompile_many(list(callers.values()), _DECOMPILE_TIMEOUT_S, read).values():
        out.update(res.text or {})
    return out


def _write(caller, call, callee, returns, params) -> None:
    from ghidra.program.model.data import (  # noqa: PLC0415
        FunctionDefinitionDataType,
        ParameterDefinitionImpl,
    )
    from ghidra.program.model.pcode import HighFunctionDBUtil  # noqa: PLC0415

    proto = FunctionDefinitionDataType(str(callee.getName()))
    proto.setReturnType(returns)
    proto.setArguments([ParameterDefinitionImpl(None, t, None) for t in params])
    if callee.hasNoReturn():
        proto.setNoReturn(True)  # else the flow runs on into the next function
    HighFunctionDBUtil.writeOverride(caller, call, proto)
    props = caller.getProgram().getUsrPropertyManager()
    marks = props.getStringPropertyMap(_MEASURED_MAP)
    if marks is None:
        marks = props.createStringPropertyMap(_MEASURED_MAP)
    marks.add(call, str(override_symbol(caller, call).getName()))
