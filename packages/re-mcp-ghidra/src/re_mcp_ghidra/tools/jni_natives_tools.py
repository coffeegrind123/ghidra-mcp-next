# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_jni_natives / apply_jni_natives: native methods registered with RegisterNatives.

The scan collects every NUL-bounded string that parses as a method descriptor,
then reads memory a pointer at a time looking for {name, signature, fnPtr}
triples whose middle pointer is one of those strings, whose first is a Java
identifier and whose last is code. It reads whatever Ghidra loaded, so
relocated pointers (R_*_RELATIVE in .data.rel.ro) are already applied. Blocks are
not filtered by permission: lld puts .rodata in the executable segment, so a
"non-executable only" scan found no descriptors at all.

The class of a table comes from the functions that refer to its first entry: a
string there shaped like a class name ('a/b/C' or 'La/b/C;'). Registration
code that also looks up other classes gives several; the one loaded nearest the
array is taken, all are listed, and apply_jni_natives takes another in `classes`.
"""

from __future__ import annotations

import struct
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    paginate,
    parse_address,
)
from re_mcp_ghidra.jni_natives import (
    DESCRIPTOR,
    IDENTIFIER,
    JAVAVM_FUNCTIONS,
    JNI_FUNCTIONS,
    REFERENCE_TYPES,
    SCALAR_TYPEDEFS,
    Entry,
    Table,
    class_name,
    names_for,
    parse_descriptor,
    parse_java_symbol,
    tables,
)
from re_mcp_ghidra.session import session

CATEGORY = "/jni"
MAX_STRING = 512


class JniTable(BaseModel):
    address: str = Field(description="First JNINativeMethod of the array.")
    methods: int = Field(description="Entries in the array.")
    java_class: str = Field(description="Class the array registers, when one was found.")
    class_source: str = Field(
        description=(
            'How java_class was chosen: "only" (the one class string the registering '
            'code uses), "nearest" (of several, the one loaded next to the array), '
            '"given" (classes), or empty.'
        )
    )
    class_candidates: list[str] = Field(
        description="Class-name strings the registering code uses (more than one: ambiguous)."
    )
    registered_by: list[str] = Field(description="Functions that refer to the array.")


class JniMethod(BaseModel):
    table: str = Field(description="Array the entry belongs to.")
    entry: str = Field(description="Address of this JNINativeMethod.")
    name: str = Field(description="Java method name.")
    signature: str = Field(description='Method descriptor, e.g. "(J[B)I".')
    function: str = Field(description="Address of the native implementation.")
    function_name: str = Field(description="Its current name, or empty when no function is there.")
    java_name: str = Field(description="Java_<class>_<method> when the class is known, else empty.")
    prototype: str = Field(description="C prototype from the descriptor.")


class ApplyJniResult(BaseModel):
    tables: int = Field(description="Arrays found.")
    methods: int = Field(description="Entries found.")
    functions_created: int = Field(description="Functions created at targets that had none.")
    renamed: int = Field(description="Functions renamed.")
    kept_names: int = Field(description="Functions left as named (a user-given name).")
    prototypes_set: int = Field(description="Functions given the descriptor's prototype.")
    exports_typed: int = Field(
        description="Exported Java_* functions given JNIEnv *env and jobject parameters."
    )
    exports_with_arguments: int = Field(
        description="Of exports_typed, overloads whose long name gave every argument type."
    )
    entry_points_typed: list[str] = Field(
        description="JNI_OnLoad / JNI_OnUnload functions given (JavaVM *vm, void *reserved)."
    )
    env_locals_typed: int = Field(
        description="Locals in those entry points typed JNIEnv * (filled by GetEnv/Attach)."
    )
    tables_without_class: list[str] = Field(
        description="Arrays named jni_<method> because no class string was found."
    )


# ---------------------------------------------------------------------------
# Scan
# ---------------------------------------------------------------------------


class _Memory:
    """Every initialized, loaded block's bytes, readable by address."""

    def __init__(self, program) -> None:
        import jpype  # noqa: PLC0415

        self.blocks: list[tuple[int, bytes]] = []
        for b in program.getMemory().getBlocks():
            if not b.isInitialized() or not b.isLoaded():
                continue
            buf = jpype.JArray(jpype.JByte)(int(b.getSize()))
            b.getBytes(b.getStart(), buf)
            self.blocks.append((int(b.getStart().getOffset()), memoryview(buf).tobytes()))

    def cstring(self, addr: int) -> str | None:
        for base, data in self.blocks:
            off = addr - base
            if 0 <= off < len(data):
                end = data.find(b"\0", off, off + MAX_STRING)
                return data[off:end].decode("latin-1") if end > off else None
        return None


def _descriptors(mem: _Memory) -> dict[int, str]:
    out = {}
    for base, data in mem.blocks:
        for m in DESCRIPTOR.finditer(data):
            start, end = m.start(), m.end()
            if end < len(data) and data[end] == 0 and (start == 0 or data[start - 1] == 0):
                out[base + start] = m.group().decode()
    return out


def _arm_pc_relative(program, wanted: set[int]) -> dict[int, list[int]]:
    """ARM32 PIC addresses Ghidra left without a reference: value -> instructions.

    Position-independent ARM code builds an address as `ldr Rd, [literal]` then
    `add Rd, pc`, so Rd = literal + pc (the add's address + 4 in Thumb, + 8 in ARM).
    Ghidra resolves that for a value passed to a direct call, but not for one that
    goes only to an indirect call, which is how JNI code calls
    (*env)->RegisterNatives; the fixture's Thumb build had no reference to either
    of its arrays. Only values in *wanted* are kept.
    """
    lang = program.getLanguage()
    if "ARM" not in str(lang.getProcessor()) or int(program.getDefaultPointerSize()) != 4:
        return {}
    tmode = program.getRegister("TMode")
    context = program.getProgramContext()
    memory = program.getMemory()
    listing = program.getListing()
    out: dict[int, list[int]] = {}
    for insn in listing.getInstructions(True):
        if not str(insn.getMnemonicString()).lower().startswith("add"):
            continue
        ops = [o for i in range(insn.getNumOperands()) for o in insn.getOpObjects(i)]
        names = [str(o).lower() for o in ops]
        if "pc" not in names or len(names) != 2:
            continue
        dest = ops[0]
        at = insn.getAddress()
        # getValue returns a java.math.BigInteger (or null), never equal to a Python 1.
        mode = context.getValue(tmode, at, False) if tmode is not None else None
        thumb = mode is not None and int(mode.intValue()) == 1
        prev = insn.getPrevious()
        for _ in range(8):
            if prev is None:
                break
            if (
                str(prev.getMnemonicString()).lower().startswith("ldr")
                and prev.getRegister(0) == dest
            ):
                for ref in prev.getReferencesFrom():
                    literal = memory.getInt(ref.getToAddress()) & 0xFFFFFFFF
                    value = (literal + int(at.getOffset()) + (4 if thumb else 8)) & 0xFFFFFFFF
                    if value in wanted:
                        out.setdefault(value, []).append(int(at.getOffset()))
                break
            prev = prev.getPrevious()
    return out


def _scan(program) -> tuple[list[Table], _Memory, dict[int, list[int]]]:
    mem = _Memory(program)
    descs = _descriptors(mem)
    listing = program.getListing()
    fm = program.getFunctionManager()
    space = program.getAddressFactory().getDefaultAddressSpace()
    size = int(program.getDefaultPointerSize())
    if size not in (4, 8):
        raise GhidraError(f"Pointer size {size} is not supported", error_type="InvalidArgument")
    fmt = (">" if program.getLanguage().isBigEndian() else "<") + ("Q" if size == 8 else "I")
    # Thumb code pointers have bit 0 set.
    thumb = "ARM" in str(program.getLanguage().getProcessor()) and size == 4

    def code_at(value: int) -> int | None:
        target = value & ~1 if thumb else value
        try:
            addr = space.getAddress(target)
        except Exception:
            return None
        if fm.getFunctionAt(addr) is not None or listing.getInstructionAt(addr) is not None:
            return target
        return None

    entries: list[Entry] = []
    for base, data in mem.blocks:
        cancel.check()
        n = len(data) // size
        words = struct.unpack(f"{fmt[0]}{n}{fmt[1]}", data[: n * size])
        for i in range(1, n - 1):
            sig = descs.get(words[i])
            if sig is None:
                continue
            name = mem.cstring(words[i - 1])
            if name is None or not IDENTIFIER.fullmatch(name):
                continue
            target = code_at(words[i + 1])
            if target is None:
                continue
            entries.append(Entry(base + (i - 1) * size, name, sig, target))

    # Only references from code count: an array start can also be referenced from
    # data (the Thumb fixture's was), which says nothing about who registers it.
    rm = program.getReferenceManager()

    def from_code(addr: int) -> bool:
        return any(
            listing.getInstructionContaining(ref.getFromAddress()) is not None
            for ref in rm.getReferencesTo(space.getAddress(addr))
        )

    referenced = {e.address for e in entries if from_code(e.address)}
    # Walking every instruction costs seconds (armv7 Conscrypt: 6 s), so the
    # PC-relative fallback runs only when a run of entries starts unreferenced.
    computed: dict[int, list[int]] = {}
    runs = tables(entries, set(), 3 * size)
    if any(run.address not in referenced for run in runs):
        computed = _arm_pc_relative(program, {e.address for e in entries})
        referenced |= set(computed)
    return tables(entries, referenced, 3 * size), mem, computed


def _classes(
    program, mem: _Memory, table: Table, computed: dict[int, list[int]]
) -> tuple[list[str], list[str], str]:
    """(registering functions, class-name strings they refer to, the one nearest).

    Nearest: the candidate whose referencing instruction is closest to an
    instruction referring to the table. Registration passes the class and the
    array together; other classes the function looks up (field and method ids,
    callbacks) are loaded elsewhere in it.
    """
    space = program.getAddressFactory().getDefaultAddressSpace()
    fm = program.getFunctionManager()
    listing = program.getListing()
    users = {}
    table_refs: list[int] = []
    for ref in program.getReferenceManager().getReferencesTo(space.getAddress(table.address)):
        func = fm.getFunctionContaining(ref.getFromAddress())
        if func is not None:
            users[str(func.getName())] = func
            table_refs.append(int(ref.getFromAddress().getOffset()))
    for at in computed.get(table.address, []):
        func = fm.getFunctionContaining(space.getAddress(at))
        if func is not None:
            users[str(func.getName())] = func
            table_refs.append(at)
    found: dict[str, int] = {}
    for func in users.values():
        for insn in listing.getInstructions(func.getBody(), True):
            at = int(insn.getAddress().getOffset())
            for ref in insn.getReferencesFrom():
                text = mem.cstring(int(ref.getToAddress().getOffset()))
                cls = class_name(text) if text else None
                if cls is None:
                    continue
                distance = min(abs(at - t) for t in table_refs)
                found[cls] = min(distance, found.get(cls, distance))
    nearest = min(found, key=lambda c: (found[c], c)) if found else ""
    return sorted(users), sorted(found), nearest


def _prototype(entry: Entry, name: str) -> str:
    ret, args = parse_descriptor(entry.signature)
    params = ["JNIEnv *env", "jobject this_or_class"] + [f"{t} a{i}" for i, t in enumerate(args)]
    return f"{ret} {name}({', '.join(params)})"


def _resolve(program, classes: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Every table with its class and per-entry names."""
    found, mem, computed = _scan(program)
    chosen = {parse_address(k): v for k, v in (classes or {}).items()}
    out = []
    for table in found:
        users, candidates, nearest = _classes(program, mem, table, computed)
        cls = chosen.get(table.address)
        if cls is not None and class_name(cls) is None:
            raise GhidraError(f"Not a class name: {cls!r}", error_type="InvalidArgument")
        if cls is not None:
            cls, source = class_name(cls), "given"
        elif len(candidates) == 1:
            cls, source = candidates[0], "only"
        elif nearest:
            cls, source = nearest, "nearest"
        else:
            cls, source = "", ""
        java = names_for(table.entries, cls) if cls else [""] * len(table.entries)
        out.append(
            {
                "table": table,
                "users": users,
                "candidates": candidates,
                "class": cls,
                "source": source,
                "java": java,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Applying
# ---------------------------------------------------------------------------


def _jni_types(program) -> dict[str, Any]:
    """The JNI types prototypes use: existing ones by name, else created in /jni."""
    from ghidra.program.model.data import (  # noqa: PLC0415
        CategoryPath,
        DataTypeConflictHandler,
        PointerDataType,
        StructureDataType,
        TypedefDataType,
        VoidDataType,
    )

    dtm = program.getDataTypeManager()
    cat = CategoryPath(CATEGORY)
    keep = DataTypeConflictHandler.KEEP_HANDLER
    out: dict[str, Any] = {}

    def existing(name: str):
        from java.util import ArrayList  # noqa: PLC0415

        hits = ArrayList()
        dtm.findDataTypes(name, hits)
        return hits[0] if hits.size() else None

    for name, base in SCALAR_TYPEDEFS.items():
        out[name] = existing(name) or dtm.addDataType(
            TypedefDataType(cat, name, _builtin(base), dtm), keep
        )
    # Every type is made against the program's manager: a PointerDataType without
    # one is 4 bytes, and on a 64-bit target the function table then no longer
    # fits its own layout, which made every decompile fail.
    size = int(program.getDefaultPointerSize())
    obj = existing("jobject")
    if obj is None:
        opaque = dtm.addDataType(StructureDataType(cat, "_jobject", 0, dtm), keep)
        obj = dtm.addDataType(
            TypedefDataType(cat, "jobject", PointerDataType(opaque, size, dtm), dtm), keep
        )
    out["jobject"] = obj
    for name in REFERENCE_TYPES:
        if name != "jobject":
            out[name] = existing(name) or dtm.addDataType(
                TypedefDataType(cat, name, obj, dtm), keep
            )
    env = existing("JNIEnv")
    if env is None:
        table = StructureDataType(cat, "JNINativeInterface_", 0, dtm)
        for slot in JNI_FUNCTIONS:
            table.add(PointerDataType(VoidDataType.dataType, size, dtm), size, slot, None)
        table = dtm.addDataType(table, keep)
        env = dtm.addDataType(
            TypedefDataType(cat, "JNIEnv", PointerDataType(table, size, dtm), dtm), keep
        )
    out["JNIEnv"] = env
    vm = existing("JavaVM")
    if vm is None:
        table = StructureDataType(cat, "JNIInvokeInterface_", 0, dtm)
        for slot in JAVAVM_FUNCTIONS:
            table.add(PointerDataType(VoidDataType.dataType, size, dtm), size, slot, None)
        table = dtm.addDataType(table, keep)
        vm = dtm.addDataType(
            TypedefDataType(cat, "JavaVM", PointerDataType(table, size, dtm), dtm), keep
        )
    out["JavaVM"] = vm
    return out


def _builtin(name: str):
    from ghidra.program.model.data import (  # noqa: PLC0415
        DoubleDataType,
        FloatDataType,
        IntegerDataType,
        LongLongDataType,
        ShortDataType,
        SignedByteDataType,
        UnsignedCharDataType,
        UnsignedShortDataType,
    )

    return {
        "uchar": UnsignedCharDataType.dataType,
        "sbyte": SignedByteDataType.dataType,
        "ushort": UnsignedShortDataType.dataType,
        "short": ShortDataType.dataType,
        "int": IntegerDataType.dataType,
        "longlong": LongLongDataType.dataType,
        "float": FloatDataType.dataType,
        "double": DoubleDataType.dataType,
    }[name]


def _signature(program, types: dict[str, Any], entry: Entry, name: str):
    from ghidra.program.model.data import (  # noqa: PLC0415
        FunctionDefinitionDataType,
        ParameterDefinitionImpl,
        PointerDataType,
        VoidDataType,
    )

    ret, args = parse_descriptor(entry.signature)
    dtm = program.getDataTypeManager()
    fd = FunctionDefinitionDataType(name, dtm)
    fd.setReturnType(VoidDataType.dataType if ret == "void" else types[ret])
    # JNI functions use the platform's C convention; without one the decompiler
    # reports "Unknown calling convention".
    fd.setCallingConvention(program.getCompilerSpec().getDefaultCallingConvention().getName())
    size = int(program.getDefaultPointerSize())
    params = [
        ParameterDefinitionImpl("env", PointerDataType(types["JNIEnv"], size, dtm), None),
        ParameterDefinitionImpl("this_or_class", types["jobject"], None),
    ]
    params += [ParameterDefinitionImpl(f"a{i}", types[t], None) for i, t in enumerate(args)]
    fd.setArguments(params)
    return fd


def _keeps_signature(func) -> bool:
    """A prototype a user set, or one debug info or a type archive supplied."""
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    return func.getSignatureSource() in (SourceType.USER_DEFINED, SourceType.IMPORTED)


# JavaVM slots that write a JNIEnv * through their second argument.
_ENV_OUT_SLOTS = ("GetEnv", "AttachCurrentThread", "AttachCurrentThreadAsDaemon")


def _pointee_name(dt) -> str:
    """The name under typedefs and pointers: JavaVM -> JNIInvokeInterface_."""
    from ghidra.program.model.data import Pointer, TypeDef  # noqa: PLC0415

    for _ in range(8):
        if isinstance(dt, TypeDef):
            dt = dt.getBaseDataType()
        elif isinstance(dt, Pointer) and dt.getDataType() is not None:
            dt = dt.getDataType()
        else:
            break
    return str(dt.getName())


def _type_env_locals(program, func, env_ptr) -> int:
    """Type the locals a JNI entry point gets its JNIEnv * into; how many were typed.

    JNI_OnLoad receives a JavaVM, not an env: it calls (*vm)->GetEnv(vm, &env, ver)
    (or AttachCurrentThread) and then makes every JNI call through that local, which
    analysis types as long *. Found from the decompiler's p-code: a CALLIND whose
    target is loaded from one of those slots of a JNIInvokeInterface_, with a stack
    address as its second argument.
    """
    from ghidra.program.model.pcode import HighFunctionDBUtil, PcodeOp  # noqa: PLC0415
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    size = int(program.getDefaultPointerSize())
    offsets = {JAVAVM_FUNCTIONS.index(n) * size for n in _ENV_OUT_SLOTS}
    decomp = session.new_decompiler()
    try:
        res = decomp.decompileFunction(func, 60, cancel.job_monitor())
        high = res.getHighFunction() if res is not None and res.decompileCompleted() else None
        if high is None:
            return 0
        stack_offsets: set[int] = set()
        for op in high.getPcodeOps():
            if op.getOpcode() != PcodeOp.CALLIND or op.getNumInputs() < 3:
                continue
            load = op.getInput(0).getDef()
            if load is None or load.getOpcode() != PcodeOp.LOAD:
                continue
            field = load.getInput(1).getDef()
            if field is None or field.getOpcode() not in (PcodeOp.PTRSUB, PcodeOp.INT_ADD):
                continue
            if not field.getInput(1).isConstant():
                continue
            if int(field.getInput(1).getOffset()) not in offsets:
                continue
            base = field.getInput(0).getHigh()
            if base is None or _pointee_name(base.getDataType()) != "JNIInvokeInterface_":
                continue
            where = op.getInput(2).getDef()
            if where is None or where.getOpcode() != PcodeOp.PTRSUB:
                continue
            if not where.getInput(1).isConstant():
                continue
            off = int(where.getInput(1).getOffset())
            if off >= 1 << (8 * size - 1):
                off -= 1 << (8 * size)
            stack_offsets.add(off)
        typed = 0
        for sym in high.getLocalSymbolMap().getSymbols():
            storage = sym.getStorage()
            if storage.isStackStorage() and int(storage.getStackOffset()) in stack_offsets:
                HighFunctionDBUtil.updateDBVariable(sym, None, env_ptr, SourceType.ANALYSIS)
                typed += 1
        return typed
    finally:
        decomp.dispose()


def _apply_exports(program, types: dict[str, Any], skip: set[int]) -> dict[str, Any]:
    """Type statically linked JNI functions: Java_* exports, JNI_OnLoad, JNI_OnUnload.

    A Java_ name gives the class and method; the arguments only in the long form an
    overload uses. Without them, env and this_or_class are set and the parameters
    analysis found after them are kept. The return type is never in the name, so the
    function's own is kept.
    """
    from ghidra.app.cmd.function import (  # noqa: PLC0415
        ApplyFunctionSignatureCmd,
        FunctionRenameOption,
    )
    from ghidra.program.model.data import (  # noqa: PLC0415
        FunctionDefinitionDataType,
        ParameterDefinitionImpl,
        PointerDataType,
        VoidDataType,
    )
    from ghidra.program.model.listing import (  # noqa: PLC0415
        Function,
        ParameterImpl,
    )
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    dtm = program.getDataTypeManager()
    size = int(program.getDefaultPointerSize())
    convention = program.getCompilerSpec().getDefaultCallingConvention().getName()
    env_type = PointerDataType(types["JNIEnv"], size, dtm)
    vm_type = PointerDataType(types["JavaVM"], size, dtm)
    out: dict[str, Any] = {"typed": 0, "full": 0, "entry_points": [], "env_locals": 0}

    def apply(func, ret, params) -> bool:
        fd = FunctionDefinitionDataType(str(func.getName()), dtm)
        fd.setReturnType(ret)
        fd.setCallingConvention(convention)
        fd.setArguments([ParameterDefinitionImpl(n, t, None) for n, t in params])
        cmd = ApplyFunctionSignatureCmd(
            func.getEntryPoint(), fd, SourceType.ANALYSIS, False, FunctionRenameOption.NO_CHANGE
        )
        return bool(cmd.applyTo(program))

    for func in program.getFunctionManager().getFunctions(True):
        cancel.check()
        name = str(func.getName())
        if func.isThunk() or func.getEntryPoint().getOffset() in skip or _keeps_signature(func):
            continue
        if name == "JNI_OnLoad" or name.startswith("JNI_OnLoad_"):
            params = [("vm", vm_type), ("reserved", PointerDataType(VoidDataType.dataType))]
            if apply(func, types["jint"], params):
                out["entry_points"].append(name)
                out["env_locals"] += _type_env_locals(program, func, env_type)
            continue
        if name == "JNI_OnUnload" or name.startswith("JNI_OnUnload_"):
            params = [("vm", vm_type), ("reserved", PointerDataType(VoidDataType.dataType))]
            if apply(func, VoidDataType.dataType, params):
                out["entry_points"].append(name)
                out["env_locals"] += _type_env_locals(program, func, env_type)
            continue
        parsed = parse_java_symbol(name)
        if parsed is None or not func.getSymbol().isExternalEntryPoint():
            continue
        head = [("env", env_type), ("this_or_class", types["jobject"])]
        args = parsed[2]
        if args is not None:
            params = head + [(f"a{i}", types[t]) for i, t in enumerate(args)]
            if apply(func, func.getReturnType(), params):
                out["typed"] += 1
                out["full"] += 1
            continue
        # Keep what analysis found after the first two parameters, retyping only those.
        rest = [
            ParameterImpl(p.getName(), p.getDataType(), program) for p in func.getParameters()[2:]
        ]
        first = [ParameterImpl(n, t, program, SourceType.ANALYSIS) for n, t in head]
        func.setCallingConvention(convention)
        func.replaceParameters(
            Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
            True,
            SourceType.ANALYSIS,
            first + rest,
        )
        out["typed"] += 1
    return out


def _apply(
    program,
    classes: dict[str, str],
    create: bool,
    rename: bool,
    prototypes: bool,
    exports: bool,
) -> ApplyJniResult:
    from ghidra.app.cmd.function import (  # noqa: PLC0415
        ApplyFunctionSignatureCmd,
        CreateFunctionCmd,
        FunctionRenameOption,
    )
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    resolved = _resolve(program, classes)
    space = program.getAddressFactory().getDefaultAddressSpace()
    fm = program.getFunctionManager()
    counts = {"created": 0, "renamed": 0, "kept": 0, "protos": 0}
    no_class = []
    types = _jni_types(program) if prototypes or exports else {}
    from_tables: set[int] = set()
    for row in resolved:
        table: Table = row["table"]
        if not row["class"]:
            no_class.append(format_address(table.address))
        for entry, java in zip(table.entries, row["java"], strict=True):
            cancel.check()
            from_tables.add(entry.function)
            addr = space.getAddress(entry.function)
            func = fm.getFunctionAt(addr)
            if func is None:
                if not create:
                    continue
                cmd = CreateFunctionCmd(addr)
                if not cmd.applyTo(program):
                    continue
                func = fm.getFunctionAt(addr)
                counts["created"] += 1
            name = java or f"jni_{entry.name}"
            if rename:
                source = func.getSymbol().getSource()
                if source in (SourceType.DEFAULT, SourceType.ANALYSIS):
                    func.setName(name, SourceType.ANALYSIS)
                    counts["renamed"] += 1
                else:
                    counts["kept"] += 1
            if prototypes:
                cmd = ApplyFunctionSignatureCmd(
                    addr,
                    _signature(program, types, entry, str(func.getName())),
                    SourceType.ANALYSIS,
                    False,
                    FunctionRenameOption.NO_CHANGE,
                )
                if cmd.applyTo(program):
                    counts["protos"] += 1
    typed = (
        _apply_exports(program, types, from_tables)
        if exports
        else {"typed": 0, "full": 0, "entry_points": [], "env_locals": 0}
    )
    return ApplyJniResult(
        tables=len(resolved),
        methods=sum(len(r["table"].entries) for r in resolved),
        functions_created=counts["created"],
        renamed=counts["renamed"],
        kept_names=counts["kept"],
        prototypes_set=counts["protos"],
        tables_without_class=no_class,
        exports_typed=typed["typed"],
        exports_with_arguments=typed["full"],
        entry_points_typed=typed["entry_points"],
        env_locals_typed=typed["env_locals"],
    )


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

Classes = Annotated[
    dict[str, str] | None,
    Field(
        description=(
            "Class per array, for arrays whose class was not found or was ambiguous: "
            "array address -> 'a/b/C'. Example: {\"0x689970\": "
            '"net/zetetic/database/sqlcipher/SQLiteConnection"}'
        )
    ),
]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "jni"})
    @session.require_open
    def find_jni_natives(
        filter_pattern: FilterPattern = "",
        classes: Classes = None,
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Find Java native methods registered with RegisterNatives (Android .so, JNI libs).

        Use on a library that exports only JNI_OnLoad: list_exports shows no
        Java_* symbols for methods registered at run time. Finds every
        JNINativeMethod array in memory and, per array, the class it registers:
        the class string the registering code uses, or of several the one loaded
        next to the array (class_source says which; check "nearest"). filter_pattern is a regex
        over method name, descriptor and Java_ name. apply_jni_natives names the
        functions and sets their prototypes. Returns {tables: [{address,
        methods, java_class, class_source, class_candidates, registered_by}], items:
        [{table, entry, name, signature, function, function_name, java_name,
        prototype}], total, offset, limit, has_more}.
        """
        pattern = compile_filter(filter_pattern)
        program = session.program
        fm = program.getFunctionManager()
        space = program.getAddressFactory().getDefaultAddressSpace()
        resolved = _resolve(program, classes)
        table_rows, rows = [], []
        for row in resolved:
            table: Table = row["table"]
            table_rows.append(
                JniTable(
                    address=format_address(table.address),
                    methods=len(table.entries),
                    java_class=row["class"],
                    class_source=row["source"],
                    class_candidates=row["candidates"],
                    registered_by=row["users"],
                ).model_dump()
            )
            for entry, java in zip(table.entries, row["java"], strict=True):
                if pattern and not pattern.search(f"{entry.name} {entry.signature} {java}"):
                    continue
                func = fm.getFunctionAt(space.getAddress(entry.function))
                rows.append(
                    JniMethod(
                        table=format_address(table.address),
                        entry=format_address(entry.address),
                        name=entry.name,
                        signature=entry.signature,
                        function=format_address(entry.function),
                        function_name=str(func.getName()) if func else "",
                        java_name=java,
                        prototype=_prototype(entry, java or f"jni_{entry.name}"),
                    ).model_dump()
                )
        return {"tables": table_rows, **paginate(rows, offset, limit)}

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "jni"})
    @session.require_open
    def apply_jni_natives(
        classes: Classes = None,
        create_functions: Annotated[
            bool,
            Field(description="Create a function at targets that have none. Example: true"),
        ] = True,
        rename: Annotated[
            bool,
            Field(
                description=(
                    "Rename each function to its Java_ name (jni_<method> without a "
                    "class); names a user gave are kept. Example: true"
                )
            ),
        ] = True,
        set_prototypes: Annotated[
            bool,
            Field(
                description=(
                    "Set (JNIEnv *env, jobject this_or_class, args...) from the "
                    "descriptor, defining the JNI types in /jni if missing. Example: true"
                )
            ),
        ] = True,
        exports: Annotated[
            bool,
            Field(
                description=(
                    "Also type statically linked JNI functions: every exported Java_* "
                    "function gets (JNIEnv *env, jobject this_or_class, ...), with all "
                    "argument types when its long overload name gives them, and "
                    "JNI_OnLoad / JNI_OnUnload get (JavaVM *vm, void *reserved). "
                    "Prototypes a user or debug info set are kept. Example: true"
                )
            ),
        ] = True,
    ) -> ApplyJniResult:
        """Name and type every native method find_jni_natives finds, in one undo step.

        Creates functions at registered targets Ghidra has none for (armv7
        Conscrypt: 39 of 288), renames them Java_<class>_<method> as the JNI
        spec mangles it (the long form for overloads), and sets the prototype
        from the descriptor with JNIEnv typed as a pointer to the function table,
        so decompiled JNI calls read (*env)->FindClass(...). Pass classes for
        arrays find_jni_natives could not attribute. With exports, also types
        exported Java_* functions, JNI_OnLoad / JNI_OnUnload, and the local
        those get their JNIEnv * into from GetEnv, for libraries linked by name
        instead of RegisterNatives. Returns {tables, methods, functions_created,
        renamed, kept_names, prototypes_set, tables_without_class, exports_typed,
        exports_with_arguments, entry_points_typed, env_locals_typed}.
        """
        program = session.program
        tx = program.startTransaction("Apply JNI natives")
        ok = False
        try:
            result = _apply(
                program, classes or {}, create_functions, rename, set_prototypes, exports
            )
            ok = True
        finally:
            program.endTransaction(tx, ok)
        return result
