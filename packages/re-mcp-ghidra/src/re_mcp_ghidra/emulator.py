# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""A program's function run in Ghidra's PcodeEmulator, one instruction at a time.

Replaces EmulatorHelper, deprecated for removal since Ghidra 12.1, which could
not run x86's LOCK / UNLOCK userops: its only hook for them is a Java class
(BreakCallBack), and JPype can only implement interfaces (design.md "Function
emulation on PcodeEmulator").

No emulator-wide Python callbacks. JPype 1.5 cannot fall back to an interface's
default methods, so a PcodeEmulationCallbacks object must define all of them,
and every p-code op then calls into Python: crc32_z over 2 KiB took 3.5 s that
way against 0.6 s without. Instead:

- The program's loaded, initialized bytes are copied in up front. Bytes nothing
  set read as zero (.bss, unmapped memory), as with EmulatorHelper.
- Memory writes are seen by a PcodeStateCallbacks on the shared state only.
  Registers and p-code temporaries live in the thread's local state, so Python
  runs once per memory write (14 for that crc32_z run), not per op.
- LOCK and UNLOCK, when the language's userop library lacks them (12.0.3 has no
  x86 library; 12.2 runs them), are skipped: the failed op's frame is already
  past it, so the instruction is finished from there and nothing runs twice.
"""

from __future__ import annotations

# Userops that order memory accesses between processors and do nothing else in
# one emulated thread.
_NO_EFFECT_USEROPS = frozenset({"LOCK", "UNLOCK"})


class EmulationError(Exception):
    """The emulator could not run the next instruction."""


def _set_final(obj, cls_name: str, field: str, value) -> None:
    """Replace a protected final field the PcodeEmulator API offers no setter for.

    PcodeEmulator builds its shared state in a protected method, so the only way
    to give that state its own callbacks without a Java subclass is to replace
    the piece's `cb` (AbstractLongOffsetPcodeExecutorStatePiece, Ghidra 12.0.3
    through 12.2). The state reads the field on every access.
    """
    from java.lang import Class  # noqa: PLC0415

    loader = obj.getClass().getClassLoader()
    found = Class.forName(cls_name, True, loader).getDeclaredField(field)
    found.setAccessible(True)
    found.set(obj, value)


def _get(obj, cls_name: str, field: str):
    from java.lang import Class  # noqa: PLC0415

    loader = obj.getClass().getClassLoader()
    found = Class.forName(cls_name, True, loader).getDeclaredField(field)
    found.setAccessible(True)
    return found.get(obj)


def _write_recorder(written, tracked):
    """A PcodeStateCallbacks adding each written range to `written`, and to
    `tracked` once tracking starts (tracked[0] is the set, or None)."""
    from ghidra.pcode.exec import PcodeStateCallbacks  # noqa: PLC0415
    from ghidra.program.model.address import Address  # noqa: PLC0415
    from jpype import JImplements, JOverride  # noqa: PLC0415

    @JImplements(PcodeStateCallbacks)
    class _Recorder:
        # Every method is defined: JPype cannot reach the interface's defaults.
        @JOverride
        def dataWritten(self, piece, *rest):
            if not isinstance(rest[0], Address):
                # (space, offset, length, value): the form for abstract offsets.
                space, offset, length = rest[0], rest[1], int(rest[2])
                start = piece.getAddressArithmetic().toAddress(offset, space, _store_purpose())
            else:
                start, length = rest[0], int(rest[1])
            if length <= 0 or not start.getAddressSpace().isMemorySpace():
                return
            end = start.add(length - 1)
            written.add(start, end)
            if tracked[0] is not None:
                tracked[0].add(start, end)

        @JOverride
        def delegateDataWritten(self, piece, *rest):
            self.dataWritten(piece, *rest)

        @JOverride
        def readUninitialized(self, piece, *rest):
            # (set[, reason]) returns what stays uninitialized: all of it.
            # (space, offset, length[, reason]) returns the length initialized: 0.
            return rest[0] if len(rest) <= 2 and not _is_space(rest[0]) else 0

        @JOverride
        def delegateReadUninitialized(self, piece, *rest):
            return self.readUninitialized(piece, *rest)

    return _Recorder()


def _is_space(obj) -> bool:
    from ghidra.program.model.address import AddressSpace  # noqa: PLC0415

    return isinstance(obj, AddressSpace)


def _store_purpose():
    from ghidra.pcode.exec import PcodeArithmetic  # noqa: PLC0415

    return PcodeArithmetic.Purpose.STORE


class ProgramEmulator:
    """One thread of a PcodeEmulator over a copy of a program's memory."""

    def __init__(self, program) -> None:
        from ghidra.pcode.emu import PcodeEmulator  # noqa: PLC0415
        from ghidra.pcode.exec import PcodeArithmetic, PcodeExecutorStatePiece  # noqa: PLC0415
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415
        from jpype import JArray, JByte, JInt  # noqa: PLC0415

        self._program = program
        self._language = program.getLanguage()
        self._space = program.getAddressFactory().getDefaultAddressSpace()
        self._inspect = PcodeExecutorStatePiece.Reason.INSPECT
        self._purpose = PcodeArithmetic.Purpose.INSPECT
        self._JArray, self._JByte, self._JInt = JArray, JByte, JInt
        self._emu = PcodeEmulator(self._language)
        self._thread = self._emu.newThread()
        self._shared = self._emu.getSharedState()
        self._arith = self._thread.getArithmetic()
        self._native_userops = {
            str(n) for n in self._thread.getUseropLibrary().getUserops().keySet()
        }

        memory = program.getMemory()
        self._loaded = memory.getLoadedAndInitializedAddressSet()
        for r in self._loaded.getAddressRanges():
            data = JArray(JByte)(int(r.getLength()))
            memory.getBytes(r.getMinAddress(), data)
            self._shared.setVar(r.getMinAddress(), JInt(len(data)), False, data)

        # Installed after the program's bytes, so `written` holds only what the
        # caller and the run wrote.
        self._written = AddressSet()
        self._tracked: list = [None]
        piece = _get(self._shared, "ghidra.pcode.exec.AbstractPcodeExecutorState", "piece")
        _set_final(
            piece,
            "ghidra.pcode.exec.AbstractLongOffsetPcodeExecutorStatePiece",
            "cb",
            _write_recorder(self._written, self._tracked),
        )

    # Registers and memory.

    @property
    def stack_pointer(self):
        return self._program.getCompilerSpec().getStackPointer()

    @property
    def pc(self):
        """The address of the next instruction."""
        return self._thread.getCounter()

    def set_pc(self, offset: int) -> None:
        """Continue at offset, decoding in the program's context there (ARM Thumb)."""
        addr = self._space.getAddress(offset)
        self._thread.overrideCounter(addr)
        context = self._program.getProgramContext()
        if context.getBaseContextRegister() is None:
            return
        value = context.getDisassemblyContext(addr)
        if value is not None:
            self._thread.overrideContext(value)

    def read_register(self, register) -> int:
        """The register's value, unsigned."""
        value = self._thread.getState().getVar(register, self._inspect)
        return int(str(self._arith.toBigInteger(value, self._purpose)))

    def write_register(self, register, value: int) -> None:
        from java.math import BigInteger  # noqa: PLC0415

        size = int(register.getMinimumByteSize())
        masked = int(value) & ((1 << (8 * size)) - 1)
        self._thread.getState().setVar(
            register, self._arith.fromConst(BigInteger(str(masked)), self._JInt(size))
        )

    def read_memory(self, offset_or_address, length: int) -> bytes:
        addr = (
            self._space.getAddress(offset_or_address)
            if isinstance(offset_or_address, int)
            else offset_or_address
        )
        raw = self._shared.getVar(addr, self._JInt(length), False, self._inspect)
        return bytes(b & 0xFF for b in raw)

    def write_memory(self, offset: int, data: bytes) -> None:
        self._shared.setVar(
            self._space.getAddress(offset),
            self._JInt(len(data)),
            False,
            self._JArray(self._JByte)(data),
        )

    # Running.

    def step(self) -> None:
        """Run one instruction; raise EmulationError when it cannot run."""
        from ghidra.pcode.exec import PcodeExecutionException  # noqa: PLC0415

        pc = self._thread.getCounter()
        if not (self._loaded.contains(pc) or self._written.contains(pc)):
            # The emulator would decode zeros there (x86: add [rax], al, forever).
            raise EmulationError(f"No code at {pc}: nothing was loaded or written there.")
        try:
            self._thread.stepInstruction()
            return
        except PcodeExecutionException as e:
            self._resume_or_raise(e)
        while True:
            try:
                self._thread.finishInstruction()
                return
            except PcodeExecutionException as e:
                self._resume_or_raise(e)

    def _resume_or_raise(self, error) -> None:
        """Return when the op that failed is a userop safe to skip, else raise."""
        from ghidra.program.model.pcode import PcodeOp  # noqa: PLC0415

        frame = self._thread.getFrame()
        name = None
        if frame is not None and frame.index() > 0:
            op = frame.getCode().get(frame.index() - 1)
            if op.getOpcode() == PcodeOp.CALLOTHER:
                index = self._JInt(int(op.getInput(0).getOffset()))
                name = str(self._language.getUserDefinedOpName(index))
        if name in _NO_EFFECT_USEROPS and name not in self._native_userops:
            return
        pc = self._thread.getCounter()
        self._thread.dropInstruction()
        if name is not None:
            raise EmulationError(
                f"Unimplemented userop {name} at {pc}: the emulator has no definition for it."
            ) from None
        raise EmulationError(f"{error.getMessage()} (at {pc})") from None

    # Written memory.

    def start_tracking(self) -> None:
        """Record memory writes from now on (the caller's setup is not reported)."""
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415

        self._tracked[0] = AddressSet()

    def written(self):
        """AddressSet of memory written since start_tracking (a copy)."""
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415

        tracked = self._tracked[0]
        return AddressSet(tracked) if tracked is not None else AddressSet()

    def dispose(self) -> None:
        self._tracked[0] = None
