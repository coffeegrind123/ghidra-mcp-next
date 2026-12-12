# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Run one function in Ghidra's p-code emulator with chosen arguments.

For decoders, hash routines and checksums: what a function returns, and what it
wrote into a buffer, for inputs the caller picks, on any processor Ghidra has a
language for. The emulator keeps its own memory; the program is never changed.

Measured (design.md "Function emulation"): zlib 1.2.13 crc32 and adler32 on
x86-64 and AArch64 return what Python's zlib does, in 128-176 steps. The same
recipe written in execute took four tries: a PLT stub shares the function's
name; the convention's potential-input list starts with AArch64's x8 (the
indirect-result register); AArch64 has no return-address storage in its
calling convention, only x30; and readRegister returns a java BigInteger. On
ARMv7 Thumb, returning into the sentinel faulted inside the emulator's mode
switch, so the run stops before the outermost return instead.

Stack arguments, memory presets and the written-memory report came from a
rebuilt-function check (the original run as the oracle). Measured: zlib
deflateInit2_ on x86-64 (7th and 8th arguments on the stack) and crc32_z and
adler32 on i386 (all on the stack) return what zlib does. On PE, imports are
called through unbound IAT slots, so the callee comes from the instruction's
reference; with its stdcall purge popped, 38 of 41 SysWOW64 functions that call
stdcall imports end with the stack balanced, 25 without.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_READ_ONLY,
    Address,
    format_address,
    resolve_address_value,
    resolve_function,
)
from re_mcp_ghidra.session import session

# Emulator-only addresses for the stack, the argument buffers and the sentinel
# return address. They sit in memory the program does not map (checked per call).
_STACK_TOP = 0x7F000000
_STACK_SIZE = 0x10000
_SCRATCH = 0x7E000000
_RETURN = 0x7D000000
_MAX_STEPS = 10_000_000
_MAX_BUFFER = 1 << 20
_SCRATCH_SIZE = 1 << 24
# Room above the entry stack pointer for stack-passed arguments.
_MAX_STACK_ARGS = 0x1000
# The written-memory report: at most this many ranges, each shown up to this size.
_MAX_WRITTEN_RANGES = 256
_MAX_WRITTEN_SHOWN = 4096
# Function.getStackPurgeSize() for "unknown" / "invalid" (Integer.MAX_VALUE, -1).
_MAX_PURGE = 0x10000
# Link registers, for conventions that name no return-address storage (AArch64).
_LINK_REGISTERS = ("x30", "lr", "ra")


class Argument(BaseModel):
    """An integer, or a buffer placed in emulator memory (its address is passed)."""

    value: int | None = Field(default=None, description="Integer. Example: 1024")
    hex: str = Field(default="", description='Buffer bytes. Example: "8f3a2b00"')
    text: str = Field(default="", description='Buffer: NUL-terminated string. Example: "abc"')
    size: int = Field(default=0, description="Buffer size, zero-filled past the data. Example: 256")


class MemoryPreset(BaseModel):
    """Bytes written over emulator memory before the run."""

    address: str = Field(description='Address or symbol, mapped or not. Example: "g_key"')
    hex: str = Field(default="", description='Bytes. Example: "01020304"')
    text: str = Field(default="", description='NUL-terminated string. Example: "k"')
    value: int | None = Field(default=None, description="Integer, program byte order. Example: 7")
    size: int = Field(
        default=0, description="Width of value: 1, 2, 4 or 8 (0: pointer). Example: 4"
    )


class StubbedCall(BaseModel):
    from_address: str = Field(description="The call instruction (hex).")
    target: str = Field(description="Called address (hex).")
    name: str = Field(description="Callee name, or empty.")


class BufferOut(BaseModel):
    argument: int = Field(description="Argument index.")
    address: str = Field(description="Emulator address (hex).")
    hex: str = Field(description="Contents after the run.")
    text: str = Field(description="Contents to the first NUL, as UTF-8.")


class WrittenRange(BaseModel):
    address: str = Field(description="Start (hex).")
    size: int = Field(description="Bytes.")
    name: str = Field(description="Label at the start (label+0xN inside one), or empty.")
    hex: str = Field(description=f"Contents after the run, first {_MAX_WRITTEN_SHOWN} bytes.")


class EmulateResult(BaseModel):
    function: str = Field(description="Name of the function run.")
    address: str = Field(description="Its entry point (hex).")
    stopped: str = Field(description="returned, step_limit or error.")
    value: str | None = Field(default=None, description="Return register (hex) if returned.")
    steps: int = Field(description="Instructions executed.")
    pc: str = Field(description="Where it stopped (hex).")
    error: str | None = Field(
        default=None,
        description="The emulator's error, or a warning that the stack was unbalanced.",
    )
    stubbed_calls: list[StubbedCall] = Field(
        description="Calls not followed, each returning 0: their effects are missing."
    )
    buffers: list[BufferOut] = Field(description="Buffer arguments after the run.")
    memory_written: list[WrittenRange] = Field(
        description="Memory written outside the stack and buffers, as ranges "
        f"(first {_MAX_WRITTEN_RANGES})."
    )
    memory_written_ranges: int = Field(description="Number of written ranges in all.")


def _hex(text: str, where: str) -> bytes:
    try:
        return bytes.fromhex(text.replace(" ", ""))
    except ValueError as e:
        raise GhidraError(
            f"{where}: hex is not hex bytes: {e}", error_type="InvalidArgument"
        ) from e


def _bytes_of(arg: Argument, index: int) -> bytes | None:
    """The buffer an argument stands for, or None for an integer. "" / 0 mean unset."""
    where = f"Argument {index}"
    if arg.hex and arg.text:
        raise GhidraError(f"{where}: give hex or text, not both.", error_type="InvalidArgument")
    if not (arg.hex or arg.text or arg.size):
        if arg.value is None:
            raise GhidraError(
                f"{where}: give value, hex, text or size.", error_type="InvalidArgument"
            )
        return None
    if arg.value is not None:
        raise GhidraError(
            f"{where}: value is for integers; a buffer takes hex, text or size.",
            error_type="InvalidArgument",
        )
    if arg.size < 0:
        raise GhidraError(f"{where}: size must not be negative.", error_type="InvalidArgument")
    data = _hex(arg.hex, where) if arg.hex else (arg.text.encode() + b"\0" if arg.text else b"")
    size = max(len(data), arg.size)
    if size > _MAX_BUFFER:
        raise GhidraError(
            f"{where}: buffer of {size} bytes; at most {_MAX_BUFFER}.",
            error_type="InvalidArgument",
        )
    return data + b"\0" * (size - len(data))


def _preset_bytes(preset: MemoryPreset, index: int, pointer: int, big: bool) -> bytes:
    where = f"memory[{index}]"
    given = [k for k in ("hex", "text") if getattr(preset, k)]
    given += ["value"] if preset.value is not None else []
    if len(given) != 1:
        raise GhidraError(
            f"{where}: give exactly one of hex, text or value.", error_type="InvalidArgument"
        )
    if preset.size and preset.value is None:
        raise GhidraError(f"{where}: size is the width of value.", error_type="InvalidArgument")
    if preset.hex:
        data = _hex(preset.hex, where)
    elif preset.text:
        data = preset.text.encode() + b"\0"
    else:
        width = preset.size or pointer
        if width not in (1, 2, 4, 8):
            raise GhidraError(f"{where}: size must be 1, 2, 4 or 8.", error_type="InvalidArgument")
        data = (int(preset.value) & ((1 << (8 * width)) - 1)).to_bytes(
            width, "big" if big else "little"
        )
    if not data or len(data) > _MAX_BUFFER:
        raise GhidraError(
            f"{where}: {len(data)} bytes; give 1 to {_MAX_BUFFER}.", error_type="InvalidArgument"
        )
    return data


def _import_called(program, ins):
    """The import a call instruction reaches, from its references, or None.

    On PE an import is called through its IAT slot, which the loader leaves
    unbound: the emulator jumps to whatever the slot holds (a name's RVA), so the
    callee is known only from the instruction's reference to the slot.
    """
    fm = program.getFunctionManager()
    refs = program.getReferenceManager()
    for ref in ins.getReferencesFrom():
        to = ref.getToAddress()
        hops = [to]
        if program.getListing().getInstructionAt(to) is None:
            # A pointer slot (IAT, GOT): one more hop, to what it points at.
            hops += [r.getToAddress() for r in refs.getReferencesFrom(to)]
        for hop in hops:
            func = fm.getFunctionAt(hop)
            if func is not None and func.isThunk():
                func = func.getThunkedFunction(True)
            if func is not None and func.isExternal():
                return func
    return None


def _purge(target) -> int:
    """Bytes of arguments a stubbed callee would pop on return, when Ghidra knows."""
    if target is None:
        return 0
    if target.isThunk():
        target = target.getThunkedFunction(True) or target
    purge = int(target.getStackPurgeSize())
    return purge if 0 < purge < _MAX_PURGE else 0


def _unbalanced(emu, space, size: int, order: str) -> str | None:
    """At the outermost return, the return address must be on top of the stack.

    When it is not, a stubbed call popped more or fewer argument bytes than the
    real callee would (an x86 stdcall import Ghidra has no signature for), and
    anything the function read from the stack afterwards is suspect.
    """
    sp = int(str(emu.readRegister(emu.getStackPointerRegister())))
    raw = bytes(b & 0xFF for b in emu.readMemory(space.getAddress(sp), size))
    top = int.from_bytes(raw, order)
    if top == _RETURN:
        return None
    return (
        f"Stack unbalanced at the return: [sp] holds {format_address(top)}, not the "
        "return address. A stubbed call probably popped the wrong number of argument "
        "bytes; the value may be wrong."
    )


def _name_at(program, addr) -> str:
    """The label at addr, or label+0xN for the data or function it lies inside."""
    symbol = program.getSymbolTable().getPrimarySymbol(addr)
    if symbol is not None and not symbol.isDynamic():
        return str(symbol.getName())
    data = program.getListing().getDataContaining(addr)
    start = data.getAddress() if data is not None else None
    if start is None:
        func = program.getFunctionManager().getFunctionContaining(addr)
        start = func.getEntryPoint() if func is not None else None
    if start is None:
        return str(symbol.getName()) if symbol is not None else ""
    owner = program.getSymbolTable().getPrimarySymbol(start)
    if owner is None:
        return ""
    offset = addr.subtract(start)
    return f"{owner.getName()}+{offset:#x}" if offset else str(owner.getName())


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "emulation"})
    @session.require_open
    def emulate_function(
        address: Address,
        arguments: Annotated[
            list[Argument],
            Field(
                description=(
                    "Arguments in order, in the default convention's registers, then "
                    "on the stack. Each is {value} or a buffer {hex | text, size}. "
                    'Example: [{"value": 0}, {"text": "hello"}, {"value": 5}]'
                )
            ),
        ] = [],  # noqa: B006
        memory: Annotated[
            list[MemoryPreset],
            Field(
                description=(
                    "Memory set before the run: globals, or what a pointer value points "
                    'at. Example: [{"address": "g_key", "hex": "01020304"}]'
                )
            ),
        ] = [],  # noqa: B006
        max_steps: Annotated[
            int,
            Field(
                description="Stop after this many instructions. Example: 1000000",
                ge=1,
                le=_MAX_STEPS,
            ),
        ] = 1_000_000,
    ) -> EmulateResult:
        """Run one function in Ghidra's p-code emulator and return what it computed.

        Use for a decoder's output, a hash or a checksum on chosen inputs, on any
        processor, or to check a rebuilt function against the original (same value,
        buffers and memory_written). Calls into imports, thunks or unmapped memory
        return 0 and are listed in stubbed_calls: check it before trusting the
        result. The program is never changed. Returns {value, stopped, buffers,
        memory_written, stubbed_calls, error, steps, ...}.
        """
        from ghidra.app.emulator import EmulatorHelper  # noqa: PLC0415
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415
        from ghidra.program.model.data import Undefined  # noqa: PLC0415

        program = session.program
        func = resolve_function(address)
        if func.isThunk() or func.isExternal():
            raise GhidraError(
                f"{func.getName()} is a thunk or an import: emulate the function it "
                "reaches instead (get_function shows thunk_target).",
                error_type="InvalidArgument",
            )
        space = program.getAddressFactory().getDefaultAddressSpace()
        mapped_memory = program.getMemory()
        reserved = ((_STACK_TOP - _STACK_SIZE, 2 * _STACK_SIZE), (_SCRATCH, _SCRATCH_SIZE))
        for start, length in reserved:
            lo = space.getAddress(start)
            hi = space.getAddress(min(start + length, space.getMaxAddress().getOffset()))
            if mapped_memory.intersects(lo, hi):
                raise GhidraError(
                    f"The program maps memory at {format_address(start)}, where the "
                    "emulator puts its stack and buffers.",
                    error_type="Unsupported",
                )

        size = int(program.getDefaultPointerSize())
        big = bool(program.getLanguage().isBigEndian())
        order = "big" if big else "little"
        cc = program.getCompilerSpec().getDefaultCallingConvention()
        # Pointer-sized: an 8-byte type on a 32-bit target takes a register pair.
        types = [Undefined.getUndefinedDataType(size)] * (len(arguments) + 1)
        storage = cc.getStorageLocations(program, types, False)
        return_reg = storage[0].getRegister()
        stack_end = 0
        for i, st in enumerate(storage[1:]):
            if st.isRegisterStorage():
                continue
            if not st.isStackStorage() or st.getStackOffset() < 0:
                raise GhidraError(
                    f"Argument {i} would be passed in {st}; only registers and stack "
                    "slots above the return address are supported.",
                    error_type="Unsupported",
                )
            stack_end = max(stack_end, int(st.getStackOffset()) + int(st.size()))
        if stack_end > _MAX_STACK_ARGS:
            raise GhidraError(
                f"The arguments take {stack_end} bytes of stack; at most {_MAX_STACK_ARGS}.",
                error_type="InvalidArgument",
            )

        payloads = [_bytes_of(a, i) for i, a in enumerate(arguments)]
        presets = []
        for i, p in enumerate(memory):
            data = _preset_bytes(p, i, size, big)
            start = resolve_address_value(p.address)
            for lo, length in reserved:
                if start < lo + length and lo < start + len(data):
                    raise GhidraError(
                        f"memory[{i}] at {format_address(start)} overlaps the emulator's "
                        f"stack or buffers ({format_address(lo)}, {length:#x} bytes).",
                        error_type="InvalidArgument",
                    )
            presets.append((start, data))
        emu = EmulatorHelper(program)
        try:
            placed: list[tuple[int, int, int]] = []
            cursor = _SCRATCH
            values: list[int] = []
            for i, (arg, data) in enumerate(zip(arguments, payloads, strict=True)):
                if data is None:
                    values.append(int(arg.value) & ((1 << (8 * size)) - 1))
                    continue
                emu.writeMemory(space.getAddress(cursor), data)
                placed.append((i, cursor, len(data)))
                values.append(cursor)
                cursor += (len(data) + 0xF) & ~0xF
            for start, data in presets:
                emu.writeMemory(space.getAddress(start), data)

            # Ghidra's stack offsets count from the stack pointer at entry, where a
            # pushed return address sits at offset 0 (x86) and arguments above it.
            # Below the arguments the stack is 16-byte aligned, as the ABIs expect.
            ra = cc.getReturnAddress()
            link = program.getRegister(ra[0]) if ra and ra[0].isRegister() else None
            if link is None:
                lang = program.getLanguage()
                link = next((r for r in (lang.getRegister(n) for n in _LINK_REGISTERS) if r), None)
            pushed = 0 if link is not None else size
            sp = _STACK_TOP - ((max(stack_end - pushed, 0) + 0xF) & ~0xF) - pushed
            if link is not None:
                emu.writeRegister(link, _RETURN)
            else:
                emu.writeMemory(space.getAddress(sp), _RETURN.to_bytes(size, order))
            emu.writeRegister(emu.getStackPointerRegister(), sp)
            for v, st in zip(values, storage[1:], strict=False):
                if st.isRegisterStorage():
                    emu.writeRegister(st.getRegister(), v)
                    continue
                width = int(st.size())
                emu.writeMemory(
                    space.getAddress(sp + int(st.getStackOffset())),
                    (v & ((1 << (8 * width)) - 1)).to_bytes(width, order),
                )
            emu.writeRegister(emu.getPCRegister(), func.getEntryPoint().getOffset())
            # After the setup writes, so only the run's own writes are tracked.
            emu.enableMemoryWriteTracking(True)

            fm = program.getFunctionManager()

            def _loaded(addr) -> bool:
                block = mapped_memory.getBlock(addr)
                return block is not None and block.isInitialized()

            listing = program.getListing()
            thumb_bit = 1 if program.getLanguage().getRegister("TMode") is not None else 0
            stubbed: list[StubbedCall] = []
            steps = 0
            depth = 0
            stopped, error = "step_limit", None
            monitor = cancel.job_monitor()
            while steps < max_steps:
                if steps % 4096 == 0:
                    cancel.check()
                before = emu.getExecutionAddress()
                ins = listing.getInstructionAt(before)
                flow = ins.getFlowType() if ins is not None else None
                returning = flow is not None and flow.isTerminal() and not flow.isCall()
                # Stop before the outermost return instead of running it: returning
                # into the sentinel faults on ARM (bx lr switches instruction set at
                # an address with no context). A return with a delay slot runs, as
                # its slot can set the result.
                if returning and depth == 0 and ins.getDelaySlotDepth() == 0:
                    stopped = "returned"
                    if link is None:
                        error = _unbalanced(emu, space, size, order)
                    break
                if not emu.step(monitor):
                    stopped, error = "error", str(emu.getLastError())
                    break
                steps += 1
                pc = emu.getExecutionAddress()
                if pc.getOffset() == _RETURN:
                    stopped = "returned"
                    break
                if returning:
                    depth -= 1
                    continue
                if flow is None or not flow.isCall():
                    continue
                target = _import_called(program, ins) or fm.getFunctionAt(pc)
                real = target.getThunkedFunction(True) if target is not None else None
                if real is not None and not real.isExternal() and _loaded(real.getEntryPoint()):
                    # A PLT stub of a function in this program (a shared library
                    # calling its own export): go where the loader would send it.
                    emu.writeRegister(emu.getPCRegister(), real.getEntryPoint().getOffset())
                    target, pc = real, real.getEntryPoint()
                # A tail call (a terminal call) pushes no frame: its callee returns
                # straight to our caller.
                tail = flow.isTerminal()
                stub = target is not None and (target.isThunk() or target.isExternal())
                if not stub and _loaded(pc):
                    depth += 0 if tail else 1
                    continue
                # Not followed: return 0 to the caller at once.
                stubbed.append(
                    StubbedCall(
                        from_address=format_address(before.getOffset()),
                        target=format_address(pc.getOffset()),
                        name=str(target.getName()) if target is not None else "",
                    )
                )
                if link is not None:
                    # Thumb's bl leaves the mode bit in lr; the PC takes the address.
                    back = int(str(emu.readRegister(link))) & ~thumb_bit
                else:
                    csp = int(str(emu.readRegister(emu.getStackPointerRegister())))
                    raw = bytes(b & 0xFF for b in emu.readMemory(space.getAddress(csp), size))
                    back = int.from_bytes(raw, order)
                    # A callee-pops convention (x86 stdcall) also drops its arguments.
                    emu.writeRegister(emu.getStackPointerRegister(), csp + size + _purge(target))
                emu.writeRegister(return_reg, 0)
                emu.writeRegister(emu.getPCRegister(), back)
                if tail:
                    depth -= 1
                if back == _RETURN:
                    stopped = "returned"
                    break

            value = None
            if stopped == "returned" and return_reg is not None:
                value = format_address(int(str(emu.readRegister(return_reg))))
            buffers = []
            for i, start, length in placed:
                raw = bytes(b & 0xFF for b in emu.readMemory(space.getAddress(start), length))
                buffers.append(
                    BufferOut(
                        argument=i,
                        address=format_address(start),
                        hex=raw.hex(),
                        text=raw.split(b"\0", 1)[0].decode("utf-8", "replace"),
                    )
                )

            # The stack and the buffer arguments are reported elsewhere (or are the
            # run's own scratch); what is left is the function's effect on memory.
            written = AddressSet(emu.getTrackedMemoryWriteSet())
            own = [(_STACK_TOP - _STACK_SIZE, 2 * _STACK_SIZE)]
            own += [(start, length) for _, start, length in placed]
            for start, length in own:
                written.delete(space.getAddress(start), space.getAddress(start + length - 1))
            ranges = [r for r in written.getAddressRanges() if r.getAddressSpace().isMemorySpace()]
            memory_written = []
            for r in ranges[:_MAX_WRITTEN_RANGES]:
                start = r.getMinAddress()
                raw = emu.readMemory(start, min(int(r.getLength()), _MAX_WRITTEN_SHOWN))
                memory_written.append(
                    WrittenRange(
                        address=format_address(start.getOffset()),
                        size=int(r.getLength()),
                        name=_name_at(program, start),
                        hex=bytes(b & 0xFF for b in raw).hex(),
                    )
                )
            return EmulateResult(
                function=str(func.getName()),
                address=format_address(func.getEntryPoint().getOffset()),
                stopped=stopped,
                value=value,
                steps=steps,
                pc=format_address(emu.getExecutionAddress().getOffset()),
                error=error,
                stubbed_calls=stubbed,
                buffers=buffers,
                memory_written=memory_written,
                memory_written_ranges=len(ranges),
            )
        finally:
            emu.dispose()
