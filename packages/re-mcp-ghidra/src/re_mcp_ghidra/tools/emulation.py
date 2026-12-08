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
# Link registers, for conventions that name no return-address storage (AArch64).
_LINK_REGISTERS = ("x30", "lr", "ra")


class Argument(BaseModel):
    """One argument: an integer, or a buffer the emulator places in memory."""

    value: int | None = Field(default=None, description="An integer argument. Example: 1024")
    hex: str | None = Field(
        default=None,
        description='Bytes for a buffer; its address is passed. Example: "8f3a2b00"',
    )
    text: str | None = Field(
        default=None,
        description="A string for a NUL-terminated UTF-8 buffer; its address is passed. "
        'Example: "LoadLibraryA"',
    )
    size: int | None = Field(
        default=None,
        description="Buffer size in bytes, zero-filled past hex/text: room for output. "
        "Example: 256",
    )


class StubbedCall(BaseModel):
    from_address: str = Field(description="Instruction that made the call (hex).")
    target: str = Field(description="Called address (hex).")
    name: str = Field(description="Name at the target, or empty.")


class BufferOut(BaseModel):
    argument: int = Field(description="Index of the argument the buffer was passed as.")
    address: str = Field(description="Emulator address of the buffer (hex).")
    hex: str = Field(description="Buffer contents after the run.")
    text: str = Field(description="Contents up to the first NUL, decoded as UTF-8 (lossy).")


class EmulateResult(BaseModel):
    function: str = Field(description="Name of the function run.")
    address: str = Field(description="Its entry point (hex).")
    stopped: str = Field(
        description="returned (reached the caller), step_limit, or error (see error)."
    )
    value: str | None = Field(
        default=None, description="Return register after a return (hex), else null."
    )
    steps: int = Field(description="Instructions executed.")
    pc: str = Field(description="Program counter where it stopped (hex).")
    error: str | None = Field(default=None, description="The emulator's error, if any.")
    stubbed_calls: list[StubbedCall] = Field(
        description="Calls not followed (imports, thunks, unmapped targets): each "
        "returned 0 at once. Their effects are missing from the result."
    )
    buffers: list[BufferOut] = Field(description="Every buffer argument, after the run.")


def _bytes_of(arg: Argument, index: int) -> bytes | None:
    if arg.hex is not None and arg.text is not None:
        raise GhidraError(
            f"Argument {index}: give hex or text, not both.", error_type="InvalidArgument"
        )
    if arg.hex is not None:
        try:
            data = bytes.fromhex(arg.hex.replace(" ", ""))
        except ValueError as e:
            raise GhidraError(
                f"Argument {index}: hex is not hex bytes: {e}", error_type="InvalidArgument"
            ) from e
    elif arg.text is not None:
        data = arg.text.encode() + b"\0"
    elif arg.size is not None:
        data = b""
    else:
        if arg.value is None:
            raise GhidraError(
                f"Argument {index}: give value, hex, text or size.",
                error_type="InvalidArgument",
            )
        return None
    if arg.value is not None:
        raise GhidraError(
            f"Argument {index}: value is for integers; a buffer takes hex, text or size.",
            error_type="InvalidArgument",
        )
    size = max(len(data), arg.size or 0)
    if size > _MAX_BUFFER:
        raise GhidraError(
            f"Argument {index}: buffer of {size} bytes; at most {_MAX_BUFFER}.",
            error_type="InvalidArgument",
        )
    return data + b"\0" * (size - len(data))


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "emulation"})
    @session.require_open
    def emulate_function(
        address: Address,
        arguments: Annotated[
            list[Argument],
            Field(
                description=(
                    "Arguments in order, as the default calling convention passes "
                    "integers and pointers in registers. Each is {value} or a buffer "
                    '{hex | text, size}. Example: [{"value": 0}, {"text": "hello"}, '
                    '{"value": 5}]'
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

        Use to get a decoder's output, a hash or a checksum for chosen inputs
        without reimplementing the code: works on any processor with a Ghidra
        language. Integers go in the convention's argument registers; buffers are
        placed in emulator memory and their addresses passed, and are returned after
        the run, so a decoder's output buffer can be read. Global data comes from the
        program as loaded. Calls into imports, thunks or unmapped memory are not
        followed: they return 0 at once and are listed, so check stubbed_calls before
        trusting the result. The program itself is never changed. Arguments passed on
        the stack are not supported. Returns {function, address, stopped, value,
        steps, pc, error, stubbed_calls, buffers}.
        """
        from ghidra.app.emulator import EmulatorHelper  # noqa: PLC0415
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
        memory = program.getMemory()
        for start, length in ((_STACK_TOP - _STACK_SIZE, 2 * _STACK_SIZE), (_SCRATCH, 1 << 24)):
            lo = space.getAddress(start)
            hi = space.getAddress(min(start + length, space.getMaxAddress().getOffset()))
            if memory.intersects(lo, hi):
                raise GhidraError(
                    f"The program maps memory at {format_address(start)}, where the "
                    "emulator puts its stack and buffers.",
                    error_type="Unsupported",
                )

        size = int(program.getDefaultPointerSize())
        big = bool(program.getLanguage().isBigEndian())
        cc = program.getCompilerSpec().getDefaultCallingConvention()
        # Pointer-sized: an 8-byte type on a 32-bit target takes a register pair.
        types = [Undefined.getUndefinedDataType(size)] * (len(arguments) + 1)
        storage = cc.getStorageLocations(program, types, False)
        return_reg = storage[0].getRegister()

        payloads = [_bytes_of(a, i) for i, a in enumerate(arguments)]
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

            sp = _STACK_TOP
            ra = cc.getReturnAddress()
            link = program.getRegister(ra[0]) if ra and ra[0].isRegister() else None
            if link is None:
                lang = program.getLanguage()
                link = next((r for r in (lang.getRegister(n) for n in _LINK_REGISTERS) if r), None)
            if link is not None:
                emu.writeRegister(link, _RETURN)
            else:
                sp -= size
                emu.writeMemory(
                    space.getAddress(sp), _RETURN.to_bytes(size, "big" if big else "little")
                )
            emu.writeRegister(emu.getStackPointerRegister(), sp)
            for i, v in enumerate(values):
                reg = storage[i + 1].getRegister()
                if reg is None:
                    raise GhidraError(
                        f"Argument {i} would be passed on the stack; only register "
                        "arguments are supported.",
                        error_type="Unsupported",
                    )
                emu.writeRegister(reg, v)
            emu.writeRegister(emu.getPCRegister(), func.getEntryPoint().getOffset())

            fm = program.getFunctionManager()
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
                target = fm.getFunctionAt(pc)
                mapped = memory.getBlock(pc)
                stub = target is not None and (target.isThunk() or target.isExternal())
                if not stub and mapped is not None and mapped.isInitialized():
                    depth += 1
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
                    back = int.from_bytes(raw, "big" if big else "little")
                    emu.writeRegister(emu.getStackPointerRegister(), csp + size)
                emu.writeRegister(return_reg, 0)
                emu.writeRegister(emu.getPCRegister(), back)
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
            )
        finally:
            emu.dispose()
