# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Binary modification tools — patching, code/function creation, undefine."""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_MUTATE,
    Address,
    HexBytes,
    format_address,
    read_memory,
    relocation_warnings,
    resolve_address,
    write_memory,
)
from re_mcp_ghidra.session import session


class PatchBytesResult(BaseModel):
    """Result of patching bytes."""

    address: str = Field(description="Patch address (hex).")
    size: int = Field(description="Number of bytes patched.")
    old_bytes: str = Field(description="Previous bytes (hex).")
    new_bytes: str = Field(description="New bytes (hex).")
    warnings: list[str] = Field(
        default_factory=list,
        description="Problems the patch did not stop, such as overlapping a relocation.",
    )


class CreateFunctionResult(BaseModel):
    """Result of creating a function."""

    address: str = Field(description="Function start address (hex).")
    name: str = Field(description="Function name.")
    end: str = Field(description="Function end address (hex, exclusive).")
    size: int = Field(description="Function size in bytes.")
    disassembled: int = Field(
        default=0,
        description="Bytes disassembled first because the entry had no instruction.",
    )
    split_from: str | None = Field(
        default=None,
        description="Function whose body held the address and lost that code to the new "
        "one (undo reverts), else null.",
    )
    split_from_size: int | None = Field(
        default=None, description="That function's size in bytes after the split."
    )


class MakeCodeResult(BaseModel):
    """Result of converting to code."""

    address: str = Field(description="Target address (hex).")
    size: int = Field(
        description="Bytes now code: the instruction at the address (flow 'one'), or every "
        "byte disassembled (flow 'follow')."
    )
    status: str = Field(description="Status message.")


class ClearCodeUnitsResult(BaseModel):
    """Result of undefining an item."""

    address: str = Field(description="Target address (hex).")
    size: int = Field(description="Number of bytes undefined.")
    status: str = Field(description="Status message.")


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"modification", "patching"})
    @session.require_open
    def patch_bytes(
        address: Address,
        hex_bytes: HexBytes,
    ) -> PatchBytesResult:
        """Overwrite raw bytes at an address with literal hex bytes (destructive).

        Existing code units over the range are cleared first. Use patch_instruction to
        assemble and write an instruction from text instead of raw bytes. Accepts up to
        1 MB. Returns address, size, old_bytes and new_bytes (hex; old_bytes is empty
        when the previous bytes were unreadable) and warnings (e.g. the patch overlaps
        a relocation, which export_program restores by default).
        """
        program = session.program
        memory = program.getMemory()
        addr = resolve_address(address)

        # Parse hex bytes
        _MAX_PATCH_HEX_LEN = 2 * 1024 * 1024  # 1 MB of data = 2M hex chars
        cleaned = hex_bytes.replace(" ", "")
        if not cleaned:
            raise GhidraError("Empty hex string", error_type="InvalidArgument")
        if len(cleaned) > _MAX_PATCH_HEX_LEN:
            raise GhidraError(
                f"Patch data too large ({len(cleaned)} hex chars, max {_MAX_PATCH_HEX_LEN})",
                error_type="InvalidArgument",
            )
        try:
            new_bytes = bytes.fromhex(cleaned)
        except ValueError:
            raise GhidraError(
                f"Invalid hex string: {hex_bytes!r}", error_type="InvalidArgument"
            ) from None

        # Read old bytes for the response
        try:
            old_bytes = read_memory(memory, addr, len(new_bytes)).hex()
        except Exception:
            old_bytes = ""

        # Write new bytes (clear code units first to avoid conflicts)
        write_memory(program, addr, new_bytes, label="Patch bytes")

        return PatchBytesResult(
            address=format_address(addr.getOffset()),
            size=len(new_bytes),
            old_bytes=old_bytes,
            new_bytes=new_bytes.hex(),
            warnings=relocation_warnings(program, addr, len(new_bytes)),
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"modification"})
    @session.require_open
    def create_function(
        address: Address,
    ) -> CreateFunctionResult:
        """Define a function whose entry is the given address; Ghidra derives its body.

        Undefined bytes at the entry are disassembled first, along the function's own
        branches and fall-through, not into the functions it calls (Ghidra's own
        command would make a one-byte function there). Use
        disassemble_at to mark bytes as code without creating a function. Fails with
        CreateFailed when Ghidra cannot create one there. At an address inside another
        function it succeeds and cuts that function short: split_from names it (a
        mid-function block is usually not a real entry; undo reverts). Returns the
        entry address, name, end (exclusive), size in bytes, disassembled,
        split_from and split_from_size.
        """
        from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415

        program = session.program
        addr = resolve_address(address)
        fm = program.getFunctionManager()
        host = fm.getFunctionContaining(addr)
        if host is not None and host.getEntryPoint().equals(addr):
            host = None

        tx_id = program.startTransaction("Create function")
        try:
            # CreateFunctionCmd never disassembles: on undefined bytes its body is
            # the entry byte alone (CreateFunctionCmd.getFunctionBody).
            disassembled = 0
            if program.getListing().getInstructionAt(addr) is None:
                try:
                    disassembled = _disassemble_body(program, addr)
                except GhidraError:
                    program.endTransaction(tx_id, False)
                    raise
            cmd = CreateFunctionCmd(addr)
            success = cmd.applyTo(program)
            program.endTransaction(tx_id, success)
            if not success:
                raise GhidraError(
                    f"Failed to create function at {format_address(addr.getOffset())}",
                    error_type="CreateFailed",
                )
        except GhidraError:
            raise
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to create function: {e}", error_type="CreateFailed") from e

        func = program.getFunctionManager().getFunctionAt(addr)
        if func is None:
            raise GhidraError(
                f"Function created but not found at {format_address(addr.getOffset())}",
                error_type="CreateFailed",
            )

        body = func.getBody()
        entry = func.getEntryPoint().getOffset()
        end = body.getMaxAddress().getOffset() + 1 if body.getNumAddresses() > 0 else entry
        split_from = split_size = None
        if host is not None:
            parent = fm.getFunctionAt(host.getEntryPoint())
            if parent is not None:
                split_from = str(parent.getName())
                split_size = int(parent.getBody().getNumAddresses())

        return CreateFunctionResult(
            address=format_address(entry),
            name=func.getName(),
            end=format_address(end),
            size=int(body.getNumAddresses()),
            disassembled=disassembled,
            split_from=split_from,
            split_from_size=split_size,
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"modification"})
    @session.require_open
    def disassemble_at(
        address: Address,
        flow: Annotated[
            Literal["one", "follow"],
            Field(
                description=(
                    "'one': only the instruction at the address. 'follow': keep going "
                    "along every branch, call and fall-through, like Ghidra's Disassemble "
                    'command, until known code or bad bytes. Example: "follow"'
                )
            ),
        ] = "one",
    ) -> MakeCodeResult:
        """Disassemble at an address without creating a function.

        Use it to turn misidentified data into code or to reach unanalysed code;
        flow "follow" recovers a whole routine in one call. Use create_function when
        you also want a function boundary. Returns address, size (bytes now code: the
        instruction at the address, or everything disassembled with "follow") and
        status "ok".
        """
        program = session.program
        addr = resolve_address(address)

        tx_id = program.startTransaction("Disassemble at address")
        try:
            followed = _disassemble(program, addr, follow=flow == "follow")
            program.endTransaction(tx_id, True)
        except GhidraError:
            program.endTransaction(tx_id, False)
            raise
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to disassemble: {e}", error_type="CreateFailed") from e

        insn = program.getListing().getInstructionAt(addr)
        size = followed if flow == "follow" else (insn.getLength() if insn else 0)
        return MakeCodeResult(
            address=format_address(addr.getOffset()),
            size=size,
            status="ok",
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"modification"})
    @session.require_open
    def clear_code_units(
        address: Address,
        size: Annotated[
            int,
            Field(description="Number of bytes from address to undefine. Example: 16"),
        ] = 1,
    ) -> ClearCodeUnitsResult:
        """Clear code and data over a byte range, leaving the byte values unchanged.

        Use before re-typing or re-disassembling a region; patch_bytes changes the
        bytes themselves. Returns address, size and status "ok".
        """
        program = session.program
        listing = program.getListing()
        addr = resolve_address(address)
        end_addr = addr.add(size - 1)

        tx_id = program.startTransaction("Clear code units")
        try:
            listing.clearCodeUnits(addr, end_addr, False)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(
                f"Failed to undefine {size} bytes at {format_address(addr.getOffset())}",
                error_type="ClearFailed",
            ) from e

        return ClearCodeUnitsResult(
            address=format_address(addr.getOffset()),
            size=size,
            status="ok",
        )


# Cap on the instructions PseudoDisassembler walks for one function body.
_MAX_BODY_INSTRUCTIONS = 1_000_000


def _disassemble_body(program, addr) -> int:
    """Disassemble only the flow of the function starting at *addr*; bytes disassembled.

    DisassembleCommand follows calls too: on libjvm.so imported without analysis, one
    create_function disassembled 2 MB of the program in 11 s. PseudoDisassembler's
    followSubFlows walks branches and fall-through but not calls, and bounds the command.
    """
    from ghidra.app.cmd.disassemble import DisassembleCommand  # noqa: PLC0415
    from ghidra.app.util import PseudoDisassembler  # noqa: PLC0415

    body = PseudoDisassembler(program).followSubFlows(
        addr, _MAX_BODY_INSTRUCTIONS, _follow_everything()
    )
    if body is None or body.isEmpty():
        return _disassemble(program, addr, follow=False)
    cmd = DisassembleCommand(addr, body, True)
    if not cmd.applyTo(program, job_monitor()):
        raise GhidraError(
            f"Failed to disassemble at {format_address(addr.getOffset())}: {cmd.getStatusMsg()}",
            error_type="CreateFailed",
        )
    done = cmd.getDisassembledAddressSet()
    return int(done.getNumAddresses()) if done is not None else 0


def _follow_everything():
    """A PseudoFlowProcessor that keeps every instruction and follows every flow."""
    from jpype import JImplements, JOverride  # noqa: PLC0415

    @JImplements("ghidra.app.util.PseudoFlowProcessor")
    class _All:
        @JOverride
        def process(self, instr):
            return True

        @JOverride
        def followFlows(self, instr):
            return True

    return _All()


def _disassemble(program, addr, follow: bool) -> int:
    """Disassemble at *addr*, one instruction or following the flow; bytes disassembled."""
    from ghidra.app.cmd.disassemble import DisassembleCommand  # noqa: PLC0415
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    if follow:
        cmd = DisassembleCommand(addr, None, True)
    else:
        one = AddressSet(addr, addr)
        cmd = DisassembleCommand(one, one)
    if not cmd.applyTo(program, job_monitor()):
        raise GhidraError(
            f"Failed to disassemble at {format_address(addr.getOffset())}: {cmd.getStatusMsg()}",
            error_type="CreateFailed",
        )
    done = cmd.getDisassembledAddressSet()
    return int(done.getNumAddresses()) if done is not None else 0
