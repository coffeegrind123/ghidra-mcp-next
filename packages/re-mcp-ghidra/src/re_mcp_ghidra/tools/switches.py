# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Switch/jump table analysis tools."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    Address,
    Limit,
    Offset,
    format_address,
    paginate_iter,
    resolve_address,
)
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
        from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415
        from ghidra.program.model.symbol import RefType, SourceType  # noqa: PLC0415
        from java.util import ArrayList  # noqa: PLC0415

        program = session.program
        listing = program.getListing()
        refs = program.getReferenceManager()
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
        dests = ArrayList()
        for target in targets:
            dest = resolve_address(target)
            if listing.getInstructionAt(dest) is None:
                raise GhidraError(
                    f"No instruction at target {format_address(dest.getOffset())}: "
                    "disassemble_at it first.",
                    error_type="InvalidArguments",
                )
            dests.add(dest)

        tx_id = program.startTransaction("Set switch override")
        try:
            old = [
                r for r in insn.getReferencesFrom() if r.getReferenceType() == RefType.COMPUTED_JUMP
            ]
            for ref in old:
                refs.delete(ref)
            _clear_override(program, func, addr)
            if targets:
                for dest in dests:
                    insn.addOperandReference(
                        0, dest, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED
                    )
                _new_override(func, addr, dests).writeOverride(func)
                CreateFunctionCmd.fixupFunctionBody(program, func, job_monitor())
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
            removed=len(old),
            override=_override_cases(program, func, addr) is not None,
        )
