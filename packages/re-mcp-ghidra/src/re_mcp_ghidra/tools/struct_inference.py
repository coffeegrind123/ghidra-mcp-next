# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Infer a structure from how a variable is used (Ghidra's Auto Create Structure).

Follows Ghidra's own FillOutStructureCmd: FillOutStructureHelper collects the
offsets and sizes a pointer variable is read and written at (following it into
callees), builds a structure from them, and the variable is retyped to a pointer
to it. A variable that already points to a structure gets that structure
extended, not a duplicate. A ``this`` parameter of a function with no class gets
a class namespace of the same name, as in the GUI, and is not retyped (Ghidra
types ``this`` from the class).

Idea from symgraph/GhidrAssistMCP (MIT); implemented from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_MUTATE, Address, resolve_function
from re_mcp_ghidra.session import session


class InferredMember(BaseModel):
    offset: int = Field(description="Byte offset in the structure.")
    name: str = Field(description="Field name.")
    type: str = Field(description="Field type.")
    size: int = Field(description="Field size in bytes.")


class InferredStructure(BaseModel):
    function: str = Field(description="Function the variable belongs to.")
    variable: str = Field(description="The variable the structure was inferred from.")
    structure: str = Field(description="The structure's category path.")
    size: int = Field(description="Structure size in bytes.")
    extended: bool = Field(description="An existing structure was extended, not created.")
    retyped: bool = Field(description="The variable now points to the structure.")
    members: list[InferredMember] = Field(description="Defined members, by offset.")


def _find_variable(func, name: str, storage: str):
    from re_mcp_ghidra.tools.decompiler import _symbols  # noqa: PLC0415
    from re_mcp_ghidra.tools.program_analysis import _high_function  # noqa: PLC0415

    if bool(name) == bool(storage):
        raise GhidraError("Give exactly one of variable_name or storage.", "InvalidArguments")
    syms = _symbols(_high_function(func))
    if name:
        found = [s for s in syms if str(s.getName()) == name]
    else:
        found = [s for s in syms if str(s.getStorage()) == storage]
    if len(found) != 1:
        known = ", ".join(sorted(str(s.getName()) for s in syms)[:40])
        what = f"named {name!r}" if name else f"at {storage}"
        problem = "no variable" if not found else "several variables"
        raise GhidraError(
            f"{problem} {what} in {func.getName()}. Known: {known}.",
            error_type="NotFound" if not found else "InvalidArguments",
        )
    var = found[0].getHighVariable()
    if var is None:
        raise GhidraError(f"{found[0].getName()} has no decompiler variable.", "NotFound")
    return var


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"structs", "decompiler"})
    @session.require_open
    def infer_structure(
        function_address: Address,
        variable_name: Annotated[
            str,
            Field(
                description=(
                    "Pointer variable or parameter as the decompiler shows it "
                    "(list_decompiler_variables); empty when storage is given. "
                    'Example: "param_1"'
                )
            ),
        ] = "",
        storage: Annotated[
            str,
            Field(
                description=(
                    "Pick the variable by storage instead, as list_decompiler_variables "
                    'shows it. Example: "RDI:8"'
                )
            ),
        ] = "",
        name: Annotated[
            str,
            Field(
                description=(
                    "Name for a new structure (in /auto_structs); empty takes Ghidra's "
                    "(astruct, astruct_1, ...). Ignored when an existing one is extended. "
                    'Example: "Conn"'
                )
            ),
        ] = "",
    ) -> InferredStructure:
        """Build a structure from the offsets a pointer variable is accessed at.

        Ghidra's Auto Create Structure: collects every read and write through the
        variable (following it into the functions it is passed to), creates a
        structure with a field per offset, and retypes the variable to a pointer to
        it. A variable already typed as a structure pointer gets that structure
        extended instead. Use create_structure / add_struct_member to define one by
        hand. Returns function, variable, structure (path), size, extended, retyped
        and members [{offset, name, type, size}].
        """
        from ghidra.app.decompiler.component import DecompilerUtils  # noqa: PLC0415
        from ghidra.app.decompiler.util import FillOutStructureHelper  # noqa: PLC0415
        from ghidra.program.model.data import (  # noqa: PLC0415
            DataTypeConflictHandler,
            PointerDataType,
        )
        from ghidra.program.model.pcode import HighFunctionDBUtil  # noqa: PLC0415
        from ghidra.program.model.symbol import SourceType  # noqa: PLC0415
        from ghidra.util.task import TaskMonitor  # noqa: PLC0415

        program = session.program
        func = resolve_function(function_address)
        var = _find_variable(func, variable_name, storage)
        var_name = str(var.getName())
        extended = FillOutStructureHelper.getStructureForExtending(var.getDataType()) is not None

        decomp = session.new_decompiler()
        tx = program.startTransaction("Infer structure")
        commit = False
        try:
            helper = FillOutStructureHelper(program, TaskMonitor.DUMMY)
            struct = helper.processStructure(var, func, False, True, decomp)
            if struct is None:
                raise GhidraError(
                    f"No accesses through {var_name} at fixed offsets: nothing to infer.",
                    error_type="NothingInferred",
                )
            if name and not extended:
                category = struct.getCategoryPath()
                if program.getDataTypeManager().getDataType(category, name) is not None:
                    raise GhidraError(
                        f"A data type {category.getPath()}/{name} already exists.",
                        error_type="InvalidArguments",
                    )
                struct.setName(name)
            pointer = program.getDataTypeManager().addDataType(
                PointerDataType(struct), DataTypeConflictHandler.DEFAULT_HANDLER
            )
            struct = pointer.getDataType()
            is_this = bool(DecompilerUtils.isThisParameter(var, func))
            if not is_this:
                HighFunctionDBUtil.updateDBVariable(
                    var.getSymbol(), None, pointer, SourceType.USER_DEFINED
                )
            commit = True
        finally:
            program.endTransaction(tx, commit)
            decomp.dispose()

        return InferredStructure(
            function=str(func.getName()),
            variable=var_name,
            structure=str(struct.getPathName()),
            size=int(struct.getLength()),
            extended=extended,
            retyped=not is_this,
            members=[
                InferredMember(
                    offset=int(c.getOffset()),
                    name=str(c.getFieldName() or c.getDefaultFieldName()),
                    type=str(c.getDataType().getName()),
                    size=int(c.getLength()),
                )
                for c in struct.getDefinedComponents()
            ],
        )
