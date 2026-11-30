# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Data type lookup and deletion in the program's data type manager."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_READ_ONLY,
)
from re_mcp_ghidra.session import session


class TypeMember(BaseModel):
    """A member of a struct/union type."""

    name: str = Field(description="Member name.")
    type: str = Field(description="Member type.")
    offset: int = Field(description="Member offset in bytes.")
    size: int = Field(description="Member size in bytes.")
    comment: str = Field(default="", description="Member comment.")


class GetDataTypeResult(BaseModel):
    """Detailed data type information."""

    name: str = Field(description="Type name.")
    category: str = Field(description="Category path.")
    size: int = Field(description="Type size in bytes.")
    kind: str = Field(description="Type kind (struct, union, enum, typedef, other).")
    declaration: str = Field(description="Type declaration string.")
    members: list[TypeMember] | None = Field(
        default=None, description="Members for struct/union types."
    )
    enum_values: dict[str, int] | None = Field(
        default=None, description="Enum name-value pairs for enum types."
    )


class DeleteDataTypeResult(BaseModel):
    """Result of deleting a local type."""

    name: str = Field(description="Deleted type name.")
    category: str = Field(description="Category path.")
    status: str = Field(description="Status message.")
    replaced_uses: int = Field(default=0, description="Uses turned into undefined (force).")


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"types"})
    @session.require_open
    def get_data_type(name: str) -> GetDataTypeResult:
        """Get detailed type information including members by name.

        For structs/unions, returns all member details (name, type, offset,
        size). For enums, returns name-value pairs. Use list_data_types
        to browse available types.

        Args:
            name: Name of the data type.
        """
        from ghidra.program.model.data import (  # noqa: PLC0415
            Enum,
            Structure,
            TypeDef,
            Union,
        )

        program = session.program
        dtm = program.getDataTypeManager()

        # Find the type by name
        dt = None
        for existing in dtm.getAllDataTypes():
            if existing.getName() == name:
                dt = existing
                break

        if dt is None:
            raise GhidraError(f"Type not found: {name!r}", error_type="NotFound")

        kind = "other"
        members = None
        enum_values = None

        if isinstance(dt, Structure):
            kind = "struct"
            members = []
            for i in range(dt.getNumComponents()):
                comp = dt.getComponent(i)
                members.append(
                    TypeMember(
                        name=comp.getFieldName() or f"field_{i}",
                        type=comp.getDataType().getName(),
                        offset=comp.getOffset(),
                        size=comp.getLength(),
                        comment=comp.getComment() or "",
                    )
                )
        elif isinstance(dt, Union):
            kind = "union"
            members = []
            for i in range(dt.getNumComponents()):
                comp = dt.getComponent(i)
                members.append(
                    TypeMember(
                        name=comp.getFieldName() or f"field_{i}",
                        type=comp.getDataType().getName(),
                        offset=0,
                        size=comp.getLength(),
                        comment=comp.getComment() or "",
                    )
                )
        elif isinstance(dt, Enum):
            kind = "enum"
            enum_values = {}
            for en_name in dt.getNames():
                enum_values[en_name] = dt.getValue(en_name)
        elif isinstance(dt, TypeDef):
            kind = "typedef"

        cat = dt.getCategoryPath()
        return GetDataTypeResult(
            name=dt.getName(),
            category=str(cat) if cat else "",
            size=dt.getLength(),
            kind=kind,
            declaration=str(dt),
            members=members,
            enum_values=enum_values,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"types"})
    @session.require_open
    def delete_data_type(
        name: Annotated[
            str,
            Field(
                description="Exact, case-sensitive name of the type (any kind: typedef, enum, "
                "struct, function definition, ...). Example: 'DWORD_PTR'"
            ),
        ],
        force: Annotated[
            bool,
            Field(
                description=(
                    "Delete even when the type is used: every use (data, return types, "
                    "parameters, locals, members, typedefs) becomes undefined. Without it a "
                    "used type is refused with TypeInUse listing the uses. Example: false"
                )
            ),
        ] = False,
    ) -> DeleteDataTypeResult:
        """Delete any data type by exact name from the program's data type manager.

        Works for every kind of type; delete_structure and delete_enum are the
        struct-only and enum-only variants. Revert with undo. Fails with NotFound for an
        unknown name, and with TypeInUse for a type still in use unless force. Returns
        name, category, status "deleted" and replaced_uses.
        """
        program = session.program
        dtm = program.getDataTypeManager()

        # Find the type by name
        dt = None
        for existing in dtm.getAllDataTypes():
            if existing.getName() == name:
                dt = existing
                break

        if dt is None:
            raise GhidraError(f"Type not found: {name!r}", error_type="NotFound")

        from re_mcp_ghidra.type_uses import refuse_if_used  # noqa: PLC0415

        replaced = refuse_if_used(dt, force)
        cat = dt.getCategoryPath()

        tx_id = program.startTransaction("Delete local type")
        try:
            dtm.remove(dt)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to delete type: {e}", error_type="DeleteFailed") from e

        return DeleteDataTypeResult(
            name=name,
            category=str(cat) if cat else "",
            status="deleted",
            replaced_uses=replaced,
        )
