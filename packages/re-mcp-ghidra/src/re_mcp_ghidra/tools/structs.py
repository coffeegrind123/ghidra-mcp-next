# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Structure (struct/union) management tools."""

from __future__ import annotations

import re
from collections import Counter
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_MUTATE,
    ANNO_MUTATE_NON_IDEMPOTENT,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    paginate_iter,
)
from re_mcp_ghidra.session import session


class StructSummary(BaseModel):
    name: str
    size: int
    member_count: int
    is_union: bool = False
    category: str = ""


class StructMember(BaseModel):
    offset: int
    name: str
    type: str
    size: int
    comment: str = ""
    bit_offset: int | None = Field(
        default=None, description="Bitfields only: first bit, counted from bit 0 at offset."
    )
    bit_size: int | None = Field(default=None, description="Bitfields only: width in bits.")


class StructDetailResult(BaseModel):
    name: str
    size: int
    is_union: bool
    category: str
    members: list[StructMember]


class CreateStructResult(BaseModel):
    name: str
    is_union: bool
    status: str


class AddStructMemberResult(BaseModel):
    struct_name: str
    member_name: str
    offset: int
    type: str
    status: str
    replaced: list[str] = Field(
        default_factory=list, description="Members the new one replaced (name: type)."
    )
    grew_by: int = Field(
        default=0, description="Bytes added at the end to fit a member placed past it."
    )
    bit_offset: int | None = Field(
        default=None, description="Bitfields only: where it landed, first bit at offset."
    )
    bit_size: int | None = Field(default=None, description="Bitfields only: width in bits.")


class RetypeStructMemberResult(BaseModel):
    struct_name: str
    member_name: str
    old_type: str
    new_type: str
    status: str


class RenameStructMemberResult(BaseModel):
    struct_name: str
    old_name: str
    new_name: str


class DeleteStructMemberResult(BaseModel):
    struct_name: str
    member_name: str
    old_size: int


class ResizeStructResult(BaseModel):
    struct_name: str
    old_size: int
    new_size: int
    removed: list[str] = Field(
        default_factory=list,
        description="Members (name: type) that ended past the new size and were removed.",
    )


class DeleteStructureResult(BaseModel):
    name: str
    old_size: int
    old_member_count: int
    replaced_uses: int = Field(default=0, description="Uses turned into undefined (force).")


def _resolve_struct(name: str):
    """Resolve a structure by name from the data type manager."""

    program = session.program
    dtm = program.getDataTypeManager()

    # Search all categories
    for dt in dtm.getAllDataTypes():
        if dt.getName() == name:
            from ghidra.program.model.data import Structure, Union  # noqa: PLC0415

            if isinstance(dt, (Structure, Union)):
                return dt

    raise GhidraError(f"Structure not found: {name}", error_type="NotFound")


def _find_member(dt, member_name: str) -> tuple[int, object]:
    """Find a struct/union component by name.

    Returns ``(index, component)``.
    Raises :class:`GhidraError` if not found.
    """
    for i in range(dt.getNumComponents()):
        comp = dt.getComponent(i)
        if (comp.getFieldName() or f"field_{i}") == member_name:
            return i, comp

    raise GhidraError(
        f"Member {member_name!r} not found in {dt.getName()}",
        error_type="NotFound",
    )


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"structs"})
    @session.require_open
    def list_structures(
        offset: Offset = 0,
        limit: Limit = 100,
        filter_pattern: FilterPattern = "",
    ) -> dict:
        """List all structures and unions in the database."""
        from ghidra.program.model.data import Structure, Union  # noqa: PLC0415

        program = session.program
        dtm = program.getDataTypeManager()
        filt = compile_filter(filter_pattern)

        def _gen():
            for dt in dtm.getAllDataTypes():
                if not isinstance(dt, (Structure, Union)):
                    continue
                name = dt.getName()
                if filt and not filt.search(name):
                    continue
                cat = dt.getCategoryPath()
                yield StructSummary(
                    name=name,
                    size=dt.getLength(),
                    member_count=dt.getNumComponents(),
                    is_union=isinstance(dt, Union),
                    category=str(cat) if cat else "",
                ).model_dump()

        return paginate_iter(_gen(), offset, limit)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"structs"})
    @session.require_open
    def get_structure(
        name: Annotated[
            str,
            Field(description="Exact name of a structure or union. Example: 'IMAGE_DOS_HEADER'"),
        ],
    ) -> StructDetailResult:
        """Show the full member layout of one structure or union.

        Use list_structures to find names; get_type_info instead reports which type is
        applied at an address.
        Fails with NotFound if no struct/union has that name. Returns name, size,
        is_union, category and members (each with offset, name, type, size, comment).
        """
        dt = _resolve_struct(name)
        from ghidra.program.model.data import Union  # noqa: PLC0415

        members = []
        for i in range(dt.getNumComponents()):
            comp = dt.getComponent(i)
            bits = comp.getDataType() if comp.isBitFieldComponent() else None
            members.append(
                StructMember(
                    offset=comp.getOffset(),
                    name=comp.getFieldName() or f"field_{i}",
                    type=str(comp.getDataType().getName()),
                    size=comp.getLength(),
                    comment=comp.getComment() or "",
                    bit_offset=bits.getBitOffset() if bits else None,
                    bit_size=bits.getBitSize() if bits else None,
                )
            )

        cat = dt.getCategoryPath()
        return StructDetailResult(
            name=dt.getName(),
            size=dt.getLength(),
            is_union=isinstance(dt, Union),
            category=str(cat) if cat else "",
            members=members,
        )

    @mcp.tool(annotations=ANNO_MUTATE_NON_IDEMPOTENT, tags={"structs"})
    @session.require_open
    def create_structure(
        name: Annotated[
            str,
            Field(
                description="Name for the new type, created in the root category. "
                "Example: 'config_t'"
            ),
        ],
        is_union: Annotated[
            bool,
            Field(description="True creates a union instead of a structure. Example: false"),
        ] = False,
        size: Annotated[
            int,
            Field(
                description="Initial structure size in bytes, filled with undefined bytes; 0 "
                "starts empty. Ignored for unions. Example: 64"
            ),
        ] = 0,
    ) -> CreateStructResult:
        """Create an empty structure or union in the root category of the type manager.

        Add members afterwards with add_struct_member; to define a full type from C
        source use parse_type_declaration. Returns name, is_union and status "created".
        """
        from ghidra.program.model.data import (  # noqa: PLC0415
            CategoryPath,
            StructureDataType,
            UnionDataType,
        )

        program = session.program
        dtm = program.getDataTypeManager()

        tx_id = program.startTransaction("Create structure")
        try:
            if is_union:
                dt = UnionDataType(CategoryPath.ROOT, name)
            else:
                dt = StructureDataType(CategoryPath.ROOT, name, size)
            dtm.addDataType(dt, None)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to create structure: {e}", error_type="CreateFailed") from e

        return CreateStructResult(
            name=name,
            is_union=is_union,
            status="created",
        )

    @mcp.tool(annotations=ANNO_MUTATE_NON_IDEMPOTENT, tags={"structs"})
    @session.require_open
    def add_struct_member(
        struct_name: Annotated[
            str,
            Field(
                description="Exact name of an existing structure or union. "
                "Example: 'IMAGE_DOS_HEADER'"
            ),
        ],
        member_name: Annotated[
            str, Field(description="Field name for the new member. Example: 'e_lfanew'")
        ],
        member_type: Annotated[
            str,
            Field(
                description="Member type: a built-in C name (int, unsigned short, char, ...), "
                "an existing type name or category path (/my.h/S), an array (char[16]) "
                "or stdint name (uint32_t), with optional trailing '*' for pointers; or a "
                "bitfield, an integer or enum type and a width in bits ('uint:4'). "
                "Example: 'char *'"
            ),
        ] = "byte",
        offset: Annotated[
            int,
            Field(
                description="Byte offset to place the member at, replacing what is there; "
                "-1 appends at the end. An offset past the end of a structure grows it to "
                "fit. Example: 60"
            ),
        ] = -1,
        size: Annotated[
            int,
            Field(
                description="Member size in bytes; 0 uses the type's own size. For a "
                "bitfield, the bytes of the unit its bits are counted in. Example: 4"
            ),
        ] = 0,
        bit_offset: Annotated[
            int,
            Field(
                description="Bitfields placed at an offset: the first bit, counted from "
                "bit 0 of the unit at offset. Example: 4",
                ge=0,
            ),
        ] = 0,
    ) -> AddStructMemberResult:
        """Append a member to a struct/union, or place it at a byte offset over existing bytes.

        Use retype_struct_member or rename_struct_member to change an existing member.
        At an offset, a member starting there is replaced (named in replaced); one the
        new member would only partly overlap is refused. A structure grows to fit a
        member placed past its end (grew_by). A bitfield ('uint:4') goes into undefined
        bytes or free bits beside other bitfields, at offset and bit_offset; appended,
        it shares a unit with the previous bitfield only in a packed structure. Returns
        struct_name, member_name, the actual offset, type, status "added", replaced,
        grew_by, and bit_offset and bit_size for a bitfield.
        """
        from ghidra.program.model.data import Structure  # noqa: PLC0415

        dt = _resolve_struct(struct_name)
        program = session.program

        bitfield = _split_bitfield(member_type)
        if bitfield is not None:
            return _add_bitfield(
                dt, struct_name, member_name, member_type, bitfield, offset, size, bit_offset
            )

        member_dt = _parse_data_type(member_type)
        replaced: list[str] = []
        length = size or member_dt.getLength()
        # replaceAtOffset refuses an offset past the end ("beyond end of structure").
        grew_by = 0
        if offset >= 0 and isinstance(dt, Structure):
            grew_by = max(0, offset + length - dt.getLength())

        tx_id = program.startTransaction("Add struct member")
        try:
            if offset < 0:
                dt.add(member_dt, size or member_dt.getLength(), member_name, None)
                actual_offset = dt.getLength() - (size or member_dt.getLength())
            else:
                if grew_by:
                    dt.growStructure(grew_by)
                replaced = _defined_in(dt, offset, size or member_dt.getLength())
                dt.replaceAtOffset(
                    offset, member_dt, size or member_dt.getLength(), member_name, None
                )
                actual_offset = offset
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to add member: {e}", error_type="AddMemberFailed") from e

        return AddStructMemberResult(
            struct_name=struct_name,
            member_name=member_name,
            offset=actual_offset,
            type=member_type,
            status="added",
            replaced=replaced,
            grew_by=grew_by,
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"structs"})
    @session.require_open
    def retype_struct_member(
        struct_name: Annotated[
            str,
            Field(
                description="Exact name of an existing structure or union. "
                "Example: 'IMAGE_DOS_HEADER'"
            ),
        ],
        member_name: Annotated[
            str,
            Field(
                description="Current member name; unnamed members are 'field_<index>'. "
                "Example: 'field_3'"
            ),
        ],
        new_type: Annotated[
            str,
            Field(
                description="New type: built-in C name, existing type name or category "
                "path, array (char[16]) or stdint name, optional trailing '*'. "
                "Example: 'unsigned int'"
            ),
        ],
    ) -> RetypeStructMemberResult:
        """Change the data type of one existing struct/union member, keeping its name.

        Use add_struct_member to add a member, rename_struct_member to rename one.
        Returns struct_name, member_name, old_type, new_type and status "retyped".
        """
        dt = _resolve_struct(struct_name)
        program = session.program

        _, member = _find_member(dt, member_name)
        old_type = str(member.getDataType().getName())
        new_dt = _parse_data_type(new_type)

        tx_id = program.startTransaction("Retype struct member")
        try:
            member.setDataType(new_dt)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to retype member: {e}", error_type="RetypeFailed") from e

        return RetypeStructMemberResult(
            struct_name=struct_name,
            member_name=member_name,
            old_type=old_type,
            new_type=new_type,
            status="retyped",
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"structs"})
    @session.require_open
    def rename_struct_member(
        struct_name: Annotated[
            str,
            Field(
                description="Exact name of an existing structure or union. "
                "Example: 'IMAGE_DOS_HEADER'"
            ),
        ],
        old_name: Annotated[
            str,
            Field(
                description="Current member name; unnamed members are 'field_<index>'. "
                "Example: 'field_2'"
            ),
        ],
        new_name: Annotated[str, Field(description="New member name. Example: 'buffer_len'")],
    ) -> RenameStructMemberResult:
        """Rename one member of a structure or union, keeping its type and offset.

        Use retype_struct_member to change its type instead. Returns struct_name,
        old_name and new_name.
        """
        dt = _resolve_struct(struct_name)
        program = session.program

        _, member = _find_member(dt, old_name)

        tx_id = program.startTransaction("Rename struct member")
        try:
            member.setFieldName(new_name)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to rename member: {e}", error_type="RenameFailed") from e

        return RenameStructMemberResult(
            struct_name=struct_name,
            old_name=old_name,
            new_name=new_name,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"structs"})
    @session.require_open
    def delete_struct_member(
        struct_name: Annotated[
            str,
            Field(
                description="Exact name of an existing structure or union. "
                "Example: 'IMAGE_DOS_HEADER'"
            ),
        ],
        member_name: Annotated[
            str,
            Field(
                description="Member to remove; unnamed members are 'field_<index>'. "
                "Example: 'reserved'"
            ),
        ],
    ) -> DeleteStructMemberResult:
        """Remove one member from a struct or union; the type itself stays.

        In a structure the member's bytes become undefined (size and later offsets are
        kept); in a union the member is deleted. Use delete_structure to remove the whole
        type. Returns struct_name, member_name and old_size (the member's byte size).
        """
        from ghidra.program.model.data import Union  # noqa: PLC0415

        dt = _resolve_struct(struct_name)
        program = session.program

        member_idx, comp = _find_member(dt, member_name)
        member_size = comp.getLength()

        tx_id = program.startTransaction("Delete struct member")
        try:
            if isinstance(dt, Union):
                dt.delete(member_idx)
            else:
                dt.clearComponent(member_idx)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to delete member: {e}", error_type="DeleteFailed") from e

        return DeleteStructMemberResult(
            struct_name=struct_name,
            member_name=member_name,
            old_size=member_size,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"structs"})
    @session.require_open
    def resize_struct(
        struct_name: Annotated[
            str,
            Field(description="Exact name of an existing structure. Example: 'config_t'"),
        ],
        size: Annotated[
            int,
            Field(ge=1, description="New size in bytes. Example: 64"),
        ],
        force: Annotated[
            bool,
            Field(
                description=(
                    "Shrink even when members end past the new size: they are removed. "
                    "Without it such a shrink is refused with WouldRemoveMembers listing "
                    "them. Example: false"
                )
            ),
        ] = False,
    ) -> ResizeStructResult:
        """Grow or shrink a structure to an exact size.

        Growing adds undefined bytes at the end. Shrinking removes the members that
        end past the new size, so it is refused unless force. Unions and packed
        structures size themselves and are refused. Returns struct_name, old_size,
        new_size and removed (name: type of each removed member).
        """
        from ghidra.program.model.data import Structure  # noqa: PLC0415

        dt = _resolve_struct(struct_name)
        if not isinstance(dt, Structure):
            raise GhidraError(
                f"{struct_name} is a union; its size is its largest member's.",
                error_type="InvalidArgument",
            )
        if dt.isPackingEnabled():
            raise GhidraError(
                f"{struct_name} is packed and computes its own size; add or remove "
                "members instead.",
                error_type="InvalidArgument",
            )

        old_size = dt.getLength()
        removed = [
            f"{c.getFieldName() or f'field_{c.getOffset():#x}'}: {c.getDataType().getName()}"
            for c in dt.getDefinedComponents()
            if c.getOffset() + c.getLength() > size
        ]
        if removed and not force:
            raise GhidraError(
                f"Shrinking {struct_name} to {size} bytes removes {', '.join(removed)}; "
                "pass force to remove them.",
                error_type="WouldRemoveMembers",
            )

        program = session.program
        tx_id = program.startTransaction("Resize structure")
        try:
            if size > old_size:
                dt.growStructure(size - old_size)
            elif size < old_size:
                dt.setLength(size)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to resize: {e}", error_type="ResizeFailed") from e

        return ResizeStructResult(
            struct_name=struct_name,
            old_size=old_size,
            new_size=int(dt.getLength()),
            removed=removed,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"structs"})
    @session.require_open
    def delete_structure(
        name: Annotated[
            str,
            Field(
                description="Exact name of the structure or union to delete. Example: 'config_t'"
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
    ) -> DeleteStructureResult:
        """Delete one structure or union type by name from the data type manager.

        Only matches structs/unions; use delete_data_type for enums, typedefs and other
        types. A type still in use is refused (TypeInUse) unless force. Returns
        name, old_size, old_member_count and replaced_uses.
        """
        from re_mcp_ghidra.type_uses import refuse_if_used  # noqa: PLC0415

        dt = _resolve_struct(name)
        replaced = refuse_if_used(dt, force)
        program = session.program
        dtm = program.getDataTypeManager()

        old_size = dt.getLength()
        old_member_count = dt.getNumComponents()

        tx_id = program.startTransaction("Delete structure")
        try:
            dtm.remove(dt)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to delete structure: {e}", error_type="DeleteFailed") from e

        return DeleteStructureResult(
            name=name,
            old_size=old_size,
            old_member_count=old_member_count,
            replaced_uses=replaced,
        )


_BITFIELD = re.compile(r"(.*\S)\s*:\s*([0-9]+)")


def _split_bitfield(type_str: str) -> tuple[str, int] | None:
    """("uint", 4) for "uint:4"; None for a type that is not a bitfield ("ns::T")."""
    m = _BITFIELD.fullmatch(type_str.strip())
    if m is None or m.group(1).endswith(":"):
        return None
    return m.group(1), int(m.group(2))


def _add_bitfield(dt, struct_name, member_name, member_type, bitfield, offset, size, bit_offset):
    """add_struct_member for "base:bits", measured on 12.2 (design.md "Bitfields").

    insertBitFieldAt places exactly into undefined bytes or free bits of another
    bitfield's unit, but where the bits clash it inserts and pushes every later
    member down. So the layout is compared before and after, and a move is refused.
    """
    from ghidra.program.model.data import Structure  # noqa: PLC0415

    program = session.program
    base_name, bits = bitfield
    base = _parse_data_type(base_name)
    width = size or base.getLength()
    before = _layout(dt)
    old_length = dt.getLength()

    tx_id = program.startTransaction("Add bitfield")
    try:
        if offset < 0 or not isinstance(dt, Structure):
            comp = dt.addBitField(base, bits, member_name, None)
        else:
            comp = dt.insertBitFieldAt(offset, width, bit_offset, base, bits, member_name, None)
        moved = before - _layout(dt)
        if moved:
            names = ", ".join(sorted({name for name, _, _ in moved}))
            raise GhidraError(
                f"{member_name}'s bits overlap a member at offset {offset}; Ghidra would "
                f"move {names} down to make room. Place it in undefined bytes or free bits "
                "(get_structure shows bit_offset and bit_size).",
                error_type="InvalidArguments",
            )
        program.endTransaction(tx_id, True)
    except GhidraError:
        program.endTransaction(tx_id, False)
        raise
    except Exception as e:
        program.endTransaction(tx_id, False)
        raise GhidraError(f"Failed to add bitfield: {e}", error_type="AddMemberFailed") from e

    placed = comp.getDataType()
    return AddStructMemberResult(
        struct_name=struct_name,
        member_name=member_name,
        offset=comp.getOffset(),
        type=member_type,
        status="added",
        grew_by=max(0, dt.getLength() - old_length) if isinstance(dt, Structure) else 0,
        bit_offset=placed.getBitOffset(),
        bit_size=placed.getBitSize(),
    )


def _layout(dt) -> Counter:
    """Every defined member as (name, offset, type): an insert must leave these alone."""
    return Counter(
        (str(c.getFieldName()), c.getOffset(), str(c.getDataType().getName()))
        for c in dt.getDefinedComponents()
    )


def _defined_in(dt, offset: int, length: int) -> list[str]:
    """Defined members starting in [offset, offset + length): what a replace removes."""
    return [
        f"{c.getFieldName() or f'field_{c.getOffset():#x}'}: {c.getDataType().getName()}"
        for c in dt.getDefinedComponents()
        if offset <= c.getOffset() < offset + length
    ]


def _parse_data_type(type_str: str):
    """Parse a C type string into a Ghidra DataType."""
    from ghidra.program.model.data import (  # noqa: PLC0415
        BooleanDataType,
        ByteDataType,
        CharDataType,
        DoubleDataType,
        FloatDataType,
        IntegerDataType,
        LongDataType,
        LongLongDataType,
        PointerDataType,
        ShortDataType,
        Undefined1DataType,
        Undefined2DataType,
        Undefined4DataType,
        Undefined8DataType,
        UnsignedIntegerDataType,
        UnsignedLongDataType,
        UnsignedLongLongDataType,
        UnsignedShortDataType,
        VoidDataType,
    )

    type_map = {
        "byte": ByteDataType.dataType,
        "char": CharDataType.dataType,
        "short": ShortDataType.dataType,
        "int": IntegerDataType.dataType,
        "long": LongDataType.dataType,
        "long long": LongLongDataType.dataType,
        "unsigned byte": ByteDataType.dataType,  # Ghidra has no UnsignedByteDataType
        "unsigned char": ByteDataType.dataType,
        "unsigned short": UnsignedShortDataType.dataType,
        "unsigned int": UnsignedIntegerDataType.dataType,
        "uint": UnsignedIntegerDataType.dataType,
        "unsigned long": UnsignedLongDataType.dataType,
        "unsigned long long": UnsignedLongLongDataType.dataType,
        "float": FloatDataType.dataType,
        "double": DoubleDataType.dataType,
        "void": VoidDataType.dataType,
        "bool": BooleanDataType.dataType,
        "undefined1": Undefined1DataType.dataType,
        "undefined2": Undefined2DataType.dataType,
        "undefined4": Undefined4DataType.dataType,
        "undefined8": Undefined8DataType.dataType,
    }

    text = type_str.strip()
    clean = text.lower()

    # Pointers get the program's pointer size from its type manager: a bare
    # PointerDataType(base) is 4 bytes, which made "char *" members 4 bytes on
    # 64-bit programs and shifted every later member.
    if clean.endswith("*"):
        base = text[:-1].strip()
        base_dt = _parse_data_type(base) if base else VoidDataType.dataType
        dtm = session.program.getDataTypeManager() if session.program else None
        return PointerDataType(base_dt, dtm)

    dt = type_map.get(clean)
    if dt is not None:
        return dt

    # Try looking up in the program's data type manager
    program = session.program
    if program:
        dtm = program.getDataTypeManager()
        for existing_dt in dtm.getAllDataTypes():
            if existing_dt.getName().lower() == clean:
                return existing_dt
        if text.startswith("/"):
            by_path = dtm.getDataType(text)
            if by_path is not None:
                return by_path
        parsed = _ghidra_parse(dtm, text)
        if parsed is not None:
            return parsed
        fixed = _stdint(dtm, clean)
        if fixed is not None:
            return fixed

    raise GhidraError(f"Unknown data type: {type_str!r}", error_type="InvalidArgument")


# int8_t .. uint64_t. Ghidra 12.2's parser knows them; 12.0 and 12.1 only when a
# header or archive defines them, so they fall back to fixed-size integers.
STDINT_RE = re.compile(r"^(u?)int(8|16|32|64)_t$")


def _stdint(dtm, name: str):
    from ghidra.program.model.data import AbstractIntegerDataType  # noqa: PLC0415

    match = STDINT_RE.match(name)
    if match is None:
        return None
    size = int(match.group(2)) // 8
    if match.group(1):
        return AbstractIntegerDataType.getUnsignedDataType(size, dtm)
    return AbstractIntegerDataType.getSignedDataType(size, dtm)


def _ghidra_parse(dtm, text: str):
    """Ghidra's own type-string parser: arrays (char[16], int *[4]), names from the
    built-in and open archives (uint32_t), Ghidra spellings (longlong). None if it
    cannot parse *text*."""
    from ghidra.util.data import DataTypeParser  # noqa: PLC0415

    parser = DataTypeParser(dtm, dtm, None, DataTypeParser.AllowedDataTypes.ALL)
    try:
        return parser.parse(text)
    except Exception:
        return None
