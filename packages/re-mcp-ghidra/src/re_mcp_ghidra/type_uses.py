# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""What deleting a data type would rewrite.

DataTypeManager.remove replaces every use silently. Measured on 12.2: data typed
with a deleted struct became ``undefined``, and a function returning a pointer
to it returned ``undefined`` (not even a pointer). The delete tools refuse when
this scan finds uses, unless asked with force.

A use is anything that reaches the type through pointers, arrays and typedefs:
defined data, function return types, parameters and stored locals, members of
other composites, function definitions, and typedefs of it. The scan reads the
database only (no decompiling), so it is cheap enough to run before every delete.
"""

from __future__ import annotations

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.session import session

# Uses named in the refusal; the total counts all of them.
MAX_LISTED = 20


def _base_ids(dt, dtm) -> list[int]:
    """IDs of dt and every type under it through pointers, arrays and typedefs."""
    from ghidra.program.model.data import Array, Pointer, TypeDef  # noqa: PLC0415

    ids = []
    seen = 0
    while dt is not None and seen < 32:
        ids.append(int(dtm.getID(dt)))
        if isinstance(dt, (Pointer, Array, TypeDef)):
            dt = dt.getDataType()
        else:
            break
        seen += 1
    return ids


def find_uses(target) -> tuple[list[str], int]:
    """Describe the uses of *target*; returns (first MAX_LISTED, total)."""
    from ghidra.program.model.data import (  # noqa: PLC0415
        Composite,
        FunctionDefinition,
        TypeDef,
    )

    program = session.program
    dtm = program.getDataTypeManager()
    target_id = int(dtm.getID(target))
    if target_id < 0:
        return [], 0

    uses: list[str] = []
    total = 0

    def reaches(dt, skip_self: bool = False) -> bool:
        ids = _base_ids(dt, dtm)
        if skip_self:
            ids = ids[1:]
        return target_id in ids

    def add(text: str) -> None:
        nonlocal total
        total += 1
        if len(uses) < MAX_LISTED:
            uses.append(text)

    for data in program.getListing().getDefinedData(True):
        dt = data.getDataType()
        if reaches(dt):
            add(f"data at {data.getAddress()} ({dt.getName()})")

    for func in program.getFunctionManager().getFunctions(True):
        name = func.getName()
        if reaches(func.getReturnType()):
            add(f"return type of {name}")
        for param in func.getParameters():
            if reaches(param.getDataType()):
                add(f"parameter {param.getName()} of {name}")
        for var in func.getLocalVariables():
            if reaches(var.getDataType()):
                add(f"local {var.getName()} of {name}")

    for dt in dtm.getAllDataTypes():
        if int(dtm.getID(dt)) == target_id:
            continue
        if isinstance(dt, Composite):
            for comp in dt.getComponents():
                if reaches(comp.getDataType()):
                    add(f"member {comp.getFieldName() or comp.getOrdinal()} of {dt.getName()}")
        elif isinstance(dt, FunctionDefinition):
            if reaches(dt.getReturnType()) or any(
                reaches(arg.getDataType()) for arg in dt.getArguments()
            ):
                add(f"function definition {dt.getName()}")
        elif isinstance(dt, TypeDef) and reaches(dt, skip_self=True):
            add(f"typedef {dt.getName()}")

    return uses, total


def refuse_if_used(target, force: bool) -> int:
    """Raise TypeInUse when *target* has uses and not *force*; return the use count."""
    uses, total = find_uses(target)
    if total and not force:
        raise GhidraError(
            f"{target.getName()} is used in {total} place(s); deleting it turns each "
            "into undefined. Retype or remove them first, or pass force=true to "
            "delete anyway.",
            error_type="TypeInUse",
            uses=uses,
            total=total,
        )
    return total
