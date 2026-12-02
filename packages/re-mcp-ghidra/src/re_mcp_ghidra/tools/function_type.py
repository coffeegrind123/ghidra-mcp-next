# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Function prototype and calling convention tools."""

from __future__ import annotations

import re
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    Address,
    format_address,
    resolve_address,
    resolve_function,
)
from re_mcp_ghidra.session import session


def _parse_prototype(program, decl: str):
    """Parse a C function declaration, including conventions CParser rejects.

    CParser reads ``__stdcall``/``__fastcall``, varargs and noreturn
    attributes, but fails on ``__thiscall`` (measured on 12.2).  On a parse
    error, a calling convention of the program's compiler spec named in the
    declaration is taken out, the rest parsed, and the convention set after.
    """
    from ghidra.app.util.cparser.C import CParser  # noqa: PLC0415

    dtm = program.getDataTypeManager()
    try:
        return CParser(dtm).parse(decl)
    except Exception as first:
        names = [str(m.getName()) for m in program.getCompilerSpec().getCallingConventions()]
        for name in names:
            pattern = rf"(?<![\w]){re.escape(name)}(?![\w])"
            if not re.search(pattern, decl):
                continue
            parsed = CParser(dtm).parse(re.sub(pattern, " ", decl, count=1))
            parsed.setCallingConvention(name)
            return parsed
        raise first


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class FunctionTypeParameter(BaseModel):
    """A function type parameter."""

    name: str = Field(description="Parameter name.")
    type: str = Field(description="Parameter type.")
    ordinal: int = Field(description="Parameter ordinal index.")


class FunctionTypeDetail(BaseModel):
    """Detailed function type information."""

    return_type: str = Field(description="Return type.")
    calling_convention: str = Field(description="Calling convention.")
    parameters: list[FunctionTypeParameter] = Field(description="Function parameters.")


class GetFunctionTypeResult(BaseModel):
    """Function type information."""

    address: str = Field(description="Function address (hex).")
    name: str = Field(description="Function name.")
    signature: str = Field(description="Full function signature string.")
    details: FunctionTypeDetail = Field(description="Parsed type details.")


class SetFunctionTypeResult(BaseModel):
    """Result of setting a function type."""

    address: str = Field(description="Function address (hex).")
    name: str = Field(description="Function name.")
    old_signature: str = Field(description="Previous signature.")
    new_signature: str = Field(description="New signature.")
    status: str = Field(description="Status.")


class SetCallingConventionResult(BaseModel):
    """Result of setting a function's calling convention."""

    address: str = Field(description="Function address (hex).")
    name: str = Field(description="Function name.")
    old_convention: str = Field(description="Previous calling convention.")
    convention: str = Field(description="New calling convention.")
    status: str = Field(description="Status.")


class CallPrototype(BaseModel):
    """A prototype the decompiler uses at one call site."""

    address: str = Field(description="Call instruction address (hex).")
    prototype: str = Field(description="The prototype used at this call site.")


class SetCallPrototypeResult(BaseModel):
    """Result of setting or clearing a call-site prototype."""

    address: str = Field(description="Call instruction address (hex).")
    function: str = Field(description="Function containing the call.")
    previous: str = Field(description="Prototype set before at this call site; empty if none.")
    current: str = Field(description="Prototype now set; empty when cleared.")


# Ghidra keeps a call-site override as a label named "prt..." at the call, in the
# calling function's "override" namespace (OverridePrototypeAction.getSymbol).
_OVERRIDE_PREFIX = "prt"


def _override_symbol(func, call):
    from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415
    from ghidra.program.model.symbol import SymbolType  # noqa: PLC0415

    space = HighFunction.findOverrideSpace(func)
    if space is None:
        return None
    for sym in func.getProgram().getSymbolTable().getSymbols(call):
        if (
            sym.getSymbolType() == SymbolType.LABEL
            and sym.getParentNamespace().equals(space)
            and str(sym.getName()).startswith(_OVERRIDE_PREFIX)
        ):
            return sym
    return None


def _override_prototype(sym) -> str:
    from ghidra.program.model.pcode import HighFunctionDBUtil  # noqa: PLC0415

    found = HighFunctionDBUtil.readOverride(sym)
    if found is None:
        return ""
    return str(found.getDataType().getPrototypeString())


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"functions", "types"})
    @session.require_open
    def get_function_prototype(
        address: Address,
    ) -> GetFunctionTypeResult:
        """Get the full type signature (prototype) of a function.

        Returns the return type, parameters, and calling convention.

        Args:
            address: Address or name of the function.
        """
        func = resolve_function(address)
        entry = func.getEntryPoint().getOffset()

        signature = func.getPrototypeString(False, False) or ""
        return_type = func.getReturnType()
        calling_convention = func.getCallingConventionName() or ""

        params = [
            FunctionTypeParameter(
                name=param.getName() or f"param_{param.getOrdinal()}",
                type=str(param.getDataType()),
                ordinal=param.getOrdinal(),
            )
            for param in func.getParameters()
        ]

        return GetFunctionTypeResult(
            address=format_address(entry),
            name=func.getName(),
            signature=signature,
            details=FunctionTypeDetail(
                return_type=str(return_type),
                calling_convention=calling_convention,
                parameters=params,
            ),
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"functions", "types"})
    @session.require_open
    def set_function_prototype(
        address: Address,
        type_string: str,
    ) -> SetFunctionTypeResult:
        """Set a function's full C prototype (return + args + calling convention).

        Parses a C function declaration and applies all of it: return type,
        parameters, varargs, a calling convention when one is named (otherwise
        the current one stays), and noreturn when declared (never cleared). The
        function keeps its name; use rename_function for that. Returns the old
        and new signatures.

        Args:
            address: Address or name of the function.
            type_string: C function declaration, e.g. "int foo(int a, char *b)",
                "int __stdcall f(int a, ...)", "void __attribute__((noreturn)) die(int code)".
        """
        from ghidra.app.cmd.function import (  # noqa: PLC0415
            ApplyFunctionSignatureCmd,
            FunctionRenameOption,
        )
        from ghidra.program.model.data import FunctionDefinitionDataType  # noqa: PLC0415
        from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

        func = resolve_function(address)
        program = session.program
        entry = func.getEntryPoint().getOffset()

        old_signature = func.getPrototypeString(False, False) or ""

        decl = type_string.rstrip()
        if not decl.endswith(";"):
            decl += ";"

        tx_id = program.startTransaction("Set function type")
        try:
            parsed_dt = _parse_prototype(program, decl)

            if not isinstance(parsed_dt, FunctionDefinitionDataType):
                raise GhidraError(
                    f"Parsed type is not a function definition: {type_string!r}",
                    error_type="InvalidArgument",
                )

            # The whole declaration: return type, parameters, varargs, the
            # calling convention when one is named (else the current one stays),
            # and noreturn when declared (C cannot say "returns", so it is never
            # cleared).  The function keeps its name.
            cmd = ApplyFunctionSignatureCmd(
                func.getEntryPoint(),
                parsed_dt,
                SourceType.USER_DEFINED,
                False,
                FunctionRenameOption.NO_CHANGE,
            )
            if not cmd.applyTo(program):
                raise GhidraError(
                    f"Failed to set function type: {cmd.getStatusMsg()}",
                    error_type="SetTypeFailed",
                )

            program.endTransaction(tx_id, True)
        except GhidraError:
            program.endTransaction(tx_id, False)
            raise
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(
                f"Failed to set function type: {e}", error_type="SetTypeFailed"
            ) from e

        new_signature = func.getPrototypeString(False, False) or ""
        return SetFunctionTypeResult(
            address=format_address(entry),
            name=func.getName(),
            old_signature=old_signature,
            new_signature=new_signature,
            status="updated",
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"functions", "types"})
    @session.require_open
    def set_function_calling_convention(
        address: Address,
        convention: Annotated[
            str,
            Field(
                description="Calling convention name known to the program's compiler spec "
                "(names vary by processor; x86 has __cdecl, __stdcall, __fastcall, "
                "__thiscall). Example: '__stdcall'"
            ),
        ],
    ) -> SetCallingConventionResult:
        """Change only the calling convention of the function containing an address.

        Use get_function_prototype to see the current one, set_function_prototype to
        change the whole signature. Fails with SetConventionFailed for an unknown name.
        Returns address (entry), name, old_convention, convention and status "updated".
        """
        func = resolve_function(address)
        program = session.program
        entry = func.getEntryPoint().getOffset()

        old_convention = func.getCallingConventionName() or ""

        tx_id = program.startTransaction("Set calling convention")
        try:
            func.setCallingConvention(convention)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(
                f"Failed to set calling convention {convention!r}: {e}",
                error_type="SetConventionFailed",
            ) from e

        return SetCallingConventionResult(
            address=format_address(entry),
            name=func.getName(),
            old_convention=old_convention,
            convention=convention,
            status="updated",
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"functions", "types"})
    @session.require_open
    def set_call_prototype(
        address: Annotated[
            str,
            Field(description="Address of the call instruction. Example: '0x401a2c'"),
        ],
        prototype: Annotated[
            str,
            Field(
                description=(
                    "C declaration the decompiler should assume for this one call; the "
                    "name is ignored. Empty removes the override. "
                    "Example: 'int handler(void *ctx, int event)'"
                )
            ),
        ],
    ) -> SetCallPrototypeResult:
        """Set the prototype the decompiler assumes at one call site.

        Use for an indirect call (a function pointer or a virtual method) whose
        arguments the decompiler gets wrong, or a varargs call like printf whose
        argument count it misjudges. Only that call changes; the callee's own
        prototype stays (set_function_prototype changes it everywhere). Returns
        address, function, previous and current prototype.
        """
        from ghidra.program.model.data import FunctionDefinitionDataType  # noqa: PLC0415
        from ghidra.program.model.pcode import HighFunctionDBUtil  # noqa: PLC0415

        program = session.program
        call = resolve_address(address)
        func = program.getFunctionManager().getFunctionContaining(call)
        if func is None:
            raise GhidraError(
                f"{format_address(call.getOffset())} is not inside a function.",
                error_type="NotFound",
            )
        insn = program.getListing().getInstructionAt(call)
        if insn is None or not insn.getFlowType().isCall():
            raise GhidraError(
                f"{format_address(call.getOffset())} is not a call instruction"
                + (f" ({insn})." if insn is not None else "."),
                error_type="InvalidArgument",
            )

        parsed = None
        if prototype.strip():
            decl = prototype.rstrip()
            if not decl.endswith(";"):
                decl += ";"
            try:
                parsed = _parse_prototype(program, decl)
            except Exception as e:
                raise GhidraError(
                    f"Cannot parse prototype {prototype!r}: {e}", error_type="InvalidArgument"
                ) from e
            if not isinstance(parsed, FunctionDefinitionDataType):
                raise GhidraError(
                    f"Not a function declaration: {prototype!r}", error_type="InvalidArgument"
                )

        existing = _override_symbol(func, call)
        previous = _override_prototype(existing) if existing is not None else ""
        if existing is not None:
            existing.delete()
        if parsed is not None:
            HighFunctionDBUtil.writeOverride(func, call, parsed)
        now = _override_symbol(func, call)
        return SetCallPrototypeResult(
            address=format_address(call.getOffset()),
            function=str(func.getName()),
            previous=previous,
            current=_override_prototype(now) if now is not None else "",
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"functions", "types"})
    @session.require_open
    def list_call_prototypes(address: Address) -> dict:
        """List the call-site prototypes set in the function containing an address.

        Use to review what set_call_prototype changed in a function. Returns
        {items: [{address, prototype}], total}.
        """
        from ghidra.program.model.pcode import HighFunction  # noqa: PLC0415

        func = resolve_function(address)
        space = HighFunction.findOverrideSpace(func)
        items = []
        if space is not None:
            symbols = func.getProgram().getSymbolTable().getSymbols(space)
            for sym in symbols:
                if not str(sym.getName()).startswith(_OVERRIDE_PREFIX):
                    continue
                items.append(
                    CallPrototype(
                        address=format_address(sym.getAddress().getOffset()),
                        prototype=_override_prototype(sym),
                    ).model_dump()
                )
        items.sort(key=lambda i: int(i["address"], 16))
        return {"items": items, "total": len(items)}
