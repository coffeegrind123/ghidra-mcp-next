# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Function ID and data type archive tools."""

from __future__ import annotations

from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_MUTATE, ANNO_READ_ONLY
from re_mcp_ghidra.session import session


class ApplyFunctionIdResult(BaseModel):
    """Result of applying Function ID analysis."""

    status: str = Field(description="Status message.")
    fid_name: str = Field(description="Function ID database name (empty for all).")
    functions_named: int = Field(description="Functions whose name Function ID changed.")


class DataTypeArchiveInfo(BaseModel):
    """Data type archive information."""

    name: str = Field(description="Archive name.")
    type_count: int = Field(description="Number of data types in the archive.")


class ListDataTypeArchivesResult(BaseModel):
    """List of data type archives in the program."""

    count: int = Field(description="Number of archives.")
    archives: list[DataTypeArchiveInfo] = Field(description="Data type archives.")


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"signatures"})
    @session.require_open
    def apply_function_id(
        fid_name: Annotated[
            str,
            Field(
                description="FID database label echoed back in the result. It does not "
                "select a database: every active FID database for the program's "
                "language is used. Example: 'vs2019_x64'"
            ),
        ] = "",
    ) -> ApplyFunctionIdResult:
        """Name library functions from Ghidra Function ID (FID) databases, as its analyzer does.

        Hashes every function, looks the hashes up in the active FID databases for
        the program's processor, and renames the matches with Ghidra's own
        thresholds; a match with several candidate names gets labels and a bookmark
        instead. Ghidra ships MSVC databases only. They are still used on any x86
        program, where they name little or nothing (0 on a gcc /bin/true), so
        ELF/gcc code needs a user database (FidFileManager.addUserFidFile, through
        execute). Fails with NotAvailable when no database covers the processor.
        Returns status "applied", fid_name and how many functions it renamed.
        """
        program = session.program
        try:
            from ghidra.feature.fid.cmd import ApplyFidEntriesCommand  # noqa: PLC0415
            from ghidra.feature.fid.service import FidService  # noqa: PLC0415
        except ImportError:
            raise GhidraError(
                "Function ID plugin is not available in this Ghidra installation.",
                error_type="NotAvailable",
            ) from None

        fid_svc = FidService()
        # 12.1 keyed FID by FidProgramID (language plus compiler); 12.0 by Language.
        try:
            from ghidra.feature.fid.db import FidProgramID  # noqa: PLC0415

            usable = fid_svc.canProcess(FidProgramID(program, False))
        except ImportError:
            usable = fid_svc.canProcess(program.getLanguage())
        if not usable:
            raise GhidraError(
                f"No active Function ID database covers {program.getLanguageID()} / "
                f"{program.getCompilerSpec().getCompilerSpecID()}. Ghidra ships MSVC "
                "databases only; attach your own with FidFileManager.addUserFidFile.",
                error_type="NotAvailable",
            )

        threshold = fid_svc.getDefaultScoreThreshold()
        multi = fid_svc.getDefaultMultiNameThreshold()
        everything = program.getMemory()
        try:
            cmd = ApplyFidEntriesCommand(everything, threshold, multi, False, True, False)
        except TypeError:
            cmd = ApplyFidEntriesCommand(everything, threshold, multi, False, True)

        fm = program.getFunctionManager()
        before = {f.getEntryPoint(): f.getName() for f in fm.getFunctions(True)}
        tx_id = program.startTransaction("Apply Function ID")
        ok = False
        try:
            ok = cmd.applyTo(program, job_monitor())
            if not ok:
                raise GhidraError(
                    f"Function ID analysis failed: {cmd.getStatusMsg() or 'no reason given'}",
                    error_type="AnalysisFailed",
                )
        except GhidraError:
            raise
        except Exception as e:
            raise GhidraError(
                f"Function ID analysis failed: {e}", error_type="AnalysisFailed"
            ) from e
        finally:
            program.endTransaction(tx_id, ok)

        renamed = sum(
            1 for f in fm.getFunctions(True) if before.get(f.getEntryPoint()) != f.getName()
        )
        return ApplyFunctionIdResult(status="applied", fid_name=fid_name, functions_named=renamed)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"signatures"})
    @session.require_open
    def list_data_type_archives() -> ListDataTypeArchivesResult:
        """List data type archives (.gdt) available in the program's type manager.

        Data type archives provide pre-defined type information for OS APIs,
        SDKs, and common libraries.
        """
        program = session.program
        dtm = program.getDataTypeManager()

        archives = []

        # The program's own DTM is always available
        own_count = dtm.getDataTypeCount(True)

        archives.append(
            DataTypeArchiveInfo(
                name=dtm.getName(),
                type_count=own_count,
            )
        )

        # Check for source archives (imported .gdt files)
        source_archives = dtm.getSourceArchives()
        if source_archives:
            archives.extend(
                DataTypeArchiveInfo(
                    name=sa.getName(),
                    type_count=0,  # Count not available without opening the archive
                )
                for sa in source_archives
            )

        return ListDataTypeArchivesResult(
            count=len(archives),
            archives=archives,
        )
