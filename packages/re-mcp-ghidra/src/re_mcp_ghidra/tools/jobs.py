# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Internal: cancel a database's jobs, and list the jobs (see re_mcp_ghidra.cancel)."""

from __future__ import annotations

import threading

from fastmcp import FastMCP

from re_mcp_ghidra.helpers import ANNO_READ_ONLY


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"internal"})
    async def _cancel() -> dict:
        """Cancel the request's database's running and queued jobs (supervisor only).

        Async on purpose: it runs on the MCP thread while the main thread is
        busy with the job it cancels.
        """
        from re_mcp.helpers import request_database  # noqa: PLC0415

        from re_mcp_ghidra import cancel  # noqa: PLC0415

        return cancel.cancel(request_database())

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"internal"})
    async def _jobs() -> dict:
        """The worker's running and queued jobs (supervisor only: list_jobs, progress).

        Async on purpose, like _cancel: it answers while the main thread is busy.
        """
        from re_mcp_ghidra import cancel  # noqa: PLC0415

        return cancel.snapshot(threading.main_thread().ident)
