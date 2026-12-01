# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Backend protocol and discovery for re-mcp.

The Ghidra backend implements the :class:`Backend` protocol
and registers itself via a ``re_mcp.backends`` entry point.  The core
infrastructure discovers installed backends at runtime and loads one
based on user selection or auto-detection.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from fastmcp import FastMCP

    from re_mcp.transforms import ToolTransform
    from re_mcp.worker_provider import WorkerPoolProvider


# ---------------------------------------------------------------------------
# Instruction builder
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BackendInfo:
    """Static metadata about a backend."""

    name: str
    """Short identifier (e.g. ``"ida"``, ``"ghidra"``)."""

    display_name: str
    """Human-readable name (e.g. ``"Ghidra"``)."""

    uri_scheme: str
    """URI scheme for MCP resources (e.g. ``"ida"``, ``"ghidra"``)."""

    worker_module: str
    """Python module to run as ``python -m <module>`` for workers."""

    pinned_tools: frozenset[str]
    """Tools that are always visible in the tool listing."""

    management_tools: frozenset[str]
    """Tools registered on the supervisor (not proxied to workers)."""

    env_prefix: str
    """Environment variable prefix (e.g. ``"GHIDRA_MCP_"``)."""

    state_dir_name: str = "re-mcp"
    """Subdirectory name for daemon state files."""


@runtime_checkable
class Backend(Protocol):
    """Contract between core infrastructure and a backend implementation."""

    @staticmethod
    def info() -> BackendInfo:
        """Return static backend metadata."""
        ...

    @staticmethod
    def build_instructions(transform: ToolTransform) -> str:
        """Build the LLM instruction text for this backend."""
        ...

    @staticmethod
    def register_management_tools(mcp: FastMCP, pool: WorkerPoolProvider) -> None:
        """Register backend-specific management tools on the supervisor.

        The core registers generic management tools (``close_database``,
        ``list_databases``, ``wait_for_analysis``, ``save_database``).
        The backend registers tools with backend-specific parameters
        (e.g. ``open_database`` with ``language``/``compiler_spec``).
        """
        ...

    @staticmethod
    def register_prompts(mcp: FastMCP) -> None:
        """Register backend-specific MCP prompts on the supervisor."""
        ...

    @staticmethod
    def canonical_path(file_path: str, **kwargs: object) -> str:
        """Compute the canonical dedup key for a database path.

        Used by :class:`WorkerPoolProvider` for worker deduplication.
        Two calls with paths that resolve to the same underlying
        database must return the same string.
        """
        ...

    @staticmethod
    def host_key(file_path: str, **kwargs: object) -> str | None:
        """Key of the worker process that must serve this database, or ``None``.

        Databases with the same key share one worker (for Ghidra: the programs
        of one project, which only one process can hold open). ``None`` gives
        the database a worker of its own. Optional: a backend without it gets
        one worker per database.
        """
        ...

    @staticmethod
    def api_stub_header() -> str:
        """Module docstring for the ``<scheme>://api/tools.pyi`` resource."""
        ...

    # Optional, not part of the protocol: ``catalog_fingerprint() -> str``, a
    # string that changes whenever the catalog the workers serve could change
    # for reasons outside the Python sources (e.g. the engine install).  It goes
    # into the catalog cache key; see ``re_mcp.catalog_cache``.

    @staticmethod
    def list_targets() -> dict:
        """List available analysis targets (processors, languages, etc.).

        Backend-specific return shape.
        """
        ...


def discover_backends() -> dict[str, type[Backend]]:
    """Discover installed backends via ``re_mcp.backends`` entry points."""
    from importlib.metadata import entry_points  # noqa: PLC0415

    eps = entry_points(group="re_mcp.backends")
    return {ep.name: ep.load() for ep in eps}


def get_backend(name: str | None = None) -> type[Backend]:
    """Get a backend by name, or auto-select if only one is installed.

    Raises :class:`RuntimeError` when no backends are found, when
    multiple backends are installed and *name* is not specified, or
    when the requested *name* is not installed.
    """
    backends = discover_backends()
    if not backends:
        raise RuntimeError(
            "No re-mcp backends installed.  Install a backend package "
            "(e.g. re-mcp-ghidra) to use this tool."
        )
    if name is None:
        if len(backends) == 1:
            return next(iter(backends.values()))
        raise RuntimeError(
            f"Multiple backends installed ({', '.join(sorted(backends))}); "
            "specify one with --backend or RE_MCP_BACKEND."
        )
    if name not in backends:
        raise RuntimeError(f"Backend {name!r} not found.  Installed: {', '.join(sorted(backends))}")
    return backends[name]
