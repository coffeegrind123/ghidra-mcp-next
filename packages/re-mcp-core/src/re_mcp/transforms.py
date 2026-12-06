# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Hybrid tool transform for the re-mcp supervisor.

Pins common analysis tools alongside ``search_tools``, ``get_schema``,
``execute``, ``batch``, and ``call`` meta-tools.  Common tools are directly
callable with full schemas visible.  Additional tools are discoverable via
``search_tools`` and callable via ``call`` (single), ``batch`` (multiple),
or ``execute`` (chaining/looping).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import types
import typing
from collections.abc import Sequence
from typing import Annotated, Any, Literal

from fastmcp.exceptions import ValidationError as FastMCPValidationError
from fastmcp.server.context import Context
from fastmcp.server.transforms import GetToolNext
from fastmcp.server.transforms.catalog import CatalogTransform
from fastmcp.server.transforms.search.base import (
    serialize_tools_for_output_json,
    serialize_tools_for_output_markdown,
)
from fastmcp.tools.base import ToolResult
from fastmcp.tools.tool import Tool
from fastmcp.utilities.versions import VersionSpec
from pydantic import BaseModel, Field
from pydantic import ValidationError as PydanticValidationError

from re_mcp.exceptions import BackendError

META_TOOLS = frozenset({"search_tools", "get_schema", "execute", "batch", "call"})

# The worker's side of batch/execute (re_mcp_ghidra.tools.program_ops).  A
# leading underscore marks a tool as internal: never listed, searched, shown
# by get_schema, or callable through call.
INTERNAL_PREFIX = "_"

# Must match re_mcp_ghidra.programmable.MAX_BATCH_OPS.
MAX_BATCH_OPS = 100

# if_revision's "no check" value. A plain int (not int | None) keeps the
# schema free of anyOf, which several MCP clients do not accept.
NO_REVISION = -1

MANAGEMENT_TOOLS = frozenset(
    {
        "open_database",
        "close_database",
        "list_databases",
        "wait_for_analysis",
        "save_database",
        "list_targets",
    }
)

ToolDetailLevel = Literal["brief", "detailed", "full"]
"""Detail level for tool description output.

- ``"brief"``: one-line Python-style signature per tool plus its first
  description line (e.g. ``rename_function(address: str, new_name: str) -> RenameResult``)
- ``"detailed"``: compact markdown with full parameter descriptions and
  required markers
- ``"full"``: complete JSON schema
"""


async def run_with_heartbeat(
    task: asyncio.Task[Any],
    ctx: Context | None,
    *,
    interval: float = 5.0,
) -> None:
    """Drive *task* to completion while sending periodic progress notifications.

    Every *interval* seconds a ``report_progress`` notification is sent so that
    MCP clients with per-request timeouts keep the connection alive during long-
    running operations.  Errors from ``report_progress`` are silently swallowed
    — they must never abort the underlying work.  Call ``task.result()`` after
    this returns to retrieve the value or re-raise any exception from the task.
    """
    elapsed = 0.0
    while not task.done():
        done, _ = await asyncio.wait({task}, timeout=interval)
        if not done:
            elapsed += interval
            if ctx is not None:
                with contextlib.suppress(Exception):
                    await ctx.report_progress(elapsed, None)


_JSON_TO_PY_TYPE = {
    "string": "str",
    "integer": "int",
    "number": "float",
    "boolean": "bool",
    "null": "None",
    "object": "dict",
}


def _join_union(labels: Sequence[str]) -> str:
    """Join rendered union branches, collapsing a ``None`` branch into ``X | None``.

    Shared by JSON-schema and Python-annotation renderers so both emit the
    same nullable shape.
    """
    deduped = list(dict.fromkeys(labels))
    non_none = [b for b in deduped if b != "None"]
    if len(non_none) == len(deduped):
        return " | ".join(deduped) if deduped else "any"
    if not non_none:
        return "None"
    return f"{' | '.join(non_none)} | None"


def _type_label(schema: Any) -> str:
    """Compact type label for a JSON schema fragment.

    ``$ref``-aware so Pydantic model parameters render as
    ``FunctionFilter`` rather than ``object``.
    """
    if not isinstance(schema, dict):
        return "any"
    if "$ref" in schema:
        # "#/$defs/FunctionFilter" → "FunctionFilter"
        return schema["$ref"].rsplit("/", 1)[-1]
    t = schema.get("type")
    if t == "array":
        return f"list[{_type_label(schema.get('items'))}]"
    if isinstance(t, str) and t:
        return _JSON_TO_PY_TYPE.get(t, t)
    if isinstance(t, list) and t:
        # JSON Schema list-of-types form: ``{"type": ["string", "null"]}``.
        # Pydantic prefers ``anyOf``, but third-party schemas (or hand-written
        # ones) may emit this shape.  Route through ``_join_union`` so the
        # ``null`` branch collapses to ``| None`` consistently.
        return _join_union([_JSON_TO_PY_TYPE.get(b, b) if isinstance(b, str) else "any" for b in t])
    for key in ("anyOf", "oneOf"):
        branches = schema.get(key)
        if branches:
            return _join_union([_type_label(b) for b in branches])
    all_of = schema.get("allOf")
    if all_of:
        # Pydantic v2 sometimes wraps a ``$ref`` in a single-element ``allOf``
        # (e.g. when attaching a description to a referenced model).  Unwrap
        # so nested models still render by name instead of as ``object``.
        if len(all_of) == 1 and isinstance(all_of[0], dict):
            return _type_label(all_of[0])
        return _join_union([_type_label(b) for b in all_of])
    return "object" if "properties" in schema else "any"


def _render_type_annotation(tp: Any) -> str:
    """Render a Python type annotation using ``typing`` introspection.

    Walks the type structurally via ``typing.get_origin`` / ``get_args`` so
    nested generics, unions (``A | B`` and ``Union[A, B]``), ``Optional``,
    and ``Literal`` all render with class names only — no module prefixes,
    no regex on ``repr``.
    """
    if tp is None or tp is type(None):
        return "None"
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is typing.Union or origin is types.UnionType:
        return _join_union([_render_type_annotation(a) for a in args])
    if origin is typing.Literal:
        return f"Literal[{', '.join(repr(a) for a in args)}]"
    if origin is not None:
        origin_name = getattr(origin, "__name__", None) or str(origin).removeprefix("typing.")
        if args:
            return f"{origin_name}[{', '.join(_render_type_annotation(a) for a in args)}]"
        return origin_name
    if isinstance(tp, type):
        return tp.__name__
    # Forward refs, ``typing.Any``, and other non-class objects: prefer a
    # bare ``__name__`` if the object has one, otherwise strip the ``typing.``
    # module prefix from the repr.  Also strip any other ``foo.bar.`` prefix
    # so fully-qualified class paths collapse to the leaf name.
    name = getattr(tp, "__name__", None)
    if name:
        return name
    rendered = str(tp).removeprefix("typing.")
    return rendered.rsplit(".", 1)[-1] if "." in rendered and "[" not in rendered else rendered


def _format_return_type(tool: Tool) -> str:
    """Render a tool's return type, preferring the Python annotation."""
    rt = getattr(tool, "return_type", None)
    if rt is not None and rt is not type(None):
        return _render_type_annotation(rt)
    if tool.output_schema is not None:
        # Peel FastMCP's ``{"result": ...}`` wrapper for Union/non-object returns.
        schema = tool.output_schema
        if schema.get("x-fastmcp-wrap-result"):
            inner = schema.get("properties", {}).get("result")
            if inner is not None:
                return _type_label(inner)
        return _type_label(schema)
    return "None"


_DEFAULT_STRING_MAX = 32


def _format_default(value: Any) -> str:
    """Render a JSON-schema default value compactly for a signature line.

    Strings round-trip through ``json.dumps`` so embedded quotes/escapes
    stay valid; strings longer than ``_DEFAULT_STRING_MAX`` are truncated
    with an ellipsis inside the quotes (e.g. ``"some long val…"``) so the
    shape of the default stays visible instead of collapsing to ``"..."``.
    """
    if value is None:
        return "None"
    # ``bool`` must be checked before ``int`` because ``isinstance(True, int)``
    # is ``True`` — reordering these branches would silently render booleans
    # as ``1`` / ``0``.
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, str):
        if len(value) > _DEFAULT_STRING_MAX:
            truncated = value[: _DEFAULT_STRING_MAX - 1] + "…"
            return json.dumps(truncated, ensure_ascii=False)
        return json.dumps(value)
    if isinstance(value, (int, float)):
        return json.dumps(value)
    if isinstance(value, list) and not value:
        return "[]"
    if isinstance(value, dict) and not value:
        return "{}"
    return "..."


def _signature_line(tool: Tool) -> str:
    """Build a compact Python-style signature string for a tool."""
    params_schema = tool.parameters if isinstance(tool.parameters, dict) else {}
    props = params_schema.get("properties") or {}
    required = set(params_schema.get("required") or [])
    parts: list[str] = []
    for name, field in props.items():
        type_label = _type_label(field) if isinstance(field, dict) else "any"
        if name in required:
            parts.append(f"{name}: {type_label}")
        elif isinstance(field, dict) and "default" in field:
            parts.append(f"{name}: {type_label} = {_format_default(field['default'])}")
        else:
            # Optional with no declared default — render as `= ...` to avoid
            # falsely advertising a concrete default value.
            parts.append(f"{name}: {type_label} = ...")
    return f"{tool.name}({', '.join(parts)}) -> {_format_return_type(tool)}"


def _render_tools_at_detail(tools: Sequence[Tool], detail: ToolDetailLevel) -> str:
    """Render tools at the requested detail level."""
    if not tools:
        return "No tools matched."
    if detail == "full":
        return json.dumps(serialize_tools_for_output_json(tools), indent=2)
    if detail == "detailed":
        return serialize_tools_for_output_markdown(tools)
    lines: list[str] = []
    for t in tools:
        sig = _signature_line(t)
        first_line = (t.description or "").split("\n")[0].strip()
        if first_line:
            lines.append(f"- `{sig}` — {first_line}")
        else:
            lines.append(f"- `{sig}`")
    return "\n".join(lines)


def _resolve_ref(schema: Any, defs: dict[str, Any]) -> Any:
    if isinstance(schema, dict) and "$ref" in schema:
        return defs.get(schema["$ref"].rsplit("/", 1)[-1], schema)
    if isinstance(schema, dict) and len(schema.get("allOf", [])) == 1:
        return _resolve_ref(schema["allOf"][0], defs)
    return schema


def _shape(schema: Any, defs: dict[str, Any], depth: int = 0) -> str:
    """Render a JSON schema as a compact type: ``{name: str, items: list[...]}``."""
    schema = _resolve_ref(schema, defs)
    if not isinstance(schema, dict):
        return "any"
    if schema.get("type") == "array":
        return f"list[{_shape(schema.get('items'), defs, depth)}]"
    for key in ("anyOf", "oneOf"):
        if schema.get(key):
            return _join_union([_shape(b, defs, depth) for b in schema[key]])
    props = schema.get("properties")
    if props and depth < 2:
        inner = ", ".join(f"{k}: {_shape(v, defs, depth + 1)}" for k, v in props.items())
        return "{" + inner + "}"
    return _type_label(schema)


def _stub_return(tool: Tool) -> str:
    """The result's shape, without the ``database`` key routing adds."""
    schema = tool.output_schema
    if not schema:
        return _format_return_type(tool)
    defs = schema.get("$defs", {})
    if schema.get("x-fastmcp-wrap-result"):
        schema = schema.get("properties", {}).get("result", schema)
    schema = _resolve_ref(schema, defs)
    if isinstance(schema, dict) and "database" in schema.get("properties", {}):
        props = {k: v for k, v in schema["properties"].items() if k != "database"}
        schema = {**schema, "properties": props}
        if not props:
            return "dict"
    return _shape(schema, defs)


def _stub_def(tool: Tool) -> list[str]:
    params = tool.parameters if isinstance(tool.parameters, dict) else {}
    props = {k: v for k, v in (params.get("properties") or {}).items() if k != "database"}
    required = set(params.get("required") or [])
    args = []
    for name, field in props.items():
        label = _type_label(field) if isinstance(field, dict) else "any"
        if name in required:
            args.append(f"{name}: {label}")
        elif isinstance(field, dict) and "default" in field:
            args.append(f"{name}: {label} = {_format_default(field['default'])}")
        else:
            args.append(f"{name}: {label} = ...")

    returns = _stub_return(tool)
    doc = (tool.description or "").strip()
    param_docs = [
        f"    {name}: {field['description']}"
        for name, field in props.items()
        if isinstance(field, dict) and field.get("description")
    ]
    if param_docs:
        doc += "\n\nArgs:\n" + "\n".join(param_docs)
    if returns not in ("dict", "str", "None"):
        doc += f"\n\nReturns: {returns}"
    doc = doc.replace("\\", "\\\\").replace('"""', "'''")
    if doc.endswith('"'):
        doc += " "
    ret_type = returns if returns in ("dict", "str", "None", "int", "bool") else "dict"
    return [
        f"def {tool.name}({', '.join(args)}) -> {ret_type}:",
        '    """' + "\n    ".join(doc.splitlines()) + '"""',
        "",
    ]


def render_api_stub(tools: Sequence[Tool], header: str) -> str:
    """Render the tool catalog as a Python stub: one typed ``def`` per tool.

    Served as the ``<scheme>://api/tools.pyi`` resource.  The same signatures
    are what ``tools.<name>(**params)`` takes inside execute and what a batch
    op's ``params`` holds (without ``database``).  Grouped by each tool's
    first tag.
    """
    by_tag: dict[str, list[Tool]] = {}
    for tool in sorted(tools, key=lambda t: t.name):
        if tool.name.startswith(INTERNAL_PREFIX) or tool.name in META_TOOLS:
            continue
        tag = sorted(tool.tags)[0] if tool.tags else "other"
        by_tag.setdefault(tag, []).append(tool)

    out = [header.rstrip(), ""]
    for tag in sorted(by_tag):
        out += ["", f"# {'=' * 70}", f"# {tag}", f"# {'=' * 70}", ""]
        for tool in by_tag[tag]:
            out += _stub_def(tool)
    return "\n".join(out) + "\n"


def env_flag(name: str, *, default: bool = False) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


# Default set of tools blocked inside execute/batch.
# Lifecycle tools create session-scoped side effects that don't compose
# well inside a call chain.  Meta-tools are blocked to prevent recursion.
# save_database and list_databases are intentionally allowed.
DEFAULT_BLOCKED_TOOLS = frozenset(
    {
        "open_database",
        "close_database",
        "wait_for_analysis",
        "list_targets",
        *META_TOOLS,
    }
)


async def _forward(ctx: Context, tool_name: str, params: dict[str, Any]) -> dict[str, Any]:
    """Call the worker side of batch/execute.

    The routed call sends the progress that keeps the client alive meanwhile
    (RoutingTool, re_mcp.jobs), naming what it waits behind.
    """
    result = await _safe_call_tool(ctx, tool_name, params)
    if not isinstance(result, dict):
        raise BackendError(f"{tool_name} returned no data: {result!r}", error_type="Failed")
    return result


def _check_blocked(tool_name: str, caller: str) -> None:
    """Raise ``InvalidOperation`` if *tool_name* is in the blocked set.

    Shared by ``invoke`` (execute), ``batch``, and ``call`` so the error
    message and check are defined once.
    """
    if tool_name in DEFAULT_BLOCKED_TOOLS or tool_name.startswith(INTERNAL_PREFIX):
        raise BackendError(
            f"'{tool_name}' cannot be called via {caller}. "
            "Lifecycle tools and meta-tools must be called directly.",
            error_type="InvalidOperation",
        )


async def _safe_call_tool(
    ctx: Context,
    tool_name: str,
    params: dict[str, Any],
) -> dict[str, Any] | str:
    """Call a tool via ``ctx.fastmcp.call_tool`` with validation-error wrapping.

    Catches Pydantic and FastMCP validation errors and re-raises them as
    :class:`BackendError` with a descriptive message including the tool's
    expected signature.  Used by ``invoke`` (execute), ``batch``, and
    ``call`` to share the error-handling path.
    """
    try:
        result = await ctx.fastmcp.call_tool(tool_name, params)
    except (PydanticValidationError, FastMCPValidationError) as exc:
        raise BackendError(
            await _format_validation_error(exc, tool_name, ctx),
            error_type="InvalidArguments",
        ) from exc
    return _unwrap_tool_result(result)


async def _format_validation_error(
    exc: PydanticValidationError | FastMCPValidationError,
    tool_name: str,
    ctx: Context | None,
) -> str:
    """Format a validation error with the tool's expected signature.

    Produces a message that tells the caller exactly which parameters were
    wrong and what the tool expects.
    """
    parts = [f"Invalid arguments for tool '{tool_name}':"]

    if isinstance(exc, PydanticValidationError):
        for err in exc.errors():
            loc = ".".join(str(part) for part in err["loc"]) if err.get("loc") else ""
            msg = err.get("msg", str(err))
            if loc:
                parts.append(f"  - {loc}: {msg}")
            else:
                parts.append(f"  - {msg}")
    else:
        parts.append(f"  {exc}")

    # Try to look up the tool's signature for context.
    if ctx is not None:
        try:
            tool = await ctx.fastmcp.get_tool(tool_name)
            if tool is not None:
                parts.append("")
                parts.append(f"Expected: {_signature_line(tool)}")
        except Exception:
            pass

    parts.append("")
    parts.append(f'Use get_schema(tools=["{tool_name}"]) for full parameter details.')
    return "\n".join(parts)


class BatchOperation(BaseModel):
    """A single operation in a batch request."""

    tool: str = Field(description='Tool name. Example: "rename_function"')
    params: dict[str, Any] = Field(
        default_factory=dict,
        description=(
            "The tool's parameters, without database. Example: "
            '{"address": "0x401000", "new_name": "parse_packet"}'
        ),
    )


def unwrap_auto_wrapped(data: dict[str, Any]) -> dict[str, Any]:
    """Unwrap FastMCP's automatic Union-type wrapping.

    FastMCP wraps non-object JSON schemas (e.g. Union return types) in
    ``{"result": <actual_data>}`` for MCP compliance.  This creates an
    inconsistency where ``list_functions`` returns ``{"items": ...}``
    directly but ``get_strings`` returns ``{"result": {"items": ...}}``.

    Unwrap so all tools return a flat dict.
    """
    if len(data) == 1 and isinstance(data.get("result"), dict):
        return data["result"]
    return data


def _unwrap_tool_result(result: ToolResult) -> dict[str, Any] | str:
    """Extract the payload from an MCP ``ToolResult``.

    FastMCP wraps Union return types in ``{"result": ...}`` to satisfy the
    outputSchema.  We peel that wrapper so execute code sees the inner dict
    directly (e.g. ``{"items": [...], "total": ...}`` instead of
    ``{"result": {"items": [...], ...}}``).
    """
    if result.structured_content is not None:
        sc = result.structured_content
        if isinstance(sc, dict):
            return unwrap_auto_wrapped(sc)
        return sc
    return "\n".join(
        content.text if hasattr(content, "text") else str(content) for content in result.content
    )


class ToolTransform(CatalogTransform):
    """Hybrid transform: pins common tools, adds search, schema, execute, and batch.

    Common analysis tools remain directly callable with full schemas visible.
    Additional tools are discoverable via ``search_tools`` and callable either
    via ``call`` (single), ``batch`` (multiple), or ``execute`` (chaining).
    """

    def __init__(
        self,
        *,
        pinned: frozenset[str],
        env_prefix: str = "RE_MCP_",
        max_search_results: int = 10_000,
        enable_execute: bool | None = None,
        enable_batch: bool | None = None,
        enable_tool_search: bool | None = None,
    ):
        super().__init__()
        self._enable_execute = (
            not env_flag(f"{env_prefix}DISABLE_EXECUTE")
            if enable_execute is None
            else enable_execute
        )
        self._enable_batch = (
            not env_flag(f"{env_prefix}DISABLE_BATCH") if enable_batch is None else enable_batch
        )
        self._enable_tool_search = (
            not env_flag(f"{env_prefix}DISABLE_TOOL_SEARCH")
            if enable_tool_search is None
            else enable_tool_search
        )
        self._pinned = pinned
        self._max_search_results = max_search_results
        self._cached_search_tool: Tool | None = None
        self._cached_schema_tool: Tool | None = None
        self._cached_execute_tool: Tool | None = None
        self._cached_batch_tool: Tool | None = None
        self._cached_call_tool: Tool | None = None

    @property
    def has_execute(self) -> bool:
        """Whether the ``execute`` meta-tool is enabled."""
        return self._enable_execute

    @property
    def has_batch(self) -> bool:
        """Whether the ``batch`` meta-tool is enabled."""
        return self._enable_batch

    @property
    def has_tool_search(self) -> bool:
        """Whether ``search_tools`` / ``get_schema`` meta-tools are enabled."""
        return self._enable_tool_search

    # ------------------------------------------------------------------
    # CatalogTransform interface
    # ------------------------------------------------------------------

    async def transform_tools(self, tools: Sequence[Tool]) -> Sequence[Tool]:
        if self._enable_tool_search:
            visible = [t for t in tools if t.name in self._pinned]
            out: list[Tool] = [*visible, self._get_search_tool(), self._get_schema_tool()]
        else:
            out = [t for t in tools if not t.name.startswith(INTERNAL_PREFIX)]
        if self._enable_execute:
            out.append(self._get_execute_tool())
        if self._enable_batch:
            out.append(self._get_batch_tool())
        out.append(self._get_call_tool())
        return out

    async def get_tool(
        self,
        name: str,
        call_next: GetToolNext,
        *,
        version: VersionSpec | None = None,
    ) -> Tool | None:
        if name == "search_tools":
            return self._get_search_tool() if self._enable_tool_search else None
        if name == "get_schema":
            return self._get_schema_tool() if self._enable_tool_search else None
        if name == "execute":
            return self._get_execute_tool() if self._enable_execute else None
        if name == "batch":
            return self._get_batch_tool() if self._enable_batch else None
        if name == "call":
            return self._get_call_tool()
        # Fall through — server resolves hidden tools by name (used by
        # call/batch/execute; many MCP clients refuse to call tools not
        # in their tools/list cache, so the meta-tools provide the bridge).
        return await call_next(name, version=version)

    # ------------------------------------------------------------------
    # search_tools — regex discovery of hidden tools
    # ------------------------------------------------------------------

    def _get_search_tool(self) -> Tool:
        if self._cached_search_tool is None:
            self._cached_search_tool = self._make_search_tool()
        return self._cached_search_tool

    def _make_search_tool(self) -> Tool:
        async def search_tools(
            pattern: Annotated[
                str,
                Field(
                    description=(
                        "Regex pattern to match against tool names, descriptions, and tags"
                    )
                ),
            ],
            detail: Annotated[
                ToolDetailLevel,
                Field(
                    description=(
                        "'brief' (default) for a one-line signature + summary per tool, "
                        "'detailed' for parameter schemas as markdown, "
                        "'full' for complete JSON schemas"
                    )
                ),
            ] = "brief",
            ctx: Context | None = None,
        ) -> str:
            """Search hidden tools by regex (pinned tools excluded; use ``.*`` for all).

            Returns one-line signatures by default. Use ``detail="detailed"``
            for parameter schemas, or follow up with ``get_schema(tools=[...])``.

            Hidden tools must be called via **call**, **batch**, or **execute**
            — direct calls will fail because they are not in the client tool list.
            """
            catalog = await self.get_tool_catalog(ctx)
            hidden = [
                t
                for t in catalog
                if t.name not in self._pinned and not t.name.startswith(INTERNAL_PREFIX)
            ]

            try:
                compiled = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise BackendError(f"Invalid regex pattern: {exc}") from exc

            matched: list[Tool] = []
            truncated = False
            for tool in hidden:
                text = f"{tool.name} {tool.description or ''}"
                if tool.tags:
                    text += " " + " ".join(tool.tags)
                if compiled.search(text):
                    matched.append(tool)
                    if len(matched) >= self._max_search_results:
                        truncated = True
                        break

            result = _render_tools_at_detail(matched, detail)
            if truncated:
                result += (
                    f"\n\n(Results capped at {self._max_search_results}."
                    " Refine your pattern to see more.)"
                )
            return result

        return Tool.from_function(fn=search_tools, name="search_tools")

    # ------------------------------------------------------------------
    # get_schema — parameter schemas for tools by name
    # ------------------------------------------------------------------

    def _get_schema_tool(self) -> Tool:
        if self._cached_schema_tool is None:
            self._cached_schema_tool = self._make_schema_tool()
        return self._cached_schema_tool

    def _make_schema_tool(self) -> Tool:
        async def get_schema(
            tools: Annotated[
                list[str],
                Field(description="Tool names to get schemas for."),
            ],
            detail: Annotated[
                ToolDetailLevel,
                Field(
                    description=(
                        "'brief' for a one-line signature + summary per tool, "
                        "'detailed' for parameter schemas as markdown (default), "
                        "'full' for complete JSON schemas"
                    )
                ),
            ] = "detailed",
            ctx: Context | None = None,
        ) -> str:
            """Get parameter schemas for specific tools by name (pinned and hidden).

            Use after search_tools or before execute/batch to check parameter
            types and return shapes. Pass ``detail="full"`` for complete JSON schemas.

            Hidden tools must be called via **call**, **batch**, or **execute**
            — direct calls will fail because they are not in the client tool list.
            """
            catalog = await self.get_tool_catalog(ctx)
            # get_tool_catalog bypasses transform_tools, so meta-tools are
            # not included.  Merge them in manually so callers can look up
            # search_tools, get_schema, execute, and batch by name.
            meta: list[Tool] = [
                self._get_search_tool(),
                self._get_schema_tool(),
            ]
            if self._enable_execute:
                meta.append(self._get_execute_tool())
            if self._enable_batch:
                meta.append(self._get_batch_tool())
            meta.append(self._get_call_tool())
            catalog_by_name = {
                t.name: t for t in [*catalog, *meta] if not t.name.startswith(INTERNAL_PREFIX)
            }
            matched = [catalog_by_name[n] for n in tools if n in catalog_by_name]
            not_found = [n for n in tools if n not in catalog_by_name]

            parts: list[str] = []
            if matched:
                parts.append(_render_tools_at_detail(matched, detail))
            if not_found:
                parts.append(f"Tools not found: {', '.join(not_found)}")
            return "\n\n".join(parts) if parts else "(no tool names provided)"

        return Tool.from_function(fn=get_schema, name="get_schema")

    # ------------------------------------------------------------------
    # execute — forwards to the worker's _execute (Python against the Ghidra API)
    # ------------------------------------------------------------------

    def _get_execute_tool(self) -> Tool:
        if self._cached_execute_tool is None:
            self._cached_execute_tool = self._make_execute_tool()
        return self._cached_execute_tool

    def _make_execute_tool(self) -> Tool:
        async def execute(
            code: Annotated[
                str,
                Field(
                    description=(
                        "Python 3 statements, run as a function body: `return x` gives "
                        "the result (or a final bare expression). Example: "
                        '"fm = program.getFunctionManager()\\nreturn fm.getFunctionCount()"'
                    )
                ),
            ],
            database: Annotated[
                str,
                Field(description='Database id from open_database. Example: "server_dll"'),
            ],
            read_only: Annotated[
                bool,
                Field(
                    description=(
                        "true: the transaction is always rolled back, so the script "
                        "cannot change the program. Use for pure reads. Example: true"
                    )
                ),
            ] = False,
            label: Annotated[
                str,
                Field(
                    description=(
                        'Names the undo step "MCP: <label>". Example: "rename vtable slots"'
                    )
                ),
            ] = "",
            timeout_s: Annotated[
                int,
                Field(
                    ge=1,
                    le=600,
                    description="Time limit in seconds (1-600). Example: 120",
                ),
            ] = 30,
            if_revision: Annotated[
                int,
                Field(
                    description=(
                        "Refuse with TargetChanged unless the program is still at this "
                        "revision (from an earlier result); -1 (default) skips the check. "
                        "Example: 1284"
                    )
                ),
            ] = NO_REVISION,
            operation_id: Annotated[
                str,
                Field(
                    description=(
                        "Idempotency key: repeating it returns the stored result "
                        "instead of running again; empty (default) means none. "
                        'Example: "rename-pass-3"'
                    )
                ),
            ] = "",
            ctx: Context | None = None,
        ) -> dict[str, Any]:
            """Run Python 3 against the open program, in ONE transaction.

            For loops, computed changes and reads no single tool covers. The code
            runs in the worker (CPython through pyghidra/JPype, not Jython) with:
            `program`/`currentProgram`, `flat` (FlatProgramAPI), `monitor`, `toAddr`,
            `decompile(func_or_address) -> str`, `tools.<name>(**params)` (any tool,
            returning the same dict it returns over MCP), and the `ghidra`/`java`
            packages (`from ghidra.program.model.symbol import SourceType`).

            Returns {result, stdout, applied, undo_name, revision, truncated, cuts}.
            Limits: timeout_s (checked between Python lines), stdout 64 KiB,
            result 256 KiB. An oversized result keeps its shape: lists and dicts
            keep their first entries and long strings their head, each cut listed
            in cuts as {path, kind, kept, total}. The next execute gets the whole
            previous result as `last_result`.

            Failure halfway (any exception, timeout): the whole transaction is
            rolled back and NOTHING is changed; the error carries error_type, the
            script line, stdout so far and the current revision. A successful
            write is one undo step (undo removes it).
            """
            if ctx is None:
                raise BackendError("execute requires an MCP context")
            params: dict[str, Any] = {
                "database": database,
                "code": code,
                "read_only": read_only,
                "label": label,
                "timeout_s": timeout_s,
                "if_revision": None if if_revision == NO_REVISION else if_revision,
                "operation_id": operation_id or None,
            }
            return await _forward(ctx, "_execute", params)

        return Tool.from_function(fn=execute, name="execute")

    # ------------------------------------------------------------------
    # batch
    # ------------------------------------------------------------------

    def _get_batch_tool(self) -> Tool:
        if self._cached_batch_tool is None:
            self._cached_batch_tool = self._make_batch_tool()
        return self._cached_batch_tool

    def _make_batch_tool(self) -> Tool:
        async def batch(
            ops: Annotated[
                list[BatchOperation],
                Field(
                    min_length=1,
                    max_length=MAX_BATCH_OPS,
                    description=(
                        f"Ordered tool calls, at most {MAX_BATCH_OPS}. A param string "
                        '"$N.path" is replaced by that value from op N\'s result, keeping '
                        'its type; "${N.path}" interpolates inside a longer string; '
                        '"$$" escapes a leading $. Example: '
                        '[{"tool": "get_function", "params": {"address": "main"}}, '
                        '{"tool": "rename_function", "params": {"address": "$0.start", '
                        '"new_name": "entry_main"}}]'
                    ),
                ),
            ],
            database: Annotated[
                str,
                Field(description='Database id from open_database. Example: "server_dll"'),
            ],
            label: Annotated[
                str,
                Field(
                    description=(
                        'Names the undo step "MCP: <label>"; defaults to the tool '
                        'names. Example: "name packet handlers"'
                    )
                ),
            ] = "",
            if_revision: Annotated[
                int,
                Field(
                    description=(
                        "Refuse with TargetChanged unless the program is still at this "
                        "revision (from an earlier result); -1 (default) skips the check. "
                        "Example: 1284"
                    )
                ),
            ] = NO_REVISION,
            operation_id: Annotated[
                str,
                Field(
                    description=(
                        "Idempotency key: repeating it returns the stored result with "
                        "replayed=true instead of applying twice; empty (default) means "
                        'none. Example: "handlers-v1"'
                    )
                ),
            ] = "",
            dry_run: Annotated[
                bool,
                Field(
                    description=(
                        "Run every op, return the results, then roll everything back. Example: true"
                    )
                ),
            ] = False,
            ctx: Context | None = None,
        ) -> dict[str, Any]:
            """Run several tool calls in order as ONE atomic change.

            Use for any set of 2+ calls: renaming N functions, setting N comments,
            building a struct and applying it, decompiling N functions. Any tool
            (pinned or found with search_tools) can be an op, except lifecycle
            tools (open/close/save_database, wait_for_analysis), undo/redo and the
            meta tools.

            All ops share one transaction. If any op fails, the whole batch is
            rolled back and NOTHING is changed; the error names op_index, tool,
            error_type and the current revision. On success the batch is one undo
            step and returns {results: [one per op], applied, undo_name,
            revision}.
            """
            if ctx is None:
                raise BackendError("batch requires an MCP context")
            params: dict[str, Any] = {
                "database": database,
                "ops": [op.model_dump() for op in ops],
                "label": label,
                "if_revision": None if if_revision == NO_REVISION else if_revision,
                "operation_id": operation_id or None,
                "dry_run": dry_run,
            }
            return await _forward(ctx, "_batch", params)

        return Tool.from_function(fn=batch, name="batch")

    def _get_call_tool(self) -> Tool:
        if self._cached_call_tool is None:
            self._cached_call_tool = self._make_call_tool()
        return self._cached_call_tool

    def _make_call_tool(self) -> Tool:
        async def call(
            tool: Annotated[
                str,
                Field(description="Tool name to call."),
            ],
            arguments: Annotated[
                dict[str, Any],
                Field(default_factory=dict, description="Arguments to pass to the tool."),
            ],
            database: Annotated[
                str,
                Field(
                    description=(
                        "Database to target (stem ID from open_database). "
                        "Auto-injected into arguments unless already present."
                    ),
                ),
            ] = "",
            ctx: Context | None = None,
        ) -> dict[str, Any] | str:
            """Call any tool by name, including hidden tools not in the client tool list.

            Use for single hidden-tool calls. For multiple calls, prefer **batch**.
            """
            if ctx is None:
                raise BackendError("call requires an MCP context")
            _check_blocked(tool, "call")
            params = dict(arguments)
            if database and "database" not in params:
                params["database"] = database
            return await _safe_call_tool(ctx, tool, params)

        return Tool.from_function(fn=call, name="call")
