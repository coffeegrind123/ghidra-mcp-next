# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""execute's result shrinking and error hints.

shrink() cuts an oversized result by its structure instead of as text, so what
comes back is still valid JSON of the same shape: lists and dicts keep their
first entries, long strings their head, and each cut is reported by path. The
caller keeps the full value for the next execute (``last_result``).

hint() turns the commonest script mistakes into a fix: a misspelt attribute or
name (closest matches from dir() or the script's globals) and an attribute read
on None (a Ghidra lookup that found nothing).

Bootstrap-safe: pure Python, no Ghidra imports.
"""

from __future__ import annotations

import builtins
import difflib
import json
import re
from typing import Any

# At most this many cuts are listed; the rest are counted in one "more" entry.
MAX_CUTS = 10

# Strings longer than this are cut first: a huge string is rarely the part of a
# result worth keeping whole, and cutting it spares every list its entries.
_LONG_STRING = 1024
_MIN_STRING = 32
_ITEM_STEP = 0.7

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_NO_ATTR = re.compile(r"has no attribute '([^']+)'")


def _size(value: Any) -> int:
    return len(json.dumps(value, default=str))


def _extent(value: Any) -> tuple[int, int]:
    """Longest list/dict and longest string anywhere in *value*."""
    items = chars = 0
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            chars = max(chars, len(v))
        elif isinstance(v, dict):
            items = max(items, len(v))
            stack.extend(v.values())
        elif isinstance(v, list | tuple):
            items = max(items, len(v))
            stack.extend(v)
    return items, chars


def _key_path(path: str, key: Any) -> str:
    key = str(key)
    return f"{path}.{key}" if _IDENT.match(key) else f"{path}[{json.dumps(key)}]"


def _cut(value: Any, items: int, chars: int, path: str, cuts: list[dict]) -> Any:
    if isinstance(value, str):
        if len(value) <= chars:
            return value
        cuts.append({"path": path, "kind": "string", "kept": chars, "total": len(value)})
        return value[:chars] + f"… [+{len(value) - chars} chars]"
    if isinstance(value, dict):
        if len(value) > items:
            cuts.append({"path": path, "kind": "dict", "kept": items, "total": len(value)})
        return {
            k: _cut(v, items, chars, _key_path(path, k), cuts)
            for k, v in list(value.items())[:items]
        }
    if isinstance(value, list | tuple):
        if len(value) > items:
            cuts.append({"path": path, "kind": "list", "kept": items, "total": len(value)})
        return [_cut(v, items, chars, f"{path}[{i}]", cuts) for i, v in enumerate(value[:items])]
    return value


def _summarise(cuts: list[dict]) -> list[dict]:
    if len(cuts) <= MAX_CUTS:
        return cuts
    return [*cuts[:MAX_CUTS], {"path": "", "kind": "more", "count": len(cuts) - MAX_CUTS}]


def shrink(data: Any, limit: int) -> tuple[Any, list[dict]]:
    """Cut *data* (JSON-compatible) until it serialises to at most *limit* chars.

    Returns the cut value and the cuts, each {path, kind: list|dict|string,
    kept, total}; [] when nothing was cut. Order of cutting: strings longer
    than 1 KiB, then entries of every list and dict, then strings down to 32
    chars. A value that still does not fit (deep nesting) is cut as text,
    reported as one cut of kind "text".
    """
    if _size(data) <= limit:
        return data, []

    items, chars = _extent(data)
    while True:
        cuts: list[dict] = []
        out = _cut(data, items, chars, "$", cuts)
        if _size(out) <= limit:
            return out, _summarise(cuts)
        if chars > _LONG_STRING:
            chars = max(_LONG_STRING, chars // 2)
        elif items > 1:
            items = max(1, int(items * _ITEM_STEP))
        elif chars > _MIN_STRING:
            chars = max(_MIN_STRING, chars // 2)
        else:
            break

    text = json.dumps(data, default=str)
    cut = text[:limit] + f"\n... [truncated {len(text) - limit} chars]"
    return cut, [{"path": "$", "kind": "text", "kept": limit, "total": len(text)}]


def _close(name: str, candidates: list[str]) -> list[str]:
    return difflib.get_close_matches(name, candidates, n=3, cutoff=0.6)


def _names(obj: Any) -> list[str]:
    try:
        return [n for n in dir(obj) if not n.startswith("__")]
    except Exception:
        return []


def hint(exc: BaseException, env: dict[str, Any]) -> str:
    """A fix for *exc* raised by a script with globals *env*; "" when none applies."""
    if isinstance(exc, AttributeError):
        message = str(exc)
        if message.startswith("'NoneType' object has no attribute"):
            return (
                "A value was None: a Ghidra lookup (getFunctionAt, getSymbol, "
                "getDataAt, ...) found nothing there. Check for None before using it."
            )
        name = getattr(exc, "name", None)
        if name is None:
            found = _NO_ATTR.search(message)
            name = found.group(1) if found else None
        obj = getattr(exc, "obj", None)
        if name and obj is not None:
            matches = _close(name, _names(obj))
            if matches:
                return f"Did you mean: {', '.join(matches)}?"
        return ""
    if isinstance(exc, NameError):
        name = getattr(exc, "name", None)
        if not name:
            return ""
        matches = _close(name, [*env, *dir(builtins)])
        if matches:
            return f"Did you mean: {', '.join(matches)}?"
        return f"{name!r} is not defined: the script's globals are {', '.join(sorted(env))}."
    return ""
