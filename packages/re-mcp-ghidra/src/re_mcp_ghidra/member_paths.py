# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Paths of files inside container files. Bootstrap-safe (no JVM).

A member is a file inside a container Ghidra can open as a file system (a
zip or APK, a fat Mach-O, a dyld shared cache, a tar, a firmware image).
Members of members are joined by '|', one segment per container level::

    /markupsafe/_speedups.cpython-312-darwin.so|/AARCH64-64-cpu0x0
    (the arm64 slice of a fat .so inside a wheel)

Each segment is the path inside its container, as list_container_files
prints it. A member is imported into the container's own project, at a
program path made from all segments, so several members of one container
share a project and can be linked to each other.
"""

from __future__ import annotations

from collections.abc import Callable

from re_mcp_ghidra.exceptions import GhidraError

SEPARATOR = "|"


def segments(member: str) -> list[str]:
    """*member* split into one absolute path per container level.

    ``"a/b.so|x"`` -> ``["/a/b.so", "/x"]``. Raises InvalidArgument for an
    empty segment or one that climbs out of its container.
    """
    out = []
    for raw in member.split(SEPARATOR):
        parts = [p for p in raw.strip().replace("\\", "/").split("/") if p not in ("", ".")]
        if not parts or ".." in parts:
            raise GhidraError(
                f"Bad member {member!r}: each '|'-separated part must be a path inside its "
                "container, as list_container_files prints it "
                '(e.g. "/lib/arm64-v8a/libnative.so").',
                error_type="InvalidArgument",
            )
        out.append("/" + "/".join(parts))
    return out


def normalize(member: str) -> str:
    """The one spelling of *member*: absolute segments joined by '|'."""
    return SEPARATOR.join(segments(member))


def program_path(member: str, safe_name: Callable[[str], str]) -> tuple[str, str]:
    """``(folder, name)`` of the member's program in the container's project.

    The segments' elements in order, each passed through *safe_name* (a name
    Ghidra refuses gets a safe one): ``/a/b.so|/x`` -> ``("/a/b.so", "x")``.
    """
    elements = [safe_name(e) for seg in segments(member) for e in seg.split("/") if e]
    return "/" + "/".join(elements[:-1]), elements[-1]


def other_slices(names: list[str], language_id: str) -> list[str]:
    """The fat Mach-O slices (``/AARCH64-64-cpu0x0``) not of *language_id*'s kind.

    Ghidra names a slice ``<processor>-<bits>-cpu0x<subtype>``; the loaded
    language ``x86:LE:64:default`` is of kind ``x86-64``.
    """
    parts = language_id.split(":")
    if len(parts) < 3:
        return list(names)
    kind = f"{parts[0]}-{parts[2]}-".lower()
    return [n for n in names if not n.lstrip("/").lower().startswith(kind)]
