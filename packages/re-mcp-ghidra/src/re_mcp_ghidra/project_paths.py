# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Project locations and names that Ghidra accepts, for any binary path.

Since Ghidra 12.1, ``GhidraURL.checkValidProjectPath`` runs
``NamingUtilities.checkName`` on every element of a project's absolute path,
and ``ProjectLocator`` runs it on the project name.  An element starting with
'.' or holding a character outside letters, digits and ``.-=@ _()[]~+`` is
refused, so a binary under ``.tmp/`` or ``~/.local/share``, or one named
``.hidden`` or ``a,b``, could not be opened.  12.0.x checked neither.

A refused directory is reached through a symlink whose own path Ghidra accepts::

    <links root>/<sha256(real dir)[:16]>  ->  /work/.tmp/ghidra_projects

The project's files stay in the real directory (next to the binary, where a
reopen finds them); only the path handed to Ghidra changes.  A refused name is
replaced by a safe one with a hash of the original, so two refused names never
share a project.

Ghidra itself decides what it refuses (``ProjectLocator`` is constructed and
its exception caught), so the rule follows whatever Ghidra version is loaded.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from collections.abc import Callable

from re_mcp_ghidra.exceptions import GhidraError

LINKS_DIR_ENV = "GHIDRA_MCP_PROJECT_LINKS_DIR"

# NamingUtilities.VALID_NAME_CHARSET: the ASCII symbols Ghidra allows in names.
_NAME_SYMBOLS = frozenset(".-=@ _()[]~+")
_HASH_CHARS = 16
_NAME_HASH_CHARS = 8

Accepts = Callable[[str], bool]


def _ghidra_accepts_location(path: str) -> bool:
    from ghidra.framework.model import ProjectLocator  # noqa: PLC0415

    try:
        ProjectLocator(path, "probe")
    except Exception:
        return False
    return True


def _ghidra_accepts_name(name: str) -> bool:
    from ghidra.framework.model import ProjectLocator  # noqa: PLC0415

    # A '.' prefix is also LocalFileSystem's hidden-item prefix, refused as a
    # program name even where a project name allowed it.
    if name.startswith("."):
        return False
    try:
        ProjectLocator("/", name)
    except Exception:
        return False
    return True


def _default_links_root() -> str:
    return os.path.join(tempfile.gettempdir(), f"ghidra-mcp-next-{os.getuid()}", "links")


def _private_dir(path: str) -> None:
    """Create *path* (mode 0700) and refuse one this user does not own outright.

    The default root is under the shared temp directory, where another user
    could plant a directory or symlink to redirect where projects are written.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise GhidraError(
            f"Project links directory {path} is not a directory owned by this user and "
            f"writable only by it. Remove it, or set {LINKS_DIR_ENV} to another directory.",
            error_type="InvalidProjectLocation",
        )


def _point(link: str, target: str) -> None:
    """Make *link* a symlink to *target*, replacing a stale one atomically."""
    try:
        if os.readlink(link) == target:
            return
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise GhidraError(
            f"{link} exists and is not a symlink; remove it so it can link to {target}.",
            error_type="InvalidProjectLocation",
        ) from exc
    staging = f"{link}.{os.getpid()}.tmp"
    if os.path.lexists(staging):
        os.remove(staging)
    os.symlink(target, staging)
    os.replace(staging, link)


def ghidra_location(directory: str, accepts: Accepts | None = None) -> str:
    """A path to *directory* that Ghidra accepts as a project location.

    *directory* itself (resolved) when Ghidra accepts it; otherwise a symlink to
    it under ``$GHIDRA_MCP_PROJECT_LINKS_DIR`` (default
    ``<tmp>/ghidra-mcp-next-<uid>/links``).
    """
    accepts = accepts or _ghidra_accepts_location
    real = os.path.realpath(directory)
    if accepts(real):
        return real

    root = os.path.realpath(os.environ.get(LINKS_DIR_ENV) or _default_links_root())
    if not accepts(root):
        raise GhidraError(
            f"Ghidra refuses {real} as a project location (no path element may start "
            "with '.' or hold characters other than letters, digits and .-=@ _()[]~+), "
            f"and the links directory {root} too. Set {LINKS_DIR_ENV} to a directory "
            "whose path Ghidra accepts.",
            error_type="InvalidProjectLocation",
        )
    _private_dir(root)
    link = os.path.join(root, hashlib.sha256(real.encode()).hexdigest()[:_HASH_CHARS])
    _point(link, real)
    return link


def physical(location: str) -> str:
    """The real directory behind a location from :func:`ghidra_location`."""
    return os.path.realpath(location)


def project_name(name: str, accepts: Accepts | None = None) -> tuple[str, bool]:
    """``(name, renamed)``: *name* if Ghidra accepts it, else a safe unique name.

    ``.hidden`` becomes ``_hidden-<8 hex>``: refused characters (and a leading
    '.') become '_', and the hash of the original keeps names that sanitize
    alike apart.
    """
    accepts = accepts or _ghidra_accepts_name
    if accepts(name):
        return name, False

    safe = "".join(c if (c.isascii() and c.isalnum()) or c in _NAME_SYMBOLS else "_" for c in name)
    if safe.startswith("."):
        safe = "_" + safe[1:]
    digest = hashlib.sha256(name.encode()).hexdigest()[:_NAME_HASH_CHARS]
    renamed = f"{safe}-{digest}"
    if not accepts(renamed):
        raise GhidraError(
            f"Ghidra refuses {name!r} as a project name, and the replacement {renamed!r} too.",
            error_type="InvalidProjectLocation",
        )
    return renamed, True
