# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""On-disk cache of the worker catalog (tool, resource and template schemas).

The supervisor learns its catalog from a throwaway worker, and starting one
means starting the backend engine (Ghidra's JVM: 10-14 s of a 12-16 s cold
start).  The catalog only changes when the code or environment that builds it
changes, so it is cached under a key covering everything that shapes it:

- the cache format and the Python version;
- the installed versions of the libraries that build schemas (fastmcp, mcp,
  pydantic, pydantic-core) and of the re-mcp packages;
- path, size and mtime of every file in ``re_mcp`` and the worker's package
  (editable installs change these on every edit);
- environment variables with the backend's prefix or ``RE_MCP_``, except the
  logging ones the supervisor sets per worker;
- an optional backend fingerprint (``Backend.catalog_fingerprint()``), e.g. the
  engine install it will run against.

A different key is a different file, so a stale entry is never read: a miss
falls back to the worker and writes a new entry.  Every failure to read or
write is logged and treated as a miss; the cache can never stop the server.

Bootstrap-safe: imports nothing from a backend's engine-required modules.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import os
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

import mcp.types as types

log = logging.getLogger(__name__)

# Bump when the file layout or the key's ingredients change.
CACHE_FORMAT = 1

KEY_DISTRIBUTIONS = ("fastmcp", "mcp", "pydantic", "pydantic-core", "re-mcp-core")

# Per-worker or per-run variables that never change the catalog.  Without this
# list LOG_RUN alone (a fresh id every run) would make every key unique.
VOLATILE_ENV_SUFFIXES = ("LOG_RUN", "LABEL", "LOG_LEVEL", "LOG_DIR")

# Entries untouched this long are pruned when a new entry is written.
PRUNE_AFTER_S = 30 * 24 * 3600

CACHE_FILE_PREFIX = "catalog-"


@dataclass(frozen=True)
class Catalog:
    """The schemas a worker serves, as MCP wire types."""

    tools: list[types.Tool]
    resources: list[types.Resource]
    templates: list[types.ResourceTemplate]


def disabled(env_prefix: str) -> bool:
    """True when ``{env_prefix}CATALOG_CACHE`` is ``0``, ``false``, ``no`` or ``off``."""
    raw = os.environ.get(f"{env_prefix}CATALOG_CACHE", "")
    return raw.strip().lower() in ("0", "false", "no", "off")


def cache_dir(env_prefix: str, state_dir_name: str) -> Path:
    """``{env_prefix}CATALOG_CACHE_DIR``, else ``$XDG_CACHE_HOME/<state_dir_name>/catalog``."""
    override = os.environ.get(f"{env_prefix}CATALOG_CACHE_DIR")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / state_dir_name / "catalog"


def _package_dirs(module_names: Iterable[str]) -> list[Path]:
    dirs: list[Path] = []
    for name in module_names:
        spec = importlib.util.find_spec(name)
        if spec is None or not spec.submodule_search_locations:
            raise LookupError(f"package {name!r} not found")
        dirs.extend(Path(p) for p in spec.submodule_search_locations)
    return dirs


def _source_entries(dirs: Iterable[Path]) -> list[str]:
    entries: list[str] = []
    for root in dirs:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for fn in sorted(filenames):
                path = Path(dirpath) / fn
                st = path.stat()
                entries.append(f"{path.relative_to(root.parent)}:{st.st_size}:{st.st_mtime_ns}")
    return entries


def _dist_versions(names: Iterable[str]) -> list[str]:
    versions = []
    for name in names:
        try:
            versions.append(f"{name}=={metadata.version(name)}")
        except metadata.PackageNotFoundError:
            versions.append(f"{name}==absent")
    return versions


def _catalog_env(env_prefix: str) -> list[str]:
    prefixes = tuple({env_prefix, "RE_MCP_"})
    entries = []
    for k, v in sorted(os.environ.items()):
        if not k.startswith(prefixes):
            continue
        if k.endswith(VOLATILE_ENV_SUFFIXES):
            continue
        if k in (f"{env_prefix}CATALOG_CACHE", f"{env_prefix}CATALOG_CACHE_DIR"):
            continue
        entries.append(f"{k}={v}")
    return entries


def compute_key(
    *,
    env_prefix: str,
    packages: Iterable[str],
    distributions: Iterable[str] = (),
    fingerprint: Callable[[], str] | None = None,
) -> str:
    """Hash everything that shapes the catalog into a hex key.

    *packages* are importable package names whose files are fingerprinted;
    *distributions* are extra installed distributions whose versions count.
    Raises on any failure (missing package, unreadable file): the caller treats
    that as "no cache".
    """
    parts = [
        f"format={CACHE_FORMAT}",
        f"python={sys.version}",
        *_dist_versions([*KEY_DISTRIBUTIONS, *distributions]),
        *_source_entries(_package_dirs(packages)),
        *_catalog_env(env_prefix),
    ]
    if fingerprint is not None:
        parts.append(f"backend={fingerprint()}")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _dump(items: Iterable[types.Tool | types.Resource | types.ResourceTemplate]) -> list:
    return [i.model_dump(mode="json", by_alias=True, exclude_none=True) for i in items]


def load(directory: Path, key: str) -> Catalog | None:
    """Return the catalog stored under *key*, or ``None`` on a miss or a bad file."""
    path = directory / f"{CACHE_FILE_PREFIX}{key}.json"
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        log.info("Catalog cache miss: %s", path)
        return None
    except OSError as e:
        log.warning("Catalog cache unreadable (%s): %s", path, e)
        return None

    try:
        data = json.loads(raw)
        if data.get("format") != CACHE_FORMAT or data.get("key") != key:
            raise ValueError(f"format {data.get('format')!r}, key {data.get('key')!r}")
        catalog = Catalog(
            tools=[types.Tool.model_validate(t) for t in data["tools"]],
            resources=[types.Resource.model_validate(r) for r in data["resources"]],
            templates=[types.ResourceTemplate.model_validate(t) for t in data["templates"]],
        )
    except Exception as e:
        log.warning("Catalog cache entry rejected (%s): %s: %s", path, type(e).__name__, e)
        return None

    log.info("Catalog cache hit: %s (%d tools)", path, len(catalog.tools))
    return catalog


def store(directory: Path, key: str, catalog: Catalog) -> Path | None:
    """Write *catalog* under *key* atomically; prune stale entries.  ``None`` on failure."""
    path = directory / f"{CACHE_FILE_PREFIX}{key}.json"
    payload = {
        "format": CACHE_FORMAT,
        "key": key,
        "written": time.time(),
        "tools": _dump(catalog.tools),
        "resources": _dump(catalog.resources),
        "templates": _dump(catalog.templates),
    }
    try:
        directory.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, separators=(",", ":"))
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError as e:
        log.warning("Catalog cache not written (%s): %s", path, e)
        return None

    log.info("Catalog cache written: %s (%d tools)", path, len(catalog.tools))
    _prune(directory, keep=path)
    return path


def _prune(directory: Path, keep: Path) -> None:
    cutoff = time.time() - PRUNE_AFTER_S
    for entry in directory.glob(f"{CACHE_FILE_PREFIX}*.json"):
        if entry == keep:
            continue
        try:
            if entry.stat().st_mtime < cutoff:
                entry.unlink()
                log.info("Catalog cache pruned: %s", entry)
        except OSError:
            continue
