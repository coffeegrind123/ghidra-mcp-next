# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Catalog cache: key ingredients, round trip, failure handling, bootstrap wiring."""

from __future__ import annotations

import json
import os
import sys
import time
from unittest.mock import AsyncMock, patch

import mcp.types as types
import pytest
from re_mcp import catalog_cache
from re_mcp.worker_provider import WorkerPoolProvider
from re_mcp_ghidra.backend import GhidraBackend

PREFIX = "TESTCAT_"


def _tool(name: str) -> types.Tool:
    return types.Tool(
        name=name,
        title=name.title(),
        description=f"{name} does things. Example: {name}(x=1)",
        inputSchema={
            "type": "object",
            "properties": {"x": {"type": "integer", "description": "An x. Example: 1"}},
            "required": ["x"],
        },
        outputSchema={"type": "object", "properties": {"y": {"type": "string"}}},
        annotations=types.ToolAnnotations(readOnlyHint=True, idempotentHint=True),
        _meta={"fastmcp": {"tags": ["read"]}},
    )


def _catalog() -> catalog_cache.Catalog:
    return catalog_cache.Catalog(
        tools=[_tool("alpha"), _tool("beta")],
        resources=[types.Resource(uri="ghidra://info", name="info", mimeType="application/json")],
        templates=[
            types.ResourceTemplate(
                uriTemplate="ghidra://functions/{addr}",
                name="function",
                description="One function",
                _meta={"fastmcp": {"tags": ["functions"]}},
            )
        ],
    )


@pytest.fixture
def fake_pkg(tmp_path, monkeypatch):
    """An importable package whose files the key fingerprints."""
    root = tmp_path / "src"
    pkg = root / "catpkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "tools.py").write_text("X = 1\n")
    monkeypatch.syspath_prepend(str(root))
    yield pkg
    sys.modules.pop("catpkg", None)


@pytest.fixture
def clean_env(monkeypatch):
    for k in list(os.environ):
        if k.startswith((PREFIX, "RE_MCP_", "GHIDRA_MCP_")):
            monkeypatch.delenv(k)
    return monkeypatch


def _key(**kw) -> str:
    return catalog_cache.compute_key(env_prefix=PREFIX, packages=["catpkg"], **kw)


class TestKey:
    def test_stable(self, fake_pkg, clean_env):
        assert _key() == _key()

    def test_source_edit_changes_key(self, fake_pkg, clean_env):
        before = _key()
        (fake_pkg / "tools.py").write_text("X = 22\n")
        assert _key() != before

    def test_touch_changes_key(self, fake_pkg, clean_env):
        before = _key()
        st = (fake_pkg / "tools.py").stat()
        os.utime(fake_pkg / "tools.py", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
        assert _key() != before

    def test_new_file_changes_key(self, fake_pkg, clean_env):
        before = _key()
        (fake_pkg / "more.py").write_text("")
        assert _key() != before

    def test_pycache_ignored(self, fake_pkg, clean_env):
        before = _key()
        (fake_pkg / "__pycache__").mkdir()
        (fake_pkg / "__pycache__" / "tools.cpython-313.pyc").write_bytes(b"x")
        assert _key() == before

    @pytest.mark.parametrize("var", [f"{PREFIX}DISABLE_TOOL_SEARCH", "RE_MCP_DISABLE_BATCH"])
    def test_shaping_env_changes_key(self, fake_pkg, clean_env, var):
        before = _key()
        clean_env.setenv(var, "1")
        assert _key() != before

    @pytest.mark.parametrize(
        "var",
        [
            f"{PREFIX}LOG_RUN",
            "RE_MCP_LABEL",
            "RE_MCP_LOG_LEVEL",
            f"{PREFIX}LOG_DIR",
            f"{PREFIX}CATALOG_CACHE_DIR",
            "UNRELATED_VAR",
        ],
    )
    def test_volatile_env_ignored(self, fake_pkg, clean_env, var):
        before = _key()
        clean_env.setenv(var, "whatever")
        assert _key() == before

    def test_fingerprint_changes_key(self, fake_pkg, clean_env):
        assert _key(fingerprint=lambda: "a") != _key(fingerprint=lambda: "b")

    def test_dependency_version_changes_key(self, fake_pkg, clean_env):
        before = _key()
        real = catalog_cache.metadata.version
        with patch.object(
            catalog_cache.metadata,
            "version",
            side_effect=lambda n: "999" if n == "fastmcp" else real(n),
        ):
            assert _key() != before

    def test_missing_package_raises(self, clean_env):
        with pytest.raises(LookupError):
            catalog_cache.compute_key(env_prefix=PREFIX, packages=["no_such_pkg_xyz"])


class TestStoreLoad:
    def test_round_trip_is_exact(self, tmp_path):
        cat = _catalog()
        assert catalog_cache.store(tmp_path, "k1", cat) is not None
        got = catalog_cache.load(tmp_path, "k1")
        assert got is not None
        assert got.tools == cat.tools
        assert got.resources == cat.resources
        assert got.templates == cat.templates
        # The wire form is what clients see: it must not drift either.
        dump = [t.model_dump(by_alias=True, exclude_none=True) for t in got.tools]
        assert dump == [t.model_dump(by_alias=True, exclude_none=True) for t in cat.tools]

    def test_miss(self, tmp_path):
        assert catalog_cache.load(tmp_path, "nope") is None

    def test_other_key_not_read(self, tmp_path):
        catalog_cache.store(tmp_path, "k1", _catalog())
        assert catalog_cache.load(tmp_path, "k2") is None

    def test_corrupt_file_is_a_miss(self, tmp_path):
        (tmp_path / "catalog-k1.json").write_text("{not json")
        assert catalog_cache.load(tmp_path, "k1") is None

    def test_wrong_format_is_a_miss(self, tmp_path):
        catalog_cache.store(tmp_path, "k1", _catalog())
        path = tmp_path / "catalog-k1.json"
        data = json.loads(path.read_text())
        data["format"] = catalog_cache.CACHE_FORMAT + 1
        path.write_text(json.dumps(data))
        assert catalog_cache.load(tmp_path, "k1") is None

    def test_invalid_tool_is_a_miss(self, tmp_path):
        catalog_cache.store(tmp_path, "k1", _catalog())
        path = tmp_path / "catalog-k1.json"
        data = json.loads(path.read_text())
        del data["tools"][0]["inputSchema"]
        path.write_text(json.dumps(data))
        assert catalog_cache.load(tmp_path, "k1") is None

    def test_unwritable_dir_does_not_raise(self, tmp_path):
        blocker = tmp_path / "file"
        blocker.write_text("")
        assert catalog_cache.store(blocker / "sub", "k1", _catalog()) is None

    def test_no_temp_files_left(self, tmp_path):
        catalog_cache.store(tmp_path, "k1", _catalog())
        assert [p.name for p in tmp_path.iterdir()] == ["catalog-k1.json"]

    def test_prunes_only_old_entries(self, tmp_path):
        catalog_cache.store(tmp_path, "old", _catalog())
        catalog_cache.store(tmp_path, "recent", _catalog())
        old = tmp_path / "catalog-old.json"
        past = time.time() - catalog_cache.PRUNE_AFTER_S - 60
        os.utime(old, (past, past))
        catalog_cache.store(tmp_path, "new", _catalog())
        names = sorted(p.name for p in tmp_path.iterdir())
        assert names == ["catalog-new.json", "catalog-recent.json"]


class TestSettings:
    def test_dir_override(self, clean_env, tmp_path):
        clean_env.setenv(f"{PREFIX}CATALOG_CACHE_DIR", str(tmp_path))
        assert catalog_cache.cache_dir(PREFIX, "x") == tmp_path

    def test_dir_xdg(self, clean_env, tmp_path):
        clean_env.setenv("XDG_CACHE_HOME", str(tmp_path))
        assert catalog_cache.cache_dir(PREFIX, "x") == tmp_path / "x" / "catalog"

    @pytest.mark.parametrize("val", ["0", "false", "OFF", "no"])
    def test_disabled(self, clean_env, val):
        clean_env.setenv(f"{PREFIX}CATALOG_CACHE", val)
        assert catalog_cache.disabled(PREFIX)

    @pytest.mark.parametrize("val", [None, "", "1", "on"])
    def test_enabled(self, clean_env, val):
        if val is not None:
            clean_env.setenv(f"{PREFIX}CATALOG_CACHE", val)
        assert not catalog_cache.disabled(PREFIX)


class TestBootstrap:
    """The pool reads the cache instead of spawning a worker when the key matches."""

    @pytest.fixture
    def pool(self, clean_env, tmp_path):
        clean_env.setenv("GHIDRA_MCP_CATALOG_CACHE_DIR", str(tmp_path))
        p = WorkerPoolProvider(backend=GhidraBackend)
        p._discover_catalog = AsyncMock(return_value=_catalog())
        return p

    @pytest.mark.asyncio
    async def test_miss_spawns_then_stores(self, pool, tmp_path):
        tools = await pool._list_tools()
        assert pool._discover_catalog.await_count == 1
        assert sorted(t.name for t in tools) == ["alpha", "beta"]
        assert len(list(tmp_path.glob("catalog-*.json"))) == 1

    @pytest.mark.asyncio
    async def test_hit_does_not_spawn(self, pool, tmp_path):
        await pool._list_tools()
        fresh = WorkerPoolProvider(backend=GhidraBackend)
        fresh._discover_catalog = AsyncMock(side_effect=AssertionError("spawned a worker"))
        tools = await fresh._list_tools()
        assert sorted(t.name for t in tools) == ["alpha", "beta"]
        templates = await fresh._list_resource_templates()
        assert sorted(t.uri_template for t in templates) == sorted(
            t.uri_template for t in await pool._list_resource_templates()
        )
        # The routed tools built from the cache equal those built from a worker.
        via_worker = {t.name: t for t in await pool._list_tools()}
        for t in tools:
            assert t.parameters == via_worker[t.name].parameters
            assert t.output_schema == via_worker[t.name].output_schema
            assert t.tags == via_worker[t.name].tags == {"read"}
            assert t.annotations == via_worker[t.name].annotations

    @pytest.mark.asyncio
    async def test_disabled_always_spawns(self, pool, clean_env, tmp_path):
        clean_env.setenv("GHIDRA_MCP_CATALOG_CACHE", "0")
        await pool._list_tools()
        assert pool._discover_catalog.await_count == 1
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_key_failure_falls_back_to_worker(self, pool, tmp_path):
        with patch.object(catalog_cache, "compute_key", side_effect=OSError("boom")):
            await pool._list_tools()
        assert pool._discover_catalog.await_count == 1
        assert list(tmp_path.iterdir()) == []

    @pytest.mark.asyncio
    async def test_env_change_misses(self, pool, clean_env):
        await pool._list_tools()
        clean_env.setenv("GHIDRA_MCP_DISABLE_TOOL_SEARCH", "1")
        fresh = WorkerPoolProvider(backend=GhidraBackend)
        fresh._discover_catalog = AsyncMock(return_value=_catalog())
        await fresh._list_tools()
        assert fresh._discover_catalog.await_count == 1


class TestGhidraFingerprint:
    def _install(self, root, version):
        (root / "Ghidra").mkdir(parents=True)
        (root / "Ghidra" / "application.properties").write_text(f"application.version={version}\n")
        return root

    def test_follows_install_and_version(self, clean_env, tmp_path):
        a = self._install(tmp_path / "a", "12.1.4")
        clean_env.setenv("GHIDRA_INSTALL_DIR", str(a))
        fa = GhidraBackend.catalog_fingerprint()
        (a / "Ghidra" / "application.properties").write_text("application.version=12.2\n")
        fa2 = GhidraBackend.catalog_fingerprint()
        b = self._install(tmp_path / "b", "12.2")
        clean_env.setenv("GHIDRA_INSTALL_DIR", str(b))
        fb = GhidraBackend.catalog_fingerprint()
        assert len({fa, fa2, fb}) == 3
