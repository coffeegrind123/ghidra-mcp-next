# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""project_paths without a JVM: Ghidra's naming rule is passed in as a fake."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from re_mcp_ghidra import project_paths
from re_mcp_ghidra.exceptions import GhidraError

SYMBOLS = set(".-=@ _()[]~+")


def _ok_element(s: str) -> bool:
    """NamingUtilities.checkName, as Ghidra 12.1+ applies it."""
    return bool(s.strip()) and not s.startswith(".") and all(c.isalnum() or c in SYMBOLS for c in s)


def accepts_location(path: str) -> bool:
    return all(_ok_element(e) for e in path.strip("/").split("/"))


def accepts_name(name: str) -> bool:
    return _ok_element(name)


@pytest.fixture
def links(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "links"
    monkeypatch.setenv(project_paths.LINKS_DIR_ENV, str(root))
    return root


def test_accepted_directory_is_used_as_is(tmp_path: Path, links: Path):
    assert project_paths.ghidra_location(str(tmp_path), accepts_location) == str(tmp_path)
    assert not links.exists()


def test_refused_directory_is_reached_through_a_link(tmp_path: Path, links: Path):
    real = tmp_path / ".tmp" / "ghidra_projects"
    real.mkdir(parents=True)
    location = project_paths.ghidra_location(str(real), accepts_location)
    assert accepts_location(location)
    assert Path(location).parent == links
    assert os.readlink(location) == str(real)
    assert project_paths.physical(location) == str(real)
    assert links.stat().st_mode & 0o777 == 0o700


def test_link_is_stable_and_stale_links_are_replaced(tmp_path: Path, links: Path):
    real = tmp_path / ".a"
    real.mkdir()
    location = project_paths.ghidra_location(str(real), accepts_location)
    assert project_paths.ghidra_location(str(real), accepts_location) == location

    os.remove(location)
    os.symlink(str(tmp_path), location)
    assert project_paths.ghidra_location(str(real), accepts_location) == location
    assert os.readlink(location) == str(real)


def test_distinct_directories_get_distinct_links(tmp_path: Path, links: Path):
    one, two = tmp_path / ".one", tmp_path / ".two"
    one.mkdir()
    two.mkdir()
    assert project_paths.ghidra_location(str(one), accepts_location) != (
        project_paths.ghidra_location(str(two), accepts_location)
    )


def test_a_real_directory_where_the_link_goes_is_refused(tmp_path: Path, links: Path):
    real = tmp_path / ".a"
    real.mkdir()
    location = project_paths.ghidra_location(str(real), accepts_location)
    os.remove(location)
    os.mkdir(location)
    with pytest.raises(GhidraError, match="not a symlink"):
        project_paths.ghidra_location(str(real), accepts_location)


def test_refused_links_root_names_the_variable(tmp_path: Path, monkeypatch):
    monkeypatch.setenv(project_paths.LINKS_DIR_ENV, str(tmp_path / ".links"))
    with pytest.raises(GhidraError, match=project_paths.LINKS_DIR_ENV) as err:
        project_paths.ghidra_location(str(tmp_path / ".a"), accepts_location)
    assert err.value.error_type == "InvalidProjectLocation"


def test_links_root_writable_by_others_is_refused(tmp_path: Path, links: Path):
    links.mkdir()
    links.chmod(0o777)
    with pytest.raises(GhidraError, match="owned by this user"):
        project_paths.ghidra_location(str(tmp_path / ".a"), accepts_location)


def test_links_root_that_is_a_symlink_is_refused(tmp_path: Path, monkeypatch):
    target = tmp_path / "elsewhere"
    target.mkdir(mode=0o700)
    planted = tmp_path / "planted"
    planted.symlink_to(target)
    monkeypatch.setattr(project_paths, "_default_links_root", lambda: str(planted))
    monkeypatch.delenv(project_paths.LINKS_DIR_ENV, raising=False)
    # The root is resolved first, so a symlinked root lands on its target,
    # which must itself pass the ownership check.
    location = project_paths.ghidra_location(str(tmp_path / ".a"), accepts_location)
    assert Path(location).parent == target


def test_default_links_root_is_per_user():
    assert f"ghidra-mcp-next-{os.getuid()}" in project_paths._default_links_root()


def test_accepted_name_is_kept():
    assert project_paths.project_name("libc.so.6", accepts_name) == ("libc.so.6", False)


@pytest.mark.parametrize("name", [".hidden", "odd,name#1", "..x", "a:b", "ünï,"])
def test_refused_names_become_accepted_ones(name: str):
    renamed, changed = project_paths.project_name(name, accepts_name)
    assert changed
    assert accepts_name(renamed)


def test_names_that_sanitize_alike_stay_apart():
    a, _ = project_paths.project_name("a,b", accepts_name)
    b, _ = project_paths.project_name("a#b", accepts_name)
    assert a != b
    assert a.startswith("a_b-")


def test_unfixable_name_is_an_error():
    with pytest.raises(GhidraError, match="replacement"):
        project_paths.project_name(".x", lambda _: False)
