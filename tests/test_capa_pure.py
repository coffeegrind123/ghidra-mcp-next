# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""capa helpers that need no JVM: rules location, filters, bookmark notes, rule rows."""

from __future__ import annotations

import re
import textwrap

import pytest
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.tools.capa_matches import (
    RULES_ENV,
    bookmark_notes,
    in_function,
    keep,
    rule_row,
    rules_location,
)


def _rule(name="get current PID on Linux", ns="host-interaction/process", lib=False, **kw):
    return {
        "rule": name,
        "namespace": ns,
        "scope": "basic block",
        "attack": kw.get("attack", []),
        "mbc": kw.get("mbc", []),
        "lib": lib,
        "matches": kw.get("matches", []),
    }


def _m(addr, func="0x1000"):
    return {"address": addr, "function": func, "function_name": "f"}


def test_rules_location_needs_a_path(monkeypatch):
    monkeypatch.delenv(RULES_ENV, raising=False)
    with pytest.raises(GhidraError) as e:
        rules_location("")
    assert e.value.error_type == "NotAvailable"
    assert RULES_ENV in str(e.value)


def test_rules_location_parameter_then_env(monkeypatch, tmp_path):
    env_dir = tmp_path / "env"
    env_dir.mkdir()
    monkeypatch.setenv(RULES_ENV, str(env_dir))
    assert rules_location("") == env_dir.resolve()
    assert rules_location(str(tmp_path)) == tmp_path.resolve()
    with pytest.raises(GhidraError) as e:
        rules_location(str(tmp_path / "missing"))
    assert e.value.error_type == "NotFound"


def test_keep_lib_namespace_and_pattern():
    proc = _rule(attack=["Discovery::Process Discovery [T1057]"])
    lib = _rule("contain loop", "", lib=True)
    assert keep(proc, False, "", None)
    assert not keep(lib, False, "", None)
    assert keep(lib, True, "", None)
    # Namespace: itself or below, never a sibling sharing a prefix.
    assert keep(proc, False, "host-interaction", None)
    assert keep(proc, False, "host-interaction/process/", None)
    assert not keep(proc, False, "host-interaction/proc", None)
    assert not keep(proc, False, "anti-analysis", None)
    assert keep(proc, False, "", re.compile("T1057"))
    assert not keep(proc, False, "", re.compile("T9999"))


def test_in_function_cuts_matches():
    r = _rule(matches=[_m("0x1004"), _m("0x2008", "0x2000"), _m(None, None)])
    assert in_function(r, "0x2000")["matches"] == [_m("0x2008", "0x2000")]
    assert in_function(r, "0x3000") is None
    assert len(r["matches"]) == 3


def test_bookmark_notes_join_rules_per_address():
    a = _rule("rule a", attack=["Execution::Shared Modules [T1129]"], matches=[_m("0x10")])
    b = _rule("rule b", matches=[_m("0x10"), _m("0x20"), _m(None, None)])
    notes = bookmark_notes([a, b, a])
    assert notes == {"0x10": "rule a [T1129]; rule b", "0x20": "rule b"}


def test_rule_row_from_a_capa_rule():
    capa_rules = pytest.importorskip("capa.rules")
    rule = capa_rules.Rule.from_yaml(
        textwrap.dedent(
            """
            rule:
              meta:
                name: query environment variable
                namespace: host-interaction/environment-variable
                scopes:
                  static: function
                  dynamic: call
                att&ck:
                  - Discovery::System Information Discovery [T1082]
                mbc:
                  - Discovery::System Information Discovery [E1082]
              features:
                - api: getenv
            """
        )
    )
    funcs = {0x1010: ("0x1000", "main")}
    row = rule_row(rule, [0x1010, None], funcs.get)
    assert row == {
        "rule": "query environment variable",
        "namespace": "host-interaction/environment-variable",
        "scope": "function",
        "attack": ["Discovery::System Information Discovery [T1082]"],
        "mbc": ["Discovery::System Information Discovery [E1082]"],
        "lib": False,
        "matches": [
            {"address": None, "function": None, "function_name": None},
            {"address": "0x1010", "function": "0x1000", "function_name": "main"},
        ],
    }
