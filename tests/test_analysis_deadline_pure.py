# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Which auto-analysis deadline applies."""

from __future__ import annotations

import pytest
from re_mcp_ghidra.analysis_deadline import ENV_TIMEOUT, resolve_timeout, timeout_warning


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    monkeypatch.delenv(ENV_TIMEOUT, raising=False)


def test_no_argument_no_env_means_no_deadline():
    assert resolve_timeout(0) == 0.0


def test_argument_wins_over_env(monkeypatch):
    monkeypatch.setenv(ENV_TIMEOUT, "600")
    assert resolve_timeout(2) == 2.0


def test_env_applies_when_argument_is_zero(monkeypatch):
    monkeypatch.setenv(ENV_TIMEOUT, "90.5")
    assert resolve_timeout(0) == 90.5


@pytest.mark.parametrize("raw", ["", "  ", "soon", "-5", "nan", "inf"])
def test_bad_env_means_no_deadline(monkeypatch, raw):
    monkeypatch.setenv(ENV_TIMEOUT, raw)
    assert resolve_timeout(0) == 0.0


def test_warning_names_the_deadline_and_the_way_on():
    text = timeout_warning(2.0)
    assert "2 s deadline" in text
    assert "run_auto_analysis" in text
