# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_crypto_constants on fixtures/cryptotab/cryptotab.

cryptotab holds an AES S-box, SHA-256 K, a CRC-32 table, an AES decryption
T-table with every word stored twice and the ChaCha20 constant, each read by one
function (use_sbox, use_k256, use_crc, use_td, use_chacha), plus not_sha1: the
first 16 bytes of SHA-1's initial value only, which must not be reported.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURE = Path(__file__).with_name("fixtures") / "cryptotab" / "cryptotab"

EXPECTED = {
    ("AES", "S-box"): ("aes_sbox", "use_sbox", 256),
    ("SHA-256", "round constants K"): ("sha256_k", "use_k256", 256),
    ("CRC-32", "table (reflected 0xEDB88320)"): ("crc32_table", "use_crc", 1024),
    ("AES", "decryption T-table 0"): ("aes_td0_doubled", "use_td", 2048),
    ("ChaCha20/Salsa20", "constant (256-bit key)"): ("chacha_const", "use_chacha", 16),
}


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        binary = work / FIXTURE.name
        shutil.copy(FIXTURE, binary)
        opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        out["all"] = await rec.tool("find_crypto_constants")
        out["filtered"] = await rec.tool(
            "find_crypto_constants", filter_pattern="^AES", include_references=False
        )
        out["page"] = await rec.tool("find_crypto_constants", limit=2, offset=1)
        out["bad_regex"] = await rec.tool("find_crypto_constants", filter_pattern="(")
        out["not_sha1"] = await rec.tool("get_address_info", address="not_sha1")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("cryptotab")))


def _by_table(result: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    assert not result["is_error"], result
    return {(r["algorithm"], r["table"]): r for r in result["items"]}


def test_finds_every_table_and_nothing_else(run):
    found = _by_table(run["all"])
    assert set(found) == set(EXPECTED)
    assert run["all"]["total"] == len(EXPECTED)
    assert run["all"]["bytes_scanned"] > 0


def test_each_table_names_its_symbol_size_and_reader(run):
    for key, (symbol, reader, size) in EXPECTED.items():
        row = _by_table(run["all"])[key]
        assert row["symbol"] == symbol, row
        assert row["size"] == size, row
        assert row["references"] >= 1, row
        assert reader in row["functions"], row
        assert row["block"] == ".rodata", row


def test_doubled_words_are_reported_with_their_layout(run):
    row = _by_table(run["all"])[("AES", "decryption T-table 0")]
    assert row["layout"] == "u32 big-endian, each word twice"
    assert row["coverage"] == "2048/2048"


def test_sha1_prefix_is_not_reported(run):
    assert not run["not_sha1"]["is_error"], run["not_sha1"]
    addr = int(run["not_sha1"]["address"], 16)
    for row in run["all"]["items"]:
        assert not int(row["address"], 16) <= addr < int(row["end"], 16), row


def test_filter_and_no_references(run):
    found = _by_table(run["filtered"])
    assert set(found) == {("AES", "S-box"), ("AES", "decryption T-table 0")}
    assert all(r["references"] == 0 and r["functions"] == [] for r in found.values())


def test_pages(run):
    page = run["page"]
    assert not page["is_error"], page
    assert (page["total"], page["offset"], page["limit"], page["has_more"]) == (5, 1, 2, True)
    assert [r["address"] for r in page["items"]] == [r["address"] for r in run["all"]["items"][1:3]]


def test_bad_regex_is_refused(run):
    r = run["bad_regex"]
    assert r["is_error"] and r["error_type"] == "InvalidArgument"
