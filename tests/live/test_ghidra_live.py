# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""End-to-end tests against a real Ghidra, through the real supervisor.

Skipped unless GHIDRA_INSTALL_DIR points at a Ghidra installation.  One MCP
session runs every scenario once (Ghidra start-up and auto-analysis cost tens
of seconds), records what came back, and the tests below assert on it.

    GHIDRA_INSTALL_DIR=/opt/ghidra_12.0.3_PUBLIC uv run pytest tests/live -m live
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import os
import re
import shutil
import sys
import time
from collections import Counter
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

GHIDRA = os.environ.get("GHIDRA_INSTALL_DIR", "")
SAMPLE = shutil.which("true") or "/bin/true"
SCRIPTS = Path(__file__).with_name("scripts")

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        not GHIDRA or not os.path.isdir(GHIDRA), reason="GHIDRA_INSTALL_DIR not set"
    ),
]


class Recorder:
    """Calls tools and keeps each outcome as plain data."""

    def __init__(self, client: Any, database: str = "") -> None:
        self.client = client
        self.database = database

    async def __call__(self, name: str, /, **args: Any) -> dict[str, Any]:
        result = await self.client.call_tool(name, args, raise_on_error=False)
        text = result.content[0].text if result.content else ""
        if result.is_error:
            try:
                body = json.loads(text)
            except ValueError:
                body = {"error": text}
            return {"is_error": True, **body}
        data = result.structured_content or {}
        if isinstance(data, dict) and set(data) - {"database"} == {"result"}:
            data = data["result"]
        return {"is_error": False, **data} if isinstance(data, dict) else {"value": data}

    async def tool(self, name: str, /, **params: Any) -> dict[str, Any]:
        """Call any tool (pinned or hidden) on the open database."""
        return await self("call", tool=name, arguments=params, database=self.database)


async def _scenario(binary: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA, "GHIDRA_MCP_SCRIPT_DIRS": str(SCRIPTS)}
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        out["listed"] = [t.name for t in await client.list_tools()]
        out["search"] = await rec("search_tools", pattern=".*")
        out["api"] = (await client.read_resource("ghidra://api/tools.pyi"))[0].text

        opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
        db = opened["database"]
        rec.database = db
        out["ready"] = await rec("wait_for_analysis", database=db)

        out["info"] = await rec.tool("get_database_info")
        funcs = await rec.tool("list_functions", limit=2)
        first, second = funcs["items"][0], funcs["items"][1]
        out["first"], out["second"] = first, second
        # Before any other case changes bytes: the unpatched export must match the input.
        out["export"] = await _export_cases(rec, binary, second)
        rec.database = db

        out["rollback"] = await rec(
            "batch",
            database=db,
            ops=[
                {
                    "tool": "rename_function",
                    "params": {"address": first["start"], "new_name": "a1"},
                },
                {
                    "tool": "rename_function",
                    "params": {"address": "0xdeadbeefdead", "new_name": "b"},
                },
            ],
        )
        out["after_rollback"] = await rec.tool("get_function", address=first["start"])

        out["refs"] = await rec(
            "batch",
            database=db,
            label="name second",
            ops=[
                {"tool": "get_function", "params": {"address": second["start"]}},
                {
                    "tool": "rename_function",
                    "params": {"address": "$0.start", "new_name": "handler_${0.start}"},
                },
            ],
        )
        rev = out["refs"]["revision"]
        out["stale"] = await rec(
            "batch",
            database=db,
            if_revision=rev - 1,
            ops=[{"tool": "get_function", "params": {"address": "$$x"}}],
        )

        op = {"tool": "set_comment", "params": {"address": first["start"], "comment": "c"}}
        out["once"] = await rec("batch", database=db, ops=[op], operation_id="k1")
        out["twice"] = await rec("batch", database=db, ops=[op], operation_id="k1")

        out["dry"] = await rec(
            "batch",
            database=db,
            dry_run=True,
            ops=[
                {"tool": "rename_function", "params": {"address": first["start"], "new_name": "d"}}
            ],
        )
        out["after_dry"] = await rec.tool("get_function", address=first["start"])

        out["exec_write"] = await rec(
            "execute",
            database=db,
            label="exec write",
            code=(
                "n = program.getFunctionManager().getFunctionCount()\n"
                "print('count', n)\n"
                f"tools.set_comment(address={first['start']!r}, comment='from execute')\n"
                "n"
            ),
        )
        out["exec_ro"] = await rec(
            "execute",
            database=db,
            read_only=True,
            code=f"tools.rename_function(address={first['start']!r}, new_name='ro')\nreturn 1",
        )
        out["after_ro"] = await rec.tool("get_function", address=first["start"])
        # Reads leave the revision (and so the decompile cache and if_revision) alone.
        undo_name = "return str(program.getUndoName())"
        out["pure_reads"] = [
            await rec("execute", database=db, read_only=True, code=undo_name),
            await rec("execute", database=db, read_only=True, code=undo_name),
            await rec(
                "batch",
                database=db,
                dry_run=True,
                ops=[{"tool": "get_function", "params": {"address": first["start"]}}],
            ),
            await rec("execute", database=db, read_only=True, code=undo_name),
        ]
        out["exec_timeout"] = await rec(
            "execute", database=db, code="while True:\n    pass", timeout_s=2
        )
        out["exec_error"] = await rec(
            "execute",
            database=db,
            code=f"tools.rename_function(address={first['start']!r}, new_name='e')\n1/0",
        )
        out["after_error"] = await rec.tool("get_function", address=first["start"])
        out["exec_big"] = await rec(
            "execute", database=db, read_only=True, code="[{'i': i} for i in range(100_000)]"
        )
        out["exec_last"] = await rec(
            "execute", database=db, read_only=True, code="len(last_result)"
        )
        out["exec_java_typo"] = await rec(
            "execute", database=db, read_only=True, code="currentProgram.getFunctionManger()"
        )
        out["exec_name_typo"] = await rec(
            "execute", database=db, read_only=True, code="currentProgam.getName()"
        )
        # Above 2**31: JPype picked FlatProgramAPI.toAddr(int) and overflowed.
        out["exec_toaddr"] = await rec(
            "execute",
            database=db,
            read_only=True,
            code="return [str(toAddr(0x140000000)), str(toAddr(0x10)), str(toAddr('0x20'))]",
        )
        out["undo"] = await rec.tool("undo")
        out["blocked"] = await rec("batch", database=db, ops=[{"tool": "undo", "params": {}}])
        out["call_internal"] = await rec("call", tool="_batch", arguments={}, database=db)

        out["scripts"] = await rec.tool("list_ghidra_scripts", filter_pattern="Test")
        out["java"] = await rec.tool(
            "run_ghidra_script", script="RenameFirst.java", args=[first["start"], "via_java"]
        )
        out["java_fail"] = await rec.tool(
            "run_ghidra_script", script="RenameFirst.java", args=[first["start"], "x", "fail"]
        )
        out["after_java"] = await rec.tool("get_function", address=first["start"])
        out["python_script"] = await rec.tool("run_ghidra_script", script="count_funcs.py")
        out["python_fail"] = await rec.tool(
            "run_ghidra_script",
            script="rename_then_fail.py",
            args=[first["start"], "should_not_stick"],
        )
        out["after_python_fail"] = await rec.tool("get_function", address=first["start"])
        out["python_loop"] = await rec.tool(
            "run_ghidra_script",
            script="rename_then_loop.py",
            args=[first["start"], "loop_should_not_stick"],
            timeout_s=3,
        )
        out["after_python_loop"] = await rec.tool("get_function", address=first["start"])
        out["flood"] = await rec.tool("run_ghidra_script", script="print_flood.py")

        out["scores"] = await rec.tool("score_documentation", include_locals=True, limit=5)
        out["ranked"] = await rec.tool("score_documentation", limit=40)
        code = CALLEE_COUNTS.replace("ADDRS", repr([i["address"] for i in out["ranked"]["items"]]))
        out["ranked_callees"] = (await rec("execute", database=db, read_only=True, code=code))[
            "result"
        ]
        out["rerun"] = await rec.tool("run_auto_analysis")
        out["c_source"] = await rec.tool("parse_c_source", source=MULTI_DECL_HEADER)
        out["c_source_types"] = {
            name: await rec.tool("get_data_type", name=name)
            for name in ("hdr_a_t", "hdr_b_t", "hdr_id_t")
        }
        imports = await rec.tool("list_imports", limit=50)
        out["import"] = imports["items"][0]
        out["typo_of"] = (await rec.tool("get_function", address=first["start"]))["name"]
        out["typo"] = await rec.tool("get_function", address=out["typo_of"] + "x")
        out["no_function"] = await rec.tool("get_function", address="0x1")
        out["import_refs_by_address"] = await rec.tool(
            "get_xrefs_to", address=out["import"]["address"]
        )
        out["import_refs_by_name"] = await rec.tool("get_xrefs_to", address=out["import"]["name"])
        out["import_refs_context"] = await rec.tool(
            "get_xrefs_to", address=out["import"]["name"], context_lines=1
        )
        out["analysis"] = await _analysis_cases(rec, first, second)
        out["extras"] = await _extras_cases(rec, first, second)
        out["lists"] = await _list_cases(rec, second)
        out["vars"] = await _variable_cases(rec, exclude={first["start"], second["start"]})
        out["markup"] = await _markup_cases(rec, db, second)
        out["types"] = await _type_cases(rec, db, exclude={first["start"], second["start"]})
        out["low"] = await _low_level_cases(rec, db, exclude={first["start"], second["start"]})
        out["regvalue"] = await _register_value_cases(
            rec, db, exclude={first["start"], second["start"]}
        )
        out["sdo"] = await _struct_data_option_cases(rec, db, first)
        out["code"] = await _code_creation_cases(rec, db, exclude={first["start"], second["start"]})
        out["code_target"] = out["code"]["spare"]
        out["ns"] = await _namespace_cases(rec, db, out["code_target"])
        out["asm"] = await _assembly_cases(rec, out["code_target"])
        out["callproto"] = await _call_prototype_cases(rec, db)
        out["xref_op"] = await _xref_operand_cases(rec, db)
        out["switch"] = await _switch_override_cases(rec)
        out["bits"] = await _bitfield_cases(rec)
        out["dv"] = await _data_value_cases(rec)
        out["gdt"] = await _type_archive_cases(rec, binary.parent)
        out["padding"] = await _patch_padding_cases(
            rec, db, exclude={first["start"], second["start"], out["callproto"]["pick"]["caller"]}
        )
        out["line_addrs"] = await _line_address_cases(rec, db)
        out["lane"] = await _read_lane_case(rec, out["line_addrs"]["pick"]["function"])

        out["save"] = await rec("save_database", database=db, comment="live test")
        await rec("close_database", database=db)

        gpr = binary.parent / "ghidra_projects" / f"{binary.name}.gpr"
        out["project_files"] = await rec("list_project_files", project=str(gpr))
        reopened = await rec(
            "open_database", file_path=str(gpr), program=out["project_files"]["files"][0]
        )
        rec.database = reopened["database"]
        await rec("wait_for_analysis", database=rec.database)
        out["persisted"] = await rec.tool("get_function", address=second["start"])
    return out


# File offsets of a function entry and of the first applied, file-backed relocation.
EXPORT_OFFSETS = """
mem = program.getMemory()
entry = toAddr(START)
out = {"entry_offset": mem.getAddressSourceInfo(entry).getFileOffset()}
for r in program.getRelocationTable().getRelocations():
    if str(r.getStatus()) not in ("APPLIED", "APPLIED_OTHER"):
        continue
    info = mem.getAddressSourceInfo(r.getAddress())
    if info is not None and info.getFileOffset() >= 0:
        out["reloc"] = hex(r.getAddress().getOffset())
        out["reloc_offset"] = info.getFileOffset()
        break
return out
"""


async def _export_cases(rec: Recorder, binary: Path, second: dict) -> dict[str, Any]:
    """export_program in each format, before and after patching; patches undone after."""
    out_dir = binary.parent / "exports"
    out_dir.mkdir()
    out: dict[str, Any] = {"dir": str(out_dir), "source": str(binary)}
    offsets = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        code=EXPORT_OFFSETS.replace("START", repr(second["start"])),
    )
    out["offsets"] = offsets["result"]

    def export(name: str, **params: Any):
        return rec.tool("export_program", path=str(out_dir / name), **params)

    out["clean"] = await export("clean.bin")
    out["exists"] = await export("clean.bin")
    out["overwrite"] = await export("clean.bin", overwrite=True)
    out["in_batch"] = await rec(
        "batch",
        database=rec.database,
        ops=[{"tool": "export_program", "params": {"path": str(out_dir / "b.bin")}}],
    )

    # Before the patch below breaks the function's code.
    out["c"] = await export("one.c", format="c", functions=[second["start"]])
    out["second_name"] = (await rec.tool("get_function", address=second["start"]))["name"]

    out["patch_entry"] = await rec.tool("patch_bytes", address=second["start"], hex_bytes="cc cc")
    out["patch_reloc"] = await rec.tool(
        "patch_bytes", address=out["offsets"]["reloc"], hex_bytes="41"
    )
    out["patched"] = await export("patched.bin")
    out["kept"] = await export("kept.bin", relocations="keep")
    out["raw"] = await export("memory.bin", format="raw")
    out["xml"] = await export("prog.xml", format="xml")
    out["hex"] = await export("prog.hex", format="intel_hex")
    out["gzf"] = await export("prog.gzf", format="gzf")
    await rec.tool("undo")
    await rec.tool("undo")

    # The packed database carries the unsaved patch.
    opened = await rec("open_database", file_path=str(out_dir / "prog.gzf"))
    rec.database = opened["database"]
    out["gzf_ready"] = await rec("wait_for_analysis", database=rec.database)
    out["gzf_bytes"] = await rec.tool("read_bytes", address=second["start"], size=2)
    await rec("close_database", database=rec.database, save=False)
    out["files"] = sorted(p.name for p in out_dir.iterdir())
    return out


# apply_function_signatures: a definition in the program applied by name, kept over a
# user prototype unless replace, a bundled archive by name, and an unknown archive.
APPLY_SIGNATURES = """
import json
from ghidra.program.model.data import (
    CharDataType, FunctionDefinitionDataType, IntegerDataType, ParameterDefinitionImpl,
    PointerDataType, DataTypeConflictHandler,
)
fdef = FunctionDefinitionDataType("probe_sig")
fdef.setReturnType(IntegerDataType.dataType)
fdef.setArguments([
    ParameterDefinitionImpl("count", IntegerDataType.dataType, None),
    ParameterDefinitionImpl("text", PointerDataType(CharDataType.dataType), None),
])
program.getDataTypeManager().addDataType(fdef, DataTypeConflictHandler.REPLACE_HANDLER)
tools.rename_function(address=START, new_name="probe_sig")

def attempt(**params):
    try:
        return tools.apply_function_signatures(**params)
    except Exception as exc:
        return json.loads(str(exc))

out = {"first": attempt(archive="program", functions=[START])}
tools.set_function_prototype(address=START, type_string="long probe_sig(long a)")
out["kept"] = attempt(archive="program", functions=[START])
out["replaced"] = attempt(archive="program", functions=[START], replace=True)
out["bundled"] = attempt(archive="generic_clib_64", limit=3)
out["missing"] = attempt(archive="no_such_archive")
return out
"""


# parse_c_source / parse_type_declaration with a category: a struct that lives in
# /pc_cat is replaced in place (same id); without one, a root duplicate is made and
# the result says so; an embedding struct whose member is now too short is reported.
PARSE_IN_CATEGORY = """
import json
from ghidra.program.model.data import (
    CategoryPath, DataTypeConflictHandler, IntegerDataType, StructureDataType,
)
dtm = program.getDataTypeManager()
s = StructureDataType(CategoryPath("/pc_cat"), "pc_conn", 0)
s.add(IntegerDataType.dataType, "fd", None)
old = dtm.addDataType(s, DataTypeConflictHandler.DEFAULT_HANDLER)
h = StructureDataType(CategoryPath("/pc_other"), "pc_holder", 0)
h.add(old, "c", None)
h.add(IntegerDataType.dataType, "tail", None)
dtm.addDataType(h, DataTypeConflictHandler.DEFAULT_HANDLER)
old_id = dtm.getID(old)

out = {"root": tools.parse_c_source(source="struct pc_conn { int fd; int flags; };")}
out["root_made"] = dtm.getDataType("/pc_conn") is not None
out["cat"] = tools.parse_c_source(
    source="struct pc_conn { int fd; int flags; struct pc_peer *peer; }; "
    "struct pc_peer { int x; };",
    category="/pc_cat",
)
now = dtm.getDataType("/pc_cat/pc_conn")
out["same_id"] = dtm.getID(now) == old_id
out["fields"] = [str(c.getFieldName()) for c in now.getComponents()]
out["peer_in_cat"] = dtm.getDataType("/pc_cat/pc_peer") is not None
out["peer_in_root"] = dtm.getDataType("/pc_peer") is not None
out["decl"] = tools.parse_type_declaration(
    declaration="struct pc_conn { int fd; int flags; void *peer; int more; };",
    category="pc_cat",
)
out["decl_fields"] = [
    str(c.getFieldName()) for c in dtm.getDataType("/pc_cat/pc_conn").getComponents()
]
try:
    tools.parse_c_source(source="struct pc_bad { int x; };", category="no//good")
    out["bad_category"] = None
except Exception as exc:
    out["bad_category"] = json.loads(str(exc))
return out
"""


# The shared decompiler caches per program revision: a repeat decompile of the largest
# function returns the same text, and an edit (rename) shows up at once.
DECOMPILE_CACHE = """
import time
fm = program.getFunctionManager()
f = max(fm.getFunctions(True), key=lambda g: g.getBody().getNumAddresses())
at = hex(f.getEntryPoint().getOffset())

def timed():
    t0 = time.perf_counter()
    code = tools.decompile_function(address=at)["decompiled_code"]
    return code, (time.perf_counter() - t0) * 1000

first, first_ms = timed()
again, again_ms = timed()
tools.rename_function(address=at, new_name="cache_probe_fn")
renamed, _ = timed()
return {
    "same": first == again,
    "first_ms": first_ms,
    "again_ms": again_ms,
    "rename_seen": "cache_probe_fn(" in renamed,
}
"""


# Three declarations in one header: every one must land in the program.
MULTI_DECL_HEADER = """
typedef struct hdr_a { int x; int y; } hdr_a_t;
typedef struct hdr_b { hdr_a_t a; char tag[8]; } hdr_b_t;
typedef unsigned int hdr_id_t;
"""


# find_register_value cases, as x86-64 machine code patched over function entries:
# (bytes, offset of the queried instruction, register, expected value or None)
REGISTER_CASES = {
    # mov eax, 7 ; nop: asking for the 64-bit register
    "constant": ("b80700000090", 5, "RAX", "0x7"),
    # same code, asking for the 32-bit register the instruction names
    "subregister": ("b80700000090", 5, "EAX", "0x7"),
    # mov eax, 5 ; mov eax, ebx ; nop: 5 was overwritten
    "overwritten": ("b80500000089d890", 7, "RAX", None),
    # mov eax, 5 ; mov eax, [rbx+0x10] ; nop: 0x10 is a displacement, not a value
    "displacement": ("b8050000008b431090", 8, "RAX", None),
}


async def _register_value_cases(rec: Recorder, db: str, exclude: set[str]) -> dict[str, Any]:
    picked = await rec(
        "execute",
        database=db,
        read_only=True,
        code=(
            "out = []\n"
            "for f in program.getFunctionManager().getFunctions(True):\n"
            "    if f.isThunk() or f.isExternal() or f.getBody().getNumAddresses() < 32:\n"
            "        continue\n"
            "    out.append('0x' + str(f.getEntryPoint()).lstrip('0'))\n"
            "return out[2:]"
        ),
    )
    targets = [a for a in picked["result"] if a.lower() not in {e.lower() for e in exclude}]
    results: dict[str, Any] = {}
    for (name, (hexbytes, query_offset, register, _)), entry in zip(
        REGISTER_CASES.items(), targets, strict=False
    ):
        base = int(entry, 16)
        ops: list[dict[str, Any]] = [
            {"tool": "patch_bytes", "params": {"address": entry, "hex_bytes": hexbytes}}
        ]
        offset = 0
        for size in _instruction_sizes(hexbytes):
            ops.append({"tool": "disassemble_at", "params": {"address": hex(base + offset)}})
            offset += size
        patched = await rec("batch", database=db, label=f"regcase {name}", ops=ops)
        assert not patched["is_error"], patched
        results[name] = await rec.tool(
            "find_register_value", address=hex(base + query_offset), register_name=register
        )
    return results


async def _analysis_cases(rec: Recorder, first: dict, second: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    out["metrics"] = await rec.tool("get_function_metrics", sort_by="cyclomatic", limit=20)
    out["metrics_one"] = await rec.tool("get_function_metrics", address=first["start"])
    out["summary"] = await rec.tool("analyze_call_graph", mode="summary")
    out["roots"] = await rec.tool("analyze_call_graph", mode="roots", limit=50)
    out["scc"] = await rec.tool("analyze_call_graph", mode="scc")
    out["edges"] = await rec.tool("analyze_call_graph", mode="edges", limit=5)
    caller, callee = out["edges"]["edge_list"][0]
    out["edge_pair"] = (caller, callee)
    out["graph_callers"] = await rec.tool(
        "get_call_graph", address=callee, direction="callers", depth=3
    )
    out["graph_capped"] = await rec.tool(
        "get_call_graph", address=caller, direction="callees", depth=5, max_nodes=1
    )
    out["common"] = await rec.tool("find_common_callers", addresses=[callee, callee])
    entry_graph = await rec.tool("get_call_graph", address="entry", direction="callees")
    imports = [n["address"] for n in entry_graph["callees"] if n["address"].startswith("EXTERNAL")]
    out["entry_imports"] = imports
    if imports:
        out["common_import"] = await rec.tool("find_common_callers", addresses=imports[:1] * 2)
    out["path"] = await rec.tool(
        "analyze_call_graph", mode="path", from_address=caller, to_address=callee
    )
    out["gaps"] = await rec.tool("find_code_gaps", min_size=1)
    big = out["metrics"]["items"][0]["address"]
    out["big"] = big
    out["dis_all"] = await rec.tool("disassemble_function", address=big, limit=5000)
    out["dis_page1"] = await rec.tool("disassemble_function", address=big, limit=5)
    out["dis_page2"] = await rec.tool(
        "disassemble_function", address=big, offset=5, limit=5, include_bytes=False
    )
    out["pcode_low"] = await rec.tool("get_function_pcode", address=big, level="low", limit=10)
    out["pcode_high"] = await rec.tool("get_function_pcode", address=big, level="high", limit=10)
    out["dataflow"] = await rec.tool(
        "analyze_dataflow",
        address=out["pcode_high"]["items"][-1]["address"],
        direction="backward",
    )
    out["dsearch"] = await rec.tool("search_decompiled", pattern=r"return", max_hits=5)
    out["dsearch_next"] = await rec.tool(
        "search_decompiled", pattern=r"return", max_hits=5, cursor=out["dsearch"]["next_cursor"]
    )
    # The page is decompiled in parallel (one decompiler process per thread);
    # the C must match the shared interface's, function by function.
    out["pseudo_par"] = await rec.tool("decompile_functions", limit=30)
    addresses = [f["address"] for f in out["pseudo_par"]["functions"]]
    out["pseudo_seq"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        timeout_s=300,
        code=f"return {{a: decompile(a) for a in {addresses!r}}}",
    )
    out["diff_same"] = await rec.tool("diff_functions", address_a=big, address_b=big)
    out["diff_other"] = await rec.tool("diff_functions", address_a=big, address_b=second["start"])
    out["cdiff_same"] = await rec.tool(
        "diff_functions", address_a=big, address_b=big, level="decompiled"
    )
    out["cdiff_other"] = await rec.tool(
        "diff_functions", address_a=big, address_b=second["start"], level="decompiled"
    )
    return out


def _stack_slot(var: dict) -> tuple[int, int] | None:
    m = re.fullmatch(r"Stack\[(-?0x[0-9a-fA-F]+)\]:(\d+)", var["storage"])
    return (int(m.group(1), 16), int(m.group(2))) if m else None


async def _variable_cases(rec: Recorder, exclude: set[str]) -> dict[str, Any]:
    """Decompiler variable edits, on a function with a 4-byte stack local right
    below another local (so widening it to 8 bytes overlaps the neighbour)."""
    out: dict[str, Any] = {}
    funcs = (await rec.tool("list_functions", limit=400))["items"]
    for f in funcs:
        if f["start"] in exclude:
            continue
        vs = await rec.tool("list_decompiler_variables", function_address=f["start"])
        if vs.get("is_error"):
            continue
        local = [v for v in vs["variables"] if not v["is_param"] and _stack_slot(v)]
        ordered = sorted(local, key=_stack_slot)
        pair = next(
            (
                (a, b)
                for a, b in pairwise(ordered)
                if _stack_slot(a)[1] == 4 and _stack_slot(b)[0] == _stack_slot(a)[0] + 4
            ),
            None,
        )
        others = [v for v in local if pair and v["name"] not in (pair[0]["name"], pair[1]["name"])]
        if pair and len(others) >= 2:
            break
    else:
        return {"skipped": True}
    fn = f["start"]
    narrow, neighbour = pair
    counts: dict[str, int] = {}
    for v in vs["variables"]:
        counts[v["storage"]] = counts.get(v["storage"], 0) + 1
    shared = next((st for st, n in counts.items() if n > 1), None)
    one, two = others[0], others[1]
    out.update(fn=fn, narrow=narrow, neighbour=neighbour, one=one, two=two)
    out["two_renames"] = await rec.tool(
        "edit_decompiler_variables",
        function_address=fn,
        edits=[
            {"name": one["name"], "new_name": "first_v"},
            {"name": two["name"], "new_name": "second_v"},
        ],
    )
    out["by_storage"] = await rec.tool(
        "rename_decompiler_variable",
        function_address=fn,
        storage=one["storage"],
        new_name="first_again",
    )
    out["rename_and_retype"] = await rec.tool(
        "edit_decompiler_variables",
        function_address=fn,
        edits=[{"storage": two["storage"], "new_name": "buf_v", "new_type": "char *"}],
    )
    out["displace_refused"] = await rec.tool(
        "retype_decompiler_variable",
        function_address=fn,
        variable_name=narrow["name"],
        new_type="long",
    )
    out["after_refused"] = await rec.tool("list_decompiler_variables", function_address=fn)
    out["unknown_storage"] = await rec.tool(
        "rename_decompiler_variable", function_address=fn, storage="Stack[-0x7777]:4", new_name="x"
    )
    out["both_given"] = await rec.tool(
        "rename_decompiler_variable",
        function_address=fn,
        old_name=narrow["name"],
        storage=narrow["storage"],
        new_name="x",
    )
    if shared:
        out["shared_storage"] = await rec.tool(
            "rename_decompiler_variable", function_address=fn, storage=shared, new_name="x"
        )
    out["displace_allowed"] = await rec.tool(
        "retype_decompiler_variable",
        function_address=fn,
        variable_name=narrow["name"],
        new_type="long",
        allow_displace=True,
    )
    out["after_allowed"] = await rec.tool("list_decompiler_variables", function_address=fn)
    await rec.tool("undo")
    return out


FIND_THUNK = """
for f in program.getFunctionManager().getFunctions(True):
    if f.isThunk() and f.getThunkedFunction(True) is not None:
        return hex(f.getEntryPoint().getOffset())
"""


# A label made from string content the way a loader makes one (DEX strings::):
# Ghidra refuses spaces in names, so "List Case Label" is stored underscored.
SPACED_LABEL = """
from ghidra.program.model.symbol import SourceType, SymbolUtilities
name = SymbolUtilities.replaceInvalidChars("List Case Label", True)
program.getSymbolTable().createLabel(toAddr(START), name, SourceType.ANALYSIS)
return {
    "name": name,
    "spaced": tools.list_names(filter_pattern="List Case Label")["items"],
    "underscored": tools.list_names(filter_pattern="List_Case_Label")["items"],
    "no_match": tools.list_names(filter_pattern="List Case Labelz")["items"],
}
"""


# A byte pattern for the first function whose pattern needs wildcards (a call
# or data reference in it): unique, and search_bytes finds it only there.
BYTE_PATTERN = """
for func in program.getFunctionManager().getFunctions(True):
    if func.isThunk() or func.isExternal():
        continue
    got = tools.make_byte_pattern(address=hex(func.getEntryPoint().getOffset()))
    if got["unique"] and got["wildcards"]:
        break
found = tools.search_bytes(pattern=got["pattern"], limit=5)
return {"pattern": got, "found": [i["address"] for i in found]}
"""


# Several instructions in one patch, disassembled in place (x86-64 sample).
PATCH_ASSEMBLY = """
start = toAddr(START)
dry = tools.assemble_instruction(address=hex(start.getOffset()), instruction="NOP\\nRET")
patched = tools.patch_instruction(address=hex(start.getOffset()), instruction="NOP\\nRET")
listing = program.getListing()
return {
    "dry": dry["assembled_bytes"],
    "patched": patched,
    "at": [str(listing.getInstructionAt(start.add(i))) for i in (0, 1)],
}
"""


# Auto Create Structure on the first parameter whose accesses give two or more
# fields; inferring again extends the same structure instead of adding one.
INFER_STRUCTURE = """
first = None
attempt = 0
for func in program.getFunctionManager().getFunctions(True):
    if func.isThunk() or func.isExternal():
        continue
    entry = hex(func.getEntryPoint().getOffset())
    for var in tools.list_decompiler_variables(function_address=entry)["variables"]:
        if not var["is_param"]:
            continue
        attempt += 1
        try:
            got = tools.infer_structure(
                function_address=entry, variable_name=var["name"], name=f"Probe{attempt}"
            )
        except Exception:
            continue
        if len(got["members"]) >= 2 and not got["extended"] and got["retyped"]:
            first = (entry, var["name"], got, f"Probe{attempt}")
            break
    if first:
        break
entry, name, got, probe = first
dtm = program.getDataTypeManager()
before = dtm.getDataTypeCount(True)
again = tools.infer_structure(function_address=entry, variable_name=name)
after = [v["type"] for v in tools.list_decompiler_variables(function_address=entry)["variables"]
         if v["name"] == name]
return {"first": got, "again": again, "added_types": dtm.getDataTypeCount(True) - before,
        "var_type": after[0] if after else None, "probe": probe}
"""


# C type strings every type-taking tool accepts: arrays, stdint names, Ghidra's
# own spellings and category paths, besides the built-in names.
TYPE_STRINGS = """
from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler, StructureDataType
from re_mcp_ghidra.tools.structs import _parse_data_type
dtm = program.getDataTypeManager()
dtm.addDataType(StructureDataType(CategoryPath("/probe"), "TypeProbe", 4),
                DataTypeConflictHandler.REPLACE_HANDLER)
out = {}
for text in ("int", "char[16]", "int *[4]", "uint32_t", "int8_t", "longlong", "/probe/TypeProbe",
             "/probe/TypeProbe *", "TypeProbe *"):
    dt = _parse_data_type(text)
    out[text] = [str(dt.getName()), int(dt.getLength())]
tools.create_structure(name="ReplaceProbe")
for name in ("a", "b", "c"):
    tools.add_struct_member(struct_name="ReplaceProbe", member_name=name, member_type="int")
tools.create_structure(name="PointerLayout")
for name, kind in (("p", "char *"), ("q", "int")):
    tools.add_struct_member(struct_name="PointerLayout", member_name=name, member_type=kind)
layout = tools.get_structure(name="PointerLayout")
out["pointer_layout"] = [[m["name"], m["offset"], m["size"]] for m in layout["members"]]
out["replaced"] = tools.add_struct_member(
    struct_name="ReplaceProbe", member_name="x", member_type="int", offset=4
)["replaced"]
return out
"""


# A bare name shared by symbols at different addresses (in different
# namespaces) is ambiguous: refused with the qualified candidates, which resolve.
AMBIGUOUS_NAME = """
import json
from ghidra.program.model.symbol import SourceType
st = program.getSymbolTable()
fm = program.getFunctionManager()
first = fm.getFunctionContaining(toAddr(START))
second = fm.getFunctions(first.getEntryPoint().add(1), True).next()
for func, ns in ((first, "AmbA"), (second, "AmbB")):
    func.setParentNamespace(st.createNameSpace(None, ns, SourceType.USER_DEFINED))
    func.setName("AmbInit", SourceType.USER_DEFINED)
try:
    bare = tools.get_function(address="AmbInit")
except Exception as exc:
    bare = json.loads(str(exc))
return {
    "bare": bare,
    "qualified": tools.get_function(address="AmbB::AmbInit")["start"],
    "second": hex(second.getEntryPoint().getOffset()),
}
"""


# Names spelled like hex ("dead", "cafe12") must resolve to the symbol, not
# to the number; "0x" still forces the number.
HEX_LOOKING_NAME = """
from ghidra.program.model.symbol import SourceType
func = program.getFunctionManager().getFunctionContaining(toAddr(START))
func.setName("dead", SourceType.USER_DEFINED)
by_name = tools.get_function(address="dead")["start"]
try:
    forced = tools.get_function(address="0xdead")["start"]
except Exception as exc:
    forced = type(exc).__name__
return {"entry": hex(func.getEntryPoint().getOffset()), "by_name": by_name, "forced": forced,
        "xrefs": tools.get_xrefs_to(address="dead")["total"]}
"""


# Deleting a used type turns every use into undefined without a word, so the
# delete tools refuse unless forced, and name the uses.
DELETE_USED_TYPE = """
import json
from ghidra.program.model.data import (
    CategoryPath, DataTypeConflictHandler, EnumDataType, IntegerDataType, StructureDataType,
    TypedefDataType,
)
from ghidra.program.model.symbol import SourceType
dtm = program.getDataTypeManager()
keep = DataTypeConflictHandler.REPLACE_HANDLER
s = StructureDataType(CategoryPath("/probe"), "ProbeUsed", 0)
s.add(IntegerDataType.dataType, "a", None)
s = dtm.addDataType(s, keep)
func = program.getFunctionManager().getFunctionContaining(toAddr(START))
func.setReturnType(dtm.getPointer(s), SourceType.USER_DEFINED)
dtm.addDataType(StructureDataType(CategoryPath("/probe"), "ProbeFree", 4), keep)
e = EnumDataType(CategoryPath("/probe"), "ProbeEnum", 4)
e.add("ONE", 1)
e = dtm.addDataType(e, keep)
dtm.addDataType(TypedefDataType(CategoryPath("/probe"), "ProbeAlias", e), keep)

def attempt(tool, **kw):
    try:
        return getattr(tools, tool)(**kw)
    except Exception as exc:
        return json.loads(str(exc))

return {
    "refused": attempt("delete_structure", name="ProbeUsed"),
    "forced": attempt("delete_structure", name="ProbeUsed", force=True),
    "ret_after": str(func.getReturnType().getName()),
    "free": attempt("delete_structure", name="ProbeFree"),
    "enum_refused": attempt("delete_enum", name="ProbeEnum"),
    "alias": attempt("delete_data_type", name="ProbeAlias"),
    "enum_after_alias": attempt("delete_enum", name="ProbeEnum"),
}
"""


# A packed structure computes its own size, so resize_struct must refuse it.
PACKED_STRUCT = """
from ghidra.program.model.data import (
    CategoryPath, DataTypeConflictHandler, IntegerDataType, StructureDataType,
)
s = StructureDataType(CategoryPath.ROOT, "PackedProbe", 0)
s.setPackingEnabled(True)
s.add(IntegerDataType.dataType, "a", None)
program.getDataTypeManager().addDataType(s, DataTypeConflictHandler.REPLACE_HANDLER)
return 1
"""

# The shared decompiler must see a Prototype Evaluation change made through
# set_program_option (it reads the program's options once, at start).
DECOMPILER_EVAL_MODEL = """
from re_mcp_ghidra.session import session
tools.decompile_function(address=START)
return str(session.decompiler()._iface.getOptions().getProtoEvalModel())
"""


async def _struct_data_option_cases(rec: Recorder, db: str, first: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    await rec.tool("create_structure", name="Resizable", size=8)
    await rec.tool(
        "add_struct_member", struct_name="Resizable", member_name="a", member_type="int", offset=0
    )
    out["far"] = await rec.tool(
        "add_struct_member",
        struct_name="Resizable",
        member_name="far",
        member_type="int",
        offset=16,
    )
    out["after_far"] = await rec.tool("get_structure", name="Resizable")
    out["grow"] = await rec.tool("resize_struct", struct_name="Resizable", size=32)
    out["shrink_refused"] = await rec.tool("resize_struct", struct_name="Resizable", size=8)
    out["shrink_forced"] = await rec.tool(
        "resize_struct", struct_name="Resizable", size=8, force=True
    )
    out["after_shrink"] = await rec.tool("get_structure", name="Resizable")
    out["clip_forced"] = await rec.tool(
        "resize_struct", struct_name="Resizable", size=2, force=True
    )
    await rec.tool("create_structure", name="UnionProbe", is_union=True)
    out["union"] = await rec.tool("resize_struct", struct_name="UnionProbe", size=16)
    await rec("execute", database=db, code=PACKED_STRUCT)
    out["packed"] = await rec.tool("resize_struct", struct_name="PackedProbe", size=16)

    out["hot"] = await rec.tool("list_data_by_xrefs", limit=500)
    out["hot_defined"] = await rec.tool("list_data_by_xrefs", include_undefined=False, limit=500)
    out["hot_min"] = await rec.tool("list_data_by_xrefs", min_xrefs=3, limit=500)
    out["hot_by_functions"] = await rec.tool("list_data_by_xrefs", sort_by="functions", limit=500)
    plain = next((i for i in out["hot"]["items"] if i["field_refs"] == 0), out["hot"]["items"][0])
    out["hot_plain"] = plain
    out["hot_plain_xrefs"] = await rec.tool("get_xrefs_to", address=plain["address"], limit=500)

    out["groups"] = await rec.tool("get_program_options")
    out["decompiler_opts"] = await rec.tool("get_program_options", group="Decompiler")
    out["disasm_opts"] = await rec.tool("get_program_options", group="Disassembler")
    flag = next(o for o in out["disasm_opts"]["items"] if o["type"] == "BOOLEAN_TYPE")
    out["flag"] = flag
    out["flag_set"] = await rec.tool(
        "set_program_option", group="Disassembler", name=flag["name"], value=not flag["value"]
    )
    out["flag_after"] = await rec.tool("get_program_options", group="Disassembler")
    out["unknown_option"] = await rec.tool(
        "set_program_option", group="Disassembler", name="No Such Option", value=True
    )
    out["unknown_group"] = await rec.tool("get_program_options", group="No Such Group")
    out["bad_model"] = await rec.tool(
        "set_program_option", group="Decompiler", name="Prototype Evaluation", value="__nope"
    )
    model = next(o for o in out["decompiler_opts"]["items"] if o["name"] == "Prototype Evaluation")
    other = next((c for c in model["choices"] if c != model["value"]), None)
    out["model_other"] = other
    code = DECOMPILER_EVAL_MODEL.replace("START", repr(first["start"]))
    out["model_before"] = await rec("execute", database=db, read_only=True, code=code)
    if other is not None:
        out["model_set"] = await rec.tool(
            "set_program_option", group="Decompiler", name="Prototype Evaluation", value=other
        )
        out["model_after"] = await rec("execute", database=db, read_only=True, code=code)
    return out


# Plain functions (one range, 64-400 bytes): two to tear down and rebuild, one spare.
REBUILD_PICKS = """
exclude = set(EXCLUDE)
picks = []
for f in program.getFunctionManager().getFunctions(True):
    a = "0x%x" % f.getEntryPoint().getOffset()
    body = f.getBody()
    if f.isThunk() or a.lower() in exclude or body.getNumAddressRanges() != 1:
        continue
    if 64 <= body.getNumAddresses() <= 400:
        picks.append({"address": a, "size": int(body.getNumAddresses())})
    if len(picks) == 3:
        break
return picks
"""


# How many functions each listed function calls.
CALLEE_COUNTS = """
fm = program.getFunctionManager()
return [fm.getFunctionAt(toAddr(a)).getCalledFunctions(monitor).size() for a in ADDRS]
"""


# A plain function with a direct call to another plain function, neither in EXCLUDE.
CALL_PAIR = """
exclude = set(EXCLUDE)
fm = program.getFunctionManager()
def plain(f):
    a = "0x%x" % f.getEntryPoint().getOffset()
    body = f.getBody()
    return (not f.isThunk() and not f.isExternal() and a.lower() not in exclude
            and body.getNumAddressRanges() == 1 and 32 <= body.getNumAddresses() <= 400)
for f in fm.getFunctions(True):
    if not plain(f):
        continue
    for ins in program.getListing().getInstructions(f.getBody(), True):
        if not ins.getFlowType().isCall():
            continue
        for to in ins.getFlows():
            g = fm.getFunctionAt(to)
            if g is None or g == f or not plain(g):
                continue
            return {"caller": "0x%x" % f.getEntryPoint().getOffset(),
                    "caller_size": int(f.getBody().getNumAddresses()),
                    "callee": "0x%x" % to.getOffset(),
                    "callee_size": int(g.getBody().getNumAddresses())}
return None
"""

# A basic block inside a plain function, away from its entry, neither in EXCLUDE.
MID_BLOCK = """
from ghidra.program.model.block import BasicBlockModel
exclude = set(EXCLUDE)
bbm = BasicBlockModel(program)
for f in program.getFunctionManager().getFunctions(True):
    a = "0x%x" % f.getEntryPoint().getOffset()
    if f.isThunk() or a.lower() in exclude or f.getBody().getNumAddressRanges() != 1:
        continue
    ep = f.getEntryPoint().getOffset()
    starts = sorted(b.getFirstStartAddress().getOffset()
                    for b in bbm.getCodeBlocksContaining(f.getBody(), monitor))
    inner = [x for x in starts if x > ep + 8]
    if len(starts) >= 4 and inner:
        return {"parent": str(f.getName()), "entry": a,
                "size": int(f.getBody().getNumAddresses()),
                "mid": "0x%x" % inner[len(inner) // 2]}
return None
"""

INSTRUCTION_AT = """
return program.getListing().getInstructionAt(toAddr(ADDR)) is not None
"""


async def _code_creation_cases(rec: Recorder, db: str, exclude: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    code = REBUILD_PICKS.replace("EXCLUDE", repr(sorted(e.lower() for e in exclude)))
    picks = (await rec("execute", database=db, read_only=True, code=code))["result"]
    out["spare"] = picks.pop()["address"]
    out["picks"] = picks
    for pick in picks:
        await rec.tool("delete_function", address=pick["address"])
        await rec.tool("clear_code_units", address=pick["address"], size=pick["size"])
    first, second = picks
    # On undefined bytes create_function used to make a one-byte placeholder.
    out["created"] = await rec.tool("create_function", address=first["address"])
    out["followed"] = await rec.tool("disassemble_at", address=second["address"], flow="follow")
    out["created_after_follow"] = await rec.tool("create_function", address=second["address"])

    # create_function must disassemble only its own body, not the functions it calls.
    taken = {*exclude, out["spare"], first["address"], second["address"]}
    code = CALL_PAIR.replace("EXCLUDE", repr(sorted(e.lower() for e in taken)))
    pair = (await rec("execute", database=db, read_only=True, code=code))["result"]
    out["pair"] = pair
    for addr, size in (
        (pair["caller"], pair["caller_size"]),
        (pair["callee"], pair["callee_size"]),
    ):
        await rec.tool("delete_function", address=addr)
        await rec.tool("clear_code_units", address=addr, size=size)
    out["pair_created"] = await rec.tool("create_function", address=pair["caller"])
    code = INSTRUCTION_AT.replace("ADDR", repr(pair["callee"]))
    out["pair_callee_code"] = (await rec("execute", database=db, read_only=True, code=code))[
        "result"
    ]

    # create_function inside another function's body splits that function: say so.
    taken |= {pair["caller"], pair["callee"]}
    code = MID_BLOCK.replace("EXCLUDE", repr(sorted(e.lower() for e in taken)))
    out["mid"] = (await rec("execute", database=db, read_only=True, code=code))["result"]
    out["mid_created"] = await rec.tool("create_function", address=out["mid"]["mid"])
    out["mid_undo"] = await rec.tool("undo")
    return out


# Where a symbol's name and namespace ended up.
WHERE = """
sym = program.getSymbolTable().getPrimarySymbol(toAddr(ADDR))
return [str(sym.getName()), str(sym.getParentNamespace().getName(True))]
"""


async def _namespace_cases(rec: Recorder, db: str, target: str) -> dict[str, Any]:
    out: dict[str, Any] = {}

    async def where(addr: str) -> list[str]:
        code = WHERE.replace("ADDR", repr(addr))
        return (await rec("execute", database=db, read_only=True, code=code))["result"]

    out["fn"] = await rec.tool("rename_function", address=target, new_name="net::proto::parse")
    out["fn_where"] = await where(target)
    out["fn_lookup"] = await rec.tool("get_function", address="net::proto::parse")
    out["fn_bare"] = await rec.tool("rename_function", address=target, new_name="parse2")
    out["fn_bare_where"] = await where(target)
    data = await rec.tool("list_defined_data", limit=1)
    addr = data["items"][0]["address"]
    out["sym"] = await rec.tool("rename_symbol", address=addr, new_name="net::g_cfg")
    out["sym_where"] = await where(addr)
    out["bad"] = await rec.tool("rename_symbol", address=addr, new_name="net::")
    # Back to the global namespace: SymbolPath gives these no parent, and the whole
    # string was stored as one name ("net::::g_top").
    out["to_global"] = await rec.tool("rename_symbol", address=addr, new_name="::g_top")
    out["to_global_where"] = await where(addr)
    await rec.tool("rename_symbol", address=addr, new_name="net::g_cfg")
    out["to_global_named"] = await rec.tool(
        "rename_symbol", address=addr, new_name="Global::g_top2"
    )
    out["to_global_named_where"] = await where(addr)
    await rec.tool("rename_symbol", address=addr, new_name="::top::g3")
    out["rooted_nested_where"] = await where(addr)

    # delete_namespace: an empty shell is left after a move; contents are refused or
    # moved up, never deleted with it.
    await rec.tool("rename_symbol", address=addr, new_name="Dz::Sub::v")
    out["del_refused"] = await rec.tool("delete_namespace", namespace="Dz")
    out["del_moved"] = await rec.tool(
        "delete_namespace", namespace="Dz::Sub", contents="move_to_parent"
    )
    out["del_moved_where"] = await where(addr)
    await rec.tool("rename_symbol", address=addr, new_name="Ez::Inner::w")
    await rec.tool("rename_symbol", address=addr, new_name="::w")
    out["del_empty"] = await rec.tool("delete_namespace", namespace="Ez::Inner", empty_parents=True)
    out["del_dz"] = await rec.tool("delete_namespace", namespace="Dz", empty_parents=True)
    out["del_gone"] = await rec.tool("delete_namespace", namespace="Dz")
    out["del_global"] = await rec.tool("delete_namespace", namespace="Global")
    out["del_after_where"] = await where(addr)
    return out


# A call whose callee is called only once in its caller, so the decompiled call
# can be found by the callee's name.
CALL_PICK = """
from collections import Counter
listing = program.getListing()
fm = program.getFunctionManager()
for caller in fm.getFunctions(True):
    if caller.isThunk():
        continue
    calls = []
    for ins in listing.getInstructions(caller.getBody(), True):
        if not ins.getFlowType().isCall():
            continue
        for ref in ins.getReferencesFrom():
            callee = fm.getFunctionAt(ref.getToAddress())
            if callee is not None:
                if callee.isThunk():
                    callee = callee.getThunkedFunction(True)
                calls.append((ins.getAddress(), str(callee.getName())))
    counts = Counter(name for _, name in calls)
    for addr, name in calls:
        if counts[name] == 1 and name.isidentifier():
            return {"call": "0x%x" % addr.getOffset(), "callee": name,
                    "caller": "0x%x" % caller.getEntryPoint().getOffset()}
"""


def _call_args(code: str, name: str) -> int:
    """Number of arguments in the first decompiled call to *name*."""
    start = code.index(name + "(") + len(name) + 1
    depth, args, seen = 0, 0, False
    for ch in code[start:]:
        if ch == ")" and depth == 0:
            return args + 1 if seen else 0
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "," and depth == 0:
            args += 1
        if not ch.isspace():
            seen = True
    raise ValueError(code)


async def _call_prototype_cases(rec: Recorder, db: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    pick = (await rec("execute", database=db, read_only=True, code=CALL_PICK))["result"]
    out["pick"] = pick
    before = await rec.tool("decompile_function", address=pick["caller"])
    out["args_before"] = _call_args(before["decompiled_code"], pick["callee"])
    five = "long f(long a, long b, long c, long d, long e)"
    out["set"] = await rec.tool("set_call_prototype", address=pick["call"], prototype=five)
    after = await rec.tool("decompile_function", address=pick["caller"])
    out["args_after"] = _call_args(after["decompiled_code"], pick["callee"])
    out["listed"] = await rec.tool("list_call_prototypes", address=pick["caller"])
    out["replaced"] = await rec.tool(
        "set_call_prototype", address=pick["call"], prototype="void f(void)"
    )
    out["cleared"] = await rec.tool("set_call_prototype", address=pick["call"], prototype="")
    out["listed_after"] = await rec.tool("list_call_prototypes", address=pick["caller"])
    out["not_call"] = await rec.tool("set_call_prototype", address=pick["caller"], prototype=five)
    return out


async def _type_archive_cases(rec: Recorder, work: Path) -> dict[str, Any]:
    """Export /xfer types to .gdt, make the program's differ, import under each mode."""
    out: dict[str, Any] = {}
    for decl in (
        "enum mode_e { M_A = 1, M_B = 2 };",
        "struct xfer_t { int x; enum mode_e m; };",
        "struct outer_t { struct xfer_t inner; int y; };",
    ):
        await rec.tool("parse_type_declaration", declaration=decl, category="/xfer")
    one, cat = str(work / "outer.gdt"), str(work / "xfer.gdt")
    out["export"] = await rec.tool("export_data_types", archive=one, types=["outer_t"])
    out["exists"] = await rec.tool("export_data_types", archive=one, types=["outer_t"])
    out["suffix"] = await rec.tool("export_data_types", archive=str(work / "t.txt"))
    out["export_cat"] = await rec.tool("export_data_types", archive=cat, category="/xfer")
    # A second mode_e elsewhere: the bare name is ambiguous, the path is not.
    await rec.tool(
        "parse_type_declaration", declaration="enum mode_e { N_A = 7 };", category="/xfer2"
    )
    out["ambiguous"] = await rec.tool(
        "export_data_types", archive=str(work / "amb.gdt"), types=["mode_e"]
    )
    out["missing"] = await rec.tool(
        "export_data_types", archive=str(work / "none.gdt"), types=["no_such_t"]
    )
    out["by_path"] = await rec.tool(
        "export_data_types", archive=str(work / "path.gdt"), types=["/xfer2/mode_e"]
    )
    await rec.tool("delete_data_type", name="outer_t", force=True)
    await rec.tool(
        "add_struct_member", struct_name="xfer_t", member_name="extra", member_type="int"
    )
    # outer_t is new but uses xfer_t, which now differs: the local one must stay.
    out["keep_dep"] = await rec.tool("import_data_types", archive=one, types=["outer_t"])
    out["after_keep_dep"] = await rec.tool("get_structure", name="xfer_t")
    out["keep"] = await rec.tool("import_data_types", archive=cat, types=["xfer_t"])
    out["replace"] = await rec.tool(
        "import_data_types", archive=cat, types=["xfer_t"], conflict="replace"
    )
    out["after_replace"] = await rec.tool("get_structure", name="xfer_t")
    out["again"] = await rec.tool("import_data_types", archive=cat, types=["/xfer/xfer_t"])
    return out


async def _data_value_cases(rec: Recorder) -> dict[str, Any]:
    """Typed values of ELF structures the loader defines in every binary."""
    out: dict[str, Any] = {}
    out["dynamic"] = await rec.tool("read_data_value", address="_DYNAMIC", max_elements=4)
    out["init"] = await rec.tool("read_data_value", address="__DT_INIT_ARRAY")
    strings = (await rec.tool("list_strings", limit=1))["items"]
    out["string_item"] = strings[0]
    out["string"] = await rec.tool("read_data_value", address=strings[0]["address"])
    base_code = "return currentProgram.getImageBase().getOffset()"
    base = (await rec("execute", database=rec.database, read_only=True, code=base_code))["result"]
    out["ehdr_cut"] = await rec.tool("read_data_value", address=hex(base), depth=0)
    out["member"] = await rec.tool("read_data_value", address=hex(base + 0x10))  # e_type
    out["between"] = await rec.tool("read_data_value", address=hex(base + 0x11))
    return out


async def _bitfield_cases(rec: Recorder) -> dict[str, Any]:
    """Bitfields placed into undefined bytes, beside each other, and a clash refused."""
    out: dict[str, Any] = {}
    await rec.tool("create_structure", name="bits_t", size=8)
    await rec.tool(
        "add_struct_member", struct_name="bits_t", member_name="head", member_type="uchar", offset=0
    )

    async def add(name: str, type_: str, **kw: Any) -> dict[str, Any]:
        return await rec.tool(
            "add_struct_member", struct_name="bits_t", member_name=name, member_type=type_, **kw
        )

    out["a"] = await add("a", "uint:4", offset=4, size=4)
    out["b"] = await add("b", "unsigned int : 3", offset=4, size=4, bit_offset=4)
    out["clash"] = await add("clash", "uint:3", offset=4, size=4, bit_offset=2)
    out["float"] = await add("f", "float:3", offset=6)
    out["appended"] = await add("tail", "uint:5")
    out["struct"] = await rec.tool("get_structure", name="bits_t")
    return out


async def _switch_override_cases(rec: Recorder) -> dict[str, Any]:
    """Override a recovered switch with its first three targets, clear it, undo both."""
    out: dict[str, Any] = {}
    switches = (await rec.tool("list_switches", limit=200))["items"]
    # The only switch in its function, so the C's case count is this switch's.
    per_function = Counter(s["function"] for s in switches)
    pick = min(
        (s for s in switches if s["num_cases"] >= 4 and per_function[s["function"]] == 1),
        key=lambda s: s["num_cases"],
    )
    jump = pick["address"]
    out["targets"] = [
        c["target"] for c in (await rec.tool("get_switch_info", address=jump))["cases"]
    ]
    out["c_before"] = (await rec.tool("decompile_function", address=jump))["decompiled_code"]
    out["set"] = await rec.tool("set_switch_override", address=jump, targets=out["targets"][:3])
    out["c_after"] = (await rec.tool("decompile_function", address=jump))["decompiled_code"]
    out["info_after"] = await rec.tool("get_switch_info", address=jump)
    out["cleared"] = await rec.tool("set_switch_override", address=jump, targets=[])
    out["not_jump"] = await rec.tool(
        "set_switch_override", address=out["targets"][0], targets=out["targets"][:1]
    )
    mid = hex(int(out["targets"][0], 16) + 1)
    out["not_insn"] = await rec.tool("set_switch_override", address=jump, targets=[mid])
    await rec.tool("undo")
    await rec.tool("undo")
    out["restored"] = await rec.tool("get_switch_info", address=jump)
    return out


# An instruction whose first operand that addresses anything is a memory operand
# past operand 0, with no references, plus how Ghidra's own analysis places
# references on such instructions (the control). Ghidra puts a READ on the memory
# operand but a pointer-valued PARAM or DATA reference on an "ADDR | REG"
# destination (LEA R9,[RBP + -0xe0]), so the control counts references on any
# operand typed dynamic or address, which is the set the tool picks from.
XREF_OPERAND_PICK = """
from ghidra.program.model.lang import OperandType
from ghidra.program.model.symbol import SourceType
pick, on_mem, total = None, 0, 0
for ins in program.getListing().getInstructions(True):
    kinds = [ins.getOperandType(i) for i in range(ins.getNumOperands())]
    mem = [i for i, k in enumerate(kinds) if OperandType.isDynamic(k)]
    if not mem or mem[0] == 0:
        continue
    addressing = [i for i, k in enumerate(kinds) if OperandType.isDynamic(k) or OperandType.isAddress(k)]
    refs = [r for r in ins.getReferencesFrom() if r.getReferenceType().isData()
            and r.getSource() != SourceType.USER_DEFINED]
    for r in refs:
        total += 1
        on_mem += r.getOperandIndex() in addressing
    if pick is None and addressing[0] == mem[0] and not list(ins.getReferencesFrom()):
        pick = {"address": "0x%x" % ins.getAddress().getOffset(), "operand": mem[0],
                "text": str(ins)}
target = program.getListing().getDefinedData(True).next().getAddress()
return {"pick": pick, "target": "0x%x" % target.getOffset(), "on_mem": on_mem, "total": total}
"""


async def _xref_operand_cases(rec: Recorder, db: str) -> dict[str, Any]:
    out = (await rec("execute", database=db, read_only=True, code=XREF_OPERAND_PICK))["result"]
    frm, to = out["pick"]["address"], out["target"]
    out["auto"] = await rec.tool("add_data_xref", from_address=frm, to_address=to)
    out["refs"] = await rec.tool("get_xrefs_from", address=frm)
    await rec.tool("delete_data_xref", from_address=frm, to_address=to)
    out["explicit"] = await rec.tool(
        "add_data_xref", from_address=frm, to_address=to, operand_index=0
    )
    out["out_of_range"] = await rec.tool(
        "add_data_xref", from_address=frm, to_address=to, operand_index=7
    )
    return out


# Two 5-byte calls in functions other than the excluded ones, to NOP out.
FIVE_BYTE_CALLS = """
exclude = set(EXCLUDE)
fm = program.getFunctionManager()
found = []
for ins in program.getListing().getInstructions(True):
    f = fm.getFunctionContaining(ins.getAddress())
    if f is None or "0x%x" % f.getEntryPoint().getOffset() in exclude:
        continue
    if ins.getFlowType().isCall() and ins.getLength() == 5:
        if not any(x["function"] == "0x%x" % f.getEntryPoint().getOffset() for x in found):
            found.append({"call": "0x%x" % ins.getAddress().getOffset(),
                          "function": "0x%x" % f.getEntryPoint().getOffset()})
    if len(found) == 2:
        return found
"""


async def _patch_padding_cases(rec: Recorder, db: str, exclude: set[str]) -> dict[str, Any]:
    code = FIVE_BYTE_CALLS.replace("EXCLUDE", repr(sorted(e.lower() for e in exclude)))
    padded, bare = (await rec("execute", database=db, read_only=True, code=code))["result"]
    out: dict[str, Any] = {"padded_at": padded, "bare_at": bare}
    out["padded"] = await rec.tool("patch_instruction", address=padded["call"], instruction="nop")
    out["padded_c"] = await rec.tool("decompile_function", address=padded["function"])
    out["bare"] = await rec.tool(
        "patch_instruction", address=bare["call"], instruction="NOP", pad="none"
    )
    out["bare_c"] = await rec.tool("decompile_function", address=bare["function"])
    return out


# The largest plain function, its instruction starts, and per decompiled line the
# address the first token carries (what decompile_function reported before).
LINE_ADDRESS_PICK = """
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.app.decompiler.component import DecompilerUtils
from ghidra.util.task import TaskMonitor
fs = [f for f in program.getFunctionManager().getFunctions(True)
      if not f.isThunk() and f.getBody().getNumAddresses() <= 4000]
f = max(fs, key=lambda f: f.getBody().getNumAddresses())
o = DecompileOptions()
o.grabFromProgram(program)
d = DecompInterface()
d.setOptions(o)
d.openProgram(program)
r = d.decompileFunction(f, 60, TaskMonitor.DUMMY)
d.dispose()
first = []
for line in DecompilerUtils.toLines(r.getCCodeMarkup()):
    a = next((t.getMinAddress() for t in line.getAllTokens() if t.getMinAddress()), None)
    first.append(a.getOffset() if a else None)
starts = [i.getAddress().getOffset()
          for i in program.getListing().getInstructions(f.getBody(), True)]
return {"function": "0x%x" % f.getEntryPoint().getOffset(), "first": first, "starts": starts}
"""


async def _line_address_cases(rec: Recorder, db: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    pick = (await rec("execute", database=db, read_only=True, code=LINE_ADDRESS_PICK))["result"]
    out["pick"] = pick
    lines = await rec.tool("decompile_function", address=pick["function"], line_numbers=True)
    out["lines"] = lines
    # A line spanning several instructions, preferably one whose first token is not
    # its lowest instruction: a comment set by its number goes on the first token's
    # address, where the decompiler shows it above the line more often (design.md).
    several = [ln for ln in lines["lines"] if len(ln.get("addresses", [])) > 1]
    first = pick["first"]
    target = next(
        (ln for ln in several if first[ln["line"] - 1] != int(ln["addresses"][0], 16)),
        several[0] if several else None,
    )
    out["target"] = target
    if target is not None:
        out["comment"] = await rec.tool(
            "set_decompiler_comment",
            address=pick["function"],
            line=target["line"],
            comment="line anchor",
        )
        out["after"] = await rec.tool("decompile_function", address=pick["function"])
    return out


async def _timed(call) -> dict[str, Any]:
    start = time.monotonic()
    result = await call
    return {"start": start, "end": time.monotonic(), "result": result}


async def _read_lane_case(rec: Recorder, function: str) -> dict[str, Any]:
    """A get_function sent while decompile_functions runs on the same database.

    Without the read lane it waited for the whole long call (23 s of 24 s on
    libsqlite3); decompiling all of /bin/true takes about 1.3 s here.
    """
    long = asyncio.create_task(_timed(rec.tool("decompile_functions", limit=1000)))
    await asyncio.sleep(0.1)
    read = await _timed(rec.tool("get_function", address=function))
    return {"long": await long, "read": read}


# x86 spellings Ghidra's assembler refuses as given (measured on 12.2); the call
# keeps the symbol's own case.
X86_LINES = ("nop", "mov rax, qword ptr [rbx]", "MOV RAX,QWORD PTR [RBX]", "push rbp", "RET")


async def _assembly_cases(rec: Recorder, target: str) -> dict[str, Any]:
    out = {
        line: await rec.tool("assemble_instruction", address=target, instruction=line)
        for line in X86_LINES
    }
    out["call"] = await rec.tool(
        "assemble_instruction", address=target, instruction="call net::proto::parse2"
    )
    return out


async def _list_cases(rec: Recorder, second: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    out["names_default"] = await rec.tool("list_names", source="default", limit=50)
    out["names_named"] = await rec.tool("list_names", exclude_default_names=True, limit=500)
    out["names_local"] = await rec.tool("list_names", include_external=False, limit=500)
    out["names_ext"] = await rec.tool("list_names", filter_pattern="^__libc_start_main$")
    out["names_funcs"] = await rec.tool("list_names", symbol_type="function", limit=50)
    out["data_ptrs"] = await rec.tool(
        "list_defined_data", type_pattern="pointer", block=".got", limit=500
    )
    out["data_all"] = await rec.tool("list_defined_data", limit=1)
    out["data_bad_block"] = await rec.tool("list_defined_data", block=".nosuch")
    out["delete_used"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        code=DELETE_USED_TYPE.replace("START", repr(second["start"])),
    )
    out["byte_pattern"] = await rec(
        "execute", database=rec.database, read_only=True, timeout_s=300, code=BYTE_PATTERN
    )
    # Ghidra builds a processor's assembler on first use (34 s for x86-64).
    out["patch_assembly"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        timeout_s=300,
        code=PATCH_ASSEMBLY.replace("START", repr(second["start"])),
    )
    out["infer_structure"] = await rec(
        "execute", database=rec.database, read_only=True, timeout_s=300, code=INFER_STRUCTURE
    )
    out["type_strings"] = await rec(
        "execute", database=rec.database, read_only=True, code=TYPE_STRINGS
    )
    out["ambiguous_name"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        code=AMBIGUOUS_NAME.replace("START", repr(second["start"])),
    )
    out["hex_name"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        code=HEX_LOOKING_NAME.replace("START", repr(second["start"])),
    )
    out["names_spaced"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        code=SPACED_LABEL.replace("START", repr(second["start"])),
    )
    out["decompile_cache"] = await rec(
        "execute", database=rec.database, read_only=True, timeout_s=300, code=DECOMPILE_CACHE
    )
    out["parse_category"] = await rec(
        "execute", database=rec.database, read_only=True, code=PARSE_IN_CATEGORY
    )
    out["apply_signatures"] = await rec(
        "execute",
        database=rec.database,
        read_only=True,
        timeout_s=120,
        code=APPLY_SIGNATURES.replace("START", repr(second["start"])),
    )
    out["funcs_named"] = await rec.tool("list_functions", exclude_default_names=True, limit=500)
    await rec.tool("tag_function", address=second["start"], add=["listcase"])
    out["funcs_tagged"] = await rec.tool("list_functions", tag="listcase")
    out["funcs_untagged"] = await rec.tool("list_functions", untagged=True, limit=5000)
    await rec.tool("tag_function", address=second["start"], remove=["listcase"])
    out["bookmark"] = await rec.tool(
        "set_bookmark", address=second["start"], type="Warning", category="ListCase"
    )
    out["bm_type"] = await rec.tool("list_bookmarks", type="Warning", limit=500)
    out["bm_category"] = await rec.tool("list_bookmarks", category="ListCase")
    out["bm_text"] = await rec.tool("list_bookmarks", filter_pattern="^ListCase$")
    out["bm_range"] = await rec.tool(
        "list_bookmarks", start_address=second["start"], end_address=second["start"]
    )
    thunk = await rec("execute", database=rec.database, read_only=True, code=FIND_THUNK)
    out["thunk"] = await rec.tool("get_function", address=thunk["result"])
    out["not_thunk"] = await rec.tool("get_function", address=second["start"])
    out["import_refs"] = await rec.tool("find_import_references", name="__LIBC_START_MAIN")
    out["import_missing"] = await rec.tool("find_import_references", name="__libc_start_mai")
    out["imports"] = await rec.tool("list_imports", limit=5)
    return out


async def _extras_cases(rec: Recorder, first: dict, second: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    whole = await rec.tool("export_function_signatures", limit=2000)
    out["sig_whole"] = [i["address"] for i in whole["items"]]
    paged, offset = [], 0
    while True:
        page = await rec.tool("export_function_signatures", offset=offset, limit=7)
        paged += [i["address"] for i in page["items"]]
        if not page["has_more"]:
            break
        offset += page["limit"]
    out["sig_paged"] = paged
    out["lines"] = await rec.tool(
        "decompile_function", address=second["start"], line_numbers=True, limit=3
    )
    out["whole"] = await rec.tool("decompile_function", address=second["start"])
    out["by_line"] = await rec.tool(
        "set_decompiler_comment", address=second["start"], line=3, comment="by line"
    )
    out["by_line_check"] = await rec.tool("get_comment", address=out["by_line"]["address"])
    out["context"] = await rec.tool("get_context_registers", address=second["start"])
    reg = out["context"]["registers"][0]["register"]
    out["context_conflict"] = await rec.tool(
        "set_context_register", start=second["start"], register=reg, value=1
    )
    insn = await rec.tool("decode_instruction", address=second["start"])
    out["context_batch"] = await rec(
        "batch",
        database=rec.database,
        dry_run=True,
        ops=[
            {
                "tool": "clear_code_units",
                "params": {"address": second["start"], "size": insn["size"]},
            },
            {
                "tool": "set_context_register",
                "params": {"start": second["start"], "register": reg, "value": 1},
            },
        ],
    )
    # Committed, then read back in a later call: ghidra-rpc reports getValue
    # returning null once the transaction has ended.
    out["context_commit"] = await rec(
        "batch",
        database=rec.database,
        ops=[
            {
                "tool": "clear_code_units",
                "params": {"address": second["start"], "size": insn["size"]},
            },
            {
                "tool": "set_context_register",
                "params": {"start": second["start"], "register": reg, "value": 1},
            },
        ],
    )
    out["context_after_commit"] = await rec.tool(
        "get_context_registers", address=second["start"], register=reg
    )
    await rec.tool("undo")
    out["context_bad"] = await rec.tool(
        "set_context_register", start=second["start"], register="NoSuchReg", value=1
    )
    out["relocs"] = await rec.tool("list_relocations", limit=500)
    out["const"] = await rec.tool("find_constant_uses", value="0x1", limit=5)
    await rec.tool(
        "set_comment", address=second["start"], comment="NOTE-xyzzy here", comment_type="pre"
    )
    out["comments"] = await rec.tool("search_comments", pattern="xyzzy")
    out["candidates"] = await rec.tool("find_function_candidates")
    out["thunk"] = await rec.tool(
        "set_function_thunk", address=second["start"], target=first["start"]
    )
    out["thunk_self"] = await rec.tool(
        "set_function_thunk", address=second["start"], target=second["start"]
    )
    out["unthunk"] = await rec.tool("set_function_thunk", address=second["start"])
    return out


async def _markup_cases(rec: Recorder, db: str, second: dict) -> dict[str, Any]:
    out: dict[str, Any] = {}
    found = await rec(
        "execute",
        database=db,
        read_only=True,
        code=(
            "for i in program.getListing().getInstructions(True):\n"
            "    for op in range(i.getNumOperands()):\n"
            "        s = i.getScalar(op)\n"
            "        if s is not None and 2 < s.getValue() < 0x10000 and not i.getOperandReferences(op):\n"
            "            return {'address': '0x' + str(i.getAddress()).lstrip('0'), 'op': op,"
            " 'value': int(s.getValue())}"
        ),
    )
    site = found["result"]
    out["site"] = site
    out["equate"] = await rec.tool(
        "set_equate", address=site["address"], operand=site["op"], name="MY_CONST"
    )
    out["equates"] = await rec.tool("list_equates", filter_pattern="MY_CONST")
    out["unequate"] = await rec.tool("remove_equate", address=site["address"], operand=site["op"])
    out["equates_after"] = await rec.tool("list_equates", filter_pattern="MY_CONST")

    target = second["start"]
    await rec.tool("tag_function", address=target, add=["CRYPTO", "TODO"])
    out["tags"] = await rec.tool("tag_function", address=target, remove=["TODO"])
    out["tag_list"] = await rec.tool("list_function_tags")
    out["method"] = await rec.tool("set_function_class", address=target, class_name="net::Conn")
    out["members"] = await rec.tool("list_class_members", class_name="net::Conn")
    out["ns_label"] = await rec.tool(
        "create_label", address=target, name="in_class", namespace="net::Conn"
    )

    raw = await rec.tool("read_bytes", address=target, size=4)
    hexed = raw["hex_data"].replace(" ", "")
    out["pattern_target"] = target
    out["wild"] = await rec.tool("search_bytes", pattern=hexed[:6] + "??", start_address=target)
    out["nibble"] = await rec.tool(
        "search_bytes", pattern=hexed[:6] + hexed[6] + "?", start_address=target
    )
    return out


async def _type_cases(rec: Recorder, db: str, exclude: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    out["category"] = await rec.tool("create_data_type_category", path="/net/hdr")
    out["moved"] = await rec.tool("move_data_type", type_path="/hdr_a", category="/net/hdr")
    out["renamed"] = await rec.tool(
        "rename_data_type", type_path="/net/hdr/hdr_a", new_name="hdr_alpha"
    )
    out["cloned"] = await rec.tool(
        "clone_data_type", type_path="/net/hdr/hdr_alpha", new_name="hdr_alpha_copy"
    )
    out["clone_again"] = await rec.tool(
        "clone_data_type", type_path="/net/hdr/hdr_alpha", new_name="hdr_alpha_copy"
    )
    out["merged"] = await rec.tool(
        "consolidate_data_types", keep="/net/hdr/hdr_alpha", replace=["/net/hdr/hdr_alpha_copy"]
    )
    out["copy_gone"] = await rec.tool("get_data_type", name="hdr_alpha_copy")
    out["categories"] = await rec.tool("list_data_type_categories")
    found = await rec(
        "execute",
        database=db,
        read_only=True,
        code=(
            f"exclude = set({sorted(e.lower() for e in exclude)!r})\n"
            "for f in program.getFunctionManager().getFunctions(True):\n"
            "    entry = '0x' + str(f.getEntryPoint()).lstrip('0')\n"
            "    if f.getName().startswith('FUN_') and entry.lower() not in exclude:\n"
            "        return entry"
        ),
    )
    target = found["result"]
    await rec.tool(
        "set_function_prototype",
        address=target,
        type_string="int f(hdr_alpha *p)",
    )
    out["uses"] = await rec.tool("find_data_type_uses", type_path="/net/hdr/hdr_alpha")
    out["uses_target"] = target
    return out


async def _low_level_cases(rec: Recorder, db: str, exclude: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    out["analyzers"] = await rec.tool("list_analyzers")
    pick = next(
        a
        for a in out["analyzers"]["items"]
        if a["one_time_supported"] and any(o["type"] == "BOOLEAN_TYPE" for o in a["options"])
    )
    option = next(o for o in pick["options"] if o["type"] == "BOOLEAN_TYPE")
    out["analyzer_pick"] = pick
    out["option_pick"] = option
    out["configured"] = await rec.tool(
        "configure_analyzer",
        name=pick["name"],
        enabled="off" if pick["enabled"] else "on",
        options={option["name"]: not option["value"]},
    )
    out["one_time"] = await rec.tool("run_auto_analysis", analyzers=[pick["name"]])
    # The sample is an ELF: Parameter ID warns both when listed and when run.
    out["param_id_run"] = await rec.tool("run_auto_analysis", analyzers=["Decompiler Parameter ID"])
    out["param_id_undo"] = await rec.tool("undo")

    found = await rec(
        "execute",
        database=db,
        read_only=True,
        code=(
            f"exclude = set({sorted(e.lower() for e in exclude)!r})\n"
            "call = target = None\n"
            "for f in program.getFunctionManager().getFunctions(True):\n"
            "    entry = '0x' + str(f.getEntryPoint()).lstrip('0')\n"
            "    if f.isThunk() or f.isExternal() or entry.lower() in exclude:\n"
            "        continue\n"
            "    for i in program.getListing().getInstructions(f.getBody(), True):\n"
            "        if call is None and i.getFlowType().isCall():\n"
            "            call = '0x' + str(i.getAddress()).lstrip('0')\n"
            "    if target is None and f.getName().startswith('FUN_'):\n"
            "        target = entry\n"
            "    if call and target:\n"
            "        break\n"
            "return {'call': call, 'target': target}"
        ),
    )
    call, target = found["result"]["call"], found["result"]["target"]
    out["flow_set"] = await rec.tool("set_flow_override", address=call, override="CALL_RETURN")
    out["flow_cleared"] = await rec.tool("set_flow_override", address=call, override="NONE")
    out["repair"] = await rec(
        "batch",
        database=db,
        ops=[{"tool": "clear_flow_and_repair", "params": {"address": call}}],
    )
    out["storage"] = await rec(
        "batch",
        database=db,
        ops=[
            {
                "tool": "set_function_prototype",
                "params": {"address": target, "type_string": "int f(int a, int b)"},
            },
            {
                "tool": "set_variable_storage",
                "params": {"function_address": target, "variable_name": "a", "storage": "ECX"},
            },
        ],
    )
    out["label"] = await rec.tool("create_label", address=call, name="extra_name")
    out["label_again"] = await rec.tool("create_label", address=call, name="extra_name")
    out["unlabel"] = await rec.tool("delete_label", address=call, name="extra_name")
    out["unlabel_again"] = await rec.tool("delete_label", address=call, name="extra_name")
    out["undo_direct"] = await rec.tool("undo")
    return out


def _instruction_sizes(hexbytes: str) -> list[int]:
    sizes = {"b8": 5, "89": 2, "8b": 3, "90": 1}
    out, i = [], 0
    while i < len(hexbytes):
        size = sizes[hexbytes[i : i + 2]]
        out.append(size)
        i += size * 2
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    work = tmp_path_factory.mktemp("live")
    binary = work / "sample"
    shutil.copy(SAMPLE, binary)
    return asyncio.run(_scenario(binary))


def test_database_info_hashes_the_executable(run):
    data = Path(SAMPLE).read_bytes()
    assert run["info"]["executable_sha256"] == hashlib.sha256(data).hexdigest()
    assert run["info"]["executable_md5"] == hashlib.md5(data).hexdigest()


def test_internal_tools_never_listed(run):
    assert not [n for n in run["listed"] if n.startswith("_")]
    assert "_batch" not in json.dumps(run["search"])


def test_listed_catalog_stays_small(run):
    assert len(run["listed"]) <= 25


def test_api_resource_is_a_valid_stub(run):
    ast.parse(run["api"])
    assert "def rename_function(" in run["api"]
    assert "def _batch" not in run["api"]


def test_analysis_runs_in_a_transaction(run):
    # GhidraProject.analyze without a held transaction finds a fraction of the code.
    assert run["ready"]["function_count"] > 50


def test_failed_batch_changes_nothing(run):
    assert run["rollback"]["is_error"]
    assert run["rollback"]["op_index"] == 1
    assert run["after_rollback"]["name"] == run["first"]["name"]


def test_references_and_undo_step(run):
    refs = run["refs"]
    assert refs["applied"] is True
    assert refs["undo_name"] == "MCP: name second"
    assert refs["results"][1]["new_name"] == f"handler_{run['second']['start']}"


def test_stale_revision_refused(run):
    assert run["stale"]["error_type"] == "TargetChanged"
    assert run["stale"]["revision"] == run["refs"]["revision"]


def test_operation_id_replays(run):
    assert run["twice"]["replayed"] is True
    assert run["twice"]["revision"] == run["once"]["revision"]


def test_dry_run_rolls_back(run):
    assert run["dry"]["applied"] is False
    assert run["after_dry"]["name"] == run["first"]["name"]


def test_execute_returns_and_commits(run):
    ex = run["exec_write"]
    assert ex["result"] == run["ready"]["function_count"]
    assert ex["stdout"].startswith("count ")
    assert ex["undo_name"] == "MCP: exec write"


def test_read_only_execute_cannot_write(run):
    assert run["exec_ro"]["applied"] is False
    assert run["after_ro"]["name"] == run["first"]["name"]


def test_pure_reads_keep_the_revision(run):
    reads = run["pure_reads"]
    assert all(r["is_error"] is False for r in reads), reads
    assert len({r["revision"] for r in reads}) == 1, [r["revision"] for r in reads]
    assert reads[0]["result"] == reads[-1]["result"]
    assert all(r["applied"] is False for r in reads)


def test_execute_timeout_and_error_roll_back(run):
    assert run["exec_timeout"]["error_type"] == "TimeoutError"
    assert run["exec_error"]["error_type"] == "ScriptError"
    assert run["exec_error"]["line"] == 2
    assert run["after_error"]["name"] == run["first"]["name"]


def test_undo_names_the_step(run):
    assert run["undo"]["step"] == "MCP: exec write"


def test_lifecycle_tools_refused_in_batch(run):
    assert run["blocked"]["error_type"] == "InvalidOp"
    assert run["call_internal"]["is_error"]


def test_scripts_listed_from_extra_dirs(run):
    names = [i["name"] for i in run["scripts"]["items"]]
    assert {"RenameFirst.java", "count_funcs.py"} <= set(names)


def test_java_script_runs_as_one_step(run):
    assert run["java"]["applied"] is True
    assert run["java"]["undo_name"] == "MCP: script RenameFirst.java"
    assert run["java"]["stdout"].startswith("renamed ")


def test_failing_script_rolls_back(run):
    assert run["java_fail"]["error_type"] == "ScriptError"
    assert run["after_java"]["name"] == "via_java"


def test_failing_python_script_rolls_back(run):
    assert run["python_fail"].get("error_type") == "ScriptError", run["python_fail"]
    assert run["after_python_fail"]["name"] != "should_not_stick"


def test_execute_cuts_a_big_result_by_structure(run):
    big = run["exec_big"]
    assert big["truncated"] is True
    assert isinstance(big["result"], list) and big["result"][0] == {"i": 0}
    assert big["cuts"][0]["path"] == "$" and big["cuts"][0]["total"] == 100_000
    # The next execute sees the whole value.
    assert run["exec_last"]["result"] == 100_000


def test_execute_errors_suggest_the_name_meant(run):
    assert "getFunctionManager" in run["exec_java_typo"]["error"]
    assert "Did you mean: currentProgram" in run["exec_name_typo"]["error"]


def test_execute_toaddr_takes_a_64_bit_offset(run):
    assert run["exec_toaddr"].get("result") == ["140000000", "00000010", "00000020"], run[
        "exec_toaddr"
    ]


def test_script_timeout_rolls_back(run):
    assert run["python_loop"].get("error_type") == "TimeoutError", run["python_loop"]
    assert run["after_python_loop"]["name"] != "loop_should_not_stick"


def test_script_output_is_capped(run):
    out = run["flood"]["stdout"]
    assert out.startswith("line 0")
    assert len(out) < 70 * 1024
    assert "truncated" in out


def test_python_script_runs(run):
    assert run["python_script"]["stdout"].startswith("functions: ")


def test_documentation_scores_worst_first(run):
    items = run["scores"]["items"]
    assert items, run["scores"]
    assert [i["score"] for i in items] == sorted(i["score"] for i in items)
    assert all(0 <= i["score"] <= 100 for i in items)
    assert "name" in items[0]["missing"]


def test_equal_scores_rank_functions_that_call_more_first(run):
    # A stripped static binary scores every function the same; ordering ties by
    # address put only library code first (busybox: 0 of its own in the top 50).
    items = run["ranked"]["items"]
    callees = run["ranked_callees"]
    runs: dict[int, list[int]] = {}
    for item, n in zip(items, callees, strict=True):
        runs.setdefault(item["score"], []).append(n)
    assert any(len(v) > 1 for v in runs.values()), runs
    for v in runs.values():
        assert v == sorted(v, reverse=True), runs


def test_auto_analysis_reruns(run):
    assert run["rerun"]["functions_after"] >= run["rerun"]["functions_before"] > 0


@pytest.mark.parametrize("name", ["hdr_a_t", "hdr_b_t", "hdr_id_t"])
def test_parse_c_source_keeps_every_declaration(run, name):
    assert run["c_source"]["is_error"] is False, run["c_source"]
    assert name in run["c_source"]["types"], run["c_source"]
    got = run["c_source_types"][name]
    assert got["is_error"] is False, got


@pytest.mark.parametrize("case", sorted(REGISTER_CASES))
def test_find_register_value(run, case):
    expected = REGISTER_CASES[case][3]
    got = run["regvalue"][case]
    if expected is None:
        assert got["found"] is False, got
    else:
        assert got["found"] is True, got
        assert got["value"].lower() == expected
        assert got["source_address"], got


def test_not_found_errors_suggest(run):
    typo = run["typo"]
    assert typo["error_type"] == "InvalidAddress"
    assert run["typo_of"] in typo["close_matches"], (run["typo_of"], typo)
    assert run["no_function"]["error_type"] in ("NotFound", "InvalidAddress")


def test_import_addresses_keep_their_space(run):
    # list_imports hands out addresses get_xrefs_to must accept; imports live in
    # Ghidra's EXTERNAL space, not the default one.
    for key in ("import_refs_by_address", "import_refs_by_name"):
        refs = run[key]
        assert refs["is_error"] is False, (key, refs)
        assert refs["total"] >= 1, (key, run["import"], refs)
        assert all("context" not in item for item in refs["items"])


def test_xref_context_lines(run):
    # Each call's decompiled line names the import; one line either side of it.
    refs = run["import_refs_context"]
    name = run["import"]["name"]
    calls = [item for item in refs["items"] if item["is_call"]]
    assert calls, refs
    for item in calls:
        texts = [c["text"] for c in item["context"]]
        assert 1 <= len(texts) <= 3, item
        assert any(name in text for text in texts), (name, item)


def test_analysis_tools(run):
    a = run["analysis"]
    for key, value in a.items():
        if isinstance(value, dict):
            assert value.get("is_error") is not True, (key, value)
    scores = [m["cyclomatic"] for m in a["metrics"]["items"]]
    assert scores == sorted(scores, reverse=True)
    # The sample is whatever /bin/true the machine has: from ~15 to a few hundred functions.
    assert a["metrics"]["total"] >= 10
    assert a["metrics_one"]["items"][0]["instructions"] > 0
    assert a["summary"]["functions"] >= 10 and a["summary"]["edges"] > 0
    assert a["roots"]["nodes"]
    caller, callee = a["edge_pair"]
    assert [n["address"].lower() for n in a["path"]["nodes"]] == [caller.lower(), callee.lower()]
    assert caller.lower() in [n["address"].lower() for n in a["graph_callers"]["callers"]]
    assert a["graph_callers"]["callees"] == []
    capped = a["graph_capped"]
    assert capped["node_count"] == 2  # root + one callee (caller has at least callee)
    assert capped["truncated"] or len(capped["callees"]) == 1
    assert caller.lower() in [n["address"].lower() for n in a["common"]["items"]]
    # glibc's entry calls __libc_start_main through its import thunk: externals count.
    assert a["entry_imports"]
    assert a["common_import"]["total"] >= 1
    assert a["pcode_low"]["total"] > 0 and a["pcode_high"]["total"] > 0
    assert a["dataflow"]["steps"] or a["dataflow"]["stops"]
    assert a["diff_same"]["similarity"] == 1.0
    whole, page1, page2 = a["dis_all"], a["dis_page1"], a["dis_page2"]
    assert whole["instruction_count"] == len(whole["instructions"]) > 10
    assert not whole["has_more"]
    assert page1["instruction_count"] == whole["instruction_count"] and page1["has_more"]
    assert page1["instructions"] == whole["instructions"][:5]
    assert [i["address"] for i in page2["instructions"]] == [
        i["address"] for i in whole["instructions"][5:10]
    ]
    assert all(i["bytes"] == "" for i in page2["instructions"])
    assert all(i["bytes"] for i in page1["instructions"])
    first_page, second_page = a["dsearch"], a["dsearch_next"]
    assert len(first_page["items"]) >= 5 and first_page["next_cursor"]
    assert second_page["items"]
    seen = {(h["address"], h["line"]) for h in first_page["items"]}
    assert not seen & {(h["address"], h["line"]) for h in second_page["items"]}
    par = {f["address"]: f["pseudocode"] for f in a["pseudo_par"]["functions"]}
    assert len(par) + len(a["pseudo_par"]["errors"]) == 30
    assert len(par) >= 25
    assert par == a["pseudo_seq"]["result"]
    assert a["diff_other"]["similarity"] < 1.0
    same, other = a["cdiff_same"], a["cdiff_other"]
    assert same["level"] == "decompiled" and same["similarity"] == 1.0 and same["hunks"] == []
    assert other["similarity"] < 1.0
    assert any(h["kind"] == "code" for h in other["hunks"])


def test_list_filters(run):
    x = run["lists"]
    for key, value in x.items():
        if key not in ("import_missing", "data_bad_block"):
            assert value.get("is_error") is not True, (key, value)
    assert x["names_default"]["items"]
    assert {i["source"] for i in x["names_default"]["items"]} == {"default"}
    assert "default" not in {i["source"] for i in x["names_named"]["items"]}
    assert not any(i["address"].startswith("EXTERNAL") for i in x["names_local"]["items"])
    # The import, plus any local symbol of the same name (an ELF GOT label).
    assert "EXTERNAL" in [i["address"][:8] for i in x["names_ext"]["items"]]
    assert {i["type"] for i in x["names_funcs"]["items"]} == {"Function"}
    ptrs = x["data_ptrs"]
    assert ptrs["items"] and all("pointer" in i["type"].lower() for i in ptrs["items"]), ptrs
    assert ptrs["total"] < x["data_all"]["total"]
    assert x["data_bad_block"]["error_type"] == "NotFound"
    deleted = x["delete_used"]["result"]
    assert deleted["refused"]["error_type"] == "TypeInUse"
    assert deleted["refused"]["total"] == 1
    assert "return type of" in deleted["refused"]["uses"][0]
    assert deleted["forced"]["replaced_uses"] == 1
    assert deleted["ret_after"] != "ProbeUsed *"
    assert deleted["free"]["replaced_uses"] == 0
    assert deleted["enum_refused"]["error_type"] == "TypeInUse"
    assert deleted["enum_refused"]["uses"] == ["typedef ProbeAlias"]
    assert deleted["alias"]["status"] == "deleted"
    assert deleted["enum_after_alias"]["status"] == "deleted"
    pat = x["byte_pattern"]["result"]
    assert pat["pattern"]["unique"] and "??" in pat["pattern"]["pattern"], pat
    assert [int(a, 16) for a in pat["found"]] == [int(pat["pattern"]["address"], 16)], pat
    patch = x["patch_assembly"]["result"]
    assert patch["dry"] == "90c3", patch
    patched = patch["patched"]
    # Anything left of an instruction the patch cut into is padded with NOPs.
    assert patched["new_bytes"] == "90c3" + "90" * patched["padding"], patched
    assert len(patched["listing"]) == 2 + patched["padding"]
    assert patch["at"] == ["NOP", "RET"], patch
    inferred = x["infer_structure"]["result"]
    first, again = inferred["first"], inferred["again"]
    assert not first["extended"] and len(first["members"]) >= 2, first
    assert first["structure"].endswith("/" + inferred["probe"]), inferred
    assert inferred["var_type"] == inferred["probe"] + " *", inferred
    assert again["extended"] and again["structure"] == first["structure"], again
    assert inferred["added_types"] == 0, inferred
    types = x["type_strings"]["result"]
    assert types["char[16]"] == ["char[16]", 16], types
    # Pointers take the program's pointer size (8 on the x86-64 sample), not 4.
    assert types["/probe/TypeProbe *"][1] == 8, types
    assert types["int *[4]"][1] == 4 * types["/probe/TypeProbe *"][1], types
    # Ghidra 12.2 has uint32_t itself; 12.0/12.1 get a 4-byte unsigned integer.
    assert types["uint32_t"][0] in ("uint32_t", "uint") and types["uint32_t"][1] == 4, types
    assert types["longlong"] == ["longlong", 8], types
    assert types["int8_t"][1] == 1, types
    assert types["/probe/TypeProbe"] == ["TypeProbe", 4], types
    assert types["TypeProbe *"][0] == "TypeProbe *", types
    assert types["replaced"] == ["b: int"], types
    assert types["pointer_layout"] == [["p", 0, 8], ["q", 8, 4]], types
    amb = x["ambiguous_name"]["result"]
    assert amb["bare"]["error_type"] == "InvalidArguments", amb
    assert sorted(c["name"] for c in amb["bare"]["candidates"]) == [
        "AmbA::AmbInit",
        "AmbB::AmbInit",
    ]
    assert int(amb["qualified"], 16) == int(amb["second"], 16)
    hex_name = x["hex_name"]["result"]
    assert int(hex_name["by_name"], 16) == int(hex_name["entry"], 16)
    assert hex_name["forced"] != hex_name["by_name"]
    spaced = x["names_spaced"]["result"]
    assert spaced["name"] == "List_Case_Label"
    assert [i["name"] for i in spaced["spaced"]] == ["List_Case_Label"]
    assert spaced["underscored"] == spaced["spaced"]
    assert spaced["no_match"] == []
    assert not any(i["name"].startswith("FUN_") for i in x["funcs_named"]["items"])
    second = run["second"]["start"]
    assert [i["start"] for i in x["funcs_tagged"]["items"]] == [second]
    assert second not in {i["start"] for i in x["funcs_untagged"]["items"]}


def test_bookmark_types_and_filters(run):
    x = run["lists"]
    second = run["second"]["start"]
    assert x["bookmark"]["type"] == "Warning"
    for key in ("bm_type", "bm_category", "bm_text", "bm_range"):
        assert second in [i["address"] for i in x[key]["items"]], key
    assert {i["type"] for i in x["bm_type"]["items"]} == {"Warning"}
    assert "ListCase" in x["bm_category"]["categories"]["Warning"]


def test_thunk_target(run):
    x = run["lists"]
    assert x["thunk"]["thunk_target"] and x["thunk"]["thunk_target_address"]
    assert x["not_thunk"]["thunk_target"] is None


def test_import_references_and_ordinals(run):
    x = run["lists"]
    refs = x["import_refs"]
    assert refs["imports"] and refs["imports"][0].startswith("EXTERNAL")
    # glibc's entry calls __libc_start_main through its GOT slot or a PLT stub.
    assert any(i["function"] == "entry" and i["is_call"] for i in refs["items"]), refs
    missing = x["import_missing"]
    assert missing["error_type"] == "NotFound" and "__libc_start_main" in missing["error"]
    assert all("ordinal" in i and "original_name" in i for i in x["imports"]["items"])


def test_decompiler_variable_edits(run):
    v = run["vars"]
    assert not v.get("skipped"), "no function with adjacent stack locals in the sample"
    for key in ("two_renames", "by_storage", "rename_and_retype", "displace_allowed"):
        assert v[key].get("is_error") is not True, (key, v[key])
    # Two renames planned from one snapshot both land.
    assert [e["actual_name"] for e in v["two_renames"]["edits"]] == ["first_v", "second_v"]
    assert v["two_renames"]["all_verified"] is True
    assert v["by_storage"]["actual_name"] == "first_again" and v["by_storage"]["verified"]
    (both,) = v["rename_and_retype"]["edits"]
    assert both["actual_name"] == "buf_v" and both["actual_type"] == "char *"
    # Widening a 4-byte local over its neighbour: refused, nothing changed ...
    refused = v["displace_refused"]
    assert refused["error_type"] == "EditDisplaced" and v["neighbour"]["name"] in refused["error"]
    names = {x["name"]: x for x in v["after_refused"]["variables"]}
    assert v["neighbour"]["name"] in names
    assert names[v["narrow"]["name"]]["type"] == v["narrow"]["type"]
    # ... unless asked, and then the deleted neighbour is reported.
    allowed = v["displace_allowed"]
    assert allowed["displaced"] == [v["neighbour"]["name"]] and allowed["actual_type"] == "long"
    assert v["neighbour"]["name"] not in {x["name"] for x in v["after_allowed"]["variables"]}
    assert v["unknown_storage"]["error_type"] == "NotFound"
    assert v["narrow"]["storage"] in v["unknown_storage"]["error"]
    assert v["both_given"]["error_type"] == "InvalidArguments"
    if "shared_storage" in v:
        assert v["shared_storage"]["error_type"] == "InvalidArguments"


def test_signature_pages_neither_repeat_nor_skip(run):
    # Short functions are skipped inside a page; that must not shift pages.
    x = run["extras"]
    assert len(x["sig_paged"]) == len(set(x["sig_paged"]))
    assert x["sig_paged"] == x["sig_whole"]


def test_decompile_lines_and_listing_extras(run):
    x = run["extras"]
    for key, value in x.items():
        if isinstance(value, dict) and key not in ("context_bad", "thunk_self", "context_conflict"):
            assert value.get("is_error") is not True, (key, value)
    lines = x["lines"]
    assert [ln["line"] for ln in lines["lines"]] == [1, 2, 3]
    assert lines["total_lines"] == x["whole"]["total_lines"] > 3
    assert any(ln["address"] for ln in lines["lines"]) or lines["total_lines"] > 3
    assert x["by_line"]["placed_at_line"] >= 1
    assert x["by_line_check"]["pre_comment"] == "by line"
    assert x["context"]["registers"]
    assert x["context_conflict"]["error_type"] in ("ContextConflict", None)
    assert x["context_batch"]["results"][1]["verified"] is True
    assert x["context_commit"]["results"][1]["verified"] is True
    assert x["context_after_commit"]["registers"][0]["value"] == 1
    assert x["context_bad"]["error_type"] == "InvalidArgument"
    assert x["relocs"]["total"] > 0
    assert x["const"]["total"] > 0 and x["const"]["items"][0]["value"] == 1
    assert [c["text"] for c in x["comments"]["items"]] == ["NOTE-xyzzy here"]
    assert "items" in x["candidates"]
    assert x["thunk"]["target"] and x["thunk_self"]["error_type"] == "InvalidArgument"
    assert x["unthunk"]["target"] == ""


def test_equates_tags_classes_and_wildcards(run):
    m = run["markup"]
    for key, value in m.items():
        if isinstance(value, dict):
            assert value.get("is_error") is not True, (key, value)
    assert m["equate"]["value"] == m["site"]["value"]
    assert [e["name"] for e in m["equates"]["items"]] == ["MY_CONST"]
    assert m["equates_after"]["items"] == []
    assert m["tags"]["tags"] == ["CRYPTO"]
    assert {"name": "CRYPTO", "comment": "", "functions": 1} in m["tag_list"]["items"]
    assert m["pattern_target"].lower() in [x["address"].lower() for x in m["members"]["members"]]
    assert m["ns_label"]["namespace"] == "net::Conn"
    target = int(m["pattern_target"], 16)
    assert int(m["wild"]["result"][0]["address"], 16) == target
    assert int(m["nibble"]["result"][0]["address"], 16) == target


def test_type_categories_rename_clone_merge(run):
    t = run["types"]
    for key in ("category", "moved", "renamed", "cloned", "merged", "categories", "uses"):
        assert t[key]["is_error"] is False, (key, t[key])
    assert t["moved"]["path"] == "/net/hdr/hdr_a"
    assert t["renamed"]["path"] == "/net/hdr/hdr_alpha"
    assert t["cloned"]["path"] == "/net/hdr/hdr_alpha_copy"
    assert t["clone_again"]["error_type"] == "AlreadyExists"
    assert [r["path"] for r in t["merged"]["replaced"]] == ["/net/hdr/hdr_alpha_copy"]
    assert t["copy_gone"]["is_error"] is True
    assert "/net/hdr" in [c["path"] for c in t["categories"]["items"]]


def test_find_data_type_uses(run):
    uses = run["types"]["uses"]
    assert uses["timed_out"] is False
    assert run["types"]["uses_target"].lower() in [
        u["function_address"].lower() for u in uses["items"]
    ], uses


def test_list_and_configure_analyzers(run):
    low = run["low"]
    assert low["analyzers"]["total"] > 10
    pick, option = low["analyzer_pick"], low["option_pick"]
    configured = low["configured"]
    assert configured["is_error"] is False, configured
    assert configured["enabled"] is (not pick["enabled"])
    changed = next(o for o in configured["options"] if o["name"] == option["name"])
    assert changed["value"] is (not option["value"])


def test_run_selected_analyzer(run):
    one = run["low"]["one_time"]
    assert one["is_error"] is False, one
    assert one["analyzers"] == [run["low"]["analyzer_pick"]["name"]]
    if one["analyzers"] != ["Decompiler Parameter ID"]:
        assert one["warnings"] == []


def test_parameter_id_warns_on_elf(run):
    low = run["low"]
    listed = next(a for a in low["analyzers"]["items"] if a["name"] == "Decompiler Parameter ID")
    assert len(listed["warnings"]) == 1 and "14 or more parameters" in listed["warnings"][0]
    ran = low["param_id_run"]
    assert ran["is_error"] is False, ran
    assert ran["warnings"] == listed["warnings"]
    assert low["param_id_undo"]["is_error"] is False, low["param_id_undo"]


def test_flow_override_set_and_cleared(run):
    low = run["low"]
    assert low["flow_cleared"]["is_error"] is False, low["flow_cleared"]
    assert low["flow_set"]["current"] == "CALL_RETURN"
    assert low["flow_cleared"]["previous"] == "CALL_RETURN"
    assert low["flow_cleared"]["current"] == "NONE"
    assert low["repair"]["applied"] is True, low["repair"]


def test_set_variable_storage(run):
    batch = run["low"]["storage"]
    assert batch["applied"] is True, batch
    result = batch["results"][1]
    assert "ECX" in result["storage"]
    assert result["custom_storage_enabled"] is True


def test_labels_add_and_delete(run):
    low = run["low"]
    assert low["label_again"]["is_error"] is False, low["label_again"]
    assert low["unlabel"]["is_error"] is False, low["unlabel"]
    assert low["label"]["name"] == "extra_name"
    assert low["label_again"]["name"] == "extra_name"
    assert low["unlabel"]["name"] == "extra_name"
    assert low["unlabel_again"]["error_type"] == "NotFound"


def test_direct_write_is_its_own_undo_step(run):
    # A write tool called outside batch/execute gets its own transaction.
    assert run["low"]["undo_direct"]["step"] == "MCP: delete_label"


def test_save_reopen_from_project(run):
    assert run["save"]["is_error"] is False
    assert run["project_files"]["files"] == ["/sample"]
    assert run["persisted"].get("name") == f"handler_{run['second']['start']}", run["persisted"]


def _sha(path: str) -> str:
    import hashlib  # noqa: PLC0415

    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_export_original_file_unchanged_is_identical(run):
    x = run["export"]
    clean = x["clean"]
    assert clean["is_error"] is False, clean
    assert clean["files"][0]["sha256"] == _sha(x["source"])
    assert _sha(clean["files"][0]["path"]) == _sha(x["source"])
    assert clean["changed_bytes"] == 0
    # Same permission bits as the binary it came from (executable stays executable).
    assert (
        os.stat(clean["files"][0]["path"]).st_mode & 0o777 == os.stat(x["source"]).st_mode & 0o777
    )
    assert clean["relocations_reverted"] > 0


def test_export_refuses_existing_file_unless_overwrite(run):
    x = run["export"]
    assert x["exists"]["is_error"] is True
    assert x["exists"]["error_type"] == "FileExists", x["exists"]
    assert x["overwrite"]["is_error"] is False, x["overwrite"]
    assert x["in_batch"]["is_error"] is True


def test_patch_over_relocation_warns(run):
    x = run["export"]
    assert x["patch_entry"]["warnings"] == []
    assert any("relocation" in w for w in x["patch_reloc"]["warnings"]), x["patch_reloc"]


def test_export_patched_original(run):
    x = run["export"]
    off = x["offsets"]
    patched = Path(x["patched"]["files"][0]["path"]).read_bytes()
    assert patched[off["entry_offset"] : off["entry_offset"] + 2] == b"\xcc\xcc"
    assert {"offset": off["entry_offset"], "length": 2} in x["patched"]["changed_ranges"]
    # Ghidra reverts relocated bytes to the file's own: the patch there is not written.
    source = Path(x["source"]).read_bytes()
    assert patched[off["reloc_offset"]] == source[off["reloc_offset"]]
    assert any("relocation" in w for w in x["patched"]["warnings"]), x["patched"]
    kept = Path(x["kept"]["files"][0]["path"]).read_bytes()
    assert kept[off["reloc_offset"]] == 0x41
    assert kept[off["entry_offset"] : off["entry_offset"] + 2] == b"\xcc\xcc"


def test_export_other_formats(run):
    x = run["export"]
    for key in ("raw", "c", "xml", "gzf"):
        assert x[key]["is_error"] is False, x[key]
        assert all(f["size"] > 0 for f in x[key]["files"]), x[key]
    c_text = Path(x["c"]["files"][0]["path"]).read_text()
    assert x["second_name"] + "(" in c_text
    assert len(x["xml"]["files"]) == 2  # the .xml and its .bytes sidecar
    # Intel HEX cannot address 64-bit spaces: an error, and no empty file left.
    assert x["hex"]["is_error"] is True, x["hex"]
    assert "32 bits" in x["hex"]["error"]
    assert "prog.hex" not in x["files"]
    assert not [f for f in x["files"] if f.startswith(".ghidra-export")]


def test_export_gzf_carries_unsaved_changes(run):
    x = run["export"]
    assert x["gzf_ready"]["status"] == "ready", x["gzf_ready"]
    assert x["gzf_bytes"]["hex_data"].replace(" ", "").lower() == "cccc", x["gzf_bytes"]


def test_apply_function_signatures(run):
    sig = run["lists"]["apply_signatures"]
    assert sig["is_error"] is False, sig
    x = sig["result"]
    first = x["first"]
    assert first["applied_count"] == 1, first
    assert first["applied"][0]["after"] == "int probe_sig(int count, char * text)", first
    # A user prototype outranks an imported signature unless replace.
    assert x["kept"]["applied_count"] == 0, x["kept"]
    assert x["replaced"]["applied"][0]["after"] == "int probe_sig(int count, char * text)"
    bundled = x["bundled"]
    assert bundled["archive"].endswith("generic_clib_64.gdt"), bundled
    assert bundled["definitions"] > 1000
    assert len(bundled["applied"]) <= 3
    assert x["missing"]["error_type"] == "NotFound"
    assert "generic_clib_64" in x["missing"]["error"]


def test_parse_into_a_category_replaces_in_place(run):
    res = run["lists"]["parse_category"]
    assert res["is_error"] is False, res
    x = res["result"]
    # Without a category: a root duplicate, and the result names the other one.
    assert x["root_made"] is True
    assert any("/pc_cat/pc_conn" in w for w in x["root"]["warnings"]), x["root"]
    # With one: the existing type is replaced (same id) and what it uses moves with it.
    assert x["same_id"] is True
    assert x["fields"] == ["fd", "flags", "peer"]
    assert x["peer_in_cat"] is True and x["peer_in_root"] is False
    assert any("pc_holder" in w for w in x["cat"]["warnings"]), x["cat"]
    assert x["decl_fields"] == ["fd", "flags", "peer", "more"], x
    assert x["decl"]["type_name"] == "pc_conn"
    assert x["bad_category"]["error_type"] == "InvalidArgument", x["bad_category"]


def test_decompile_cache_is_exact(run):
    res = run["lists"]["decompile_cache"]
    assert res["is_error"] is False, res
    x = res["result"]
    assert x["same"] is True
    assert x["rename_seen"] is True, "an edit must invalidate the cached decompile"
    # A cache hit skips the decompiler process entirely.
    assert x["again_ms"] < max(5.0, x["first_ms"] / 4), x


def test_add_struct_member_past_the_end_grows(run):
    sdo = run["sdo"]
    assert sdo["far"]["is_error"] is False, sdo["far"]
    assert sdo["far"]["offset"] == 16
    assert sdo["far"]["grew_by"] == 12
    assert sdo["after_far"]["size"] == 20
    assert [m["name"] for m in sdo["after_far"]["members"] if m["name"] in ("a", "far")] == [
        "a",
        "far",
    ]


def test_resize_struct(run):
    sdo = run["sdo"]
    assert sdo["grow"]["is_error"] is False, sdo["grow"]
    assert (sdo["grow"]["old_size"], sdo["grow"]["new_size"]) == (20, 32)
    assert sdo["grow"]["removed"] == []
    refused = sdo["shrink_refused"]
    assert refused["error_type"] == "WouldRemoveMembers", refused
    assert "far" in refused["error"]
    forced = sdo["shrink_forced"]
    assert forced["is_error"] is False, forced
    assert forced["removed"] == ["far: int"]
    assert sdo["after_shrink"]["size"] == 8
    assert [m["name"] for m in sdo["after_shrink"]["members"] if m["name"] == "far"] == []
    # A member the new end cuts through is removed too.
    assert sdo["clip_forced"]["removed"] == ["a: int"], sdo["clip_forced"]
    assert sdo["clip_forced"]["new_size"] == 2
    assert sdo["union"]["error_type"] == "InvalidArgument", sdo["union"]
    assert sdo["packed"]["error_type"] == "InvalidArgument", sdo["packed"]


def test_list_data_by_xrefs(run):
    sdo = run["sdo"]
    hot = sdo["hot"]
    assert hot["is_error"] is False, hot
    items = hot["items"]
    assert items and hot["total"] >= len(items)
    refs = [i["refs"] for i in items]
    assert refs == sorted(refs, reverse=True)
    assert all(i["refs"] >= 1 and i["functions"] <= i["refs"] for i in items)
    assert all(i["field_refs"] <= i["refs"] for i in items)
    defined = sdo["hot_defined"]
    assert defined["items"] and all(i["defined"] for i in defined["items"])
    assert defined["total"] <= hot["total"]
    assert all(i["refs"] >= 3 for i in sdo["hot_min"]["items"])
    by_funcs = [i["functions"] for i in sdo["hot_by_functions"]["items"]]
    assert by_funcs == sorted(by_funcs, reverse=True)
    # With no field references the count is exactly get_xrefs_to's.
    plain = sdo["hot_plain"]
    if plain["field_refs"] == 0:
        assert sdo["hot_plain_xrefs"]["total"] == plain["refs"]


def test_program_options(run):
    sdo = run["sdo"]
    groups = sdo["groups"]
    assert groups["is_error"] is False, groups
    names = {g["group"] for g in groups["groups"]}
    assert {"Decompiler", "Disassembler", "Program Information", "Analyzers"} <= names
    model = next(o for o in sdo["decompiler_opts"]["items"] if o["name"] == "Prototype Evaluation")
    assert model["value"] in model["choices"]
    flag = sdo["flag"]
    changed = sdo["flag_set"]
    assert changed["is_error"] is False, changed
    assert (changed["old"], changed["new"]) == (flag["value"], not flag["value"])
    after = next(o for o in sdo["flag_after"]["items"] if o["name"] == flag["name"])
    assert after["value"] is (not flag["value"])
    assert sdo["unknown_option"]["error_type"] == "NotFound", sdo["unknown_option"]
    assert sdo["unknown_group"]["error_type"] == "NotFound", sdo["unknown_group"]
    bad = sdo["bad_model"]
    assert bad["error_type"] == "InvalidArgument", bad
    assert model["value"] in bad["error"]


def test_decompiler_follows_prototype_evaluation(run):
    sdo = run["sdo"]
    model = next(o for o in sdo["decompiler_opts"]["items"] if o["name"] == "Prototype Evaluation")
    assert sdo["model_before"]["result"] == model["value"], sdo["model_before"]
    if sdo["model_other"] is None:
        pytest.skip("this language has one calling convention")
    assert sdo["model_set"]["is_error"] is False, sdo["model_set"]
    assert sdo["model_after"]["result"] == sdo["model_other"], sdo["model_after"]


def test_create_function_disassembles_undefined_bytes(run):
    code = run["code"]
    first = code["picks"][0]
    created = code["created"]
    assert created["is_error"] is False, created
    assert created["size"] == first["size"], (created, first)
    assert created["disassembled"] > 0


def test_create_function_does_not_disassemble_callees(run):
    code = run["code"]
    pair = code["pair"]
    created = code["pair_created"]
    assert created["is_error"] is False, created
    assert created["size"] == pair["caller_size"], (created, pair)
    assert created["disassembled"] == pair["caller_size"], (created, pair)
    assert code["pair_callee_code"] is False, pair


def test_create_function_inside_a_body_names_the_split(run):
    code = run["code"]
    mid, created = code["mid"], code["mid_created"]
    assert created["is_error"] is False, created
    assert created["split_from"] == mid["parent"], (created, mid)
    assert 0 < created["split_from_size"] < mid["size"], (created, mid)
    assert code["mid_undo"]["is_error"] is False, code["mid_undo"]


def test_disassemble_at_follows_flow(run):
    code = run["code"]
    second = code["picks"][1]
    followed = code["followed"]
    assert followed["is_error"] is False, followed
    assert followed["size"] >= second["size"], (followed, second)
    after = code["created_after_follow"]
    assert after["size"] == second["size"], (after, second)
    assert after["disassembled"] == 0


def test_qualified_names_create_namespaces(run):
    ns = run["ns"]
    assert ns["fn"]["is_error"] is False, ns["fn"]
    assert ns["fn_where"] == ["parse", "net::proto"]
    assert ns["fn_lookup"]["start"].lower() == run["code_target"].lower(), ns["fn_lookup"]
    assert ns["fn_bare_where"] == ["parse2", "net::proto"]
    assert ns["sym"]["is_error"] is False, ns["sym"]
    assert ns["sym_where"] == ["g_cfg", "net"]
    assert ns["bad"]["is_error"] is True, ns["bad"]


def test_a_rooted_name_moves_to_the_global_namespace(run):
    ns = run["ns"]
    assert ns["to_global_where"] == ["g_top", "Global"], ns["to_global"]
    assert ns["to_global_named_where"] == ["g_top2", "Global"], ns["to_global_named"]
    assert ns["rooted_nested_where"] == ["g3", "top"]


def test_delete_namespace(run):
    ns = run["ns"]
    refused = ns["del_refused"]
    assert refused["is_error"] is True and refused["error_type"] == "NotEmpty", refused
    assert "Dz::Sub::v" in refused["error"], refused
    assert ns["del_moved"]["deleted"] == ["Dz::Sub"], ns["del_moved"]
    assert ns["del_moved"]["moved"] == 1 and ns["del_moved"]["parent"] == "Dz"
    assert ns["del_moved_where"] == ["v", "Dz"]
    assert ns["del_empty"]["deleted"] == ["Ez::Inner", "Ez"], ns["del_empty"]
    assert ns["del_dz"]["deleted"] == ["Dz"], ns["del_dz"]
    assert ns["del_gone"]["error_type"] == "NotFound", ns["del_gone"]
    assert ns["del_global"]["error_type"] == "InvalidArgument", ns["del_global"]
    assert ns["del_after_where"] == ["w", "Global"]


def test_x86_assembly_is_respelled(run):
    asm = run["asm"]
    for line in X86_LINES:
        assert asm[line]["is_error"] is False, (line, asm[line])
    assert asm["nop"]["assembled_as"] == ["nop -> NOP"]
    assert asm["mov rax, qword ptr [rbx]"]["assembled_as"] == [
        "mov rax, qword ptr [rbx] -> MOV RAX, qword ptr [RBX]"
    ]
    assert asm["MOV RAX,QWORD PTR [RBX]"]["assembled_as"] == [
        "MOV RAX,QWORD PTR [RBX] -> MOV RAX,qword ptr [RBX]"
    ]
    assert asm["RET"]["assembled_as"] == []
    assert asm["mov rax, qword ptr [rbx]"]["assembled_bytes"] == "488b03"


def test_call_site_prototype(run):
    cp = run["callproto"]
    assert cp["set"]["is_error"] is False, cp["set"]
    assert cp["set"]["previous"] == ""
    assert "long a" in cp["set"]["current"] and "long e" in cp["set"]["current"]
    assert cp["args_before"] != 5, cp
    assert cp["args_after"] == 5, cp
    assert [i["address"].lower() for i in cp["listed"]["items"]] == [cp["pick"]["call"]]
    assert cp["replaced"]["previous"] == cp["set"]["current"]
    assert cp["cleared"]["previous"] == cp["replaced"]["current"]
    assert cp["cleared"]["current"] == ""
    assert cp["listed_after"]["total"] == 0
    assert cp["not_call"]["error_type"] == "InvalidArgument", cp["not_call"]


def test_xref_goes_on_the_memory_operand(run):
    xo = run["xref_op"]
    # Control: Ghidra's analysis puts data references on an operand that addresses
    # memory or holds an address (measured: every one on two /bin/true builds).
    assert xo["total"] > 0 and xo["on_mem"] / xo["total"] > 0.9, xo
    assert xo["auto"]["is_error"] is False, xo["auto"]
    assert xo["auto"]["operand_index"] == xo["pick"]["operand"], xo
    assert xo["explicit"]["operand_index"] == 0
    assert xo["out_of_range"]["error_type"] == "InvalidArgument", xo["out_of_range"]


def test_short_patch_is_padded_with_nops(run):
    pad = run["padding"]
    padded = pad["padded"]
    assert padded["is_error"] is False, padded
    assert padded["assembled_as"] == ["nop -> NOP"]
    assert (padded["length"], padded["padding"], padded["new_bytes"]) == (5, 4, "90" * 5)
    assert len(padded["listing"]) == 5 and padded["warnings"] == []
    assert "bad instruction" not in pad["padded_c"]["decompiled_code"]
    # Control: without padding the call's last 4 bytes stop the decompiler.
    bare = pad["bare"]
    assert (bare["length"], bare["padding"]) == (1, 0), bare
    assert any("undecodable" in w for w in bare["warnings"]), bare
    assert "bad instruction" in pad["bare_c"]["decompiled_code"]


def test_decompiled_lines_carry_every_address(run):
    x = run["line_addrs"]
    starts = set(x["pick"]["starts"])
    lines = x["lines"]["lines"]
    assert len(lines) == len(x["pick"]["first"]), x["lines"]
    spans_several = 0
    starts_earlier = 0
    for ln, first in zip(lines, x["pick"]["first"], strict=True):
        addrs = [int(a, 16) for a in ln["addresses"]]
        assert addrs == sorted(set(addrs)), ln
        assert set(addrs) <= starts, ln
        assert ln["address"] == (ln["addresses"][0] if addrs else ""), ln
        if first is None or "goto" in ln["text"]:
            continue
        assert first in addrs, (ln, hex(first))
        spans_several += len(addrs) > 1
        starts_earlier += addrs[0] < first
    # The first token's address is usually the statement's last instruction.
    assert spans_several and starts_earlier, (spans_several, starts_earlier)


def test_comment_by_line_goes_on_the_first_token(run):
    x = run["line_addrs"]
    assert x["target"] is not None, "no multi-instruction line in the largest function"
    comment = x["comment"]
    assert comment["is_error"] is False, comment
    assert comment["placed_at_line"] == x["target"]["line"], comment
    line = x["target"]["line"]
    assert int(comment["address"], 16) == x["pick"]["first"][line - 1], (comment, x["target"])
    assert "/* line anchor */" in x["after"]["decompiled_code"]


def test_short_read_does_not_wait_for_a_long_read(run):
    lane = run["lane"]
    long, read = lane["long"], lane["read"]
    assert long["result"]["is_error"] is False, long["result"]
    assert read["result"]["is_error"] is False, read["result"]
    function = run["line_addrs"]["pick"]["function"]
    assert int(read["result"]["start"], 16) == int(function, 16), read["result"]
    # The read went to the read lane: it was answered while the long call still ran.
    assert read["end"] < long["end"], (read["end"] - long["start"], long["end"] - long["start"])


def test_switch_override_steers_the_decompiler(run):
    sw = run["switch"]
    first3 = sw["targets"][:3]
    assert not sw["set"]["is_error"], sw["set"]
    assert sw["set"]["targets"] == first3 and sw["set"]["override"], sw["set"]
    assert sw["set"]["removed"] == len(sw["targets"]), sw["set"]
    assert sw["c_before"].count("case ") >= len(sw["targets"]) - 1, sw["c_before"]
    assert sw["c_after"].count("case ") <= 3 < sw["c_before"].count("case "), sw["c_after"]
    assert sorted(c["target"] for c in sw["info_after"]["cases"]) == sorted(first3)


def test_switch_override_clears_and_refuses(run):
    sw = run["switch"]
    assert sw["cleared"]["targets"] == [] and not sw["cleared"]["override"], sw["cleared"]
    assert sw["cleared"]["removed"] == 3, sw["cleared"]
    assert sw["not_jump"]["is_error"] and "computed jump" in sw["not_jump"]["error"]
    assert sw["not_insn"]["is_error"] and "No instruction" in sw["not_insn"]["error"]
    restored = [c["target"] for c in sw["restored"]["cases"]]
    assert restored == sw["targets"], sw["restored"]


def test_bitfields_share_a_unit_and_show_their_bits(run):
    bits = run["bits"]
    assert (bits["a"]["offset"], bits["a"]["bit_offset"], bits["a"]["bit_size"]) == (4, 0, 4)
    assert (bits["b"]["offset"], bits["b"]["bit_offset"], bits["b"]["bit_size"]) == (4, 4, 3)
    members = {m["name"]: m for m in bits["struct"]["members"]}
    assert members["a"]["type"] == "uint:4" and members["a"]["bit_offset"] == 0
    assert (members["b"]["offset"], members["b"]["bit_offset"], members["b"]["bit_size"]) == (
        4,
        4,
        3,
    )
    assert members["head"]["bit_offset"] is None and members["head"]["bit_size"] is None
    assert members["tail"]["bit_size"] == 5 and bits["appended"]["offset"] >= 8, members


def test_bitfield_clash_is_refused_and_moves_nothing(run):
    bits = run["bits"]
    assert bits["clash"]["is_error"] and "would move" in bits["clash"]["error"], bits["clash"]
    assert bits["float"]["is_error"], bits["float"]
    members = {m["name"]: m for m in bits["struct"]["members"]}
    assert "clash" not in members and members["a"]["offset"] == 4, members


def test_read_data_value_typed_tree(run):
    dv = run["dv"]
    dyn = dv["dynamic"]
    assert dyn["label"] == "_DYNAMIC" and dyn["type"].startswith("Elf64_Dyn["), dyn
    elements = dyn["value"]["elements"]
    assert len(elements) == 4 and "more of" in dyn["value"]["cut"], dyn
    tags = [e["fields"]["d_tag"] for e in elements]
    assert all(t["name"].startswith("DT_") and isinstance(t["value"], int) for t in tags), tags
    init = dv["init"]["value"]
    assert init["type"] == "pointer" and init["value"].startswith("0x") and init["symbol"], init
    assert dv["string"]["value"]["value"] == dv["string_item"]["value"], dv["string"]


def test_read_data_value_members_and_cuts(run):
    dv = run["dv"]
    assert dv["ehdr_cut"]["type"] == "Elf64_Ehdr" and "depth 0" in dv["ehdr_cut"]["value"]["cut"]
    assert dv["member"]["type"] == "word" and dv["member"]["value"]["value"] == 3  # ET_DYN
    assert dv["between"]["is_error"] and "Elf64_Ehdr" in dv["between"]["error"], dv["between"]


def test_export_data_types_brings_what_they_use(run):
    gdt = run["gdt"]
    assert gdt["export"]["exported"] == ["/xfer/outer_t"], gdt["export"]
    assert gdt["export"]["archive_types"] >= 3, gdt["export"]  # outer_t, xfer_t, mode_e
    assert gdt["exists"]["is_error"] and "overwrite" in gdt["exists"]["error"]
    assert gdt["suffix"]["is_error"] and ".gdt" in gdt["suffix"]["error"]
    assert gdt["export_cat"]["exported_count"] == 3, gdt["export_cat"]


def test_export_data_types_refuses_an_ambiguous_name(run):
    gdt = run["gdt"]
    amb = gdt["ambiguous"]
    assert amb["is_error"] and amb["error_type"] == "Ambiguous", amb
    assert "/xfer/mode_e" in amb["error"] and "/xfer2/mode_e" in amb["error"], amb
    assert gdt["missing"]["is_error"] and gdt["missing"]["error_type"] == "NotFound"
    assert gdt["by_path"]["exported"] == ["/xfer2/mode_e"], gdt["by_path"]


def test_import_keep_never_overwrites_a_local_type(run):
    gdt = run["gdt"]
    dep = gdt["keep_dep"]
    assert dep["added"] == ["/xfer/outer_t"] and dep["renamed"] == ["/xfer/xfer_t.conflict"], dep
    assert dep["same"] >= 1 and dep["kept"] == [] and dep["replaced"] == [], dep
    names = [m["name"] for m in gdt["after_keep_dep"]["members"]]
    assert "extra" in names, names  # Ghidra's KEEP_HANDLER would have replaced it
    assert gdt["keep"]["kept"] == ["/xfer/xfer_t"] and gdt["keep"]["added_count"] == 0


def test_import_replace_and_identical(run):
    gdt = run["gdt"]
    assert gdt["replace"]["replaced"] == ["/xfer/xfer_t"], gdt["replace"]
    names = [m["name"] for m in gdt["after_replace"]["members"]]
    assert "extra" not in names, names
    again = gdt["again"]
    assert again["added_count"] == 0 and again["kept"] == [] and again["same"] >= 2, again
