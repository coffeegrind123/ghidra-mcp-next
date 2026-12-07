# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""capa rule matches on the open program (flare-capa's Ghidra feature extractor).

capa's extractor reads the program through a module-global context
(``capa.features.extractors.ghidra.context``), so it runs on the program we
already have open and analyzed: no second import, no second analysis. Measured
on libsqlite3 (12.2, capa 10.0.0, rules v10.0.0): our analyzed program matches
all 13 rules vivisect does plus 2; capa's own ``-b ghidra`` import missed 4.
The run is pure Python per function (85 s there), so a full-program result is
cached per program revision and rule set, and filters apply to the cache.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Annotated, Any

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    paginate,
    resolve_function,
)
from re_mcp_ghidra.session import session

RULES_ENV = "GHIDRA_MCP_CAPA_RULES"
RULES_URL = "https://github.com/mandiant/capa-rules/releases"
INSTALL_HINT = "pip install 're-mcp-ghidra[capa]' (or: uv sync --extra capa)"
BOOKMARK_TYPE = "Info"
SCRATCH_KEY = "capa.result"

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class CapaMatch(BaseModel):
    """One place a rule matched."""

    address: str | None = Field(description="Match address (hex); null for file-scope rules.")
    function: str | None = Field(description="Entry of the function containing it, or null.")
    function_name: str | None = Field(description="That function's name, or null.")


class MarkCapabilitiesResult(BaseModel):
    """Result of bookmarking capa matches."""

    bookmarks: int = Field(description="Addresses bookmarked (one per address).")
    rules: int = Field(description="Rules whose matches were bookmarked.")
    category: str = Field(description="Bookmark category written.")
    cached: bool = Field(description="The matches came from a cached run.")


class CapaRuleMatch(BaseModel):
    """A rule that matched, with every place it matched."""

    rule: str = Field(description="capa rule name.")
    namespace: str = Field(description="Rule namespace, e.g. host-interaction/process.")
    scope: str = Field(description="Static scope: file, function, basic block or instruction.")
    attack: list[str] = Field(description="MITRE ATT&CK entries, 'Tactic::Technique [ID]'.")
    mbc: list[str] = Field(description="Malware Behavior Catalog entries.")
    lib: bool = Field(description="A library rule (building block for other rules).")
    matches: list[CapaMatch] = Field(description="Where it matched.")


# ---------------------------------------------------------------------------
# Pure helpers (no JVM, no capa): tested in tests/test_capa_pure.py
# ---------------------------------------------------------------------------


def rules_location(rules_path: str) -> Path:
    """The rules directory or file to load: the parameter, else $GHIDRA_MCP_CAPA_RULES."""
    raw = (rules_path or os.environ.get(RULES_ENV, "")).strip()
    if not raw:
        raise GhidraError(
            f"No capa rules: pass rules_path or set {RULES_ENV} to a capa-rules directory "
            f"(a release from {RULES_URL} matching your flare-capa version).",
            error_type="NotAvailable",
        )
    path = Path(raw).expanduser()
    if not path.exists():
        raise GhidraError(f"capa rules path does not exist: {path}", error_type="NotFound")
    return path.resolve()


def keep(rule: dict[str, Any], include_lib: bool, namespace: str, pattern) -> bool:
    """Whether a rule row passes the caller's filters."""
    if rule["lib"] and not include_lib:
        return False
    ns = namespace.rstrip("/")
    if ns and not (rule["namespace"] == ns or rule["namespace"].startswith(ns + "/")):
        return False
    if pattern is None:
        return True
    fields = [rule["rule"], rule["namespace"], *rule["attack"], *rule["mbc"]]
    return any(pattern.search(f) for f in fields)


def in_function(rule: dict[str, Any], entry: str) -> dict[str, Any] | None:
    """The rule row cut to the matches inside one function; None when none are."""
    hits = [m for m in rule["matches"] if m["function"] == entry]
    return {**rule, "matches": hits} if hits else None


def bookmark_notes(rules: list[dict[str, Any]]) -> dict[str, str]:
    """One bookmark description per address: every rule that matched there.

    Ghidra keeps one bookmark per (address, type, category), so rules sharing an
    address are joined instead of overwriting each other.
    """
    notes: dict[str, list[str]] = {}
    for rule in rules:
        label = rule["rule"]
        ids = [a.rsplit("[", 1)[1].rstrip("]") for a in rule["attack"] if "[" in a]
        if ids:
            label += f" [{', '.join(ids)}]"
        for m in rule["matches"]:
            if m["address"] is None:
                continue
            row = notes.setdefault(m["address"], [])
            if label not in row:
                row.append(label)
    return {addr: "; ".join(labels) for addr, labels in notes.items()}


def rule_row(rule, addresses: list[int | None], where) -> dict[str, Any]:
    """A result row from a capa Rule and its match addresses (None = file scope)."""
    meta = rule.meta
    scopes = meta.get("scopes", {})
    scope = getattr(rule.scopes, "static", None) or scopes.get("static", "")
    matches = []
    for ea in sorted(addresses, key=lambda a: -1 if a is None else a):
        func = where(ea) if ea is not None else None
        matches.append(
            {
                "address": None if ea is None else format_address(ea),
                "function": func[0] if func else None,
                "function_name": func[1] if func else None,
            }
        )
    return {
        "rule": rule.name,
        "namespace": meta.get("namespace", ""),
        "scope": str(getattr(scope, "value", scope)),
        "attack": [str(a) for a in meta.get("att&ck", [])],
        "mbc": [str(m) for m in meta.get("mbc", [])],
        "lib": bool(meta.get("lib", False)),
        "matches": matches,
    }


# ---------------------------------------------------------------------------
# capa (engine side)
# ---------------------------------------------------------------------------


def _import_capa():
    try:
        import capa.capabilities.common  # noqa: PLC0415
        import capa.features.extractors.ghidra.context as gctx  # noqa: PLC0415
        import capa.features.extractors.ghidra.extractor as gext  # noqa: PLC0415
        import capa.rules  # noqa: PLC0415
    except ImportError as e:
        raise GhidraError(
            f"flare-capa is not installed ({e}). Install the optional extra: {INSTALL_HINT}",
            error_type="NotAvailable",
        ) from e
    return capa, gctx, gext


def _load_rules(capa, path: Path):
    try:
        return capa.rules.get_rules([path])
    except Exception as e:
        raise GhidraError(
            f"Could not load capa rules from {path}: {e}", error_type="ParseError"
        ) from e


def _ruleset_id(ruleset) -> str:
    h = hashlib.sha256()
    for name in sorted(ruleset.rules):
        h.update(name.encode())
        h.update(ruleset.rules[name].definition.encode())
    return h.hexdigest()


def _extractor(gext):
    """capa's Ghidra extractor, plus the import calls it misses through a GOT slot.

    An ELF built without a PLT (-fno-plt) calls an import as ``call [slot]``.
    capa's dereference_ptr reads the slot, finds a pointer into Ghidra's
    EXTERNAL block (RAM space), refuses to follow RAM pointers and looks the
    slot address up instead, which is not in its import map (keyed by the
    pointer value). Measured on the gotcall fixture: ``call [0x103fb8]`` -> 0x105000
    = getenv gave no api feature. PE ``call [IAT]`` is unaffected (its pointer is
    in the EXTERNAL space), as is a PLT call (followed as a thunk).
    """
    from capa.features.insn import API  # noqa: PLC0415
    from ghidra.program.model.lang import OperandType  # noqa: PLC0415

    indirect = OperandType.ADDRESS | OperandType.DATA

    class Extractor(gext.GhidraFeatureExtractor):
        def extract_insn_features(self, fh, bbh, ih):
            seen = set()
            for feature, addr in super().extract_insn_features(fh, bbh, ih):
                if isinstance(feature, API):
                    seen.add(feature.value)
                yield feature, addr
            for name in self._slot_apis(ih.inner):
                if name not in seen:
                    yield API(name), ih.address

        def _slot_apis(self, insn) -> list[str]:
            mnem = insn.getMnemonicString()
            if not mnem.startswith(("CALL", "J")):
                return []
            if insn.getOperandType(0) != indirect:
                return []
            slot = insn.getAddress(0)
            data = insn.getProgram().getListing().getDataAt(slot) if slot else None
            if data is None or not data.isPointer():
                return []
            target = data.getValue()
            return list(self.imports.get(target.getOffset(), [])) if target else []

    return Extractor()


def _function_at(program):
    fm = program.getFunctionManager()
    space = program.getAddressFactory().getDefaultAddressSpace()

    def where(ea: int):
        func = fm.getFunctionContaining(space.getAddress(ea))
        if func is None:
            return None
        return format_address(func.getEntryPoint().getOffset()), func.getName()

    return where


def _run(path: Path, only_function: int | None) -> dict[str, Any]:
    """Match the rules on the open program.

    A whole-program result is cached per (revision, rules); a cached one also
    answers a one-function request. With nothing cached, only_function limits
    the run to that function, and that partial result is not cached.
    """
    capa, gctx, gext = _import_capa()
    ruleset = _load_rules(capa, path)
    program = session.program
    key = (int(program.getModificationNumber()), str(path), _ruleset_id(ruleset))
    cache = session.scratch(SCRATCH_KEY, dict)
    if cache.get("key") == key:
        return {**cache["result"], "cached": True}

    from ghidra.program.flatapi import FlatProgramAPI  # noqa: PLC0415

    t0 = time.monotonic()
    gctx.set_context(program, FlatProgramAPI(program), cancel.job_monitor())
    try:
        extractor = _extractor(gext)
        if only_function is not None:
            from capa.features.extractors.base_extractor import FunctionFilter  # noqa: PLC0415

            extractor = FunctionFilter(extractor, {only_function})
        scanned = 0
        is_lib = extractor.is_library_function

        # capa lists every function first, then asks this once per function
        # before matching it: the one per-function hook, so cancel works here.
        def is_library_function(addr):
            nonlocal scanned
            cancel.check()
            scanned += 1
            return is_lib(addr)

        extractor.is_library_function = is_library_function
        caps = capa.capabilities.common.find_capabilities(ruleset, extractor, True)
    finally:
        gctx.clear_context()

    where = _function_at(program)
    rows = []
    for name, results in caps.matches.items():
        rule = ruleset.rules[name]
        if rule.is_subscope_rule() or rule.meta.get("namespace", "").startswith("internal/"):
            continue
        addresses = [_capa_int(addr) for addr, _ in results]
        rows.append(rule_row(rule, addresses, where))
    rows.sort(key=lambda r: (r["namespace"], r["rule"]))
    result = {
        "rules_path": str(path),
        "rules_loaded": len(ruleset.rules),
        "functions_scanned": scanned,
        "elapsed_s": round(time.monotonic() - t0, 1),
        "rules": rows,
    }
    if only_function is None:
        cache["key"] = key
        cache["result"] = result
    return {**result, "cached": False}


def _capa_int(addr) -> int | None:
    try:
        return int(addr)
    except (TypeError, ValueError):
        return None  # capa's NO_ADDRESS: a file-scope match


def _select(
    rules_path: str, function: str, namespace: str, filter_pattern: str, include_lib: bool
) -> dict[str, Any]:
    path = rules_location(rules_path)
    pattern = compile_filter(filter_pattern)
    entry = int(resolve_function(function).getEntryPoint().getOffset()) if function else None
    result = _run(path, entry)
    rows = [r for r in result["rules"] if keep(r, include_lib, namespace, pattern)]
    if entry is not None:
        rows = [cut for r in rows if (cut := in_function(r, format_address(entry)))]
    return {**result, "rules": [CapaRuleMatch.model_validate(r).model_dump() for r in rows]}


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------

RulesPath = Annotated[
    str,
    Field(
        description=(
            "capa-rules directory (or one .yml rule); empty uses $GHIDRA_MCP_CAPA_RULES. "
            "Example: '/opt/capa-rules'"
        )
    ),
]
Function = Annotated[
    str,
    Field(
        description=(
            "Only matches inside this function (address or name); empty for the whole "
            "program. Example: 'main'"
        )
    ),
]
Namespace = Annotated[
    str,
    Field(
        description=(
            "Only rules in this capa namespace or below it; empty for all. "
            "Example: 'host-interaction/process'"
        )
    ),
]
IncludeLib = Annotated[
    bool,
    Field(
        description=(
            "Also return library rules (building blocks such as 'contain loop'). Example: false"
        )
    ),
]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "capa"})
    @session.require_open
    def find_capabilities(
        rules_path: RulesPath = "",
        function: Function = "",
        namespace: Namespace = "",
        filter_pattern: FilterPattern = "",
        include_lib: IncludeLib = False,
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """Run capa's rules on the open program: what each function does (ATT&CK, MBC).

        Use to triage an unknown binary: which functions create processes,
        talk to the network, encrypt, evade analysis. Needs the optional
        flare-capa extra and a capa-rules directory. A whole-program run takes
        about a minute per 4,000 functions, then is cached until the program
        changes; with function set and nothing cached, only that function is
        matched. filter_pattern is a regex over rule, namespace, ATT&CK and
        MBC. Returns {items: [{rule, namespace, scope, attack, mbc, lib,
        matches: [{address, function, function_name}]}], total, offset, limit,
        has_more, rules_path, rules_loaded, functions_scanned, elapsed_s,
        cached}. mark_capabilities writes the matches as bookmarks.
        """
        result = _select(rules_path, function, namespace, filter_pattern, include_lib)
        page = paginate(result.pop("rules"), offset, limit)
        return {**page, **result}

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "capa"})
    @session.require_open
    def mark_capabilities(
        rules_path: RulesPath = "",
        function: Function = "",
        namespace: Namespace = "",
        filter_pattern: FilterPattern = "",
        include_lib: IncludeLib = False,
        category: Annotated[
            str, Field(description="Bookmark category to write. Example: 'capa'")
        ] = "capa",
    ) -> MarkCapabilitiesResult:
        """Bookmark every capa match (type Info) so it shows in Ghidra's bookmark view.

        Runs or reuses find_capabilities with the same filters; one bookmark
        per address lists every rule that matched there with its ATT&CK ids.
        A rerun replaces the category's bookmarks at those addresses; file-scope
        rules have no address and are skipped. Returns {bookmarks, rules,
        category, cached}; list_bookmarks(category=...) reads them back.
        """
        result = _select(rules_path, function, namespace, filter_pattern, include_lib)
        notes = bookmark_notes(result["rules"])
        program = session.program
        bm = program.getBookmarkManager()
        space = program.getAddressFactory().getDefaultAddressSpace()
        tx = program.startTransaction("capa bookmarks")
        ok = False
        try:
            for addr, note in sorted(notes.items(), key=lambda kv: int(kv[0], 16)):
                bm.setBookmark(space.getAddress(int(addr, 16)), BOOKMARK_TYPE, category, note)
            ok = True
        finally:
            program.endTransaction(tx, ok)
        return MarkCapabilitiesResult(
            bookmarks=len(notes),
            rules=len(result["rules"]),
            category=category,
            cached=result["cached"],
        )
