# Survey of other Ghidra MCP projects

What we took from each project, what we might take, and what we left. One section per
repo: the commit read, then PORT (wanted, missing), MAYBE (with the measurement that
decides it) and SKIP items. Ported items name the commit that landed them.

## bethington/ghidra-mcp

Read at 8dbbb1f677166fe483d605f925d60da080e448f2 (7.1.0, 2026-11-20). Full spec:
`context/handoff-bethington-spec.md` (local only). **Done.**

Ported (every one with live tests against real Ghidra):

| What | Commit |
|---|---|
| parse_c_source / parse_type_declaration kept only the last declared type (bug found by comparison; CParser storing mode) | e1d932f |
| Documentation propagation: get_function_hashes (FID, VT hashers), get/apply_function_documentation, match_functions, propagate_documentation (.gdt type transfer, one undo step) | f0bcbfc |
| Direct write calls get their own transaction (found while porting) | 1adeae5 |
| set_variable_storage, set_flow_override, clear_flow_and_repair, create_label, delete_label | 46470be |
| list_analyzers, configure_analyzer, run_auto_analysis(analyzers=[...]) | 8badfef |
| Data type categories, rename, clone (copy), consolidate (replaceDataType), find_data_type_uses | 6a30ce2 |
| Ghidra Server users, repository permissions (merged ACL), server-side checkout listing, terminate by id | 285dc03 |
| get_function_metrics (dominator loops), analyze_call_graph, find_code_gaps, get_function_pcode, analyze_dataflow, diff_functions | 91998c4 |
| Equates, function tags, set_function_class / list_class_members, wildcard search_bytes | 5cf8e7a |
| Fuzzy matching (export_function_signatures, one-to-one with margin), diff_functions_across | 4cb6a65 |

Measured and skipped:
- Thunk no-return chain walk: on Ghidra 12.0.3, `setNoReturn` on a thunk sets it on the
  thunked function and both read the same, so the walk is unnecessary.
- Plate comments survive `set_function_prototype` (measured earlier); upstream's
  ordering rule does not apply.

The decide-by-demand MAYBEs, measured 2026-12-01 on Ghidra 12.2. Ground truth for the
data items is stripped Debian libsqlite3 3.46.1 against its dbgsym `.symtab` (241 OBJECT
symbols in data sections). For partitioning it is libcurl 8.23.0 against its DWARF
compile units. Probes are in the session scratchpad; the numbers are below.

- list_data_by_xrefs: PORT. Of the top 25 referenced data addresses, 12 are real named
  globals (sqlite3CtypeMap 177 refs, sqlite3UpperToLower, sqlite3PendingByte, unixBigLock,
  mem0, sqlite3Prng ...); most of the rest are strings. That compares with about 10% of
  all 2,398 referenced data addresses. 4 of the 12 have no type applied (cType,
  jsonIsOk, nullMem.0, sqlite3Stat), so list_defined_data cannot show them. 510 of the
  2,398 referenced addresses are undefined. Ours counts references into a defined item's
  fields for the item (field_refs), counts distinct referencing functions, and sorts by
  either.
- analyze_data_region: SKIP. 111 objects of 8 bytes or more start at an undefined
  address. Upstream's extent rule (scan to the next non-DAT_ symbol) got 5 of them
  exactly (103 too long). The spec's fix (stop at defined data or any symbol) got 26
  (38 short, 47 long). An extent that is wrong 3 times in 4 misleads more than it helps.
- list_shadowed_globals: SKIP. 169 symbols sit inside a larger defined data unit, every
  one a DEFAULT offcut label; there are no named ones.
- resize_struct: PORT. `replaceAtOffset` past the end throws "Offset 16 is beyond end of
  structure (8)", so add_struct_member could not place a field past the end. No tool
  shrank a structure (delete_struct_member keeps the size). Now resize_struct grows with
  `growStructure` or shrinks with `setLength`; it refuses a shrink that removes members
  unless force, and refuses unions and packed structures. add_struct_member grows a
  structure to fit a member placed past its end (`grew_by`).
- Program options: PORT as get_program_options / set_program_option. The groups are
  Analyzers (configure_analyzer covers these), Decompiler (Prototype Evaluation),
  Disassembler (3 flags), Program Information (25) and Specification Extensions. No tool
  read the last four. Two problems found while porting: the Disassembler group drops out
  of `getOptionsNames()` after later edits (design.md "Program options"), and the shared
  decompiler ignored a Prototype Evaluation change. Test watched failing first.
- BSim as the fuzzy engine: done earlier. It is a `match_functions` algorithm (89e4fdc,
  `matching-measurements.md`).
- Rule-driven API/IOC scans: SKIP. Their rules match API names by substring, which gives
  false positives. The exact-name form is find_common_callers(addresses, depth): imports
  count through thunks, and depth gives the call-tree closure. find_import_references
  lists each use, and an IOC regex is list_strings(filter) plus find_code_by_string. The
  one part not covered is "k of n APIs" matching, and nothing has needed it.
- partition_program: SKIP. On libcurl (1,384 functions, 147 compile units, every unit
  one contiguous run), upstream's literal-locality cuts got precision 0.152 and recall
  0.158. Random cuts at the true count got 0.110 / 0.110, and address bands of 5/10/20
  got 0.09-0.12 precision. Only 1 function referenced a source-path string. Their MMIO
  (firmware) and Class::Method (C++) partitioners have no corpus here and stay unmeasured;
  without them the cascade falls back to address bands, which do no better than chance.

SKIP: ~28 tools (covered, stubs, broken, GUI, debugger, emulation).

Upstream flaws not to copy: CALL_EXT hash collisions and offset-based jump targets in
the function hash, name-based callee matching in fuzzy match, many-to-one bulk matches,
partial commits in merge, the stub find_dead_code, substring malware heuristics.

## cyberkaida/reverse-engineering-assistant (ReVa)

Read at 4bfae31a758639cab4d80704bc8884b508beacac (2026-11-17). Full spec:
`context/handoff-reva-spec.md` (local only). **In progress.**

Ported:

| What | Commit |
|---|---|
| Import addresses lost their EXTERNAL space; get_xrefs_to on an import found nothing (bug found by comparison) | b50f76c |
| Failed Python GhidraScripts committed their changes on 12.0/12.1 (bug found by comparison) | 399e07c |
| decompile_function line numbers, per-line addresses, paging | e3ba0fb |
| find_constant_uses (all operand objects), search_comments, find_function_candidates | 345c655 |
| run_ghidra_script time limit with rollback, file-backed capped output | d2feb48 |
| Not-found errors list close names; "code but no function" hint | b71a870 |
| set_decompiler_comment(line=) places comments by decompiled line | ea039c0 |
| get_call_graph direction/depth/cycle markers/truncation; find_common_callers (counts imports) | 89d28fd |
| analyze_dataflow typed, located stops (parameter/slot, global, load, call_result, store, call_arg, return); operand constants no longer origins; find_variable_accesses; ReVa dataflow fixture | eafc50e, d7e614e |
| Namespace-qualified names resolve ("Dog::vtable") | 0fe18a0 |
| analyze_vtable, find_vtables_containing, find_vtable_callers (adjacent-table merge fixed, pure-virtual gap kept, typed/offset_only confidence); ReVa C++ fixture | 61dd391 |
| diff_functions / diff_functions_across level="decompiled" with artifact classes (var-renumber, string-label) | bc1d5b2 |
| Signature export pages overlapped (found while reading the matcher for diff_programs) | a3a524d |
| diff_programs (code/callees/size/bytes change types, unmatched listed, analysis warning) | 3b8ccac |
| diff_strings (strings, or defined data as type=value, multiset across builds) | a9a7f70 |
| diff_programs: callees compared through the match (rename/edit of a callee no longer flags its callers; found by CI) | 50315d3 |
| list_names source/type/external/default-name filters; list_functions tag/untagged/default names; get_function thunk_target | 6ca5f77 |
| set_bookmark type; list_bookmarks type/category/regex/range filters and categories | 9d659f8 |
| find_import_references (direct, thunk, IAT/GOT pointer); list_imports original_name and ordinal | 1917602 |

MAYBE items measured (12.2, 2026-11-30):

- Names spelled like hex (§11.3): `get_function("dead")` resolved to 0xDEAD although a
  function `dead` existed, and docs/architecture.md claimed symbols came first. Such words
  now resolve to the symbol when there is one; `0x` forces the number. Ported.
- Delete a used type (§5): silent (data typed with the struct became `undefined`; a
  `ProbeS *` return type became `undefined`). delete_structure / delete_enum /
  delete_data_type refuse with TypeInUse and the uses unless `force`. Ported.
- Decompiled context on xrefs (§9): libcrypto, 54-62 refs from 44-55 functions, 1.9-7.5 s
  with `context_lines=2` (parallel decompiles) vs 0.02 s plain. Ported as opt-in
  `get_xrefs_to(context_lines=)`.
- `list_strings(include_referencing_functions)` (§8): SKIP. find_code_by_string takes the
  same regex and returns every matching string with its referencing functions in one call.
- VT correlators (§4): done (89e4fdc). thunk_target (§8): done (6ca5f77). change-processor
  (§10): SKIP, open_database takes language.

Left: inter-procedural dataflow, `get_comments` over a range, per-line asm, post-write
decompilation diff, container import, `list_common_constants` (demand only).

## cellebrite-labs/ghidra-rpc

Read at fa3866243dcfcbc876baa7b13ae0deac2c443cd8 (0.3.0). Full spec:
`context/handoff-ghidra-rpc-spec.md` (local only). README says MIT; no LICENSE file.
**In progress.**

Ported:

| What | Commit |
|---|---|
| get_xrefs_to follows thunks (with the address-space fix) | b50f76c |
| Ghidra 12.2 removed DataTypeManager.remove(dt, monitor); CI now tests 12.2 | ff45bce |
| One shared decompiler per program with the program's options (~14x faster) | 44d238c |
| search_decompiled with resume cursor and revision-keyed cache | 83065f2 |
| Context registers, relocations, set_function_thunk | 345c655 |
| decompile timeout_s | e3ba0fb |
| Decompiler variable edits by storage, verified read-back, edit_decompiler_variables (atomic); EditDisplaced for the measured silent neighbour deletion | 1af139e |
| set_function_prototype applies the calling convention, varargs and noreturn (ApplyFunctionSignatureCmd, name kept) and accepts `__thiscall` (taken out before CParser, set after) | 2b29476 |
| Analysis deadline: open_database analysis_timeout_s, run_auto_analysis / reanalyze_range timeout_s, GHIDRA_MCP_ANALYSIS_TIMEOUT_S; a stopped run keeps partial results and is not marked analyzed (pyghidra.analyze marks it either way) | d6892e1 |

Found while testing 12.2 (not from either repo): Ghidra 12.2 clients reject a Ghidra
Server's self-issued certificate; GHIDRA_MCP_SERVER_CACERTS / _TRUST_LOOPBACK (bf97d1c).

| Version Tracking inside the destination worker (source read-only from its saved project): version_track, version_track_correlate, version_track_matches (one-to-one best view), apply_version_tracking, auto_version_track, close_version_track; match_functions algorithm vt / bsim (BSim pairs under confidence 10 dropped). Measured facts in design.md "Version Tracking"; numbers in matching-measurements.md (fuzzy stays the default) | 89e4fdc |

Found while measuring 12.2 (not from either repo): 12.2 stopped creating functions at FDE
starts; `restore_fde_functions` brings them back (83353cb). The §3.5 numbers now include a
gcc/clang pair and a large library; bsim is the recommended engine for changed code
(a8426cc, `matching-measurements.md`).

MAYBE items measured (12.2):

- `list_names` space/underscore: Ghidra refuses spaces in symbol names
  (`InvalidInputException`), and labels made from string content (DEX `strings::`) are
  stored underscored, so a filter with a space matched nothing. A space in the filter now
  also matches `_`. ELF/PE `s_` labels are dynamic and never listed by `list_names`.
- Processor-context read-back after commit: not reproduced (set, commit, `getValue` in a
  later transaction gives the value); now a live test on every CI version.
- ParallelDecompiler: 6.9x on 5000 functions, identical C; ported for
  `decompile_functions` and `search_decompiled` (design.md "Parallel decompiles").

Found while measuring: an all-digit address with a leading zero (Ghidra's own
`str(Address)` form, `00104330`) was read as decimal and silently hit another address;
it is now hex.

Left: cross-database xrefs, list_vtable, read_pointers, decompiled-mode diff (demand
only).

## symgraph/GhidrAssistMCP

Read at 9c8d8256e3f99e0aae8067a4f09eec40838d0a4d (MIT; Java GUI plugin, ~94 tool names
over 50 classes). **In progress.**

Verified and fixed (measured on 12.2):

| What | Commit |
|---|---|
| Type strings: `char[16]`, `int *[4]`, `uint32_t`, `longlong` and category paths were refused by every type-taking tool; now our names first, then the path, then Ghidra's `DataTypeParser` | fad4a8c |
| Pointers from type strings were 4 bytes on 64-bit programs (a `char *` member put the next at offset 4); now the program's pointer size (found while testing the above) | fad4a8c |
| `add_struct_member` at an offset reports the member it replaced (a partial overlap is refused by Ghidra already; the survey's "silently deletes" claim was only half right) | fad4a8c |
| `GHIDRA_MCP_DISABLE_EXECUTE` did not stop `run_ghidra_script` running any script by absolute path, `../` or a symlink; now confined to the script directories | 82f00a3 |

Ported:

| What | Commit |
|---|---|
| infer_structure: Ghidra's Auto Create Structure (`FillOutStructureHelper.processStructure`, as `FillOutStructureCmd` does it); a structure pointer is extended, not duplicated (measured: second run adds no type) | 79d8a5d |
| patch_instruction / assemble_instruction take several lines; a patch is disassembled in place (`GenericAssembler.assemble`). The first use per processor builds the assembler: 34 s on x86-64 | ba6fc4f |
| list_defined_data by type regex, label regex, memory block | 37f92f3 |
| make_byte_pattern: operand bits from `getOperandValueMask` for operands that refer to addresses, plus relocated bytes, become wildcards; grows until `Memory.findBytes` matches once | 3b58ebc |

PORT done: program export, `export_program` (0443eaa), with the relocation warning on
patches (0db0888). It also covers the `.gzf` export MAYBE (bethington, ReVa).

MAYBEs measured and ported (12.2): struct replace from C text in a non-root category
(parse_c_source / parse_type_declaration `category`: a same-named struct elsewhere was
silently duplicated in the root); raw-loader import with base address (open_database
`loader` / `loader_options`: Ghidra ignored unknown loader args with a log line);
decompile cache keyed by modification number (repeats of large functions cost 0.2-2 s).

SKIP: struct merge (batch covers it), field xrefs (ours uses the decompiler finder),
rename_symbols_batch (partial success; our batch is atomic), Origin header (the daemon
requires a bearer token), unknown-key rejection (FastMCP 3 already refuses), tool
profiles (DISABLE_* flags), ClassTool heuristics, GUI-only tools, prompts.

## clearbluejar/pyghidra-mcp

Read at 1f0cb51ec00fd21995d91a3a30b6e8b1a793f247 (Apache-2.0). **In progress.**

Verified and fixed (measured on 12.2):

| What | Commit |
|---|---|
| Re-opening a rebuilt or replaced binary answered from the old analysis without a word (`/bin/true` project reopened after the file became `/bin/ls`: 229 functions). Now a warning compares `getExecutableSHA256()` with the file | 0843a8a |
| A bare name shared by symbols at several addresses (75 of 888 names in `/bin/ls`, e.g. `caseD_14` in five switch namespaces; `A::Init` / `B::Init`) resolved to the first; now refused with the qualified candidates | ed74f9f |
| `disassemble_function` had no paging; offset/limit/has_more and include_bytes | 4f0c00f |

PORT done: apply a `.gdt` archive's function signatures by name,
`apply_function_signatures` (e707cfa); load a PDB, `load_pdb` (doAnalysis from a
one-shot analyzer, not `setPdbFileOption`: see design.md "Loading a PDB").

SKIP after measurement: ChromaDB semantic search. Their setup was rebuilt exactly:
Chroma's default all-MiniLM-L6-v2, one document per decompiled function, and a natural
language query. It was scored against our regex over decompiled C. Target: stripped
Debian libsqlite3 3.46.1, 2,765 functions. The 46 queries name internal functions (no
symbol), with ground truth from the dbgsym. Queries and regexes were written before any
decompiled output was read. Results (top-5 / top-1):
- Chroma whole-function: 2/46, 0/46. The model reads only the first 256 tokens, mostly
  locals and the signature.
- Chroma in 40-line chunks: 4/46, 4/46.
- Regex from the query's keywords: 2/46.
- Regex an RE would write (constants, API calls, strings): 11/46, 5/46.
Semantic found 3 that neither regex found (juliandayFunc, likeFunc, robust_open).
Indexing on CPU took 192 s whole and 421 s chunked, and every edit makes the index
stale. Stripped decompiled C has almost no English for a text model to match, so the
model is wrong for it, not only Chroma. A code embedding model would be a different
proposal, and it would need its own measurement. Script and queries are in
`context/measure/semantic/`.

SKIP after measurement, and a warning added: Decompiler Parameter ID for large programs.
On stripped x86-64 libsqlite3 (Ghidra 12.2) it took analysis from 64.7 s to 109.9 s.
It also made prototypes worse against DWARF: parameter counts went from 90.5% to 44.1%
exact, and call-site argument counts from 84.5% to 37.1%. 1,206 functions got all 14
argument registers. Stock pyghidra reproduces it, so the fault is Ghidra's
whole-program pass (design.md "Decompiler Parameter ID"). list_analyzers,
configure_analyzer and run_auto_analysis now warn on ELF.

PORT done: a scheduled latest-Ghidra CI job. `ghidra-latest.yml` runs every Monday, plus
by hand with `force`. It runs the live tests on Ghidra's latest release through the
reusable `live.yml`, takes the JDK from the release's `application.java.min`, and skips
when ci.yml's matrix already has that version (dfde34d; the forced run 46607071996
passed on 12.2).

PORT done (2026-12-01): bulk directory import together with library linking. Their
importer walks a directory and imports each file into project folders; it links nothing.
Ours, `import_directory`, also links every program's libraries to the project's programs
(file name, symlink name or ELF SONAME; PE case-insensitively), never loads the host's
libraries (Ghidra's "Load Libraries From Disk" pulled in `/lib/x86_64-linux-gnu/libc.so.6`),
and reruns the link pass over the whole project (Ghidra links only libraries imported
before the program). `resolve_import` follows an import into the library's export;
`link_library` sets a link; `list_imports` shows `library_program`. Measured facts in
design.md "Library linking". Found while measuring: two programs of one project could
not be open at once (one worker per database, each locking the project); databases of
a project now share a worker (design.md "Project lock").

MAYBE measured and fixed: real-process SIGINT with stdin open. Ctrl-C lost unsaved edits
and the supervisor never exited; now it saves every database and exits 130
(design.md "Supervisor signals").

MAYBE measured and fixed: close-time save. A failed save at close lost the changes
silently (worker released the program, supervisor dropped the error, DEBUG log); now
close_database saves first and refuses to close on failure (design.md "Closing with
unsaved changes").

SKIP: gen_callgraph (their hang is a per-path visited set; ours shares one set and caps
nodes), decompile with callees/strings (batch), listing-variable edits (ours edit
decompiler variables), DecompilerPool (we have the shared interface plus parallel bulk),
Ghidra 11 shims, GUI/CLI/Docker.

## jtsylve/re-mcp (upstream) open PRs and issues

Read 2026-11-30. #48, #53: IDA. #54/#55: the save fix we solved at the root. #46
(`analyze_database`, on-demand analysis in `wait_for_analysis`): covered, ours says it
only waits for analysis that was asked for and `run_auto_analysis` is a tool. #49
(`AssertionError: Request already responded to`, MCP SDK cancellation race,
modelcontextprotocol/python-sdk#2416, still open; our SDK 1.28.1 has the assert): not
reproduced on our stack: 600 cancels timed around call latency on supervisor tools, and
cancelling a running worker `execute` (the worker kept answering). Repro scripts in
`context/measure/cancel/`. Re-run them if a client reports a dropped server after an
interrupt.
