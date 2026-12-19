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
| parse_c_source / parse_type_declaration kept only the last declared type (bug found by comparison; CParser storing mode) | d6f3ab0 |
| Documentation propagation: get_function_hashes (FID, VT hashers), get/apply_function_documentation, match_functions, propagate_documentation (.gdt type transfer, one undo step) | a427378 |
| Direct write calls get their own transaction (found while porting) | 382cea7 |
| set_variable_storage, set_flow_override, clear_flow_and_repair, create_label, delete_label | f47e344 |
| list_analyzers, configure_analyzer, run_auto_analysis(analyzers=[...]) | bdf88a9 |
| Data type categories, rename, clone (copy), consolidate (replaceDataType), find_data_type_uses | 44eab4a |
| Ghidra Server users, repository permissions (merged ACL), server-side checkout listing, terminate by id | cd4fd7f |
| get_function_metrics (dominator loops), analyze_call_graph, find_code_gaps, get_function_pcode, analyze_dataflow, diff_functions | e692778 |
| Equates, function tags, set_function_class / list_class_members, wildcard search_bytes | b4055e0 |
| Fuzzy matching (export_function_signatures, one-to-one with margin), diff_functions_across | 368a163 |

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
- BSim as the fuzzy engine: done earlier. It is a `match_functions` algorithm (430c647,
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
| Import addresses lost their EXTERNAL space; get_xrefs_to on an import found nothing (bug found by comparison) | d764339 |
| Failed Python GhidraScripts committed their changes on 12.0/12.1 (bug found by comparison) | bf7fab5 |
| decompile_function line numbers, per-line addresses, paging | 553978a |
| find_constant_uses (all operand objects), search_comments, find_function_candidates | 15495e9 |
| run_ghidra_script time limit with rollback, file-backed capped output | 48c3b3c |
| Not-found errors list close names; "code but no function" hint | 9b9fe0f |
| set_decompiler_comment(line=) places comments by decompiled line | 4f031ec |
| get_call_graph direction/depth/cycle markers/truncation; find_common_callers (counts imports) | 9ccaa64 |
| analyze_dataflow typed, located stops (parameter/slot, global, load, call_result, store, call_arg, return); operand constants no longer origins; find_variable_accesses; ReVa dataflow fixture | 47cd0d9, 3e6d441 |
| Namespace-qualified names resolve ("Dog::vtable") | 25afae0 |
| analyze_vtable, find_vtables_containing, find_vtable_callers (adjacent-table merge fixed, pure-virtual gap kept, typed/offset_only confidence); ReVa C++ fixture | 58ffccc |
| diff_functions / diff_functions_across level="decompiled" with artifact classes (var-renumber, string-label) | f489797 |
| Signature export pages overlapped (found while reading the matcher for diff_programs) | 808ef83 |
| diff_programs (code/callees/size/bytes change types, unmatched listed, analysis warning) | e0d34b6 |
| diff_strings (strings, or defined data as type=value, multiset across builds) | 933dea4 |
| diff_programs: callees compared through the match (rename/edit of a callee no longer flags its callers; found by CI) | 71b0957 |
| list_names source/type/external/default-name filters; list_functions tag/untagged/default names; get_function thunk_target | cf434da |
| set_bookmark type; list_bookmarks type/category/regex/range filters and categories | 62b10eb |
| find_import_references (direct, thunk, IAT/GOT pointer); list_imports original_name and ordinal | b542ab5 |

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
- VT correlators (§4): done (430c647). thunk_target (§8): done (cf434da). change-processor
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
| get_xrefs_to follows thunks (with the address-space fix) | d764339 |
| Ghidra 12.2 removed DataTypeManager.remove(dt, monitor); CI now tests 12.2 | a50ddd6 |
| One shared decompiler per program with the program's options (~14x faster) | aae29e1 |
| search_decompiled with resume cursor and revision-keyed cache | bc42af3 |
| Context registers, relocations, set_function_thunk | 15495e9 |
| decompile timeout_s | 553978a |
| Decompiler variable edits by storage, verified read-back, edit_decompiler_variables (atomic); EditDisplaced for the measured silent neighbour deletion | 988c608 |
| set_function_prototype applies the calling convention, varargs and noreturn (ApplyFunctionSignatureCmd, name kept) and accepts `__thiscall` (taken out before CParser, set after) | bb643e3 |
| Analysis deadline: open_database analysis_timeout_s, run_auto_analysis / reanalyze_range timeout_s, GHIDRA_MCP_ANALYSIS_TIMEOUT_S; a stopped run keeps partial results and is not marked analyzed (pyghidra.analyze marks it either way) | 9afb5e7 |

Found while testing 12.2 (not from either repo): Ghidra 12.2 clients reject a Ghidra
Server's self-issued certificate; GHIDRA_MCP_SERVER_CACERTS / _TRUST_LOOPBACK (67237ca).

| Version Tracking inside the destination worker (source read-only from its saved project): version_track, version_track_correlate, version_track_matches (one-to-one best view), apply_version_tracking, auto_version_track, close_version_track; match_functions algorithm vt / bsim (BSim pairs under confidence 10 dropped). Measured facts in design.md "Version Tracking"; numbers in matching-measurements.md (fuzzy stays the default) | 430c647 |

Found while measuring 12.2 (not from either repo): 12.2 stopped creating functions at FDE
starts; `restore_fde_functions` brings them back (096acfd). The §3.5 numbers now include a
gcc/clang pair and a large library; bsim is the recommended engine for changed code
(7e6f615, `matching-measurements.md`).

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
| Type strings: `char[16]`, `int *[4]`, `uint32_t`, `longlong` and category paths were refused by every type-taking tool; now our names first, then the path, then Ghidra's `DataTypeParser` | 73d61f0 |
| Pointers from type strings were 4 bytes on 64-bit programs (a `char *` member put the next at offset 4); now the program's pointer size (found while testing the above) | 73d61f0 |
| `add_struct_member` at an offset reports the member it replaced (a partial overlap is refused by Ghidra already; the survey's "silently deletes" claim was only half right) | 73d61f0 |
| `GHIDRA_MCP_DISABLE_EXECUTE` did not stop `run_ghidra_script` running any script by absolute path, `../` or a symlink; now confined to the script directories | 29bf08b |

Ported:

| What | Commit |
|---|---|
| infer_structure: Ghidra's Auto Create Structure (`FillOutStructureHelper.processStructure`, as `FillOutStructureCmd` does it); a structure pointer is extended, not duplicated (measured: second run adds no type) | 171f227 |
| patch_instruction / assemble_instruction take several lines; a patch is disassembled in place (`GenericAssembler.assemble`). The first use per processor builds the assembler: 34 s on x86-64 | ae71337 |
| list_defined_data by type regex, label regex, memory block | 65df36b |
| make_byte_pattern: operand bits from `getOperandValueMask` for operands that refer to addresses, plus relocated bytes, become wildcards; grows until `Memory.findBytes` matches once | f83949a |

PORT done: program export, `export_program` (4bcadb7), with the relocation warning on
patches (19114a9). It also covers the `.gzf` export MAYBE (bethington, ReVa).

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
| Re-opening a rebuilt or replaced binary answered from the old analysis without a word (`/bin/true` project reopened after the file became `/bin/ls`: 229 functions). Now a warning compares `getExecutableSHA256()` with the file | 6095b97 |
| A bare name shared by symbols at several addresses (75 of 888 names in `/bin/ls`, e.g. `caseD_14` in five switch namespaces; `A::Init` / `B::Init`) resolved to the first; now refused with the qualified candidates | 49dff96 |
| `disassemble_function` had no paging; offset/limit/has_more and include_bytes | 90f6be4 |

PORT done: apply a `.gdt` archive's function signatures by name,
`apply_function_signatures` (d40962a); load a PDB, `load_pdb` (doAnalysis from a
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
when ci.yml's matrix already has that version (56827c8; the forced run 46607071996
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

## mrphrazer/ghidra-headless-mcp (GPL-2.0, ideas only)

Read at 307b461cdbbedfbafb3771333f21875b745f940e (212 tools, 34 groups; their CI runs
only against a fake Ghidra). Reimplemented from Ghidra's API, no code copied. Measured on
12.2 (design.md "Code creation", "Names with a namespace path", "Assembler spelling").

PORT done:
- Call-site prototype override: set_call_prototype / list_call_prototypes
  (`HighFunctionDBUtil.writeOverride`, the old `prt*` label in the function's
  `override` namespace deleted first, as Ghidra's OverridePrototypeAction does). Live
  test: a call's decompiled argument count goes to 5 with a 5-argument prototype.
- Flow-following disassembly: `disassemble_at(flow="follow")`; create_function
  disassembles first when the entry is undefined (a 104-byte function came back 2 bytes).
- Namespace paths in names: "net::parse" was stored as one literal name in Global.
- Short patches padded with NOPs: NOP over a 5-byte CALL left 4 undecodable bytes and
  the decompiler stopped ("bad instruction data"). Found on the way: lowercase
  mnemonics never assembled (x86 wants `NOP`, ARM/AArch64/MIPS want lower case), and
  patch_instruction wrote the original spelling even when only a respelling assembled.
- Xref operand index: `add_data_xref` put a reference from `MOV RDI,[RSI]` on operand 0
  (the register); Ghidra's own analysis puts over 90% of data references on the memory
  operand. Now the memory/address operand by default, or `operand_index`.
- Source lines: list_source_files, get_source_lines, find_source_line
  (`SourceFileManager`; design.md "Source lines").

SKIP: comments outside memory (set_comment already refuses: no code unit);
transaction begin/commit across calls (blocks saves, survives a dead client);
`ghidra.call` (JSON-only arguments, no transaction; execute does more);
`function.batch.run` (sequential, substring filter; decompile_functions, batch,
execute); `decomp.writeback.params` (the Parameter ID path measured harmful);
`patch.branch_invert` (x86/AArch64 table only); the rest is covered (list kept in the
session's research notes: pcode, layout, external, reference, metadata, task groups).

MAYBE measured and ported (12.2, 2026-12-01): uninitialized and volatile memory blocks.
Time and size do not differ (256 MB: <5 ms, 0.64-0.72 MB on disk), but a zero-filled
`R--` block folds a peripheral read into 0 (`return 0;`). create_memory_block
`contents`/`volatile` plus a warning, set_memory_block_permissions `volatile`
(design.md "Peripheral memory blocks").

## akiselev/ghidra-cli and spellsa/ghidra-agent-cli-py (GPL-3.0, ideas only)

Read at b03db36f243330130c864396eff5249cefa6a172 and
14ff585653b0a4d4254f90e215c084528ea72689. Nothing to port as is; both are CLIs over a
resident Ghidra. Found through them and fixed: pure reads (read_only execute,
dry_run batch) moved the revision and emptied the decompile cache (design.md "Pure
reads keep the revision").

SKIP: `find crypto` (three patterns, the "MD5" one is not an MD5 constant),
`find interesting` (name substrings), `diff_programs` (a stub), entry-point-only
selectors, save after every write, idle decompiler pools (design.md "Parallel
decompiles" measured that per-call starts are cheap).

MAYBE, measurement named:
- Read lane (reads on a pool under a read/write lock while a long call runs). Ghidra
  12.2's `ghidra.util.Lock` is a ReentrantReadWriteLock (GP-6097), 12.0/12.1's is
  exclusive, so concurrent reads only pay on 12.2+. Needs: per-thread session and job
  state (session.py `_current`, cancel.py `_running`), a decompiler per reader, locked
  scratch caches, and read_only execute without a transaction. Measure (a) how long a
  `get_function` waits behind a 5-minute `decompile_functions` on the same database, and
  (b) an 8-way parallel read digest against a serial control on 12.2 and 12.0.3.
  Measured 2026-12-02, stripped libsqlite3 3.46.1 (`probe_wait.py`, `probe_readpar.py`):
  (a) 12.2, through the server: `get_function` fired 1 s into a 24.2 s
  `decompile_functions` (4,180 functions) waited 23.2 s and returned the moment the long
  call did (idle: 22-33 ms). `list_databases` (supervisor only) answered in 6 ms, so the
  supervisor stays live and only the worker's main thread queues. (b) one pyghidra
  process, Python threads, digests identical to serial in every run. Listing walk
  (disassemble_functions-style, 2,187-2,774 functions): serial 6.2-8.9 s; 2 threads
  39 s (0.16x), 4 threads 95 s, 8 threads 90 s (12.2) and 119 s (12.0.3): 0.08x on both
  versions, so it is not Ghidra's lock but GIL handoff on JPype's per-call release.
  Decompile, one DecompInterface per thread, 400 largest functions: 3.51x on 12.2
  (82 -> 23 s), 3.08x on 12.0.3 (95 -> 31 s); decompile_functions already gets this.
  Verdict: a read pool for throughput is SKIP (Python-side reads get slower in
  parallel). What is left is latency: a short read on a second thread during a long
  call that mostly waits in Java (decompile_functions, analysis) would answer in
  milliseconds instead of queueing, but during a Python-heavy long call (execute,
  disassemble_functions) both would slow several-fold. Open: measure that crossover
  before building one reader thread.
  Crossover measured 2026-12-02 (`probe_lane.py`, same binary, one reader thread beside
  a main-thread long call). Long calls: serial decompile of the 150 largest functions
  (Java-bound, 68-101 s) and a listing walk of every function (Python-bound, 8.6-10 s).
  Reader at 5 reads/s, a client's pace: get_function median 0.5-1.2 ms, one-function
  disassembly 3.3-31 ms (idle: 0.1 ms and 1.9-2.8 ms); the long call was not slowed
  (0.81-1.02x) on 12.2 or on 12.0.3, whose lock is exclusive: neither long call holds
  the program lock across its whole run. Reader with no pause (worst case, 12.2):
  short reads still median 0.1-6 ms, max 84 ms; the long call slows 1.23-1.35x
  (Java-bound) and 2.3-2.5x (Python-bound). Verdict: PORT one reader thread for
  latency, not a pool. Done: design.md "Read lane". Reads queued behind a long call drop from its full length
  (23 s measured above) to milliseconds; a client reading at a normal pace costs the
  long call nothing. Cost is the list above (per-thread session and job state, a
  decompiler per reader, locked scratch caches); reads only, writes stay serial.
- Job visibility (`jobs` with queue position, blocked_by): two clients on one project,
  one running a long script; does the other's call time out or look hung?
  Measured 2026-12-05 (12.2, `probe_jobs.py`): it does not time out (SSE pings every
  15 s keep the proxy's 300 s read timeout from firing), but it looks hung: no
  progress, nothing names the job ahead. PORT done: progress naming what a call waits
  behind, and `list_jobs` (design.md "Job visibility").
- Decompile payload limit: SKIP, measured 2026-12-01 on 12.2
  (`context/measure/probes/probe_payload.py`). The 50 largest functions of libcrypto.so.3
  (up to 30 KB) and stripped libsqlite3 3.46.1 (sqlite3VdbeExec, 34.5 KB): 100 of 100
  completed at 100 MB with C identical to 512 MB. Control: libcrypto's 30 KB
  FUN_00387f00 fails "Response buffer size exceeded" at 5 MB and passes at 10 MB, so
  the payload is about 170-350 bytes per function byte (12-25x the C text); a 65 KB
  function needs about 11-23 MB. Their 50 MB failures do not reproduce on x86-64.
- Language upgrade on open: measured 2026-12-01 (`probe_upgrade.py`). Stripped
  libsqlite3 (4,279 functions) analyzed under 12.0.3 (x86 4.6), opened under 12.2
  (4.9) through consume_program (okToUpgrade=True): 8.2 s, `isChanged()` True right
  after open. Killed without saving, the next open upgrades again (9.7 s, changed);
  after one save a reopen takes 2.0 s and is unchanged. Our default close_database
  saves, so a normal close keeps it; a killed worker, `save=False`, or a Ghidra
  Server file not checked out repeats it, and the caller is never told. PORT
  done: an open warning naming the upgrade and that save_database keeps it
  (design.md "Language upgrade on open").
- Several addresses per decompiled line (each token's p-code target plus its
  statement's): count lines where ours gives one or none and theirs gives more, against
  the listing.
  Measured 2026-12-02, 12.2 and 12.0.3 (`probe_lineaddr.py`, stripped libsqlite3
  3.46.1, the 300 largest functions and 300 spread across all sizes, goto label
  tokens excluded since they carry the target's address): 41-44% of lines that have
  an address span more than one instruction (median 2, p90 3-4, max 9). Ours (the
  first token's address) is the lowest of them on only 3% of those lines: in
  `*(int *)(param_1 + 6) = (... >> 3) * -0x55555555;` we give 0x20d819, the store,
  while the statement starts at 0x20d808. It is always an instruction start, so not
  wrong, but a "where does this line begin" lookup lands at its end. Same counts on
  both versions. PORT done: each line has `addresses` and `address` is the lowest;
  set_decompiler_comment(line=) stays on the first token's address, which the
  decompiler places above the line more often (design.md "Decompiled line
  addresses").

## Tier 2: other Ghidra MCP servers (surveyed 2026-12-05)

Read by three read-only agents with gh; claims about our own code spot-checked
(`programmable.py` always runs `sys.settrace` and cuts an oversized result as a
string; nothing writes a switch override or adds bitfields; `getExecutableSHA256` is
read only for the reopen warning, `session.py:122`). Sources and notes were in the
session scratchpad. Read at:

| Repo (licence) | SHA |
|---|---|
| hjtrbo/PcmHackMCP (Apache-2.0) | 2db9a8430713013dcc9c21304c4080207d65313a |
| ByteLandTechnology/ghidra-mcp (MIT) + ghidra-bridge | c96674ea9ed88e7abd719d11def9a318e7f5bebf, f1f3525934b24dcd854659b36913915d0c2d9f62 |
| ByteLandTechnology/ghidra-lsp (MIT) | abed528f7174c77f9dbd80dea9a4ddbadaccdf6d |
| jaenster/ghidra-mcp (MIT) | 911d23d8c2c86fd2096e937b33ce7d124e2ef7d8 |
| TheFlashBold/Better-Ghidra-MCP (MIT) | 0a71d19be59c21ee7ac3437acff7db5264c0759a |
| ghidra-user-jp/mecha_ghidra (Apache-2.0) | 79b884be672fe7c1fcc922c73290d1cf02472c58 |
| 13bm/GhidraMCP (Apache-2.0) | 954f91f11fe0d20b20cc20842f273db47e25abcc |
| AuraFriday/ghidra_mcp (Apache-2.0) | 695892d02d769b4f6970142134df1301162607c0 |
| wagonbomb/kawaiidra-mcp (MIT) | e21e2d88c0ddafe0816d77b91e9d01483f4ac444 |
| wooyunsec/ghidra-headless-mcp (GPL-2.0) | 70107ad0afa64c112c459e2e11c3c38c7897abb8 |
| president-xd/revula (GPL-3.0, ideas only) | 6c7ceb9267dd2a75da1865cc21c70b273679b30e |
| Jondalar/C64ReverseEngineeringMCP (GPL-3.0, ideas only) | 5b87d23b7be3ce1576ef4e443e9b6b45aa7c8ca0 |
| DaCodeChick/GhidraMCP (Apache-2.0) | b743d5d034e4f2d7573beaa1d6ab73293b06806a |
| MartijnvanPraag/GhidraMCP (Apache-2.0) | 16af2a70b13e7f6c9cac29f898d4c6c48eca19ad |
| wellingtonlee/ghidra-docker-mcp (MIT) | 312692758921cae2ca77c8c59ead2dae578f8f10 |

PORT (reimplemented from Ghidra's API; GPL sources are ideas only):
1. Argument values at every call site of a callee, per parameter: constant, string,
   symbol, or the decompiler's expression, from the CALL p-code op; direct, thunk and
   IAT/GOT calls (MartijnvanPraag `functions_list_call_args`, regex over C; C64 PASSES
   edges). Ours: `find_decompiled_calls` returns callee and address only.
2. `set_switch_override`: write a decompiler jump-table override for "Could not
   recover jumptable" (jaenster `AnalysisOps.java:1339`). Ours only reads switches.
3. Whole-type `.gdt` export/import (jaenster `DataTypeOps.java:1286`). Ours: internal
   `_export_types`, and `apply_function_signatures` (signatures only).
4. `read_data_value`: a defined struct/array instance as a typed tree, pointers to
   symbols, enums and strings decoded (jaenster `DataTypeOps.java:905`).
5. Executable SHA-256 and MD5 in `get_database_info` (jaenster issues §16).
6. Bitfields: `add_struct_member("uint:4")` and bit offset/size in `get_structure`
   (jaenster `DataTypeOps.java:540`). Measured: `parse_c_source` already creates them;
   `add_struct_member` refuses "uint:4"; `get_structure` hides the bit offset.
7. `execute`: structure-aware truncation, full value kept for the next call (mecha
   `runtime/serialize.py`).
8. `execute`: fix hints on errors, did-you-mean on Java/Python attributes (mecha
   `runtime/hints.py`). Ours reports `Type: message` only.
9. `execute`: deadline/cancel check via `sys.monitoring` switched on when needed,
   instead of always-on `sys.settrace` (mecha design §3.5). Measured by the survey on
   the installed server: pure-Python loop 9.4x slower under execute, JPype loop 2.1x.
   Re-measured on the working tree (12.2, `probe_trace.py`, best of 3, same functions
   with the hook on and then off in one execute): pure-Python loop 1.23 s vs 0.093 s
   (13.2x); a loop of JPype calls 0.109 s vs 0.083 s (1.3x).

MAYBE (measurement named):
- BSim database corpus queries (DaCodeChick, mecha `api/bsim.py`): SKIPPED 2026-12-07
  on measurement (design.md "Function ID and a BSim corpus"). Debian libsqlite3 3.46.1
  stripped, 764 internal functions: a 3-version H2 corpus named 657 (11 wrong), a
  user FID database 191 (2 wrong), our pairwise `match_functions(bsim)` from the same
  builds 756 (3 wrong). A corpus only wins per target once built, and no program was
  carried across sessions. Found while measuring: `apply_function_id` never applied
  anything (12.2: removed overload, 12.0: search only); fixed, with a live test.
- Similar functions within one program (kawaiidra `find_similar_functions`; ours
  refuses same-database matching, `matching.py:358`): PORTED 2026-12-07 as
  `find_similar_functions` (design.md "Similar functions"). On libsqlite3 3.46.1, with
  name families from dbgsym, our fuzzy features scored p@1 0.32/0.41 (code/module
  families), BSim 0.28/0.34, a mnemonic histogram 0.21/0.19 and size alone 0.01/0.02.
  Chance is about 0.02/0.05.
- Persistent typed findings, claims and open questions (C64 knowledge graph; reopens the
  bethington property-map SKIP): SKIPPED 2026-12-07 on usage. Every local transcript
  (633 ghidra MCP calls, subagents included): 15 programs opened. Only one (`/bin/ls`)
  was opened in more than one session, and both sessions were this project's own
  development runs, not an analysis carried on. No real RE session resumed another's
  program, so the cold-start case a store serves never occurred. What a session learns
  already persists in the program: names, prototypes, comments, bookmarks.
  Reopen when transcripts show multi-session work on one program; measure then with
  the two-session task.
- `change_impact` with an explicit unknown class (C64 `src/cost/impact.ts`): SKIPPED
  2026-12-07. libsqlite3 (12.2, 4178 functions): six edits, each run with every
  function decompiled before and after (parallel decompiler, about 20 s a pass).
  "Affected" means the function's C changed. The predictions were `get_xrefs_to` on the
  edited address (and its GOT slot), `get_call_graph` callers at depths 1 and 2, and
  `find_data_type_uses`. Hits per edit, after removing the run-to-run noise below:
  - prototype of a varint reader with 23 callers: 19/20. The miss is the edited
    function itself; 4 callers predicted but unchanged.
  - `sqlite3_free` prototype: 306/306, 48 predicted but unchanged. 23 more functions
    read its GOT slot (passing it as a destructor), and 14 of those did not change.
  - rename of a method-table function with no direct calls: 8/9. The miss is itself;
    the call graph names none.
  - rename of a global (direct and GOT readers): 21/21.
  - `noreturn` on a function with 16 callers: 16/16.
  - rename of a struct field applied to 12 API functions: 6/6 from
    `find_data_type_uses(field=...)`. Without the field it names 42; xrefs name none.

  Depth-2 callers added only false positives in every case. C64's unknown class
  (indirect jumps, computed calls: 431 here) is real, but no annotation edit changed
  the output of a function that reaches the target only indirectly, so the class has
  nothing to report for the edits this server makes. It matters for byte patches
  judged by runtime behaviour, which no measured session has made.
  Noise: two auto-analyses of the same binary (separate runs) differ in the same 25
  functions every time (switch labels, `code_r0x` vs `LAB_` targets, one parameter
  type); a no-op run inside one analysis changes 0. Removed by a control edit.
  Harness: `context/measure/impact/`.
- Ghidra API and recipe search for `execute` (mecha, wellingtonlee): DROPPED
  2026-12-07. 161 unique execute calls in 8 real sessions: 8 errors (5.0%), 2 of them
  wrong Java attribute names (1.2% of calls). On 12.2 the did-you-mean hint (4992401)
  fixes one (`getFunctionAfter` -> `getFunctions`); the other is an API 12.x removed
  (`DefinedDataIterator.definedStrings`), 1 call in 161. The other errors: 2 empty
  lookups, 1 struct fit, 1 exporter NPE, 1 JPype array type, and 1 `toAddr` overflow
  above 2**31, which was our bug (fixed: `toAddr` takes the long overload).
- Persistent `execute` variables per session (mecha): DROPPED 2026-12-07. Same 161
  calls, 1802 script lines: 151 lines (8.4%) repeat a setup line from an earlier call
  of the session, nearly all one-line manager getters (`fm = ...getFunctionManager()`
  60 times, listing, symbol table, data type manager). 4 calls rebuilt a
  DecompInterface; `decompile()` already covers that. Nothing costly is recomputed,
  and kept Java objects would go stale across undo.
- Offline API-hash resolution over export names (MartijnvanPraag, via online HashDB):
  SKIPPED 2026-12-07 (design.md "Offline API-hash resolution"). On the `apihash`
  fixture (6 kernel32 APIs, ROR13 and FNV-1a, no imports), a fresh agent with the
  Ghidra tools alone resolved 6/6 in 4 calls (2 `execute`). Ghidra's Windows type
  archive gives 23,009 names offline but lacks wininet and ntdll `Nt*`.
- Entropy map per block (MartijnvanPraag, wellingtonlee): SKIPPED 2026-12-07
  (design.md "Entropy map"). A UPX-packed bash shows itself in 3 existing calls
  (banner string, 3 functions, an all-zero RW segment). One `execute` maps the entropy
  of 1.8 MB in 0.06 s; `read_bytes` alone would take about 130 calls. On an OpenWrt
  image, entropy cannot split the kernel from the rootfs; a magic search can.
- Crypto byte tables in data, folded into the ReVa `list_common_constants` MAYBE
  (kawaiidra, revula): PORTED 2026-12-07 as `find_crypto_constants`. Tables are computed
  from their standards, and matching is by 16-byte windows, so tables with doubled rows
  or words are still found. Debian 13 libcrypto, libmbedcrypto and zlib, checked
  against their dbgsym symbols: every covered table present in the file was found
  (20 / 8 / 3 copies), and no match fell outside a real table. capa missed SHA-256,
  SHA-512, ChaCha, Camellia and ARIA in mbedtls, and SHA-512, Keccak and Camellia in
  libcrypto (design.md "Crypto constants"). Fixture: `tests/live/fixtures/cryptotab`.
- JNI RegisterNatives array resolution (kawaiidra's idea; their code does not do it):
  PORTED 2026-12-07 as `find_jni_natives` / `apply_jni_natives`. On Conscrypt (arm64,
  armv7), SQLCipher, Yoga and fbjni, `list_exports` showed 0 natives. The scan found
  every method the sources register (288, 288, 32, 92, 3) and nothing else, and named
  the class for 8 of 9 arrays. Apply also creates the 39 armv7 Conscrypt targets
  Ghidra had no function for (design.md "JNI natives"). Fixture:
  `tests/live/fixtures/jninatives`.
- Raw-firmware base-address search before import (revula idea, rbasefind-style): PORTED
  2026-12-07 as `find_image_base`, which runs on a raw image opened with BinaryLoader,
  before analysis. 8 release images with known bases (6 MCU families, plus a big-endian
  MIPS kernel), each also shifted by 0x200: 16/16 at rank 1 and confident, 0.15-0.8 s
  per firmware, 8 s for 22 MB. Partial dumps come back not confident rather than
  wrong (design.md "Image base search").
- capa matches onto functions (revula runs the CLI only): PORTED 2026-12-07 as
  `find_capabilities` / `mark_capabilities` (optional extra `re-mcp-ghidra[capa]`).
  flare-capa 10.0.0 (rules v10.0.0) runs its GhidraFeatureExtractor on the program we
  already have open (`capa.features.extractors.ghidra.context.set_context(program,
  flat, monitor)`). libsqlite3 on 12.2: capa's own `-b ghidra` matched 10 rules,
  vivisect 13; the extractor on a program our server analyzed matched all 13 plus
  `link function at runtime on Linux` and `authenticate HMAC` (the 4 misses were capa's
  import/analysis: on ours `getpid@plt` resolves to `api(getpid)`). 85 s for 4100
  functions, cached per revision. /bin/true: 3 vs 3. capa misses `call [GOT slot]`
  imports (no-PLT ELF); our extractor subclass adds them: libsqlite3 24 rules.
- Project checkpoints (ByteLand): PORTED 2026-12-07 as local Ghidra versioning, not a
  `.rep` copy: `add_to_version_control` and `restore_version`, with the existing
  `checkin_file` / `undo_checkout` / `get_version_history`. Measured on libsqlite3
  (25 MB `.rep`): copy 0.24 s (ext4) / 0.61 s (9p); local checkin 0.21 s, undo
  checkout 0.01 s, older version read-only 0.03 s (design.md "Local checkpoints").
- Change journal and per-op `expect` in batch (jaenster): SKIPPED 2026-12-07. Their
  journal (sequenced NDJSON of change records) feeds a live consumer, their
  reconstruction daemon; `expect` lets a changeset fail only when its own targets
  changed. Measured over every local Claude transcript (733 files): 368 ghidra MCP
  calls, 23 writes, `if_revision` used 0 times, 0 TargetChanged results from a ghidra
  call, no database written by two agents of one session. Whole-program `if_revision`
  covers the case that does not occur.
- TOON output (jaenster): SKIPPED 2026-12-07 by the user; the measurement needed exact
  Claude token counts, which this machine cannot get.
- `detect_table` (jaenster): SKIPPED 2026-12-07. libsqlite3 (12.2): 88 runs of 3+
  non-null pointers in data blocks; 36 hold only function pointers (551 slots).
  `analyze_vtable` read 35 of them whole: 24 exactly, 11 further than the run, across
  the NULL slots sqlite leaves in its method tables, which jaenster's stop-at-NULL scan
  cuts short; 1 (0x258560) stopped after 1 of 7 slots at a code-referenced slot. 29
  runs mix function, string and data pointers: arrays of structs (FuncDef), which a
  flat pointer list reads no better. String tables: `set_type` with `char *[N]` and
  `read_data_value` (decodes each string) already cover them.
- `delete_namespace` (jaenster): PORTED 2026-12-07. Empty namespaces do linger after
  moves (measured on 12.2), and no tool could remove one. Ours refuses a non-empty
  namespace or moves its contents up; deleting with contents deletes functions. The
  probe also found that "::name" could not move a symbol back to global (fixed).
- `add_external_function` (13bm): SKIPPED 2026-12-07. Measured on 12.2 with a
  dlsym-style slot (gotcall's `call [got]` patched to a zero `.data` qword): the
  decompiled call is `(*_data_start)(...)`; 13bm's external function plus a data
  reference from the slot (Java or our `add_data_xref`) leaves it unchanged;
  `parse_type_declaration` + `apply_type_at_address` + `rename_symbol` gives
  `(*getenv)(...)` with the typedef's return and parameter types.
- Durable `operation_id` receipts (mecha): only if workers restart mid-task.
- OAuth 2.1 and upload slots (jaenster, ByteLand), ROP gadgets/checksec (13bm): only if
  remote serve or exploitation work comes into scope.

SKIP: PcmHackMCP `run_python` (commits on error; `execute` does more); ghidra-lsp (editor
front end); Better-Ghidra-MCP and AuraFriday (bethington re-port with stubs; reflection
DSL under `execute`); wooyunsec (an older snapshot of mrphrazer, 0 commits of its own);
revula's non-Ghidra tools; the substring/regex malware heuristics everywhere (already
rejected); emulation (bethington SKIP); suidpit, Dark-Night0, pr0cf5, ismaelcaraballo-afk,
athukarad109, Bamimore-Tomi, TheStingR, streamerd, konekotech, patchvara (nothing beyond
what we have, or their own infra).

## Tier 3: skills, scripts and pipelines (surveyed 2026-12-08)

ioma8 read inline; the rest by three read-only agents with the clones (claims about our
code spot-checked: Phase 7 of the skill names none of `find_capabilities`,
`find_crypto_constants`, `get_call_arguments`; `apply_jni_natives` walks
RegisterNatives arrays only, `jni_natives_tools.py` `_apply`). Reports were in the
session scratchpad. Read at:

| Repo (licence) | SHA |
|---|---|
| ioma8/ghidra-decompile-skill (MIT) | 0a7ed092d2ce78d710d4f91a960c2d6a78ccf8d3 |
| guanyue91141/GhidraMCP-AI-rename (GPL-3.0, ideas only) | bf591b526e44b5de2594c8c739bb2c17917ad86b |
| HappyTotoro116/ghidra-llm-pipeline (Apache-2.0) | b2f1380bd9268b260c49932179b848e088725d25 |
| pmbureau/ghidra-malware-skills (no licence, ideas only) | 6f7ecbcaecb13b3f5731915d624e146f59a3396c |
| Maleick/ghidra-mcp-skill (no licence) | a2bbfe1769c8f18f47645a3ea1d06ad1ca94e435 |
| Und3rf10w/ai-ghidra-tools (no licence, ideas only) | d8c31a00e52e01e4e6f2465b7a27bc4d1b52c627 |
| index-login/MobileRE-Skill (MIT) | e87319f56e1e60b3cd31c3f663f25a672c1c5f56 |
| Fausto-404/ai-mobile-reverse-skills (MIT) | 51fceafb06f742c17f4ed6f500f73e54fb9c9d8b |
| alexbevi/ghidra-manager (MIT) | c759cbe796e9e138e95a1d1af254d3b20f0d4034 |
| felipe-dos-santos81/ghidra-bundle (MIT) | 9269bd9c3be95b47dbfa42922b2070d60839a922 |
| cycloarcane/ghidra-mcp-setup | c005c60902dc14239bf0e08683a91c0fd1a84ca0 |
| biniamf/ai-reverse-engineering (no licence) | 741520f4756f0e0758eba0faa0cd12a58220deca |
| llnl/OGhidra | 00b70479901535c8e53b83bf4ecdf511961a99bc |
| weirdmachine64/GhidraGPT (Apache-2.0) | 364e3f51e97736bea752132a2db06f8c7a6a10e4 |
| philsajdak/decyx (MIT) | 54ec11d361625683fa00f26e841747450d944c89 |
| pandaadir05/re-architect (MIT) | 9fa2be7b3fe638c87a4f7686996a211c8e7b4aa3 |

PORT:
1. ioma8's method (import with no analysis, decompile exact addresses) works as is;
   measuring it found that `create_function` on undefined bytes disassembled through
   every call: 1,979,490 bytes in 11 s on libjvm.so for a 1,148-byte function. FIXED
   2026-12-08: bounded to the function's own flow, 1,148 bytes in 0.17 s (design.md
   "Code creation").
2. Exported `Java_*` functions and `JNI_OnLoad` / `JNI_OnUnload` get no JNI types, and
   there is no `JavaVM` type (MobileRE `so_make_jni_structs.java` has the layout; its
   `so_apply_jni_types.java` matches parameter names containing "env", not what its
   header claims). PORTED 2026-12-08 as `apply_jni_natives(exports=true)`: JNA's
   libjnidispatch, raw JNI table calls 215 -> 0 (arm64) and 213 -> 0 (x86-64), 205 /
   202 calls by slot name (design.md "Libraries linked by name").
3. Skill text, Phase 7: name the triage tools we have (`find_capabilities`,
   `mark_capabilities`, `find_crypto_constants`, `get_call_arguments`,
   `find_register_value`); ordered steps with a check each, findings as bookmarks
   (pmbureau); packing signs and embedded-header search (Und3rf10w); "is the blob
   reachable" before decrypting, stock installers before unpacking, caller-side
   argument checks, stack-string order by offset, several XOR keys, Go reachability,
   MinGW/Cygwin `main` (pmbureau); write recovered strings in place with
   `patch_bytes` + `create_string` in one batch; crypto-finding checklist and native
   anti-debug strings (Fausto-404).
4. Skill text, vulnerability triage from dangerous calls back to input: sink table,
   constant size/format argument at each call site (`get_call_arguments`), signed vs
   unsigned compares and truncation in the assembly (Und3rf10w).
5. Skill text, Android `.so`: `Java_*` exports, then find/apply_jni_natives; read
   `.init_array` / `DT_INIT` before `JNI_OnLoad`; an init or table pointer can land
   inside a function; `svc #0` with `find_register_value(x8)`; AArch64 prologues
   (`stp x29,x30`, `bti c`, `paciasp`) in the Phase 5 scanner; under control-flow
   flattening do not infer parameters from live-in registers (MobileRE).
6. Skill text, false non-returning functions clearing the code after a call
   (ghidra-manager), and handler tables of {name, function pointer} as a source of
   missed functions.
7. Skill recipe: compare chains (a function calling a string compare and referencing
   3+ strings is a parser or dispatcher), with the compare function found by import or
   Function ID, not by name (HappyTotoro matches `cmp` in callee names).

Items 3-7 written into the ghidra-re skill 2026-12-08: Phase 7 rewritten,
`reference/security-analysis.md` (malware steps, vulnerability triage, Android
`.so`), gotchas "Wrongly non-returning callees", AArch64 prologues and handler
tables in orphaned-code-discovery.md, the naming-evidence table in
function-documentation.md.

MAYBE (measurement named):
- Function emulation (Und3rf10w `emulate_function.py` stops at the first call and sets
  up no stack; pmbureau's Unicorn harness is PE only): PORTED 2026-12-08 as
  `emulate_function`. The `execute` recipe on zlib crc32/adler32 (x86-64 and arm64) was
  about 50 lines with four traps (PLT stub by name, x8 first in AArch64's input list,
  no return-address storage on AArch64, BigInteger registers); the tool matches
  Python's zlib on both (design.md "Function emulation").
- `create_function` at a table-referenced address inside another body (MobileRE: it
  succeeds and truncates the parent; our skill's error table says skip): PORTED
  2026-12-08. It succeeds silently (zlib arm64: parent 1,476 -> 1,400 bytes); the
  result now has `split_from`, and the skill row is fixed.
- Forged `.dynsym` section size in a dumped `.so`: PORTED 2026-12-08. It does not
  (93 -> 4 entry points); open_database warns, from the file's hash table.
- `loader_options={"Image Base": "0"}` on a `.so`: works as is; skill line.
- AArch64 `adrp`/`add` string references Ghidra misses: SKIPPED 2026-12-08 (0 / 151
  and 1 / 420 on two arm64 libraries; no obfuscated sample).
- String pointer tables and globals read at several widths (HappyTotoro): SKIPPED
  2026-12-08 (tables all typed already; 3 / 74 and 1 / 216 multi-width globals, none
  a hidden struct).
- CRT and library code in `score_documentation`'s top 50 on a static binary: FIXED
  2026-12-08. Stripped static busybox: 0 own in the top 50 (address order of equal
  scores); ties now go to functions that call more: 39.
- Attack-surface ranking by sinks with non-constant size arguments (biniamf; their
  scoring runs in an unpublished Docker image): SKIPPED 2026-12-08, not measurable
  without a CVE-labelled corpus; the skill's sink triage covers the workflow.
- Data type diff between builds (re-architect): SKIPPED as a tool 2026-12-08 (a
  stripped target has no types to diff); measured 60 of 430 libsqlite3 structs
  changed from 3.40.1 to 3.46.1, so the skill now says to re-check carried structs.

SKIP: ioma8's 22 scripts (target-specific, AArch64 constants, and every one has a tool:
`decompile_function`, `analyze_vtable`, `find_constant_uses`, `search_bytes`,
`get_xrefs_to`, `find_vtable_callers`); guanyue's bulk AI rename (weaker than Phase 3;
its `脚本/1.py` uninstalls every pip package but four); Maleick (a Docker CLI for
bethington's REST server); the install bundles (our README has the JDK pairs);
OGhidra's pointer-table scan (Ghidra's Create Address Tables does more); OGhidra's and
others' regex behaviour patterns (capa through `find_capabilities`); GhidraGPT, decyx
(LLM front ends, nothing on the Ghidra side we lack).

### Awesome-list leads (surveyed 2026-12-08)

Read by a read-only agent with the clones; report was in the session scratchpad.

| Repo (licence) | SHA |
|---|---|
| Dryxio/reagent (MIT) | d12cea338c61898b06a86fe8adb25275fa9d5615 |
| Dryxio/ghidra-bridge (MIT) | faaf05363796cbc43eac7924f3b6981cd5e40619 |
| JameZUK/Arkana (MIT) | 2edd5b8125aeb65c218ad421cef0478b444c8b71 |
| Karib0u/kernagent (Apache-2.0, archived) | 038040f698daed0269eb1f35e1b043c368c841ea |
| OwenPawl/cerberus-re-skill (Apache-2.0) | 3116c94de17386d18367ed14e55dd2c7d1c7fe14 |
| google/bindiff (Apache-2.0) | 1f0db7e6ed3087de66f327cd21c0c59d72f7fd05 |

PORT:
1. `emulate_function`: stack-passed arguments (refused today), preset global memory,
   and a report of non-stack memory written (reagent validates rebuilt functions with
   a Unicorn harness that does all three). Then a skill recipe: the original function
   as the oracle for a rebuilt one.
2. `match_functions` call-graph propagation outside Version Tracking (BinDiff
   `differ.cc:219` reruns matchers on the unmatched callers/callees of matched pairs
   until nothing new matches); ours propagates only in `vt`/`bsim`, which clear the
   target's undo history. Accept on the liblzma / libsqlite3 matching harness.
3. Refine ambiguous hash groups by the next key instead of dropping them
   (`matching.py:131`); `match_functions` already reports the `ambiguous` count.
4. Skill: TLS callbacks (Ghidra names them `tls_callback_N` and adds them as entry
   points); Windows anti-debug / anti-VM API and PEB-read table (Arkana); an Apple
   subsection (ObjC / Swift metadata analyzers and dyld-cache extract loaders ship in
   12.2).

Status 2026-12-12: 1 PORTED (emulate_function stack arguments, `memory` presets,
`memory_written`; design.md "Stack arguments, memory presets, written memory"; skill
recipe "Checking a rewrite against the original"). 2 and 3 PORTED together as
`match_functions(callgraph=true)` (matching-measurements.md "Call-graph propagation"):
neighbourhood hash pairing and context refinement of ambiguous groups found almost
nothing; similarity among neighbours (fuzzy) doubled recall on libsqlite3 (0.437 ->
0.847) at precision 0.994. 4 DONE in the skill (security-analysis.md "Windows: TLS
callbacks, anti-debug, anti-VM" and "Apple binaries"): TLS labels and entry points read
from Ghidra 12.2's TLSDataDirectory (cap 20 per array); PEB-read text measured on the
apihash fixture (`GS:[0x60]`) and SysWOW64 findstr.exe (through `FS:[0x18]`); the Apple
analyzers' names and defaults read from 12.2's source.

MAYBE (measurement named in the report): reconstruction check by callee/string/constant
sets; drcov coverage import; stack-string recovery against FLOSS; a control-flow-
flattening dispatcher metric (OLLVM .so vs unflattened); a YARA extra (hits beyond capa,
crypto constants, strings); Frida hooks from prototypes; `open_database` on a fat binary
or one dylib of a dyld shared cache (no container-member path today); outlined-function
helpers; arm64e `__auth_stubs`; a small-function bulk classifier; BinDiff call-sequence,
MD-index, address-sequence and prime-signature matching.

Status 2026-12-13: BinDiff matchers measured (matching-measurements.md "MD index"):
MD index and prime signature (as a mnemonic-count hash) PORTED (libsqlite3 recall
0.850 -> 0.889, liblzma 0.663 -> 0.790 and 0.466 -> 0.662, precision kept); call
sequence and address sequence SKIP (too many wrong pairs on libsqlite3).

Claims that the code does not back: reagent's check against the binary is count-only
(at least 3 fewer calls or 2 fewer branches); Arkana's API-hash scan reads only aligned
words and its ROR13 skips the terminator (does not reopen our SKIP); Arkana's taint
follows return values only; its flattening detector's state-variable signal is always
true; kernagent's `r"se"` tags nearly every import "privilege"; cerberus attributes
LLVM's `OUTLINED_FUNCTION_*` names to Ghidra.

Status 2026-12-13 (12.2), three Apple MAYBEs measured. Samples, none committed: a
universal2 wheel's `_speedups.cpython-312-darwin.so` (x86_64 + arm64), and from the
macOS 12.6 IPSW (21G115, read with HTTP ranges by blacktop/ipsw) `/bin/ls` (x86_64 +
arm64e) and the DriverKit dyld caches (5-6 MB, 48 dylibs each). Work folder
`ghidra-mcp-next-work/2026-12-13/fat/`.
- Fat binary / one dylib of a dyld cache: PORTED the same day as
  `list_container_files` and `open_database(member=)`, with a warning naming the
  slices when a fat file opens whole (design.md "Files inside containers"). Ghidra's MachoLoader reads a fat
  file itself and offers one load spec per slice; `open_database` takes the first
  (x86_64) without a word about the others, and `language` picks another slice.
  The cache opens whole through DyldCacheLoader. A member is reachable only by FSRL:
  `ProgramLoader.builder().source(FSRL)` imported a dylib from the cache (2.9 s,
  5,609 symbols), a zip member, and a slice nested in a zip member. Nothing in our
  API takes an FSRL or lists a container's files.
- arm64e `__auth_stubs`: SKIP, works as is. Cache: 1,548 of 1,548 are thunks named for
  their targets (1,534 with callers). `/bin/ls` arm64e: 82 of 82 thunk to
  `libSystem` externals and the decompiler prints the real names.
- Outlined functions: MAYBE stays, half measured. The cache has 119
  `_OUTLINED_FUNCTION_N` labels, each secondary to a primary `<redacted>` (Apple's
  stripped local name). They read caller registers (`mov x0,x19`) and tail-branch to
  the real callee. Marking them inline (`set_function_flags`, exists) over 80 of
  their 359 callers: `in_` / `unaff_` / `extraout_` tokens 44 -> 18, calls left to
  outlined code 184 -> 67, and the real callee appears (`__os_assert_log(0)` where
  the call was `<redacted>()`). Named ones need only a skill line; a detector for
  stripped binaries needs these 119 as truth for its precision.

Status 2026-12-13 (later, 12.2), outlined functions measured to the end, and a larger
gap found beside them. Work folder `fat/tools/outfeat.py` (per-function features),
`outdet.py` / `outscore.py` (offline scoring), `outeval.py` (callers decompiled before
and after inline marking), `outstay.py` (calls that survive), `outbrk.py` (trap-only
functions). Truth: the 119 `OUTLINED_FUNCTION` labels and 1,046 `.cold.N` labels the
`.symbols` file gives in the arm64e DriverKit cache (13,564 functions).
- Detector for stripped binaries: a function that is not exported, has no PAC
  prologue, saves no LR, calls nothing, is reached only by `bl`, is at most 16
  instructions, and reads a non-argument register before writing it (a store of an
  unwritten register to `[sp]` is a save, not a read) or writes a callee-saved one
  without saving it. Flags 55, all outlined: precision 1.000, recall 55 / 119. The
  64 it misses are ABI-clean (crash stubs ending in `brk`, argument setup then a tail
  branch): no register signal separates them from ordinary functions, and they cost
  the caller less. First cut, before the save rule, flagged 411 at precision 0.243
  against outlined alone: 297 `.cold.N` and 14 named abort helpers, all saving
  x20 / x21 with `stp` before writing them.
- Inline marking, 60 callers sampled per set: the 55 non-ABI outlined, artifacts
  109 -> 43, calls into the set 163 -> 66; the 64 ABI-clean, 62 -> 32.
- Why calls stay after inlining (61 of 166 in the first measurement): 43 are not
  calls: a `bl` into an inlined noreturn body stays a BRANCH op to its address, and
  the C shows the body inlined. The other 18 are the decompiler's rule
  (`FlowInfo::inlineSubFunction`, flow.cc): a function with any CALL or BRANCH
  p-code is inlined by the "hard" model, at most once per caller; later sites print
  `Could not inline here`. AArch64 `csel` lifts with a CBRANCH (AARCH64base.sinc),
  so even straight-line `csel` fragments are hard. Custom storage per fragment
  (inputs x19..., outputs) would cover every site; not measured.
- Trap-only functions (every exit is `brk` / `ud2`, or a jump to a noreturn
  function): Ghidra lifts `brk` and `ud2` as COMPUTED_JUMP with no fallthrough and
  never marks such functions noreturn. arm64e cache: 595 (436 `.cold`, 112 named,
  47 outlined), 34 marked. x86_64 cache (analysed here, 15,714 functions): 791 (735
  `.cold`, 56 named), 1 marked. Marking them noreturn, 80 callers sampled:
  arm64e artifacts 385 -> 79, lines 7,924 -> 5,198; x86_64 artifacts 247 -> 14,
  lines 12,048 -> 6,181. The callers stop decompiling past the crash path. `brk`
  immediates in the arm64e cache: #0xc470-#0xc473 (pointer-auth failure, 1,937),
  #0x1 (853), #0x29a (2); none of `__builtin_debugtrap`'s resumable #0xf000. A tool
  must not count `int3` or `brk #0xf000` as fatal.
- Correction from the tool's own walk (paths from the entry, `fragments.py`): the
  first scan above counted 62 functions that end in `braa xN, x16` (an authenticated
  tail call through a register) as trap-only; they return. With them out, plus
  functions whose paths end in found ones (fixpoint, 47) and tail branches Ghidra
  types CALL_TERMINATOR: arm64e 549 found, 37 already noreturn; callers' artifacts
  363 -> 89, lines 11,789 -> 7,317 (80 sampled). x86_64 792 found, 2 already;
  127 -> 2, lines 9,847 -> 5,491. Fragment detector in the tool: 52 flagged, all
  `OUTLINED_FUNCTION` (x8 counts as an argument register, the indirect result; x16 /
  x17 / x29 do not count, so 3 of the script's 55 drop).
- Verdict: outlined fragments MAYBE -> PORTED as `find_outlined_functions` /
  `inline_outlined_functions`; trap-only functions PORTED as `find_trap_functions` /
  `mark_trap_functions` (design.md "Trap-only functions and outlined fragments").

Status 2026-12-19 (12.2): drcov coverage import PORTED as import_coverage /
list_coverage / get_coverage / list_coverage_labels / clear_coverage (design.md
"Coverage import"). Logs from DynamoRIO 11.3 in CI (fixtures.yml job `cov`; the local
network was ~30 KB/s, too slow for the 428 MB release). Parser agrees with Lighthouse's
block for block on its Windows v2 testcase and the four fixture logs; every block of
the fixtures, glibc 2.39 (2,071) and Rust coreutils ls (7,106) lands on an instruction
start with image base + module offset. Frida's drcov output (Lighthouse's
frida-drcov.py, table version 2) is covered by a hand-built unit test only.

