# ghidra-mcp-next

A headless Ghidra MCP server that an agent can program against: a small fixed tool
list, the whole API discoverable on demand, and changes that are atomic, guarded and
safe to retry.

Forked from [jtsylve/re-mcp](https://github.com/jtsylve/re-mcp) (its Ghidra backend),
reduced to Ghidra only and rebuilt around transactions.

## What it does differently

- **Atomic batches.** `batch` runs up to 100 tool calls as one Ghidra transaction.
  If any call fails, nothing changes, and the error names the failing op. A
  successful batch is one undo step named `MCP: <label>`. Later ops can use earlier
  results: `"$0.start"`, `"handler_${1.address}"`.
- **Real code mode.** `execute` runs Python 3 (CPython through pyghidra) against the
  Ghidra API and every tool (`tools.rename_function(...)`), in one transaction, with a
  read-only mode, a timeout and capped output.
- **Guards.** `if_revision` refuses to act on a program that changed since you read
  it. `operation_id` makes a retried write return the stored result instead of
  applying twice.
- **Small catalog.** 22 tools are listed. About 120 more are found with
  `search_tools` and called through `call`, `batch` or `execute`, and
  `ghidra://api/tools.pyi` serves all of them as typed Python signatures. The
  catalog costs ~6k tokens per request, and both the listed tools and the full
  catalog score A 100 on [mcpgrade](https://github.com/coffeegrind123/mcpgrade)'s
  code-mode profile.
- **Projects and servers.** It opens binaries, programs inside existing `.gpr`
  projects, and programs on a Ghidra Server (`ghidra://host/repo/path`) with
  checkout, checkin, history and undo-checkout. It lists and creates server
  repositories, and `add_to_repository` puts a locally analyzed program (with
  its annotations) under version control. Without a server,
  `add_to_version_control` versions a program in its own local project:
  `checkin_file` makes a checkpoint, `undo_checkout` returns to the last one and
  `restore_version` rolls back to an older one.
- **Scripts.** `run_ghidra_script` runs existing Java or Python GhidraScripts in
  one transaction.
- **Documentation transfer.** `match_functions` pairs functions across two open
  databases by Ghidra's Function ID or Version Tracking hashes (only hashes unique
  on both sides). `propagate_documentation` copies names, prototypes, comments,
  labels, locals and the data types they use to the matches as one undo step.
- **capa.** `find_capabilities` runs Mandiant's capa rules on the open, already
  analyzed program and returns what each function does, with ATT&CK and MBC
  entries; `mark_capabilities` bookmarks the matches. This needs the optional
  `capa` extra and a [capa-rules](https://github.com/mandiant/capa-rules/releases)
  directory.
- **Compiler fragments.** `find_trap_functions` finds functions whose every path
  ends in a crash trap (`brk`, `ud2`), which Ghidra leaves returning so their
  callers decompile past the crash; `mark_trap_functions` marks them noreturn.
  `find_outlined_functions` finds LLVM machine-outliner fragments, named or in
  stripped AArch64 code, and `inline_outlined_functions` lets the decompiler
  paste them back into their callers.
- **Coverage.** `import_coverage` maps a drcov log (DynamoRIO, Frida or Pin tracers,
  as Lighthouse reads them) onto the program and saves it with it; `list_coverage`
  shows which functions ran, `get_coverage` which blocks, and which branches only
  ever went one way.

Opening programs without `GhidraProject` is what makes rollback, undo and save
work. `GhidraProject` holds a transaction open on every program it opens, which
makes aborts deferred, undo impossible and save fail. See
[`context/design.md`](context/design.md) for the measured behaviour.

## Requirements

- Ghidra 12.0 or newer (CI tests 12.0.3, 12.1.4 and 12.2)
- JDK 21 for Ghidra 12.0/12.1, JDK 25 for 12.2 (a JDK, not a JRE, to compile Java GhidraScripts)
- Python 3.12+ and [uv](https://docs.astral.sh/uv/)

## Install

```bash
git clone https://github.com/coffeegrind123/ghidra-mcp-next
cd ghidra-mcp-next
uv sync
```

`uv sync` installs the development tools, including capa. For a plain install
with capa: `pip install 're-mcp-ghidra[capa]'`.

## Configure (Claude Code)

```json
{
  "mcpServers": {
    "ghidra": {
      "type": "stdio",
      "command": "/path/to/ghidra-mcp-next/.venv/bin/ghidra-mcp-next",
      "env": {
        "GHIDRA_INSTALL_DIR": "/opt/ghidra_12.0.3_PUBLIC",
        "JAVA_HOME": "/opt/jdk-21"
      }
    }
  }
}
```

## Working with it

```text
open_database(file_path="/work/fw.bin", run_auto_analysis=true)  -> {database: "fw_bin"}
wait_for_analysis(database="fw_bin")
decompile_function(database="fw_bin", address="0x401000")
batch(database="fw_bin", label="name the parser", ops=[
  {"tool": "rename_function", "params": {"address": "0x401000", "new_name": "parse_packet"}},
  {"tool": "set_function_prototype", "params": {"address": "0x401000",
     "type_string": "int parse_packet(byte *buf, uint len)"}},
  {"tool": "set_comment", "params": {"address": "0x401000", "comment": "Entry of the parser",
     "comment_type": "plate"}}])
save_database(database="fw_bin")
```

```python
# execute: rename every small unnamed function, as one undo step
from ghidra.program.model.symbol import SourceType
n = 0
for f in program.getFunctionManager().getFunctions(True):
    if f.getName().startswith("FUN_") and f.getBody().getNumAddresses() < 16:
        f.setName("stub_" + f.getName()[4:], SourceType.USER_DEFINED)
        n += 1
return n
```

| Source | `open_database` arguments |
|---|---|
| A binary | `file_path="/path/bin"`: imported into `/path/ghidra_projects/` (a file name Ghidra refuses, such as `.hidden`, gets a safe project name; the open's warning names it) |
| An existing project | `file_path="/path/proj.gpr", program="/folder/prog"` (`list_project_files` lists them) |
| A Ghidra Server | `file_path="ghidra://host[:port]/repository/folder/prog"`, then `checkout_file` before editing (`list_repository_files` lists the paths) |
| Share a local one | open it, then `add_to_repository(repository="ghidra://host/repository/folder")`; `create_repository` makes a new repository |

Every tool is listed in [docs/tools.md](docs/tools.md).

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `GHIDRA_INSTALL_DIR` | auto-detected | Ghidra installation |
| `GHIDRA_MCP_SERVER_USER` / `GHIDRA_MCP_SERVER_PASSWORD` | `$USER` / unset | Ghidra Server credentials. Never accepted as tool arguments. |
| `GHIDRA_MCP_SERVER_CACERTS` | unset | CA or server certificate (.pem/.crt/.cer/.der/.jks) to trust for Ghidra Server TLS; needed on Ghidra 12.2+ for a server with a self-issued certificate |
| `GHIDRA_MCP_SERVER_TRUST_LOOPBACK` | unset | `1` accepts any certificate from a Ghidra Server on 127.0.0.1 (12.2+); only where every local account is trusted |
| `GHIDRA_MCP_SHARED_PROJECTS` | `~/.local/share/ghidra-mcp-next/shared` | Local projects bound to server repositories |
| `GHIDRA_MCP_PROJECT_LINKS_DIR` | `<tmp>/ghidra-mcp-next-<uid>/links` | Ghidra 12.1+ refuses a project path with an element starting with `.` or holding characters other than letters, digits and `.-=@ _()[]~+`; such a project directory is opened through a symlink here (the files stay in place). Must be a path Ghidra accepts, owned by this user |
| `GHIDRA_MCP_SCRIPT_DIRS` | unset | Extra GhidraScript directories (`:`-separated), searched before `~/ghidra_scripts` and Ghidra's own |
| `GHIDRA_MCP_SYMBOL_CACHE` | `~/.cache/ghidra-mcp-next/symbols` | Local symbol store for PDBs `load_pdb` downloads (only when it is given `symbol_server`) |
| `GHIDRA_MCP_DISABLE_EXECUTE` | unset | `1` removes `execute` (arbitrary Python in the server) and limits `run_ghidra_script` to scripts inside the script directories |
| `GHIDRA_MCP_CAPA_RULES` | unset | capa-rules directory that `find_capabilities` and `mark_capabilities` use when they are not given `rules_path` |
| `GHIDRA_MCP_DISABLE_BATCH` | unset | `1` removes `batch` |
| `GHIDRA_MCP_DISABLE_TOOL_SEARCH` | unset | `1` lists every tool instead of 22 plus search |
| `GHIDRA_MCP_MAX_WORKERS` | unlimited | Most databases open at once (1-8) |
| `GHIDRA_MCP_CATALOG_CACHE_DIR` | `$XDG_CACHE_HOME/re-mcp-ghidra/catalog` | Where the tool catalog is cached, so a start without a worker skips the JVM (`tools/list` about 1 s instead of 10). Point it at a writable directory in a sandbox |
| `GHIDRA_MCP_CATALOG_CACHE` | on | `0` always reads the catalog from a worker |
| `GHIDRA_MCP_LOG_LEVEL` / `GHIDRA_MCP_LOG_DIR` | `WARNING` / unset | Logging |
| `RE_MCP_LOG_DIR` | unset | Directory for each worker's stderr log |
| `GHIDRA_MCP_STALL_DUMP_S` | unset | Diagnosis: when one tool call runs this many seconds, the worker writes every Python and Java thread's stack to its stderr log |

`execute` and `run_ghidra_script` run arbitrary code with the server's
privileges. The server listens on stdio by default; `serve` binds HTTP to
`127.0.0.1` with a bearer token.

## Development

```bash
uv run ruff check packages tests && uv run ruff format --check packages tests
uv run pytest                                        # unit tests; live ones skip
GHIDRA_INSTALL_DIR=/opt/ghidra uv run pytest tests/live   # against real Ghidra
GHIDRA_INSTALL_DIR=/opt/ghidra uv run python scripts/gen_tools_doc.py
```

`tests/live` drives the real server through MCP: transactions, rollback, undo,
save and reopen, scripts, and a throwaway Ghidra Server for version control.

## License

Dual-licensed under the [MIT License](LICENSES/MIT.txt) and
[Apache License 2.0](LICENSES/Apache-2.0.txt), as upstream.

© 2026 Joe T. Sylve, Ph.D. (upstream re-mcp) and ghidra-mcp-next contributors.

*Ghidra is developed by the NSA. This project is not affiliated with or endorsed
by the NSA.*
