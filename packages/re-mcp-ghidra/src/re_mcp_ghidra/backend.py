# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Ghidra backend for re-mcp."""

from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal

from fastmcp.server.context import Context
from pydantic import Field
from re_mcp.backend import BackendInfo

from re_mcp_ghidra import find_ghidra_dir, member_paths, project_paths
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.server_url import GHIDRA_URL_SCHEME, parse_server_url
from re_mcp_ghidra.transforms import MANAGEMENT_TOOLS, PINNED_TOOLS

INSTRUCTIONS = """\
Headless Ghidra 12 for reverse engineering native binaries.

Start: open_database(file_path) imports a binary into <dir>/ghidra_projects/ \
(the directory must be writable); for an existing project pass the .gpr as \
file_path plus program (list_project_files shows the paths). It returns at once: \
call wait_for_analysis(database) before anything else. Every other tool takes \
database (the id open_database returned). A firmware tree or a program with its \
libraries: import_directory imports a directory into one project and links each \
program to its libraries; open its programs with the .gpr, several at once. A \
file inside an APK, zip, fat Mach-O or dyld shared cache: open_database(file_path=\
<container>, member=<path>); list_container_files shows the paths.

Work loop: read (decompile_function, get_function, get_xrefs_to, list_strings, \
find_code_by_string) -> plan -> ONE batch per coherent change (renames, \
prototypes, comments, struct edits), with a label -> re-read to check -> \
save_database. Use execute (Python 3 against the Ghidra API and every tool) for \
loops, computed edits, or reads no tool covers; read_only=true for pure reads.

batch and execute are atomic: each runs in ONE transaction; if anything fails \
NOTHING changes, and the error names the failing op. A success is one undo step \
"MCP: <label>" (undo removes it). Later ops can use earlier results: "$0.start", \
"name_${1.address}". Pass if_revision (the revision from your last result) to \
refuse to act on a program that changed (TargetChanged); pass operation_id on \
writes so a retry never applies twice.

Finding tools: about 20 tools are listed; ~110 more are found with \
search_tools("struct|enum") and called through call, batch or execute. \
get_schema(tools=[...]) gives parameters. ghidra://api/tools.pyi has every tool \
as a typed Python signature with its documentation.

Addresses: "0x401000", zero-padded "00401000" (hex, as Ghidra prints them), \
digits without a leading 0 are decimal ("4198400"), or a symbol name ("main"; \
a name spelled like hex, "dead", wins over the number unless written "0xdead"). \
Paginated results have items, total, offset, limit, has_more.

Names: analysis-created names (FUN_, DAT_, LAB_) are SourceType.DEFAULT; \
any rename replaces them with a USER_DEFINED name.

Saving: nothing reaches disk until save_database (close_database saves by \
default). A versioned (Ghidra Server) file must be checked out before it can \
be saved.

Errors are tool errors with error_type: NotFound, InvalidAddress, \
InvalidArguments (fix the params; get_schema), TargetChanged (re-read, retry \
with the new revision), RolledBack, TimeoutError, ScriptError (line and stdout \
included), NoDatabase (open one first).
"""

API_STUB_HEADER = '''"""ghidra-mcp-next tool API.

Each def below is one tool. The same signature is what:
  - a batch op takes: {"tool": "<name>", "params": {...}}  (database is passed to batch)
  - execute calls:    tools.<name>(**params) -> dict

Inside execute you also have: program / currentProgram (ghidra.program.model.listing.Program),
flat (ghidra.program.flatapi.FlatProgramAPI), monitor, toAddr(int|str), decompile(func_or_addr)
-> str, print() (captured as stdout), and any import from the ghidra and java packages, e.g.
    from ghidra.program.model.symbol import SourceType
    fm = program.getFunctionManager()
    for f in fm.getFunctions(True):
        if f.getName().startswith("FUN_") and f.getBody().getNumAddresses() < 16:
            f.setName("thunk_" + f.getName()[4:], SourceType.USER_DEFINED)
    return fm.getFunctionCount()
"""
'''


if TYPE_CHECKING:
    from fastmcp import FastMCP
    from re_mcp.transforms import ToolTransform
    from re_mcp.worker_provider import WorkerPoolProvider


class GhidraBackend:
    """Ghidra backend implementation."""

    @staticmethod
    def info() -> BackendInfo:
        return BackendInfo(
            name="ghidra",
            display_name="Ghidra",
            uri_scheme="ghidra",
            worker_module="re_mcp_ghidra.server",
            pinned_tools=PINNED_TOOLS,
            management_tools=MANAGEMENT_TOOLS,
            env_prefix="GHIDRA_MCP_",
            state_dir_name="re-mcp-ghidra",
        )

    @staticmethod
    def catalog_fingerprint() -> str:
        """The Ghidra install the worker would run, for the catalog cache key.

        Switching installs (or upgrading one in place) re-reads the catalog from
        a worker, which also proves the new install starts.
        """
        ghidra_dir = find_ghidra_dir()
        if ghidra_dir is None:
            return "ghidra=none"
        props = Path(ghidra_dir) / "Ghidra" / "application.properties"
        digest = hashlib.sha256(props.read_bytes()).hexdigest() if props.is_file() else "none"
        return f"ghidra={os.path.realpath(ghidra_dir)}:{digest}"

    @staticmethod
    def build_instructions(transform: ToolTransform) -> str:
        # Claude Code keeps only the first 4,096 characters; tests enforce it.
        disabled = [
            name
            for name, on in (("execute", transform.has_execute), ("batch", transform.has_batch))
            if not on
        ]
        if not disabled:
            return INSTRUCTIONS
        note = f"\nDisabled on this server: {', '.join(disabled)}.\n"
        if not transform.has_execute:
            note += "run_ghidra_script runs only scripts in the script directories.\n"
        return INSTRUCTIONS + note

    @staticmethod
    def api_stub_header() -> str:
        return API_STUB_HEADER

    @staticmethod
    def register_management_tools(mcp: FastMCP, pool: WorkerPoolProvider) -> None:
        @mcp.tool(annotations={"title": "Open Database"})
        async def open_database(
            file_path: Annotated[
                str,
                Field(
                    description=(
                        "A binary to import (into <its dir>/ghidra_projects/, which must "
                        "be writable); an existing project's .gpr file (then set "
                        "program); or a Ghidra Server program URL "
                        "ghidra://host[:port]/repository/folder/program (credentials from "
                        "GHIDRA_MCP_SERVER_USER / GHIDRA_MCP_SERVER_PASSWORD). "
                        'Example: "/work/fw/server.dll"'
                    )
                ),
            ],
            run_auto_analysis: Annotated[
                bool,
                Field(
                    description=(
                        "Run Ghidra's full auto-analysis after opening. Use true for a "
                        "fresh import; an already analyzed program does not need it. "
                        "Example: true"
                    )
                ),
            ] = False,
            analysis_timeout_s: Annotated[
                float,
                Field(
                    ge=0,
                    allow_inf_nan=False,
                    description=(
                        "With run_auto_analysis: ask analysis to stop after this many "
                        "seconds. The database is still ready, partly analyzed and not "
                        "marked analyzed, and wait_for_analysis warns. 0 uses "
                        "GHIDRA_MCP_ANALYSIS_TIMEOUT_S, or no deadline. Example: 900"
                    ),
                ),
            ] = 0,
            keep_open: Annotated[
                bool,
                Field(
                    description=(
                        "Keep this session's other databases open; false closes them "
                        "first. Example: true"
                    )
                ),
            ] = True,
            database_id: Annotated[
                str,
                Field(
                    description=(
                        "Choose the id instead of deriving it from the file name; must "
                        'match [a-z][a-z0-9_]{0,31}. Example: "srv"'
                    )
                ),
            ] = "",
            force_new: Annotated[
                bool,
                Field(
                    description=(
                        "DESTRUCTIVE: delete the binary's existing project and all its "
                        "analysis and annotations, then re-import. Example: false"
                    )
                ),
            ] = False,
            language: Annotated[
                str,
                Field(
                    description=(
                        "Ghidra language id when auto-detection fails (list_targets "
                        'shows them). Example: "ARM:LE:32:v8"'
                    )
                ),
            ] = "",
            compiler_spec: Annotated[
                str,
                Field(description=('Compiler spec id for language. Example: "gcc" or "windows"')),
            ] = "",
            program: Annotated[
                str,
                Field(
                    description=(
                        "With a .gpr file_path: the program's path inside the project "
                        '(list_project_files shows them). Example: "/firmware/app.bin"'
                    )
                ),
            ] = "",
            loader: Annotated[
                str,
                Field(
                    description=(
                        "Import with this loader instead of the detected one, by class or "
                        "display name; BinaryLoader (Raw Binary) loads any file as "
                        "flat bytes and needs language. A loader that cannot load the "
                        'file is refused with the ones that can. Example: "BinaryLoader"'
                    )
                ),
            ] = "",
            loader_options: Annotated[
                dict[str, str],
                Field(
                    description=(
                        "Loader options for a new import, by display name or headless "
                        "argument; an unknown name or bad value is refused with the "
                        "loader's options. Raw Binary: Base Address, File Offset, Length, "
                        "Block Name. Example: "
                        '{"Base Address": "0x8000000", "File Offset": "0x200"}'
                    ),
                    examples=[{"Base Address": "0x8000000", "File Offset": "0x200"}],
                ),
            ] = {},  # noqa: B006
            member: Annotated[
                str,
                Field(
                    description=(
                        "Import this file from inside file_path, a container (zip, APK, "
                        "fat Mach-O, dyld shared cache, tar, firmware image), into the "
                        "container's project; list_container_files shows the files. "
                        "'|' joins levels: a slice of a fat library inside a zip. "
                        'Example: "/lib/arm64-v8a/libnative.so"'
                    )
                ),
            ] = "",
        ) -> dict:
            """Open a binary, a file inside a container, or a program in a Ghidra project.

            Start every session here. Returns at once with {status: "opening",
            database, file_path, opening: true}; call wait_for_analysis(database)
            before any other tool. Re-opening an open program returns its existing
            database id. A fat Mach-O opened whole loads one slice and warns which;
            member picks another.
            """
            extra = {
                k: v
                for k, v in {
                    "language": language,
                    "compiler_spec": compiler_spec,
                    "program": program,
                    "loader": loader,
                    "loader_options": loader_options,
                    "member": member_paths.normalize(member) if member else "",
                }.items()
                if v is not None and v != "" and v != {}
            }

            return await pool.open_database(
                file_path,
                run_auto_analysis,
                database_id,
                keep_open,
                force_new,
                analysis_timeout_s=analysis_timeout_s,
                **extra,
            )

        @mcp.tool(annotations={"title": "Import Directory"})
        async def import_directory(
            directory: Annotated[
                str,
                Field(
                    description=(
                        "Directory whose files to import (a firmware root, or a program "
                        'with its libraries). Example: "/work/fw/rootfs"'
                    )
                ),
            ],
            project: Annotated[
                str,
                Field(
                    description=(
                        "The project's .gpr file, created if missing; empty uses "
                        "<directory>/ghidra_projects/<directory name>.gpr. Example: "
                        '"/work/fw/ghidra_projects/rootfs.gpr"'
                    )
                ),
            ] = "",
            recursive: Annotated[
                bool,
                Field(
                    description=("Include subdirectories, kept as project folders. Example: true")
                ),
            ] = True,
            link_libraries: Annotated[
                bool,
                Field(
                    description=(
                        "Link every program's imported libraries to the project's programs "
                        "of that name (file name, symlink name or ELF SONAME). Example: true"
                    )
                ),
            ] = True,
            language: Annotated[
                str,
                Field(
                    description=(
                        "Ghidra language id for every file, when detection fails (raw "
                        'firmware). Example: "ARM:LE:32:v8"'
                    )
                ),
            ] = "",
            compiler_spec: Annotated[
                str, Field(description='Compiler spec id for language. Example: "gcc"')
            ] = "",
            loader_options: Annotated[
                dict[str, str],
                Field(
                    description=(
                        "Loader options for every file, as open_database takes them. "
                        'Example: {"Image Base": "0x10000"}'
                    )
                ),
            ] = {},  # noqa: B006
            max_files: Annotated[
                int,
                Field(
                    ge=1,
                    description=("Refuse a directory with more files than this. Example: 2000"),
                ),
            ] = 2000,
            time_limit_s: Annotated[
                float,
                Field(
                    ge=0,
                    allow_inf_nan=False,
                    description=(
                        "Stop starting new imports after this many seconds (the rest are "
                        "listed as failed; run again to continue). 0: no limit. Example: 600"
                    ),
                ),
            ] = 0,
            ctx: Context | None = None,
        ) -> dict:
            """Import every program in a directory into one project and link libraries.

            Use for a firmware root filesystem or an executable with its
            libraries, so imports can be followed into the library that exports
            them (list_imports library_program, resolve_import). No analysis
            runs: open programs with open_database(file_path=<project>,
            program=<path>, run_auto_analysis=true). Files already in the
            project are kept (changed: true when the file differs) and linking
            reruns over the whole project, so running it again after adding
            files links them too. Only files in the directory are imported;
            libraries are never taken from this machine. Returns {project,
            imported, existing, skipped, failed, links, already_linked,
            unresolved, ambiguous, unsaved, <list>_count, truncated, seconds}.
            """
            from re_mcp.transforms import run_with_heartbeat  # noqa: PLC0415

            directory = os.path.realpath(os.path.expanduser(directory))
            if not os.path.isdir(directory):
                raise GhidraError(f"Not a directory: {directory}", error_type="FileNotFoundError")
            if project:
                gpr = os.path.realpath(os.path.expanduser(project))
                if not gpr.endswith(_PROJECT_EXT):
                    raise GhidraError(
                        f"project must be a .gpr path, got {project!r}",
                        error_type="InvalidArgument",
                    )
            else:
                name = os.path.basename(directory) or "root"
                gpr = os.path.join(directory, _PROJECT_SUBDIR, name + _PROJECT_EXT)
            project_dir = os.path.dirname(gpr)
            project_name = os.path.basename(gpr)[: -len(_PROJECT_EXT)]
            if not _plain_name(project_name):
                raise GhidraError(
                    f"Ghidra refuses {project_name!r} as a project name; pass project with a "
                    "name of letters, digits and .-=@ _()[]~+ (not starting with '.').",
                    error_type="InvalidArgument",
                )
            args = {
                "directory": directory,
                "project_dir": project_dir,
                "project_name": project_name,
                "recursive": recursive,
                "link": link_libraries,
                "language": language,
                "compiler_spec": compiler_spec,
                "loader_options": loader_options,
                "max_files": max_files,
                "time_limit_s": time_limit_s,
            }
            key = GhidraBackend.host_key(gpr)
            task = asyncio.create_task(
                pool.call_on_host(key, "_import_directory", args, label="import")
            )
            await run_with_heartbeat(task, ctx)
            return task.result()

        @mcp.tool(annotations={"title": "List Container Files", "readOnlyHint": True})
        async def list_container_files(
            file_path: Annotated[
                str,
                Field(
                    description=(
                        "A container file: zip, APK, IPA, fat Mach-O, dyld shared cache, "
                        "tar, cpio, or a firmware image Ghidra reads. "
                        'Example: "/work/app.apk"'
                    )
                ),
            ],
            inside: Annotated[
                str,
                Field(
                    description=(
                        "List the files of this member instead, when it is a container "
                        "itself (a fat library inside a zip). "
                        'Example: "/lib/libfoo.dylib"'
                    )
                ),
            ] = "",
            limit: Annotated[
                int,
                Field(
                    ge=1,
                    le=100000,
                    description="Most files to return, by path. Example: 1000",
                ),
            ] = 1000,
        ) -> dict:
            """List the files inside a container, to open one with open_database(member=).

            Use when a binary comes packed: an APK's native libraries, one dylib
            of a dyld shared cache, the slices of a fat Mach-O. Returns
            {file_path, inside, container_type, files: [{member, size}], count,
            truncated}; size is -1 where the container does not record it. Fails
            with NotAContainer for a file Ghidra cannot open as a container.
            """
            path = os.path.realpath(os.path.expanduser(file_path))
            if not os.path.isfile(path):
                raise GhidraError(f"File not found: {path}", error_type="FileNotFoundError")
            key = GhidraBackend.host_key(path)
            if key is None:
                raise GhidraError(
                    f"Ghidra refuses the project name for {path}.", error_type="InvalidArgument"
                )
            args = {
                "file_path": path,
                "inside": member_paths.normalize(inside) if inside else "",
                "limit": limit,
            }
            return await pool.call_on_host(key, "_list_container", args, label="list")

        @mcp.tool(annotations={"title": "List Project Files", "readOnlyHint": True})
        def list_project_files(
            project: Annotated[
                str,
                Field(
                    description=(
                        "Path to the project's .gpr file. "
                        'Example: "/home/me/ghidra_projects/fw.gpr"'
                    )
                ),
            ],
        ) -> dict:
            """List the folders and files stored in an existing Ghidra project.

            Use before open_database(file_path=<project>, program=<path>) to find
            the program path. Reads the project's index directly, so it works
            without opening anything and while no database is open.

            Returns ``{"project", "folders": ["/", "/drivers"], "files":
            ["/server.dll", "/drivers/usb.sys"]}``. For a shared (Ghidra Server)
            project, server files that were never checked out are not listed.

            """
            from re_mcp_ghidra.project_index import (  # noqa: PLC0415
                list_project_files as _list,
            )

            return _list(project)

        _register_repository_tools(mcp)

        from re_mcp_ghidra.matching import register_matching_tools  # noqa: PLC0415

        register_matching_tools(mcp, pool)

    @staticmethod
    def register_prompts(mcp: FastMCP) -> None:
        from re_mcp_ghidra.prompts import register_all  # noqa: PLC0415

        register_all(mcp)

    @staticmethod
    def canonical_path(file_path: str, **kwargs: object) -> str:
        if file_path.startswith(GHIDRA_URL_SCHEME):
            return file_path.rstrip("/")
        # One worker per program: a project file plus the program inside it.
        # Path("/p/x.gpr:/dir/app").stem is "app", which becomes the database id.
        path = os.path.realpath(os.path.expanduser(file_path))
        program = str(kwargs.get("program") or "")
        if path.endswith(".gpr") and program:
            return f"{path}:{program if program.startswith('/') else '/' + program}"
        # A member is a program of its own: "/w/app.apk|/lib/x86/libfoo.so" (stem libfoo).
        member = str(kwargs.get("member") or "")
        if member:
            return f"{path}{member_paths.SEPARATOR}{member_paths.normalize(member)}"
        return path

    @staticmethod
    def host_key(file_path: str, **kwargs: object) -> str | None:
        # The project the worker will lock, keyed as session._shared_project keys it.
        if file_path.startswith(GHIDRA_URL_SCHEME):
            try:
                return "server:" + parse_server_url(file_path).key
            except GhidraError:
                return None
        path = os.path.realpath(os.path.expanduser(file_path))
        if path.endswith(_PROJECT_EXT):
            return os.path.join(os.path.dirname(path), os.path.basename(path)[: -len(_PROJECT_EXT)])
        project_dir = os.path.realpath(os.path.join(os.path.dirname(path), _PROJECT_SUBDIR))
        try:
            name, _ = project_paths.project_name(os.path.basename(path), accepts=_plain_name)
        except GhidraError:
            return None
        return os.path.join(project_dir, name)

    @staticmethod
    def list_targets() -> dict:
        ghidra_dir = find_ghidra_dir()
        if ghidra_dir is None:
            raise GhidraError("Ghidra installation not found", error_type="NotFound")
        return _list_ghidra_targets(ghidra_dir)


_PROJECT_EXT = ".gpr"
_PROJECT_SUBDIR = "ghidra_projects"
_NAME_SYMBOLS = frozenset(".-=@ _()[]~+")


def _plain_name(name: str) -> bool:
    """Ghidra's project-name rule (NamingUtilities) without loading Ghidra.

    The supervisor never starts a JVM; a name this rejects but Ghidra accepts
    only costs the program its shared worker, never a wrong project.
    """
    return (
        bool(name)
        and not name.startswith(".")
        and all((c.isascii() and c.isalnum()) or c in _NAME_SYMBOLS for c in name)
    )


def _list_ghidra_targets(ghidra_dir: str) -> dict:
    """List available Ghidra languages and compiler specs from .ldefs files."""
    import xml.etree.ElementTree as ET  # noqa: PLC0415

    languages: list[dict[str, str]] = []
    processors_dir = os.path.join(ghidra_dir, "Ghidra", "Processors")

    if not os.path.isdir(processors_dir):
        return {"languages": [], "processors_dir": processors_dir}

    for proc_name in sorted(os.listdir(processors_dir)):
        ldefs_dir = os.path.join(processors_dir, proc_name, "data", "languages")
        if not os.path.isdir(ldefs_dir):
            continue
        for fname in sorted(os.listdir(ldefs_dir)):
            if not fname.endswith(".ldefs"):
                continue
            try:
                tree = ET.parse(os.path.join(ldefs_dir, fname))
                for lang_elem in tree.findall(".//language"):
                    lang_id = lang_elem.get("id", "")
                    lang_desc = ""
                    desc_elem = lang_elem.find("description")
                    if desc_elem is not None and desc_elem.text:
                        lang_desc = desc_elem.text.strip()
                    compiler_specs = []
                    for cspec in lang_elem.findall("compiler"):
                        cs_id = cspec.get("id", "")
                        cs_name = cspec.get("name", "")
                        if cs_id:
                            compiler_specs.append({"id": cs_id, "name": cs_name})
                    if lang_id:
                        entry: dict[str, Any] = {
                            "id": lang_id,
                            "processor": lang_elem.get("processor", ""),
                            "endian": lang_elem.get("endian", ""),
                            "size": lang_elem.get("size", ""),
                            "variant": lang_elem.get("variant", ""),
                            "description": lang_desc,
                        }
                        if compiler_specs:
                            entry["compiler_specs"] = compiler_specs
                        languages.append(entry)
            except ET.ParseError:
                continue

    return {"languages": languages}


_SERVER_ADDRESS = Annotated[
    str,
    Field(
        description=(
            "Ghidra Server as host[:port] (default port 13100); credentials come from "
            'GHIDRA_MCP_SERVER_USER / GHIDRA_MCP_SERVER_PASSWORD. Example: "re-server:13100"'
        )
    ),
]


def _register_repository_tools(mcp: FastMCP) -> None:
    """Ghidra Server repository tools.

    They need no open database, so they live on the supervisor; each call runs
    a short-lived JVM (re_mcp_ghidra.server_admin), taking several seconds.
    """
    from re_mcp_ghidra.server_admin import run_admin  # noqa: PLC0415

    @mcp.tool(annotations={"title": "List Repositories", "readOnlyHint": True})
    async def list_repositories(server: _SERVER_ADDRESS) -> dict:
        """List the repositories on a Ghidra Server that the configured user can see.

        Use before opening a server program or adding one, to find the repository
        name. Takes several seconds (it starts a JVM). Returns {server,
        repositories: [names]}.
        """
        return await run_admin("list-repositories", server)

    @mcp.tool(annotations={"title": "Create Repository"})
    async def create_repository(
        server: _SERVER_ADDRESS,
        name: Annotated[
            str,
            Field(description='New repository name. Example: "firmware"'),
        ],
    ) -> dict:
        """Create a repository on a Ghidra Server; the configured user becomes its admin.

        Use to give a new binary a shared home, then add_to_repository to put a
        program in it. Fails with AlreadyExists if the name is taken. Returns
        {server, repository, url, repositories}.
        """
        return await run_admin("create-repository", server, name)

    @mcp.tool(annotations={"title": "List Repository Files", "readOnlyHint": True})
    async def list_repository_files(
        repository: Annotated[
            str,
            Field(
                description=(
                    "Repository URL, optionally with a folder to start from. "
                    'Example: "ghidra://re-server/firmware" or '
                    '"ghidra://re-server/firmware/v2"'
                )
            ),
        ],
    ) -> dict:
        """List every folder and versioned file in a Ghidra Server repository.

        Use to find the program path for open_database(file_path="ghidra://...").
        Takes several seconds (it starts a JVM). Returns {repository, folders,
        files: [{path, version, content_type}]}.
        """
        return await run_admin("list-files", repository)

    @mcp.tool(annotations={"title": "List Server Users", "readOnlyHint": True})
    async def list_server_users(server: _SERVER_ADDRESS) -> dict:
        """List the user accounts on a Ghidra Server.

        Use before set_repository_permission to get exact user names. Needs a
        server admin; otherwise fails with an access error. Returns {server,
        users: [names]}.
        """
        return await run_admin("list-users", server)

    @mcp.tool(annotations={"title": "Set Repository Permission", "destructiveHint": True})
    async def set_repository_permission(
        repository: Annotated[
            str,
            Field(description='Repository URL. Example: "ghidra://re-server/firmware"'),
        ],
        user: Annotated[str, Field(description='Server user name. Example: "alice"')],
        access: Annotated[
            Literal["read_only", "write", "admin", "none"],
            Field(description='Access to grant; none removes the user. Example: "write"'),
        ],
    ) -> dict:
        """Grant, change or remove one user's access to a repository.

        Other users keep their access (the change is merged into the list, which
        Ghidra otherwise replaces whole). Refuses to remove the last admin. Needs
        repository admin. Returns {acl: [{user, access}]}, the full list after
        the change.
        """
        return await run_admin("set-permission", repository, user, access)

    @mcp.tool(annotations={"title": "List Repository Checkouts", "readOnlyHint": True})
    async def list_repository_checkouts(
        repository: Annotated[
            str,
            Field(
                description=(
                    "Repository URL, optionally with a folder to start from. "
                    'Example: "ghidra://re-server/firmware"'
                )
            ),
        ],
    ) -> dict:
        """List every checkout in a repository (or folder), by anyone.

        Walks the server itself, so it sees files never opened locally. Use to
        find who holds a file, or a stale checkout to terminate. Returns
        {checkouts: [{path, checkout_id, user, version, exclusive, date,
        project}]}.
        """
        return await run_admin("list-checkouts", repository)

    @mcp.tool(annotations={"title": "Terminate Checkout", "destructiveHint": True})
    async def terminate_checkout(
        program: Annotated[
            str,
            Field(description='Program URL. Example: "ghidra://re-server/firmware/app.bin"'),
        ],
        checkout_id: Annotated[
            int,
            Field(description="Checkout id from list_repository_checkouts. Example: 12"),
        ],
    ) -> dict:
        """End someone's checkout of a file on the server (admin cleanup).

        DESTRUCTIVE for the holder: their un-checked-in work can no longer be
        checked in. For your own checkout of an open program use undo_checkout
        instead. The id is required. Returns {path, terminated}.
        """
        return await run_admin("terminate-checkout", program, str(checkout_id))
