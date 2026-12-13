# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Files inside container files, through Ghidra's file systems (FSRLs).

Ghidra reads zips and APKs, fat Mach-Os, dyld shared caches, tars, cpio and
many firmware formats as file systems; a file inside one has an FSRL that
``ProgramLoader`` imports like a path (measured on 12.2: a dylib from a
DriverKit dyld cache, a zip member, and one slice of a fat .so inside a zip).
Member paths are documented in :mod:`re_mcp_ghidra.member_paths`.
"""

from __future__ import annotations

import hashlib

from re_mcp_ghidra import member_paths
from re_mcp_ghidra.exceptions import GhidraError

_HASH_CHUNK = 1 << 20
# FAT_MAGIC as stored (big-endian); Java class files share it, the probe tells them apart.
_FAT_MAGIC = bytes.fromhex("cafebabe")


def _service():
    from ghidra.formats.gfilesystem import FileSystemService  # noqa: PLC0415

    return FileSystemService.getInstance()


def _monitor():
    from ghidra.util.task import TaskMonitor  # noqa: PLC0415

    return TaskMonitor.DUMMY


def local_fsrl(path: str):
    """The FSRL of a file on this machine."""
    from java.io import File  # noqa: PLC0415

    return _service().getLocalFSRL(File(path))


def container_type(path: str, member: str = "") -> str:
    """The file-system type of *path* (or its *member*) when it is a container, else ""."""
    fsrl = resolve(path, member) if member else local_fsrl(path)
    ref = _service().probeFileForFilesystem(fsrl, _monitor(), None)
    if ref is None:
        return ""
    try:
        return str(ref.getFilesystem().getFSRL().getProtocol())
    finally:
        ref.close()


def _open_fs(fsrl, what: str):
    """A FileSystemRef for the container at *fsrl*; raises NotAContainer."""
    ref = _service().probeFileForFilesystem(fsrl, _monitor(), None)
    if ref is None:
        raise GhidraError(
            f"{what} is not a container Ghidra can open (zip, APK, fat Mach-O, dyld "
            "shared cache, tar, cpio, firmware image, ...); open it without member.",
            error_type="NotAContainer",
        )
    return ref


def resolve(path: str, member: str):
    """The FSRL of *member* inside the file at *path*.

    Raises NotAContainer when a level is not a container, NotFound when a
    segment names nothing (or a directory) in its container.
    """
    fsrl = local_fsrl(path)
    what = path
    for seg in member_paths.segments(member):
        ref = _open_fs(fsrl, what)
        try:
            found = ref.getFilesystem().lookup(seg)
            if found is None or found.isDirectory():
                raise GhidraError(
                    f"No file {seg} in {what} ({'a directory' if found else 'not found'}). "
                    "list_container_files shows its files.",
                    error_type="NotFound",
                )
            fsrl = found.getFSRL()
        finally:
            ref.close()
        what = f"{what}|{seg}"
    return fsrl


def byte_provider(fsrl):
    """A ByteProvider over the file at *fsrl*; the caller closes it."""
    return _service().getByteProvider(fsrl, True, _monitor())


def sha256(fsrl) -> str:
    """SHA-256 of the file at *fsrl*, lowercase hex."""
    digest = hashlib.sha256()
    provider = byte_provider(fsrl)
    try:
        length = provider.length()
        offset = 0
        while offset < length:
            n = min(_HASH_CHUNK, length - offset)
            digest.update(bytes(provider.readBytes(offset, n)))
            offset += n
    finally:
        provider.close()
    return digest.hexdigest()


def head(fsrl, limit: int, magic: bytes = b"") -> bytes | None:
    """The whole file at *fsrl* if it starts with *magic* and is at most *limit* bytes."""
    provider = byte_provider(fsrl)
    try:
        length = provider.length()
        if length > limit or length < len(magic):
            return None
        if magic and bytes(provider.readBytes(0, len(magic))) != magic:
            return None
        return bytes(provider.readBytes(0, length))
    finally:
        provider.close()


def list_files(path: str, inside: str = "", limit: int = 1000) -> dict:
    """The files in the container at *path* (or in its member *inside*).

    Returns {file_path, inside, container_type, files: [{member, size}],
    count, truncated}; each member string opens with open_database(member=).
    """
    if inside:
        fsrl = resolve(path, inside)
        what, prefix = f"{path}|{member_paths.normalize(inside)}", member_paths.normalize(inside)
    else:
        fsrl = local_fsrl(path)
        what, prefix = path, ""
    ref = _open_fs(fsrl, what)
    try:
        fs = ref.getFilesystem()
        files: list[dict] = []
        count = 0
        pending = [None]
        while pending:
            for f in fs.getListing(pending.pop()):
                if f.isDirectory():
                    pending.append(f)
                    continue
                count += 1
                if len(files) < limit:
                    path_in = str(f.getPath())
                    files.append(
                        {
                            "member": f"{prefix}{member_paths.SEPARATOR}{path_in}"
                            if prefix
                            else path_in,
                            "size": int(f.getLength()),
                        }
                    )
        files.sort(key=lambda x: x["member"])
        return {
            "file_path": path,
            "inside": prefix,
            "container_type": str(fs.getFSRL().getProtocol()),
            "files": files,
            "count": count,
            "truncated": count > len(files),
        }
    finally:
        ref.close()


def slices_note(fsrl, loaded: str, member: str = "") -> str:
    """A warning naming the other slices when *fsrl* is a fat Mach-O, else "".

    *member* is the fat file's own member path when it sits in a container, so
    the suggested member reaches the slice through it.

    Ghidra's Mach-O loader reads a fat file itself and takes the first
    preferred slice (x86_64 before arm64) without saying so.
    """
    provider = byte_provider(fsrl)
    try:
        magic = bytes(provider.readBytes(0, 4)) if provider.length() >= 4 else b""
    finally:
        provider.close()
    if magic != _FAT_MAGIC:
        return ""
    ref = _service().probeFileForFilesystem(fsrl, _monitor(), None)
    if ref is None:
        return ""
    try:
        fs = ref.getFilesystem()
        if str(fs.getFSRL().getProtocol()) != "universalbinary":
            return ""
        names = sorted(str(f.getPath()) for f in fs.getListing(None) if not f.isDirectory())
    finally:
        ref.close()
    prefix = member_paths.normalize(member) + member_paths.SEPARATOR if member else ""
    others = member_paths.other_slices(names, loaded)
    return (
        f"This is a universal (fat) Mach-O with slices {', '.join(names)}; Ghidra loaded "
        f"one as {loaded}. To open another, pass member set to its slice"
        + (f' (e.g. member="{prefix}{others[0]}")' if others else "")
        + "."
    )
