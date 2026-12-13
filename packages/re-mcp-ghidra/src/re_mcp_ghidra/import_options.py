# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Choose the loader and check loader options before an import.

ProgramLoader.Builder takes loader arguments by their headless form
(``-loader-baseAddr``) and drops any it does not know with a log warning only
(measured on 12.2: "Base Address" and "Base Adress" were both accepted and the
raw blob still loaded at 0). So the options are resolved here against the
loader Ghidra will use for this file, by display name ("Base Address") or
argument ("-loader-baseAddr", "baseAddr"), each value parsed as that option
parses it, and anything unknown or unparsable is refused with the valid names.

The load spec is chosen as ProgramLoader chooses it (LcsHintLoadSpecChooser with
a language, else the first preferred), and the loader found is passed to the
import, so the options checked are the options used.
"""

from __future__ import annotations

from dataclasses import dataclass

from re_mcp_ghidra.exceptions import GhidraError

_ARG_PREFIX = "-loader-"


@dataclass
class ImportChoice:
    loader_class: object  # java.lang.Class of the Loader
    loader_name: str
    args: list[tuple[str, str]]


def _key(text: str) -> str:
    return text.strip().lower()


def _option_keys(option) -> set[str]:
    keys = {_key(str(option.getName()))}
    arg = option.getArg()
    if arg is not None:
        arg = str(arg)
        keys.add(_key(arg))
        keys.add(_key(arg.lstrip("-")))
        if arg.startswith(_ARG_PREFIX):
            keys.add(_key(arg[len(_ARG_PREFIX) :]))
    return keys


def _describe(option) -> str:
    arg = option.getArg()
    shown = f"{option.getName()} ({arg})" if arg is not None else str(option.getName())
    return f"{shown} = {option.getValue()}"


def _address_factory(spec, language: str):
    from ghidra.program.model.lang import LanguageID  # noqa: PLC0415
    from ghidra.program.util import DefaultLanguageService  # noqa: PLC0415

    service = DefaultLanguageService.getLanguageService()
    if language:
        return service.getLanguage(LanguageID(language)).getAddressFactory()
    pair = spec.getLanguageCompilerSpec()
    if pair is None:
        return None
    return service.getLanguage(pair.languageID).getAddressFactory()


def _choose_spec(loader_map, language: str, compiler_spec: str):
    from ghidra.app.util.importer import (  # noqa: PLC0415
        LcsHintLoadSpecChooser,
        LoadSpecChooser,
    )
    from ghidra.program.model.lang import CompilerSpecID, LanguageID  # noqa: PLC0415

    if language:
        cspec = CompilerSpecID(compiler_spec) if compiler_spec else None
        return LcsHintLoadSpecChooser(LanguageID(language), cspec).choose(loader_map)
    return LoadSpecChooser.CHOOSE_THE_FIRST_PREFERRED.choose(loader_map)


def resolve(
    path: str,
    loader: str,
    options: dict[str, str],
    language: str,
    compiler_spec: str,
    source=None,
) -> ImportChoice:
    """The loader to import *path* with and its checked ``(arg, value)`` pairs.

    *source* is the FSRL of the file to import when it is a container's
    member rather than *path* itself.
    """
    from ghidra.app.util.bin import FileByteProvider  # noqa: PLC0415
    from ghidra.app.util.opinion import LoaderService  # noqa: PLC0415
    from java.io import File  # noqa: PLC0415
    from java.nio.file import AccessMode  # noqa: PLC0415

    if source is not None:
        from re_mcp_ghidra import containers  # noqa: PLC0415

        provider = containers.byte_provider(source)
    else:
        provider = FileByteProvider(File(path), None, AccessMode.READ)
    try:
        everything = LoaderService.getSupportedLoadSpecs(provider, LoaderService.ACCEPT_ALL)
        available = list(everything.keySet())
        if loader:
            wanted = _key(loader)
            matches = [
                ld
                for ld in available
                if wanted in (_key(ld.getClass().getSimpleName()), _key(ld.getName()))
            ]
            if not matches:
                names = ", ".join(
                    f"{ld.getClass().getSimpleName()} ({ld.getName()})" for ld in available
                )
                raise GhidraError(
                    f"Loader {loader!r} cannot load this file. Loaders that can: {names}.",
                    error_type="InvalidArgument",
                )
            chosen_class = matches[0].getClass()
            loader_map = LoaderService.getSupportedLoadSpecs(
                provider, lambda ld: ld.getClass() == chosen_class
            )
        else:
            loader_map = everything

        spec = _choose_spec(loader_map, language, compiler_spec)
        if spec is None:
            raise GhidraError(
                f"No load spec for this file with language {language!r}"
                + (f" and loader {loader!r}" if loader else "")
                + ": check the language (list_targets).",
                error_type="InvalidArgument",
            )
        chosen = spec.getLoader()
        defaults = list(chosen.getDefaultOptions(provider, spec, None, False, False))
        factory = _address_factory(spec, language)

        args: list[tuple[str, str]] = []
        for name, value in options.items():
            option = next((o for o in defaults if _key(name) in _option_keys(o)), None)
            if option is None:
                valid = "; ".join(_describe(o) for o in defaults)
                raise GhidraError(
                    f"{chosen.getName()} has no option {name!r}. Its options: {valid}.",
                    error_type="InvalidArgument",
                )
            if option.getArg() is None:
                raise GhidraError(
                    f"{option.getName()} cannot be set at import (Ghidra gives it no argument).",
                    error_type="InvalidArgument",
                )
            if not option.parseAndSetValueByType(str(value), factory):
                hint = " (an address needs language)" if factory is None else ""
                raise GhidraError(
                    f"{value!r} is not a valid {option.getValueClass().getSimpleName()} "
                    f"for {option.getName()}{hint}.",
                    error_type="InvalidArgument",
                )
            args.append((str(option.getArg()), str(value)))
        return ImportChoice(
            loader_class=chosen.getClass(),
            loader_name=str(chosen.getName()),
            args=args,
        )
    finally:
        provider.close()
