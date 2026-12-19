# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Rules for trap-only functions and outlined code fragments. Bootstrap-safe.

Trap-only: Ghidra lifts AArch64 ``brk`` and x86 ``ud2`` as a COMPUTED_JUMP with no
fallthrough and never marks a function whose every exit is one of them noreturn
(macOS 12.6 DriverKit caches: 34 of 595 marked on arm64e, 1 of 791 on x86_64), so
callers decompile on past the crash path. Only traps that cannot resume count:
``int3`` and ``brk #0xf000`` (``__builtin_debugtrap``) continue at the next
instruction under a debugger.

Outlined fragments (LLVM's machine outliner, Apple's ``-Oz`` default): code shared
between functions and reached by ``bl``, which reads the caller's registers and
writes callee-saved ones without saving them. Measured on the arm64e cache: the
register rule below flagged 55 functions, all ``OUTLINED_FUNCTION`` (precision
1.000; recall 55 / 119, the rest follow the calling convention).
"""

from __future__ import annotations

import re

# Fatal trap mnemonics per Ghidra processor name, lower case.
_FATAL = {
    "AARCH64": {"brk", "udf"},
    "ARM": {"udf"},
    "x86": {"ud2", "ud1", "ud0"},
}
# brk #0xf000 is clang's __builtin_debugtrap on AArch64: a breakpoint that resumes.
_RESUMABLE_BRK = 0xF000

OUTLINED_NAME = re.compile(r"OUTLINED_FUNCTION")

# The detector's size bound: every flagged fragment in the measurement had at most 15.
MAX_FRAGMENT_INSTRUCTIONS = 16

_AARCH64_GPR = re.compile(r"^[xw](\d+)$")


def is_fatal_trap(processor: str, mnemonic: str, immediate: int | None) -> bool:
    """Whether an instruction stops the program for good.

    *processor* is Ghidra's processor name (``AARCH64``, ``ARM``, ``x86``), *immediate*
    the instruction's first scalar operand, or None.
    """
    m = mnemonic.lower()
    if m not in _FATAL.get(processor, ()):
        return False
    return not (m == "brk" and immediate == _RESUMABLE_BRK)


def aarch64_register_class(name: str) -> str:
    """AAPCS64 role of an AArch64 general register, by name.

    ``argument`` (x0-x8; x8 carries the indirect result address), ``temporary``
    (x9-x15), ``callee_saved`` (x19-x28), or ``other``: x16 / x17 (veneers and stubs
    use them), x18 (platform), x29 / x30 (frame and link: a backtrace reads x29),
    sp and the zero register. Vector registers are ``other``: the detector does not
    use them.
    """
    m = _AARCH64_GPR.match(name.lower())
    if not m:
        return "other"
    n = int(m.group(1))
    if n <= 8:
        return "argument"
    if n <= 15:
        return "temporary"
    if 19 <= n <= 28:
        return "callee_saved"
    return "other"


def gpr_number(name: str) -> int | None:
    """x / w register number (w19 and x19 are the same register), else None."""
    m = _AARCH64_GPR.match(name.lower())
    return int(m.group(1)) if m else None


def fragment_reasons(reads: list[str], clobbers: list[str]) -> list[str]:
    """Why a short function reached by ``bl`` breaks the calling convention.

    *reads*: registers read before the function writes them, leaving out a store of
    an unwritten register to the stack (that saves it). *clobbers*: callee-saved
    registers written and never saved. Returns e.g. ``["reads x19", "clobbers
    x21"]``, empty when the function follows the convention.
    """
    out = []
    bad_reads = sorted(
        {
            f"x{gpr_number(r)}"
            for r in reads
            if aarch64_register_class(r) in ("temporary", "callee_saved")
        },
        key=lambda r: int(r[1:]),
    )
    out += [f"reads {r}" for r in bad_reads]
    bad_writes = sorted(
        {f"x{gpr_number(r)}" for r in clobbers if aarch64_register_class(r) == "callee_saved"},
        key=lambda r: int(r[1:]),
    )
    out += [f"clobbers {r}" for r in bad_writes]
    return out
