# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""re-mcp-ghidra package — Ghidra backend for re-mcp.

Provides a lazy ``bootstrap()`` function that imports ``pyghidra`` and
starts the Ghidra JVM.  Workers call ``bootstrap()`` at startup before
any Ghidra Java class imports.  The supervisor process never calls it.
"""

from __future__ import annotations

import glob
import json
import logging
import os
import sys

from re_mcp import (  # noqa: F401  — re-export for backward compatibility
    configure_logging,
    ensure_run_id,
    get_version,
    resolve_log_file,
)

log = logging.getLogger(__name__)


def find_ghidra_dir() -> str | None:
    """Return the Ghidra installation directory, or ``None`` if not found.

    Search order:
      1. ``GHIDRA_INSTALL_DIR`` environment variable
      2. ``ghidra-install-dir`` from ``~/.ghidra/ghidra-config.json``
      3. Platform-specific default installation paths
    """
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env and os.path.isdir(env):
        return env

    config_dir = _read_ghidra_config()
    if config_dir and os.path.isdir(config_dir):
        return config_dir

    for d in _platform_default_dirs():
        if os.path.isdir(d):
            return d

    return None


def _read_ghidra_config() -> str | None:
    """Read ghidra-install-dir from a config file."""
    home = os.path.expanduser("~")
    config_path = os.path.join(home, ".ghidra", "ghidra-config.json")
    if not os.path.isfile(config_path):
        return None
    try:
        with open(config_path) as f:
            config = json.load(f)
        return config.get("ghidra-install-dir") or None
    except (json.JSONDecodeError, OSError):
        return None


def _platform_default_dirs() -> list[str]:
    """Return candidate Ghidra install directories for the current platform."""
    plat = sys.platform
    home = os.path.expanduser("~")
    if plat == "darwin":
        candidates = glob.glob("/Applications/ghidra_*")
        candidates += glob.glob(os.path.join(home, "ghidra_*"))
        return sorted(candidates, reverse=True)
    if plat == "win32":
        candidates = glob.glob(r"C:\ghidra_*")
        candidates += glob.glob(os.path.join(home, "ghidra_*"))
        return sorted(candidates, reverse=True)
    candidates = glob.glob("/opt/ghidra_*")
    candidates += glob.glob("/usr/local/ghidra_*")
    candidates += glob.glob(os.path.join(home, "ghidra_*"))
    return sorted(candidates, reverse=True)


_bootstrapped = False

_REDUCE_SIGNALS_ARG = "-Xrs"
_HEADLESS_ARG = "-Djava.awt.headless=true"


# Ghidra Server TLS trust. Since Ghidra 12.2 the client authenticates the
# server's certificate, and a default Ghidra Server presents a self-issued one,
# so connecting fails ("certificate_unknown") unless the client trusts it.
SERVER_CACERTS_ENV = "GHIDRA_MCP_SERVER_CACERTS"
SERVER_TRUST_LOOPBACK_ENV = "GHIDRA_MCP_SERVER_TRUST_LOOPBACK"


def server_trust_vm_args() -> list[str]:
    """JVM properties for Ghidra Server TLS trust, from the environment.

    GHIDRA_MCP_SERVER_CACERTS: a CA or server certificate file (.pem, .crt,
    .cer, .der or .jks) to trust; it replaces the OS and Java trust stores.
    GHIDRA_MCP_SERVER_TRUST_LOOPBACK=1: accept any certificate from a server on
    a loopback address (127.0.0.1); only where every local account is trusted.
    """
    args = []
    cacerts = os.environ.get(SERVER_CACERTS_ENV, "").strip()
    if cacerts:
        args.append(f"-Dghidra.cacerts={os.path.expanduser(cacerts)}")
    if os.environ.get(SERVER_TRUST_LOOPBACK_ENV, "").strip().lower() in ("1", "true", "yes", "on"):
        args.append("-Dghidra.disable.loopback.server.authentication=true")
    return args


def bootstrap():
    """Ensure pyghidra is imported and the Ghidra JVM is started.

    Must be called before any Ghidra Java class is imported.  Called once
    by ``server.main()`` at worker startup.  The supervisor never calls this.
    """
    global _bootstrapped  # noqa: PLW0603
    if _bootstrapped:
        return

    log.debug("Bootstrapping pyghidra...")

    ghidra_dir = find_ghidra_dir()
    if ghidra_dir:
        os.environ.setdefault("GHIDRA_INSTALL_DIR", ghidra_dir)
        log.debug("Using Ghidra installation at %s", ghidra_dir)

    try:
        from pyghidra.launcher import HeadlessPyGhidraLauncher  # noqa: PLC0415
    except ImportError:
        raise ImportError(
            "Could not find the pyghidra package.\n"
            "Install pyghidra and ensure Ghidra is installed:\n"
            "  pip install pyghidra\n"
            "Then either:\n"
            "  - Set the GHIDRA_INSTALL_DIR environment variable, or\n"
            "  - Place Ghidra in a standard location (/opt/ghidra_*, ~/ghidra_*)"
        ) from None

    launcher = HeadlessPyGhidraLauncher()
    _NATIVE_ACCESS_ARG = "--enable-native-access=ALL-UNNAMED"
    if _NATIVE_ACCESS_ARG not in launcher.vm_args:
        launcher.vm_args.append(_NATIVE_ACCESS_ARG)
    # -Xrs: the JVM must not take SIGTERM/SIGINT/SIGHUP/SIGQUIT.  Its SIGTERM
    # handler exits the JVM on its own thread while the main thread is inside a
    # JPype call, so a worker stopped during startup died with SIGSEGV and left
    # an hs_err_pid*.log in its cwd.  Without it, SIGTERM keeps its default
    # action until re_mcp_ghidra.session installs the save-and-exit handler.
    # Side effect: SIGQUIT no longer prints a thread dump (it went to stdout,
    # the MCP channel, and lost the worker anyway); use GHIDRA_MCP_STALL_DUMP_S.
    if _REDUCE_SIGNALS_ARG not in launcher.vm_args:
        launcher.vm_args.append(_REDUCE_SIGNALS_ARG)
    # pyghidra's headless launcher leaves java.awt.headless to Ghidra, which
    # sets it at runtime after AWT has already read DISPLAY.  A stale DISPLAY
    # (a stopped Xvfb, a closed SSH forward) then failed every open with
    # "AWTError: Can't connect to X11 window server".
    if _HEADLESS_ARG not in launcher.vm_args:
        launcher.vm_args.append(_HEADLESS_ARG)
    launcher.vm_args.extend(server_trust_vm_args())
    launcher.start()
    log.info("pyghidra bootstrapped successfully")

    _bootstrapped = True
