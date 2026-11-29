# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Auto-analysis deadline: which one applies (pure Python, bootstrap-safe).

See context/design.md "Analysis deadline".
"""

from __future__ import annotations

import logging
import math
import os

log = logging.getLogger(__name__)

ENV_TIMEOUT = "GHIDRA_MCP_ANALYSIS_TIMEOUT_S"


def resolve_timeout(requested: float) -> float:
    """Seconds before analysis is asked to stop; 0 means no deadline.

    A positive *requested* wins; otherwise ``GHIDRA_MCP_ANALYSIS_TIMEOUT_S``; a
    malformed, infinite or negative environment value is logged and ignored.
    """
    if requested > 0:
        return float(requested)

    raw = os.environ.get(ENV_TIMEOUT, "").strip()
    if not raw:
        return 0.0
    try:
        value = float(raw)
    except ValueError:
        log.warning("%s=%r is not a number; no analysis deadline", ENV_TIMEOUT, raw)
        return 0.0
    if not math.isfinite(value) or value < 0:
        log.warning("%s=%r is not a finite, non-negative number; no deadline", ENV_TIMEOUT, raw)
        return 0.0
    return value


def timeout_warning(timeout_s: float) -> str:
    """The warning a database carries after its analysis hit the deadline."""
    return (
        f"Auto-analysis stopped at its {timeout_s:g} s deadline: the program is only "
        "partly analyzed and not marked analyzed. run_auto_analysis continues it."
    )
