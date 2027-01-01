#!/usr/bin/env python3
"""Lightweight working-tree checkpoints and rollback (Sprint 2 Workstream 2.3).

Populated in Workstream 2.3; stub registered in Commit 2.0b for schema handshake
and installer/AAIF parity.
"""

from __future__ import annotations

import sys
from typing import Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
ACTIVE = False


def maybe_capture_pre_mutation_snapshot(
    *,
    repo_root: str,
    tool_name: str,
    command: str = "",
    file_path: str = "",
    max_snapshots: int = 20,
    max_age_days: int = 7,
    max_bytes: int = 50 * 1024 * 1024,
    state_root: Optional[str] = None,
) -> Optional[str]:
    """No-op stub until Workstream 2.3 activates shadow-index snapshots."""
    return None


def cli_main(argv: list[str] | None = None) -> int:
    sys.stderr.write("harness-kit undo is not yet enabled in this build.\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
