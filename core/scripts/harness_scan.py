#!/usr/bin/env python3
"""Offline pre-session untrusted repository and supply-chain scanner.

Populated in Sprint 1 Workstream 1.4; Commit 0 establishes the schema version
handshake and CLI entry point seam.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.1.0"


def scan_repository(target_path: Path) -> list[dict[str, Any]]:
    """Scan a repository statically (stubbed in Commit 0; implemented in 1.4)."""
    _ = target_path
    return []


def cli_main(argv: Optional[list[str]] = None) -> int:
    _ = argv
    return 0
