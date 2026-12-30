#!/usr/bin/env python3
"""Verifiable SHA-256 hash-chained local audit log for agent-harness-kit.

Populated in Sprint 1 Workstream 1.2; Commit 0 establishes the schema version
handshake, state-directory resolution seam, and record entry point.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.1.0"


def resolve_state_dir() -> Path:
    home = Path.home().resolve(strict=False)
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(xdg_state).expanduser() if xdg_state else (home / ".local" / "state")
    return base.resolve(strict=False) / "agent-harness-kit"


def record_audit_event(
    *,
    event: str,
    harness: str,
    repo_root: str,
    session_id: str,
    tier_role: str,
    tool_name: str,
    raw_command: str,
    decision: str,
    rule_id: str,
    latency_ms: float,
    enforcement: str = "enforced",
    exempted_by: Optional[str] = None,
    hash_chain: bool = True,
    required: bool = False,
) -> tuple[bool, str]:
    """Append an audit event (stubbed in Commit 0; implemented in Workstream 1.2)."""
    _ = (
        event,
        harness,
        repo_root,
        session_id,
        tier_role,
        tool_name,
        raw_command,
        decision,
        rule_id,
        latency_ms,
        enforcement,
        exempted_by,
        hash_chain,
        required,
    )
    return True, ""


def cli_main(argv: Optional[list[str]] = None) -> int:
    _ = argv
    return 0
