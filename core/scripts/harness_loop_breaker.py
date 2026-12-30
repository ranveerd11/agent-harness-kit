#!/usr/bin/env python3
"""Tier-0 runaway-loop and token-burn circuit breaker for agent-harness-kit.

Populated in Sprint 1 Workstream 1.3; Commit 0 establishes the schema version
handshake and PreToolUse/PostToolUse seam.
"""

from __future__ import annotations

from typing import Optional

HARNESS_SCHEMA_VERSION = "1.1.0"


def check_and_record_pre_tool(
    *,
    harness: str,
    repo_root: str,
    session_id: str,
    tool_name: str,
    command: str,
    file_path: str,
    mode: str = "enforce",
    command_thrash_limit: int = 4,
    edit_churn_limit: int = 6,
    window_seconds: int = 600,
) -> tuple[str, str, str]:
    """Evaluate and update loop-breaker state (stubbed in Commit 0; implemented in 1.3).

    Returns (decision, rule_id, reason).
    """
    _ = (
        harness,
        repo_root,
        session_id,
        tool_name,
        command,
        file_path,
        mode,
        command_thrash_limit,
        edit_churn_limit,
        window_seconds,
    )
    return "allow", "", ""


def record_post_tool_progress(
    *,
    harness: str,
    repo_root: str,
    session_id: str,
    tool_name: str,
    output_text: str,
    exit_code: Optional[int] = None,
) -> None:
    """Record PostToolUse progress signals to reset thrash/churn counters (stubbed in Commit 0)."""
    _ = (harness, repo_root, session_id, tool_name, output_text, exit_code)
