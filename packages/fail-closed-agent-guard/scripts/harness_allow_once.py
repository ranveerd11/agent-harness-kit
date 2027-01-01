#!/usr/bin/env python3
"""Time-boxed short-code allow-once break-glass approvals (Sprint 2 Workstream 2.2).

Populated in Workstream 2.2; stub registered in Commit 2.0b for schema handshake
and installer/AAIF parity.
"""

from __future__ import annotations

import sys
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
ACTIVE = False


def check_or_issue_challenge(
    *,
    repo_root: str,
    cwd: str,
    command: str,
    rule_id: str,
    reason: str,
    harness: str,
    session_id: str,
    challenge_ttl_seconds: int = 300,
    state_root: Optional[str] = None,
) -> tuple[str, str, Optional[dict[str, Any]]]:
    """Passthrough stub until Workstream 2.2 activates break-glass tokens."""
    return "deny", reason, None


def cli_main(argv: list[str] | None = None) -> int:
    sys.stderr.write("harness-kit allow-once is not yet enabled in this build.\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(cli_main())
