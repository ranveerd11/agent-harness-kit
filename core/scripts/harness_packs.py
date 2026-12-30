#!/usr/bin/env python3
"""Opt-in fail-closed Domain Security Packs for agent-harness-kit.

Populated in Sprint 1 Workstream 1.1; Commit 0 establishes the schema version
handshake, canonical pack names/aliases, and evaluation seam.
"""

from __future__ import annotations

from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.1.0"

KNOWN_PACKS = frozenset({"core", "infra", "database", "cloud", "containers", "publish"})
PACK_ALIASES = {"package-publish": "publish"}


def canonicalize_pack_name(raw_name: str) -> Optional[str]:
    norm = raw_name.strip().lower()
    if norm in PACK_ALIASES:
        norm = PACK_ALIASES[norm]
    if norm in KNOWN_PACKS:
        return norm
    return None


def evaluate_packs(
    command_line: str,
    pipelines: list[list[list[str]]],
    *,
    active_packs: frozenset[str],
    global_packs: frozenset[str],
    repo_packs: frozenset[str],
    allow_pack_rules: tuple[tuple[str, Any], ...] = (),
    base_cwd: Optional[str] = None,
) -> tuple[str, str, str, Optional[str]]:
    """Evaluate active domain security packs.

    Returns (decision, rule_id, reason, exempted_by).
    """
    _ = (command_line, pipelines, active_packs, global_packs, repo_packs, allow_pack_rules, base_cwd)
    return "allow", "", "", None
