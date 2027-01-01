#!/usr/bin/env python3
"""Zero-dependency verification suite for fail-closed-agent-guard."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run_case(guard: Path, payload: dict | str, env_extra: dict[str, str] | None = None) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    env = {**os.environ, **(env_extra or {})}
    proc = subprocess.run(
        [sys.executable, str(guard)],
        input=raw,
        text=True,
        capture_output=True,
        env=env,
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def make_cmd_payload(protocol: str, cmd: str) -> dict:
    if protocol == "claude":
        return {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": cmd}}
    return {"toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}


def is_denied(protocol: str, resp: dict) -> bool:
    if protocol == "claude":
        return resp.get("hookSpecificOutput", {}).get("permissionDecision") == "deny"
    return resp.get("decision") == "deny"


def is_allowed(protocol: str, resp: dict) -> bool:
    if protocol == "claude":
        return resp == {}
    return resp.get("decision") == "allow"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fail-closed-agent-guard behavior.")
    parser.add_argument("--guard", required=True, help="Path to global-harness-guard.py")
    parser.add_argument("--protocol", choices=("claude", "agy"), default="claude")
    args = parser.parse_args()

    guard = Path(args.guard).expanduser().resolve()
    if not guard.is_file():
        sys.stderr.write(f"Error: Guard script not found at {guard}\n")
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        pfile = Path(tmp) / "patterns.txt"
        pfile.write_text(r"\btest_forbidden_token\b" + "\n", encoding="utf-8")
        base_env = {"HFY_PATTERNS_FILE": str(pfile), "HFY_TIER_ROLE": ""}

        for cmd in [
            "git status",
            "git commit -m 'feat(core): multiline\n\n- bullet 1'",
            "python3 -c '\nprint(1)\n'",
        ]:
            resp = run_case(guard, make_cmd_payload(args.protocol, cmd), base_env)
            assert is_allowed(args.protocol, resp), f"Expected allow for {cmd!r}, got {resp}"

        for cmd in [
            "git commit --no-verify -m 'x'",
            "git push --force origin main",
            "git reset --hard HEAD~1",
            "git status\n\ngit push --force origin main",
            "git \\\nreset --hard HEAD~1",
            "x=a#b; rm -rf /",
            "git commit -m 'feat: test_forbidden_token'",
            "git commit -m 'unclosed quote",
        ]:
            resp = run_case(guard, make_cmd_payload(args.protocol, cmd), base_env)
            assert is_denied(args.protocol, resp), f"Expected deny for {cmd!r}, got {resp}"

        # RBAC read-only isolation
        scout_env = {**base_env, "HFY_TIER_ROLE": "scout"}
        mut_payload = (
            {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {}}
            if args.protocol == "claude"
            else {"toolCall": {"name": "run_workflow", "args": {}}}
        )
        assert is_denied(args.protocol, run_case(guard, mut_payload, scout_env))

        # Malformed JSON fails closed
        assert run_case(guard, "{not-json", base_env).get("decision") == "deny"

    print(f"ALL GUARD CHECKS PASSED ({args.protocol})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
