"""TDD tests for Sprint 1 Workstream 1.3:
Tier-0 runaway-loop & token-burn circuit breaker (command-thrash, edit-churn,
TDD edit-epoch protection, PostToolUse progress reset, Codex advisory mode,
cooldown anti-deadlock, and p95 latency SLO).
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"
SCRUBBER_PATH = SCRIPTS_DIR / "post-tool-secret-scrubber.py"


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _invoke_guard(guard, payload: dict, monkeypatch, argv: list[str] | None = None) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    rc = guard.main(argv or [])
    return rc, out.getvalue(), err.getvalue()


@pytest.fixture
def cb_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    work = tmp_path / "work"
    for d in (home, xdg_cfg, xdg_state, work):
        d.mkdir(parents=True, exist_ok=True)
    (work / ".git").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.delenv("HFY_POLICY_FILE", raising=False)
    monkeypatch.delenv("HFY_AUDIT_FILE", raising=False)
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

    def _set_global(doc: dict):
        pdir = xdg_cfg / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(json.dumps(doc), encoding="utf-8")

    return {"home": home, "xdg_cfg": xdg_cfg, "xdg_state": xdg_state, "work": work, "set_global": _set_global}


class TestCommandThrashDetector:
    def test_command_thrash_trips_on_nth_repeat_with_normalization_and_resets_after_trip(self, cb_env, monkeypatch):
        guard = _load_mod("guard_cb_thrash", GUARD_PATH)
        work = cb_env["work"]
        # Variants with whitespace and trailing `2>&1 | tail -n 20` should normalize identically
        cmds = [
            "pytest tests/test_auth.py",
            "pytest   tests/test_auth.py  2>&1",
            "pytest tests/test_auth.py | tail -n 20",
            "pytest tests/test_auth.py 2>&1 | head -n 50",
        ]
        decisions = []
        reasons = []
        for cmd in cmds:
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-thrash-1",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0
            data = json.loads(out)
            hso = data.get("hookSpecificOutput") or {}
            decisions.append(hso.get("permissionDecision", "allow"))
            reasons.append(hso.get("permissionDecisionReason", ""))

        assert decisions[:3] == ["allow", "allow", "allow"]
        assert decisions[3] == "deny"
        assert "breaker.command-thrash" in reasons[3]
        assert "--checkpoint rabbit-hole" in reasons[3]

        # Session state dir & file permissions must be 0700 / 0600
        sess_dir = cb_env["xdg_state"] / "agent-harness-kit" / "sessions"
        assert sess_dir.is_dir()
        assert stat.S_IMODE(sess_dir.stat().st_mode) == 0o700
        sess_files = [p for p in sess_dir.glob("*.json")]
        assert len(sess_files) == 1
        assert stat.S_IMODE(sess_files[0].stat().st_mode) == 0o600

        # Cooldown anti-deadlock: pivoting to a distinct command succeeds after trip
        rc_pivot, out_pivot, _ = _invoke_guard(
            guard,
            {
                "hook_event_name": "PreToolUse",
                "session_id": "sess-thrash-1",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "cwd": str(work),
            },
            monkeypatch,
        )
        assert rc_pivot == 0
        assert json.loads(out_pivot) == {}

    def test_legitimate_tdd_loop_with_intervening_edits_does_not_false_trip(self, cb_env, monkeypatch):
        guard = _load_mod("guard_cb_tdd", GUARD_PATH)
        work = cb_env["work"]
        target_file = str(work / "app.py")
        for i in range(6):
            # Edit file -> run same pytest command (classic Red-Green-Refactor loop)
            rc_e, out_e, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-tdd",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": target_file},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc_e == 0 and json.loads(out_e) == {}, f"Unexpected edit block at iter {i}"

            rc_t, out_t, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-tdd",
                    "tool_name": "Bash",
                    "tool_input": {"command": "pytest -q"},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc_t == 0 and json.loads(out_t) == {}, f"TDD false-trip on pytest at iter {i}"

    def test_post_tool_passing_verification_resets_command_thrash_counter(self, cb_env, monkeypatch):
        guard = _load_mod("guard_cb_post_reset", GUARD_PATH)
        scrubber = _load_mod("scrubber_cb_post_reset", SCRUBBER_PATH)
        work = cb_env["work"]

        for _ in range(3):
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-reset",
                    "tool_name": "Bash",
                    "tool_input": {"command": "make build"},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0 and json.loads(out) == {}

        # PostToolUse reports passing test suite -> resets thrash state
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(
                json.dumps(
                    {
                        "hook_event_name": "PostToolUse",
                        "session_id": "sess-reset",
                        "tool_name": "Bash",
                        "tool_response": "===== 42 passed in 0.85s =====",
                        "cwd": str(work),
                    }
                )
            ),
        )
        monkeypatch.setattr(sys, "stdout", io.StringIO())
        assert scrubber.main(["--protocol", "claude"]) == 0

        # Next `make build` is allowed because counter was reset
        rc_after, out_after, _ = _invoke_guard(
            guard,
            {
                "hook_event_name": "PreToolUse",
                "session_id": "sess-reset",
                "tool_name": "Bash",
                "tool_input": {"command": "make build"},
                "cwd": str(work),
            },
            monkeypatch,
        )
        assert rc_after == 0 and json.loads(out_after) == {}


class TestEditChurnAndModes:
    def test_edit_churn_trips_on_same_file_but_allows_wide_refactor_and_lockfiles(self, cb_env, monkeypatch):
        guard = _load_mod("guard_cb_churn", GUARD_PATH)
        work = cb_env["work"]

        # Wide refactor across 8 distinct files never trips edit churn
        for idx in range(8):
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-wide",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": str(work / f"mod_{idx}.py")},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0 and json.loads(out) == {}

        # Lockfiles are exempt from edit churn
        for _ in range(8):
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-lock",
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(work / "package-lock.json")},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0 and json.loads(out) == {}

        # 6 consecutive unverified edits to the same file trips edit-churn on the 6th
        target = str(work / "buggy.py")
        decs = []
        reasons = []
        for _ in range(6):
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-churn-1",
                    "tool_name": "Edit",
                    "tool_input": {"file_path": target},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0
            hso = json.loads(out).get("hookSpecificOutput") or {}
            decs.append(hso.get("permissionDecision", "allow"))
            reasons.append(hso.get("permissionDecisionReason", ""))

        assert decs[:5] == ["allow"] * 5
        assert decs[5] == "deny"
        assert "breaker.edit-churn" in reasons[5]
        assert "--checkpoint rabbit-hole" in reasons[5]

    def test_codex_defaults_to_advisory_mode_and_policy_can_enforce_or_opt_out(self, cb_env, monkeypatch):
        guard = _load_mod("guard_cb_codex", GUARD_PATH)
        work = cb_env["work"]

        # Codex defaults to advisory mode (warns on stderr, allows command)
        last_err = ""
        for _ in range(4):
            rc, out, err = _invoke_guard(
                guard,
                {"session_id": "sess-codex", "tool_name": "Bash", "tool_input": {"command": "cargo check"}, "cwd": str(work)},
                monkeypatch,
                argv=["--protocol", "codex"],
            )
            assert rc == 0
            last_err = err
        assert "breaker.command-thrash" in last_err

        # Explicit policy circuit_breaker.mode=enforce forces Codex to exit 2
        cb_env["set_global"]({"version": 1, "circuit_breaker": {"mode": "enforce", "command_thrash_limit": 2}})
        rc1, _, _ = _invoke_guard(
            guard,
            {"session_id": "sess-codex-enf", "tool_name": "Bash", "tool_input": {"command": "cargo check"}, "cwd": str(work)},
            monkeypatch,
            argv=["--protocol", "codex"],
        )
        rc2, _, err2 = _invoke_guard(
            guard,
            {"session_id": "sess-codex-enf", "tool_name": "Bash", "tool_input": {"command": "cargo check"}, "cwd": str(work)},
            monkeypatch,
            argv=["--protocol", "codex"],
        )
        assert rc1 == 0
        assert rc2 == 2
        assert "breaker.command-thrash" in err2

        # Global opt-out disables breaker cleanly
        cb_env["set_global"]({"version": 1, "circuit_breaker": {"enabled": False}})
        for _ in range(5):
            rc, out, _ = _invoke_guard(
                guard,
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-disabled",
                    "tool_name": "Bash",
                    "tool_input": {"command": "make test"},
                    "cwd": str(work),
                },
                monkeypatch,
            )
            assert rc == 0 and json.loads(out) == {}


class TestLatencyBudget:
    def test_guard_p95_latency_with_all_packs_audit_and_breaker_active(self, cb_env):
        cb_env["set_global"](
            {
                "version": 1,
                "packs": ["core", "infra", "database", "cloud", "containers", "publish"],
                "audit": {"enabled": True, "hash_chain": True},
                "circuit_breaker": {"enabled": True, "command_thrash_limit": 50},
            }
        )
        env = {
            "HOME": str(cb_env["home"]),
            "XDG_CONFIG_HOME": str(cb_env["xdg_cfg"]),
            "XDG_STATE_HOME": str(cb_env["xdg_state"]),
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        }
        latencies_ms: list[float] = []
        runs = 15
        for i in range(runs):
            payload = json.dumps(
                {
                    "hook_event_name": "PreToolUse",
                    "session_id": "sess-perf",
                    "tool_name": "Bash",
                    "tool_input": {"command": f"echo bench-{i}"},
                    "cwd": str(cb_env["work"]),
                }
            )
            t0 = time.monotonic()
            proc = subprocess.run(
                [sys.executable, str(GUARD_PATH)],
                input=payload,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            elapsed = (time.monotonic() - t0) * 1000.0
            assert proc.returncode == 0
            latencies_ms.append(elapsed)

        latencies_ms.sort()
        p95 = latencies_ms[int(0.95 * (len(latencies_ms) - 1))]
        # Keep local SLO strict (<125ms cold-start, <15ms in-process); apply a
        # runner-noise multiplier only when CI=true on shared GitHub runners.
        ci_mult = 3.0 if os.environ.get("CI") else 1.0
        assert p95 < (125.0 * ci_mult), f"Subprocess cold-start p95 too slow: {p95:.2f}ms (all={latencies_ms})"

        af = cb_env["xdg_state"] / "agent-harness-kit" / "audit.jsonl"
        in_proc = [json.loads(l)["latency_ms"] for l in af.read_text(encoding="utf-8").splitlines() if l.strip()]
        assert len(in_proc) == runs
        in_proc.sort()
        in_proc_p95 = in_proc[int(0.95 * (len(in_proc) - 1))]
        assert in_proc_p95 < (15.0 * ci_mult), f"In-process guard p95 too slow: {in_proc_p95:.2f}ms"
