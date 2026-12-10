#!/usr/bin/env bash
# Deterministic Machine Verification & Doctor Script
# Usage: ./verify-machine.sh --target claude-code|antigravity [--skip-live]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="claude-code"
SKIP_LIVE=0

# shellcheck source=/dev/null
source "$REPO_ROOT/versions.lock"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || { echo "Error: --target requires a value" >&2; exit 2; }
            TARGET="$2"
            shift 2
            ;;
        --skip-live)
            SKIP_LIVE=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 --target claude-code|antigravity [--skip-live]" >&2
            exit 0
            ;;
        *)
            echo "Error: Unknown flag '$1'" >&2
            exit 2
            ;;
    esac
done

echo "=== [1/5] Runtime & Python SSL/YAML Health ==="
python3 -c "import ssl, yaml, pytest; print('Python OK:', ssl.OPENSSL_VERSION)"
node -v

echo "=== [2/5] Running Harness Pytest Suite ==="
if [[ "$TARGET" == "claude-code" ]]; then
    TEST_DIR="$HOME/.claude/scripts/tests"
    GUARD_CMD_SRC="$HOME/.claude/settings.json"
    DISPATCH="$HOME/.claude/scripts/tier-dispatch.sh"
else
    TEST_DIR="$HOME/.gemini/config/scripts/tests"
    GUARD_CMD_SRC="$HOME/.gemini/config/hooks.json"
    DISPATCH="$HOME/.gemini/config/scripts/tier-dispatch.sh"
fi

if [[ -d "$TEST_DIR" ]]; then
    pytest -v "$TEST_DIR"
else
    pytest -v "$REPO_ROOT/core/scripts/tests"
fi

echo "=== [3/5] Live Fail-Closed PreToolUse Shell Wrapper Probe ==="
python3 - "$TARGET" "$GUARD_CMD_SRC" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

target = sys.argv[1]
cfg_path = Path(sys.argv[2])
cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

if target == "claude-code":
    cmd = cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    deny_payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit --no-verify -m 'x'"}})
    proc = subprocess.run(["sh", "-c", cmd], input=deny_payload, text=True, capture_output=True, check=True)
    out = json.loads(proc.stdout.strip())
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"Unexpected output: {out}"
else:
    cmd = cfg["global-harness-guard"]["PreToolUse"][0]["hooks"][0]["command"]
    deny_payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git commit --no-verify -m 'x'"}}})
    proc = subprocess.run(["sh", "-c", cmd], input=deny_payload, text=True, capture_output=True, check=True)
    out = json.loads(proc.stdout.strip())
    assert out["decision"] == "deny", f"Unexpected output: {out}"

print(f"Fail-closed PreToolUse probe PASSED for {target}.")
PY

echo "=== [4/5] Model Registry Validation ==="
if [[ "$SKIP_LIVE" -eq 0 ]]; then
    "$DISPATCH" validate-models
else
    echo "Skipped live model validation (--skip-live)."
fi

echo "=== [5/5] Optional Context-Mode Doctor ==="
if [[ "$SKIP_LIVE" -eq 0 ]] && command -v context-mode >/dev/null 2>&1; then
    if [[ "$TARGET" == "claude-code" ]]; then
        context-mode doctor --agents claude-code || true
    else
        context-mode doctor --agents gemini || true
    fi
else
    echo "Skipped context-mode doctor."
fi

echo "ALL CHECKS PASSED for target: $TARGET"
