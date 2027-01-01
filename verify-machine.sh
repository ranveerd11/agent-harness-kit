#!/usr/bin/env bash
# Deterministic Machine Verification & Doctor Script
# Usage: ./verify-machine.sh --target claude-code|antigravity|codex|opencode|t3code|grok-build|copilot|both|all|auto [--skip-live] [--skip-tests] [--with-sandbox]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="auto"
SKIP_LIVE=0
SKIP_TESTS=0
WITH_SANDBOX=0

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
        --skip-tests)
            SKIP_TESTS=1
            shift
            ;;
        --with-sandbox)
            WITH_SANDBOX=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 --target claude-code|antigravity|codex|opencode|t3code|grok-build|copilot|both|all|auto [--skip-live] [--skip-tests] [--with-sandbox]" >&2
            exit 0
            ;;
        *)
            echo "Error: Unknown flag '$1'" >&2
            exit 2
            ;;
    esac
done

TARGETS="$(python3 - "$TARGET" <<'PY'
import os
import sys
from pathlib import Path

VALID = ("claude-code", "antigravity", "codex", "opencode", "t3code", "grok-build", "copilot")
ALIASES = {"cursor": "grok-build"}
home = Path.home().resolve()

def target_root(t: str) -> Path:
    if t == "claude-code":
        return home / ".claude"
    if t == "antigravity":
        return home / ".gemini" / "config"
    if t == "codex":
        return Path(os.environ.get("CODEX_HOME") or (home / ".codex")).expanduser()
    if t == "opencode":
        xdg = os.environ.get("XDG_CONFIG_HOME") or str(home / ".config")
        return Path(xdg).expanduser() / "opencode"
    if t == "t3code":
        return Path(os.environ.get("T3CODE_HOME") or (home / ".t3code")).expanduser()
    if t == "grok-build":
        return Path(os.environ.get("GROK_HOME") or (home / ".grok")).expanduser()
    if t == "copilot":
        return Path(os.environ.get("COPILOT_HOME") or (home / ".copilot")).expanduser()
    raise ValueError(t)

tokens = [tok.strip() for tok in sys.argv[1].split(",") if tok.strip()]
if not tokens:
    sys.stderr.write("Error: --target cannot be empty\n")
    sys.exit(2)

resolved: list[str] = []
for raw_tok in tokens:
    tok = ALIASES.get(raw_tok, raw_tok)
    if tok == "all":
        for t in VALID:
            if t not in resolved:
                resolved.append(t)
    elif tok == "both":
        for t in ("claude-code", "antigravity"):
            if t not in resolved:
                resolved.append(t)
    elif tok == "auto":
        for t in VALID:
            if (target_root(t) / ".harness-manifest.json").is_file() and t not in resolved:
                resolved.append(t)
    elif tok in VALID:
        if tok not in resolved:
            resolved.append(tok)
    else:
        sys.stderr.write(f"Error: Unsupported --target '{raw_tok}'\n")
        sys.exit(2)

if not resolved:
    sys.stderr.write("Error: No installed harnesses detected by '--target auto'. Run ./install.sh first.\n")
    sys.exit(1)

print(" ".join(resolved))
PY
)"

echo "=== [1/4] Runtime Health ==="
python3 -c "import ssl, sys; assert sys.version_info >= (3, 9); print('Python OK:', sys.version.split()[0], ssl.OPENSSL_VERSION)"
python3 - <<'PY'
import os, stat
from pathlib import Path
home = Path.home().resolve(strict=False)
xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
state_dir = (Path(xdg_state).expanduser() if xdg_state else (home / ".local" / "state")).resolve(strict=False) / "agent-harness-kit"
if state_dir.is_symlink():
    raise SystemExit(f"Error: audit state dir is a symlink: {state_dir}")
state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
probe = state_dir / ".verify-write-probe"
probe.write_text("ok", encoding="utf-8")
probe.unlink()
print("Audit State Dir OK:", state_dir)
PY
if command -v node >/dev/null 2>&1; then
    echo "Node OK: $(node -v)"
else
    echo "Note: node not found in PATH (optional unless using MCP servers or OpenCode TS plugin)."
fi

echo "=== [2/4] Running Harness Pytest Suite ==="
if [[ "$SKIP_TESTS" -eq 1 ]]; then
    echo "Skipped pytest suite (--skip-tests)."
elif python3 -c "import pytest, yaml" >/dev/null 2>&1; then
    python3 -m pytest -v "$REPO_ROOT/core/scripts/tests"
elif command -v uv >/dev/null 2>&1; then
    uv run --no-project --with pytest --with pyyaml pytest -v "$REPO_ROOT/core/scripts/tests"
else
    echo "Error: pytest and pyyaml are required (install with 'pip install pytest pyyaml' or install 'uv')." >&2
    exit 1
fi

verify_single_target() {
    local t="$1"
    echo "=== [3/4] Live Fail-Closed Guard Probe ($t) ==="
    python3 - "$t" <<'PY'
import json
import os
import subprocess
import sys
from pathlib import Path

t = sys.argv[1]
home = Path.home().resolve()

if t == "claude-code":
    cfg = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
    cmd = cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit --no-verify -m 'x'"}})
    proc = subprocess.run(["sh", "-c", cmd], input=payload, text=True, capture_output=True, check=True)
    out = json.loads(proc.stdout.strip())
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny", f"Unexpected output: {out}"

elif t == "antigravity":
    cfg = json.loads((home / ".gemini" / "config" / "hooks.json").read_text(encoding="utf-8"))
    cmd = cfg["global-harness-guard"]["PreToolUse"][0]["hooks"][0]["command"]
    payload = json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git commit --no-verify -m 'x'"}}})
    proc = subprocess.run(["sh", "-c", cmd], input=payload, text=True, capture_output=True, check=True)
    out = json.loads(proc.stdout.strip())
    assert out["decision"] == "deny", f"Unexpected output: {out}"

elif t == "codex":
    codex_root = Path(os.environ.get("CODEX_HOME") or (home / ".codex"))
    toml_txt = (codex_root / "config.toml").read_text(encoding="utf-8")
    assert "# BEGIN agent-harness-kit" in toml_txt
    hooks_cfg = json.loads((codex_root / "hooks.json").read_text(encoding="utf-8"))
    cmd = hooks_cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git commit --no-verify -m 'x'"}})
    proc = subprocess.run(["sh", "-c", cmd], input=payload, text=True, capture_output=True)
    assert proc.returncode == 2, f"Expected Codex exit 2 on deny, got {proc.returncode}"

elif t == "opencode":
    oc_root = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")) / "opencode"
    guard = oc_root / "scripts" / "global-harness-guard.py"
    assert (oc_root / "plugins" / "global-harness-guard.ts").is_file()
    payload = json.dumps({"protocol": "opencode", "hook": "tool.execute.before", "tool": "bash", "args": {"command": "git commit --no-verify -m 'x'"}})
    proc = subprocess.run([sys.executable, str(guard)], input=payload, text=True, capture_output=True, check=True)
    out = json.loads(proc.stdout.strip())
    assert out["decision"] == "deny", f"Unexpected output: {out}"

elif t == "t3code":
    t3_root = Path(os.environ.get("T3CODE_HOME") or (home / ".t3code"))
    guard = t3_root / "scripts" / "global-harness-guard.py"
    proc = subprocess.run([sys.executable, str(guard), "--check-cmd", "git commit --no-verify -m 'x'"], text=True, capture_output=True)
    assert proc.returncode == 1, f"Expected deny exit 1, got {proc.returncode}"
    bridge = t3_root / "scripts" / "t3code-bridge.sh"
    st = subprocess.run(["bash", str(bridge), "status", "--json"], text=True, capture_output=True, check=True)
    assert json.loads(st.stdout)["driftDetected"] is False

elif t == "grok-build":
    grok_root = Path(os.environ.get("GROK_HOME") or (home / ".grok"))
    tui_cfg = json.loads((grok_root / "hooks" / "agent-harness-guard.json").read_text(encoding="utf-8"))
    assert tui_cfg["hooks"]["PreToolUse"][0]["failClosed"] is True
    tui_cmd = tui_cfg["hooks"]["PreToolUse"][0]["command"]
    p1 = subprocess.run(["sh", "-c", tui_cmd], input=json.dumps({"hookEventName": "PreToolUse", "toolName": "Bash", "toolInput": {"command": "rm -rf /"}}), text=True, capture_output=True)
    assert p1.returncode == 2 and json.loads(p1.stdout.strip())["decision"] == "deny"
    desk_cfg = json.loads((home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    desk_cmd = desk_cfg["hooks"]["beforeShellExecution"][0]["command"]
    p2 = subprocess.run(["sh", "-c", desk_cmd], input=json.dumps({"hookEventName": "beforeShellExecution", "command": "rm -rf /"}), text=True, capture_output=True)
    assert p2.returncode == 2 and json.loads(p2.stdout.strip())["decision"] == "deny"

elif t == "copilot":
    cop_root = Path(os.environ.get("COPILOT_HOME") or (home / ".copilot"))
    cop_cfg = json.loads((cop_root / "hooks" / "agent-harness-guard.json").read_text(encoding="utf-8"))
    assert cop_cfg["version"] == 1 and cop_cfg["hooks"]["preToolUse"][0]["failClosed"] is True
    cmd = cop_cfg["hooks"]["preToolUse"][0]["bash"]
    payload = json.dumps({"toolName": "bash", "toolArgs": json.dumps({"command": "git commit --no-verify -m 'x'"}), "sessionId": "probe"})
    proc = subprocess.run(["sh", "-c", cmd], input=payload, text=True, capture_output=True, check=True)
    assert json.loads(proc.stdout.strip())["permissionDecision"] == "deny"

print(f"Fail-closed probe PASSED for {t}.")
PY

    echo "=== [4/4] Model Registry / Bridge Validation ($t) ==="
    if [[ "$SKIP_LIVE" -eq 1 ]]; then
        echo "Skipped live validation (--skip-live) for $t."
        return
    fi
    case "$t" in
        claude-code) "$HOME/.claude/scripts/tier-dispatch.sh" validate-models ;;
        antigravity) "$HOME/.gemini/config/scripts/tier-dispatch.sh" validate-models ;;
        codex) "${CODEX_HOME:-$HOME/.codex}/scripts/tier-dispatch.sh" validate-models ;;
        opencode) "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/scripts/tier-dispatch.sh" validate-models ;;
        t3code) "${T3CODE_HOME:-$HOME/.t3code}/scripts/t3code-bridge.sh" validate-models ;;
    esac
}

for t in $TARGETS; do
    verify_single_target "$t"
done

if [[ "$WITH_SANDBOX" -eq 1 ]]; then
    echo "=== [Sandbox] Live OS Sandbox Kernel Probe ==="
    python3 "$REPO_ROOT/core/scripts/harness_sandbox.py" probe
fi

echo "ALL CHECKS PASSED for target(s): $TARGETS"
