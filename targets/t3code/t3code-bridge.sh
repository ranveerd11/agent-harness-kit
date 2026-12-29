#!/usr/bin/env bash
# Stable T3 Code Control-Plane Bridge Helper (strictly read-only toward underlying CLIs)
# Usage:
#   t3code-bridge.sh status [--json]
#   t3code-bridge.sh validate-models
#   t3code-bridge.sh mcp-check <https://environment-address/mcp>
#   t3code-bridge.sh mcp-hint <https://environment-address/mcp>

set -euo pipefail

T3_HOME="${T3CODE_HOME:-$HOME/.t3code}"
GUARD_SCRIPT="$T3_HOME/scripts/global-harness-guard.py"

usage() {
    cat <<'EOF' >&2
Usage:
  t3code-bridge.sh status [--json]
  t3code-bridge.sh validate-models
  t3code-bridge.sh mcp-check <https://t3-mcp-url>
  t3code-bridge.sh mcp-hint <https://t3-mcp-url>
EOF
    exit 2
}

[[ $# -ge 1 ]] || usage
SUBCMD="$1"
shift

case "$SUBCMD" in
    status)
        JSON_OUT=0
        if [[ "${1:-}" == "--json" ]]; then
            JSON_OUT=1
        fi
        python3 - "$T3_HOME" "$JSON_OUT" <<'PY'
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

t3_home = Path(sys.argv[1]).expanduser().resolve()
json_out = sys.argv[2] == "1"
home = Path.home().resolve()
xdg = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).expanduser().resolve()

def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

clis = {}
for name in ("t3", "claude", "codex", "opencode", "agy", "grok"):
    found = shutil.which(name)
    clis[name] = {"status": "available" if found else "unavailable", "path": found or ""}

providers = {
    "claude-code": home / ".claude",
    "antigravity": home / ".gemini" / "config",
    "codex": Path(os.environ.get("CODEX_HOME") or (home / ".codex")).expanduser().resolve(),
    "opencode": xdg / "opencode",
    "grok-build": Path(os.environ.get("GROK_HOME") or (home / ".grok")).expanduser().resolve(),
    "copilot": Path(os.environ.get("COPILOT_HOME") or (home / ".copilot")).expanduser().resolve(),
    "t3code": t3_home,
}

drift_detected = False
provider_report = {}
for pname, root in providers.items():
    guard_path = root / "scripts" / "global-harness-guard.py"
    manifest_path = root / ".harness-manifest.json"
    if not guard_path.is_file():
        provider_report[pname] = {"root": str(root), "status": "unarmed", "drift": False}
        continue
    actual_sha = sha256_file(guard_path)
    expected_sha = ""
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            expected_sha = str((manifest.get("files") or {}).get("scripts/global-harness-guard.py") or "")
        except Exception:
            expected_sha = ""
    if not expected_sha:
        drift_detected = True
        provider_report[pname] = {
            "root": str(root),
            "status": "unverified",
            "drift": True,
            "sha256": actual_sha[:16],
        }
        continue
    drifted = actual_sha != expected_sha
    if drifted:
        drift_detected = True
    provider_report[pname] = {
        "root": str(root),
        "status": "drift" if drifted else "guarded",
        "drift": drifted,
        "sha256": actual_sha[:16],
    }

report = {
    "schemaVersion": 1,
    "stability": "stable",
    "driftDetected": drift_detected,
    "clis": clis,
    "providers": provider_report,
}

if json_out:
    print(json.dumps(report, indent=2))
else:
    print("=== T3 Code Control-Plane Bridge Status (Stable, Read-Only) ===")
    for name, info in clis.items():
        tag = "OK" if info["status"] == "available" else "UNAVAILABLE"
        print(f"  [{tag:11s}] CLI '{name}': {info['path'] or 'not in PATH'}")
    for pname, info in provider_report.items():
        tag = info["status"].upper()
        print(f"  [{tag:11s}] {pname}: {info['root']}")

sys.exit(1 if drift_detected else 0)
PY
        ;;

    validate-models)
        if [[ ! -f "$GUARD_SCRIPT" ]]; then
            echo "Error: Guard script missing at $GUARD_SCRIPT" >&2
            exit 2
        fi
        python3 "$GUARD_SCRIPT" --check-cmd "git status"
        if python3 "$GUARD_SCRIPT" --check-cmd "git commit --no-verify -m 'x'" >/dev/null 2>&1; then
            echo "Error: Fail-closed probe unexpectedly allowed blocked command!" >&2
            exit 1
        fi
        echo "T3 Code bridge validated: guard fail-closed OK (delegates model execution to installed local CLIs)."
        ;;

    mcp-check)
        [[ $# -ge 1 ]] || usage
        MCP_URL="$1"
        if [[ ! "$MCP_URL" =~ ^https://[^[:space:]]+/mcp/?$ ]]; then
            echo "Error: Invalid T3 MCP URL '$MCP_URL' (expected https://<host>/mcp)." >&2
            exit 2
        fi
        echo "T3 MCP endpoint format valid (read-only default posture): $MCP_URL"
        ;;

    mcp-hint)
        [[ $# -ge 1 ]] || usage
        MCP_URL="$1"
        cat <<EOF
Link your local harnesses to T3 Code's on-demand MCP endpoint (Read-Only default):

  # Claude Code
  claude mcp add --transport http t3 "$MCP_URL"
  claude mcp login t3

  # Codex CLI
  codex mcp add t3 --url "$MCP_URL"
  codex mcp login t3

  # Grok Build
  grok mcp add --transport http t3 "$MCP_URL"
EOF
        ;;

    *)
        usage
        ;;
esac
