#!/usr/bin/env bash
# Experimental T3 Code Control-Plane Bridge Helper (strictly read-only toward underlying CLIs)
# Usage:
#   t3code-bridge.sh status
#   t3code-bridge.sh validate-models
#   t3code-bridge.sh mcp-hint <https://environment-address/mcp>

set -euo pipefail

T3_HOME="${T3CODE_HOME:-$HOME/.t3code}"
GUARD_SCRIPT="$T3_HOME/scripts/global-harness-guard.py"

usage() {
    cat <<'EOF' >&2
Usage:
  t3code-bridge.sh status
  t3code-bridge.sh validate-models
  t3code-bridge.sh mcp-hint <t3-mcp-url>
EOF
    exit 2
}

[[ $# -ge 1 ]] || usage
SUBCMD="$1"
shift

case "$SUBCMD" in
    status)
        echo "=== T3 Code Control-Plane Bridge Status (Read-Only) ==="
        for bin in t3 claude codex opencode; do
            if command -v "$bin" >/dev/null 2>&1; then
                printf "  [OK]      CLI '%s': %s\n" "$bin" "$(command -v "$bin")"
            else
                printf "  [MISSING] CLI '%s'\n" "$bin"
            fi
        done
        for root in "$HOME/.claude" "$HOME/.codex" "${XDG_CONFIG_HOME:-$HOME/.config}/opencode" "$T3_HOME"; do
            if [[ -f "$root/scripts/global-harness-guard.py" ]]; then
                printf "  [GUARDED] %s\n" "$root"
            else
                printf "  [UNARMED] %s\n" "$root"
            fi
        done
        ;;

    validate-models)
        if [[ ! -f "$GUARD_SCRIPT" ]]; then
            echo "Error: Guard script missing at $GUARD_SCRIPT" >&2
            exit 2
        fi
        python3 "$GUARD_SCRIPT" --check-cmd "git status"
        echo "T3 Code bridge validated: guard OK (delegates model execution to installed local CLIs)."
        ;;

    mcp-hint)
        [[ $# -ge 1 ]] || usage
        MCP_URL="$1"
        cat <<EOF
Link your local harnesses to T3 Code's MCP endpoint:

  # Claude Code
  claude mcp add --transport http t3 "$MCP_URL"
  claude mcp login t3

  # Codex CLI
  codex mcp add t3 --url "$MCP_URL"
  codex mcp login t3
EOF
        ;;

    *)
        usage
        ;;
esac
