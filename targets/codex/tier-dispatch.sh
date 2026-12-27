#!/usr/bin/env bash
# Unified 4-Tier Model Dispatcher for OpenAI Codex CLI
# Usage:
#   tier-dispatch.sh validate-models
#   tier-dispatch.sh scout [--model <slug>] [--cwd <dir>] [--timeout <sec>] -- "<prompt>"
#   tier-dispatch.sh advisor --checkpoint <plan|rabbit-hole|diff> [--deep] [--cwd <dir>] [--timeout <sec>] -- "<context>"
#   tier-dispatch.sh openqodex-review [--cwd <dir>] [-- <extra args>]
#   tier-dispatch.sh web-guidance <search|retrieve|list|legacy-scan> [args...]

set -euo pipefail

CODEX_HOME_DIR="${CODEX_HOME:-$HOME/.codex}"
MODELS_ENV="${HFY_MODELS_ENV:-$CODEX_HOME_DIR/harness/models.env}"
CODEX_BIN="${CODEX_BIN:-codex}"

if [[ ! -f "$MODELS_ENV" ]]; then
    echo "Error: Model registry not found at $MODELS_ENV" >&2
    exit 2
fi

# shellcheck source=/dev/null
source "$MODELS_ENV"

validate_slug() {
    local val="$1"
    if [[ ! "$val" =~ ^[a-zA-Z0-9._:/-]+$ ]] || [[ "$val" == -* ]]; then
        echo "Error: Invalid model slug '$val'" >&2
        exit 2
    fi
}

check_depth() {
    if [[ "${HFY_TIER_DEPTH:-0}" -ge 1 ]]; then
        echo "Error: Recursive tier-dispatch invocation blocked (HFY_TIER_DEPTH=${HFY_TIER_DEPTH})." >&2
        exit 3
    fi
}

usage() {
    cat <<'EOF' >&2
Usage:
  tier-dispatch.sh validate-models
  tier-dispatch.sh scout [--model <slug>] [--cwd <dir>] [--timeout <sec>] -- "<prompt>"
  tier-dispatch.sh advisor --checkpoint <plan|rabbit-hole|diff> [--deep] [--cwd <dir>] [--timeout <sec>] -- "<context>"
  tier-dispatch.sh openqodex-review [--cwd <dir>] [-- <extra args>]
  tier-dispatch.sh web-guidance <search|retrieve|list|legacy-scan> [args...]
EOF
    exit 2
}

validate_timeout() {
    local val="$1"
    if [[ ! "$val" =~ ^[1-9][0-9]*$ ]]; then
        echo "Error: Invalid --timeout '$val' (expected positive integer seconds)" >&2
        exit 2
    fi
}

run_with_timeout() {
    local timeout_s="$1"
    shift
    python3 -c '
import subprocess, sys
timeout_s = int(sys.argv[1])
cmd = sys.argv[2:]
try:
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=timeout_s)
    sys.exit(proc.returncode)
except subprocess.TimeoutExpired:
    sys.stderr.write(f"Error: tier-dispatch timed out after {timeout_s}s\n")
    sys.exit(124)
' "$timeout_s" "$@"
}

[[ $# -ge 1 ]] || usage
SUBCMD="$1"
shift

case "$SUBCMD" in
    validate-models)
        for v in BUILDER_MODEL_ID SCOUT_MODEL_ID REVIEW_MODEL_ID ADVISOR_MODEL_ID ADVISOR_DEEP_MODEL_ID; do
            val="${!v:-}"
            [[ -n "$val" ]] || { echo "Error: Missing $v in $MODELS_ENV" >&2; exit 2; }
            validate_slug "$val"
        done
        if ! command -v "$CODEX_BIN" >/dev/null 2>&1; then
            echo "Error: Codex CLI binary '$CODEX_BIN' not found in PATH." >&2
            exit 2
        fi
        "$CODEX_BIN" --version >/dev/null 2>&1 || true
        echo "Codex models validated: builder=${BUILDER_MODEL_ID}, scout=${SCOUT_MODEL_ID}, review=${REVIEW_MODEL_ID}, advisor=${ADVISOR_MODEL_ID}, deep=${ADVISOR_DEEP_MODEL_ID}"
        ;;

    scout)
        check_depth
        MODEL="$SCOUT_MODEL_ID"
        CWD="$(pwd)"
        TIMEOUT_SEC=180
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --model) [[ $# -ge 2 ]] || usage; MODEL="$2"; shift 2 ;;
                --cwd) [[ $# -ge 2 ]] || usage; CWD="$2"; shift 2 ;;
                --timeout) [[ $# -ge 2 ]] || usage; TIMEOUT_SEC="$2"; shift 2 ;;
                --) shift; break ;;
                *) break ;;
            esac
        done
        validate_slug "$MODEL"
        validate_timeout "$TIMEOUT_SEC"
        PROMPT="$*"
        [[ -n "$PROMPT" ]] || { echo "Error: scout requires a prompt." >&2; exit 2; }
        PREAMBLE="You are a read-only codebase scout (Tier 1A). Do NOT edit files or run destructive commands. Return a compact <45 line structured digest with exact file paths and line numbers."
        HFY_TIER_DEPTH=1 HFY_TIER_ROLE="scout" run_with_timeout "$TIMEOUT_SEC" "$CODEX_BIN" exec \
            --sandbox read-only \
            --ephemeral \
            -m "$MODEL" \
            -C "$CWD" \
            "$PREAMBLE

$PROMPT"
        ;;

    advisor)
        check_depth
        CHECKPOINT=""
        DEEP=0
        CWD="$(pwd)"
        TIMEOUT_SEC=180
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --checkpoint) [[ $# -ge 2 ]] || usage; CHECKPOINT="$2"; shift 2 ;;
                --deep) DEEP=1; shift ;;
                --cwd) [[ $# -ge 2 ]] || usage; CWD="$2"; shift 2 ;;
                --timeout) [[ $# -ge 2 ]] || usage; TIMEOUT_SEC="$2"; shift 2 ;;
                --) shift; break ;;
                *) break ;;
            esac
        done
        case "$CHECKPOINT" in
            plan|rabbit-hole|diff) ;;
            *) echo "Error: --checkpoint must be plan, rabbit-hole, or diff." >&2; exit 2 ;;
        esac
        validate_timeout "$TIMEOUT_SEC"
        CONTEXT="$*"
        [[ -n "$CONTEXT" ]] || { echo "Error: advisor requires context." >&2; exit 2; }
        MODEL="$ADVISOR_MODEL_ID"
        if [[ "$DEEP" -eq 1 ]]; then
            MODEL="$ADVISOR_DEEP_MODEL_ID"
        fi
        validate_slug "$MODEL"

        PREAMBLE="You are a skeptical Staff Engineer Strategic Advisor (Tier 3, checkpoint=${CHECKPOINT}). Read-only audit only. Focus on architectural flaws, security gaps, missing edge cases, and concrete fixes. Be concise."
        FULL_PROMPT="$PREAMBLE

$CONTEXT"

        if [[ "$DEEP" -eq 1 && -n "${CROSS_VENDOR_ADVISOR_CMD:-}" ]]; then
            (
                cd "$CWD"
                export HFY_TIER_DEPTH=1 HFY_TIER_ROLE="advisor"
                python3 -c '
import shlex, subprocess, sys
timeout_s = int(sys.argv[1])
cmd = [*shlex.split(sys.argv[2]), sys.argv[3]]
try:
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=timeout_s)
    sys.exit(proc.returncode)
except subprocess.TimeoutExpired:
    sys.stderr.write(f"Error: tier-dispatch timed out after {timeout_s}s\n")
    sys.exit(124)
' "$TIMEOUT_SEC" "$CROSS_VENDOR_ADVISOR_CMD" "$FULL_PROMPT"
            )
        else
            HFY_TIER_DEPTH=1 HFY_TIER_ROLE="advisor" run_with_timeout "$TIMEOUT_SEC" "$CODEX_BIN" exec \
                --sandbox read-only \
                --ephemeral \
                -m "$MODEL" \
                -C "$CWD" \
                "$FULL_PROMPT"
        fi
        ;;

    openqodex-review)
        CWD="$(pwd)"
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --cwd) [[ $# -ge 2 ]] || usage; CWD="$2"; shift 2 ;;
                --) shift; break ;;
                *) break ;;
            esac
        done
        OQ_BIN="${OPENQODEX_BIN:-}"
        (
            cd "$CWD"
            if [[ -n "$OQ_BIN" ]]; then
                exec "$OQ_BIN" review "$@"
            else
                exec npx -y "openqodex@0.12.0" review "$@"
            fi
        )
        ;;

    web-guidance)
        if [[ ! -f "$CODEX_HOME_DIR/scripts/modern-web-bridge.py" ]]; then
            echo "Error: Optional modern-web-guidance bridge not installed. Install ~/.agents/skills/modern-web-guidance and re-run install.sh." >&2
            exit 2
        fi
        exec python3 "$CODEX_HOME_DIR/scripts/modern-web-bridge.py" "$@"
        ;;

    *)
        usage
        ;;
esac
