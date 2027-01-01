#!/usr/bin/env bash
# Unified Project Harness Initializer
# Supports: universal, claude-code, antigravity, codex, opencode, t3code
# Usage: ./setup-project.sh [--target universal|claude-code|antigravity|codex|opencode|t3code] [--dry-run] [project-path]

set -euo pipefail

TARGET="universal"
DRY_RUN=0
PROJECT_PATH="."

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || { echo "Error: --target requires a value" >&2; exit 2; }
            TARGET="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--target universal|claude-code|antigravity|codex|opencode|t3code] [--dry-run] [project-path]" >&2
            exit 0
            ;;
        *)
            PROJECT_PATH="$1"
            shift
            ;;
    esac
done

case "$TARGET" in
    cursor) TARGET="grok-build" ;;
esac

case "$TARGET" in
    universal|claude-code|antigravity|codex|opencode|t3code|grok-build|copilot) ;;
    *)
        echo "Error: Unsupported target '$TARGET' (expected universal|claude-code|antigravity|codex|opencode|t3code|grok-build|cursor|copilot)" >&2
        exit 2
        ;;
esac

if [[ ! -d "$PROJECT_PATH" ]]; then
    echo "Error: Directory '$PROJECT_PATH' does not exist." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ABS_PROJECT_PATH="$(cd "$PROJECT_PATH" && pwd)"

case "$TARGET" in
    claude-code)
        TEMPLATE_FILE="$SCRIPT_DIR/CLAUDE.md.template"
        GUARD_SCRIPT="$HOME/.claude/scripts/global-harness-guard.py"
        ;;
    antigravity)
        TEMPLATE_FILE="$SCRIPT_DIR/GEMINI.md.template"
        GUARD_SCRIPT="$HOME/.gemini/config/scripts/global-harness-guard.py"
        ;;
    codex)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT="${CODEX_HOME:-$HOME/.codex}/scripts/global-harness-guard.py"
        ;;
    opencode)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT="${XDG_CONFIG_HOME:-$HOME/.config}/opencode/scripts/global-harness-guard.py"
        ;;
    t3code)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT="${T3CODE_HOME:-$HOME/.t3code}/scripts/global-harness-guard.py"
        ;;
    grok-build)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT="${GROK_HOME:-$HOME/.grok}/scripts/global-harness-guard.py"
        ;;
    copilot)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT="${COPILOT_HOME:-$HOME/.copilot}/scripts/global-harness-guard.py"
        ;;
    universal)
        TEMPLATE_FILE="$SCRIPT_DIR/AGENTS.md.template"
        GUARD_SCRIPT=""
        for cand in \
            "$HOME/.claude/scripts/global-harness-guard.py" \
            "$HOME/.gemini/config/scripts/global-harness-guard.py" \
            "${CODEX_HOME:-$HOME/.codex}/scripts/global-harness-guard.py" \
            "${XDG_CONFIG_HOME:-$HOME/.config}/opencode/scripts/global-harness-guard.py" \
            "${T3CODE_HOME:-$HOME/.t3code}/scripts/global-harness-guard.py"; do
            if [[ -f "$cand" ]]; then
                GUARD_SCRIPT="$cand"
                break
            fi
        done
        if [[ -z "$GUARD_SCRIPT" ]]; then
            GUARD_SCRIPT="$HOME/.claude/scripts/global-harness-guard.py"
        fi
        ;;
esac

if [[ ! -f "$TEMPLATE_FILE" ]]; then
    echo "Error: Template file '$TEMPLATE_FILE' does not exist." >&2
    exit 1
fi

python3 - "$ABS_PROJECT_PATH" "$TEMPLATE_FILE" "$GUARD_SCRIPT" "$TARGET" "$DRY_RUN" <<'PY'
import os
import subprocess
import sys
from pathlib import Path

project_root = Path(sys.argv[1]).resolve()
template_path = Path(sys.argv[2]).resolve()
guard_script = Path(sys.argv[3]).resolve()
target = sys.argv[4]
dry_run = sys.argv[5] == "1"

project_name = project_root.name
rendered = template_path.read_text(encoding="utf-8").replace("{{PROJECT_NAME}}", project_name)


def check_symlink_health(path: Path) -> None:
    if os.path.lexists(path) and path.is_symlink():
        try:
            os.path.realpath(path, strict=True)
        except OSError as exc:
            sys.stderr.write(
                f"Error: Refusing to proceed because '{path}' is a broken or circular symlink ({exc}).\n"
            )
            sys.exit(1)


def create_if_absent(dst: Path, content: str) -> None:
    check_symlink_health(dst)
    if os.path.lexists(dst):
        print(f"Preserving existing: {dst}")
    elif dry_run:
        print(f"[DRY-RUN] Would create: {dst}")
    else:
        fd = os.open(str(dst), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"Created: {dst}")


def symlink_if_absent(link_path: Path, rel_target: str) -> None:
    check_symlink_health(link_path)
    if os.path.lexists(link_path):
        print(f"Preserving existing: {link_path}")
    elif dry_run:
        print(f"[DRY-RUN] Would symlink: {link_path} -> {rel_target}")
    else:
        try:
            link_path.symlink_to(rel_target)
            print(f"Symlinked: {link_path} -> {rel_target}")
        except OSError:
            create_if_absent(link_path, rendered)


print(f"Initializing {target} harness in: {project_root} (dry_run={dry_run})")

if target == "claude-code":
    create_if_absent(project_root / "CLAUDE.md", rendered)
elif target == "antigravity":
    create_if_absent(project_root / "AGENTS.md", rendered)
    symlink_if_absent(project_root / "GEMINI.md", "AGENTS.md")
elif target == "universal":
    create_if_absent(project_root / "AGENTS.md", rendered)
    symlink_if_absent(project_root / "CLAUDE.md", "AGENTS.md")
    symlink_if_absent(project_root / "GEMINI.md", "AGENTS.md")
elif target == "copilot":
    create_if_absent(project_root / "AGENTS.md", rendered)
    gh_dir = project_root / ".github"
    if not dry_run:
        (gh_dir / "hooks").mkdir(parents=True, exist_ok=True)
    create_if_absent(gh_dir / "copilot-instructions.md", rendered)
    copilot_hook_cfg = (
        '{\n'
        '  "version": 1,\n'
        '  "hooks": {\n'
        '    "preToolUse": [\n'
        '      {\n'
        '        "type": "command",\n'
        '        "bash": "command -v python3 >/dev/null 2>&1 || { echo \'python3 missing; failing closed\' >&2; exit 2; }; if [ -f \\"${COPILOT_HOME:-$HOME/.copilot}/scripts/global-harness-guard.py\\" ]; then python3 \\"${COPILOT_HOME:-$HOME/.copilot}/scripts/global-harness-guard.py\\" --protocol copilot; else echo \'global-harness-guard.py missing; failing closed\' >&2; exit 2; fi",\n'
        '        "failClosed": true,\n'
        '        "timeout": 10\n'
        '      }\n'
        '    ]\n'
        '  }\n'
        '}\n'
    )
    create_if_absent(gh_dir / "hooks" / "agent-harness-guard.json", copilot_hook_cfg)
elif target == "grok-build":
    create_if_absent(project_root / "AGENTS.md", rendered)
    print("Note: For Grok Build project hooks, run '/hooks-trust' (or '--trust') inside this workspace.")
else:
    create_if_absent(project_root / "AGENTS.md", rendered)

# Install repo-local git commit-msg hook (worktree-aware, never overrides core.hooksPath)
in_git = subprocess.run(
    ["git", "rev-parse", "--is-inside-work-tree"],
    cwd=str(project_root),
    capture_output=True,
    text=True,
)
if in_git.returncode == 0 and in_git.stdout.strip() == "true":
    hooks_path_cfg = subprocess.run(
        ["git", "config", "--get", "core.hooksPath"],
        cwd=str(project_root),
        capture_output=True,
        text=True,
    )
    if hooks_path_cfg.returncode == 0 and hooks_path_cfg.stdout.strip():
        print(f"Warning: git core.hooksPath is set to '{hooks_path_cfg.stdout.strip()}'; skipping commit-msg install.")
    else:
        git_hooks_res = subprocess.run(
            ["git", "rev-parse", "--git-path", "hooks"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
        )
        if git_hooks_res.returncode == 0 and git_hooks_res.stdout.strip():
            raw_hooks = Path(git_hooks_res.stdout.strip())
            resolved_hooks = raw_hooks if raw_hooks.is_absolute() else (project_root / raw_hooks)
            commit_msg_hook = resolved_hooks / "commit-msg"
            hook_body = (
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f'GUARD="{guard_script}"\n'
                'if [[ -f "$GUARD" ]]; then\n'
                '    exec python3 "$GUARD" --commit-msg "$1"\n'
                "fi\n"
                'echo "Warning: $GUARD not found; skipping attribution check." >&2\n'
                "exit 0\n"
            )
            if os.path.lexists(commit_msg_hook):
                print(f"Preserving existing git hook: {commit_msg_hook}")
            elif dry_run:
                print(f"[DRY-RUN] Would create git hook: {commit_msg_hook}")
            else:
                resolved_hooks.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(commit_msg_hook), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o755)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(hook_body)
                print(f"Created git hook: {commit_msg_hook}")

print("Project harness setup completed successfully!")
PY
