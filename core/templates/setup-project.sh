#!/usr/bin/env bash
# Unified Project Harness Initializer (supports claude-code and antigravity targets)
# Usage: ./setup-project.sh [--target claude-code|antigravity] [--dry-run] [project-path]

set -euo pipefail

TARGET="claude-code"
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
            echo "Usage: $0 [--target claude-code|antigravity] [--dry-run] [project-path]" >&2
            exit 0
            ;;
        *)
            PROJECT_PATH="$1"
            shift
            ;;
    esac
done

if [[ "$TARGET" != "claude-code" && "$TARGET" != "antigravity" ]]; then
    echo "Error: Unsupported target '$TARGET' (expected claude-code|antigravity)" >&2
    exit 2
fi

if [[ ! -d "$PROJECT_PATH" ]]; then
    echo "Error: Directory '$PROJECT_PATH' does not exist." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ABS_PROJECT_PATH="$(cd "$PROJECT_PATH" && pwd)"

if [[ "$TARGET" == "claude-code" ]]; then
    TEMPLATE_FILE="$SCRIPT_DIR/CLAUDE.md.template"
    GUARD_SCRIPT="$HOME/.claude/scripts/global-harness-guard.py"
else
    TEMPLATE_FILE="$SCRIPT_DIR/GEMINI.md.template"
    GUARD_SCRIPT="$HOME/.gemini/config/scripts/global-harness-guard.py"
fi

if [[ ! -f "$TEMPLATE_FILE" ]]; then
    echo "Error: Template file '$TEMPLATE_FILE' does not exist." >&2
    exit 1
fi

python3 - "$ABS_PROJECT_PATH" "$TEMPLATE_FILE" "$GUARD_SCRIPT" "$TARGET" "$DRY_RUN" <<'PY'
import json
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


print(f"Initializing {target} 4-tier harness in: {project_root} (dry_run={dry_run})")

if target == "claude-code":
    claude_md = project_root / "CLAUDE.md"
    check_symlink_health(claude_md)
    if os.path.lexists(claude_md):
        print(f"Preserving existing: {claude_md}")
    elif dry_run:
        print(f"[DRY-RUN] Would create: {claude_md}")
    else:
        fd = os.open(str(claude_md), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        print(f"Created: {claude_md}")
else:
    agents_md = project_root / "AGENTS.md"
    gemini_md = project_root / "GEMINI.md"
    check_symlink_health(agents_md)
    check_symlink_health(gemini_md)
    if os.path.lexists(agents_md):
        print(f"Preserving existing: {agents_md}")
    elif dry_run:
        print(f"[DRY-RUN] Would create: {agents_md}")
    else:
        fd = os.open(str(agents_md), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        print(f"Created: {agents_md}")

    if not os.path.lexists(gemini_md):
        if dry_run:
            print(f"[DRY-RUN] Would symlink: {gemini_md} -> AGENTS.md")
        else:
            gemini_md.symlink_to("AGENTS.md")
            print(f"Symlinked: {gemini_md} -> AGENTS.md")
    else:
        print(f"Preserving existing: {gemini_md}")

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
