#!/usr/bin/env bash
# Idempotent Engineering Harness Installer
# Usage: ./install.sh --target claude-code|antigravity|both [--dry-run] [--install-mcp] [--install-context-mode]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="claude-code"
DRY_RUN=0
INSTALL_MCP=0
INSTALL_CTX=0

# shellcheck source=/dev/null
source "$REPO_ROOT/versions.lock"

usage() {
    cat <<'EOF' >&2
Usage:
  ./install.sh --target claude-code|antigravity|both [--dry-run] [--install-mcp] [--install-context-mode]

Options:
  --target <mode>         Target CLI harness to provision (default: claude-code)
  --dry-run               Show planned changes without modifying files
  --install-mcp           Register pinned openqodex and rea MCP servers (claude-code target)
  --install-context-mode  Run 'context-mode setup --agents claude-code --yes' (claude-code target)
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)
            [[ $# -ge 2 ]] || usage
            TARGET="$2"
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --install-mcp)
            INSTALL_MCP=1
            shift
            ;;
        --install-context-mode)
            INSTALL_CTX=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "Error: Unknown argument '$1'" >&2
            usage
            ;;
    esac
done

case "$TARGET" in
    claude-code|antigravity|both) ;;
    *)
        echo "Error: Invalid --target '$TARGET' (expected claude-code|antigravity|both)" >&2
        exit 2
        ;;
esac

python3 - "$REPO_ROOT" "$TARGET" "$DRY_RUN" <<'PY'
import json
import os
import shutil
import sys
import time
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
target = sys.argv[2]
dry_run = sys.argv[3] == "1"
home = Path.home().resolve()
ts = time.strftime("%Y%m%d-%H%M%S")


def log(msg: str) -> None:
    prefix = "[DRY-RUN] " if dry_run else ""
    print(f"{prefix}{msg}")


def copy_file(src: Path, dst: Path, executable: bool = False) -> None:
    log(f"Install file: {dst} <- {src.relative_to(repo)}")
    if dry_run:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    if executable:
        dst.chmod(0o755)


def sync_dir(src: Path, dst: Path) -> None:
    log(f"Sync dir: {dst} <- {src.relative_to(repo)}")
    if dry_run:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".DS_Store", "__pycache__", "*.pyc"),
    )


def symlink_agent_skills(target_skills_dir: Path) -> None:
    agents_skills = home / ".agents" / "skills"
    if not agents_skills.is_dir():
        return
    for entry in sorted(agents_skills.iterdir()):
        if not entry.is_dir() or not (entry / "SKILL.md").is_file():
            continue
        link_path = target_skills_dir / entry.name
        if link_path.exists() and not link_path.is_symlink():
            continue
        log(f"Symlink skill: {link_path} -> {entry}")
        if dry_run:
            continue
        target_skills_dir.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(link_path):
            link_path.unlink()
        link_path.symlink_to(entry)


def merge_claude_settings(base_path: Path, dst_path: Path) -> None:
    base_cfg = json.loads(base_path.read_text(encoding="utf-8"))
    if dst_path.is_file():
        try:
            existing = json.loads(dst_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing = {}
    else:
        existing = {}

    if not isinstance(existing, dict):
        existing = {}

    merged = dict(existing)
    merged.setdefault("model", base_cfg["model"])

    # Merge PreToolUse hooks idempotently (harness guard first, preserving third-party hooks like context-mode)
    existing_hooks = merged.get("hooks") if isinstance(merged.get("hooks"), dict) else {}
    existing_pre = existing_hooks.get("PreToolUse") if isinstance(existing_hooks.get("PreToolUse"), list) else []

    def _entry_cmds(entry: object) -> str:
        if not isinstance(entry, dict):
            return ""
        return " ".join(str(h.get("command", "")) for h in (entry.get("hooks") or []) if isinstance(h, dict))

    filtered_pre = [
        e for e in existing_pre
        if "global-harness-guard.py" not in _entry_cmds(e)
        and "openqodex-push-gate.py" not in _entry_cmds(e)
    ]
    new_pre = list(base_cfg["hooks"]["PreToolUse"]) + filtered_pre
    existing_hooks["PreToolUse"] = new_pre
    merged["hooks"] = existing_hooks

    # Merge permissions.deny without duplicates
    perms = merged.get("permissions") if isinstance(merged.get("permissions"), dict) else {}
    deny_list = perms.get("deny") if isinstance(perms.get("deny"), list) else []
    for rule in base_cfg["permissions"]["deny"]:
        if rule not in deny_list:
            deny_list.append(rule)
    perms["deny"] = deny_list
    merged["permissions"] = perms

    log(f"Merge settings: {dst_path} (preserving existing user & plugin hooks)")
    if dry_run:
        return
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.is_file():
        backup = dst_path.with_name(f"settings.json.{ts}.bak")
        shutil.copy2(dst_path, backup)
        log(f"Backed up existing settings to: {backup}")
    dst_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")


def install_claude_code() -> None:
    root = home / ".claude"
    copy_file(repo / "targets/claude-code/CLAUDE.md", root / "CLAUDE.md")
    copy_file(repo / "core/harness/forbidden_attribution_patterns.txt", root / "harness/forbidden_attribution_patterns.txt")
    copy_file(repo / "core/harness/models.claude.env", root / "harness/models.env")
    sync_dir(repo / "core/rules", root / "rules")
    sync_dir(repo / "targets/claude-code/agents", root / "agents")
    copy_file(repo / "core/scripts/global-harness-guard.py", root / "scripts/global-harness-guard.py", executable=True)
    copy_file(repo / "core/scripts/openqodex-push-gate.py", root / "scripts/openqodex-push-gate.py", executable=True)
    copy_file(repo / "core/scripts/modern-web-bridge.py", root / "scripts/modern-web-bridge.py", executable=True)
    copy_file(repo / "targets/claude-code/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
    copy_file(repo / "targets/claude-code/hallmark-claude-review.py", root / "scripts/hallmark-claude-review.py", executable=True)
    sync_dir(repo / "core/scripts/tests", root / "scripts/tests")
    sync_dir(repo / "core/skills", root / "skills")
    symlink_agent_skills(root / "skills")
    copy_file(repo / "core/templates/CLAUDE.md.template", root / "templates/CLAUDE.md.template")
    copy_file(repo / "core/templates/setup-project.sh", root / "templates/setup-project.sh", executable=True)
    merge_claude_settings(repo / "targets/claude-code/settings.base.json", root / "settings.json")


def install_antigravity() -> None:
    root = home / ".gemini" / "config"
    copy_file(repo / "targets/antigravity/AGENTS.md", root / "AGENTS.md")
    gemini_link = root / "GEMINI.md"
    log(f"Ensure symlink: {gemini_link} -> AGENTS.md")
    if not dry_run:
        root.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(gemini_link):
            gemini_link.unlink()
        gemini_link.symlink_to("AGENTS.md")
    copy_file(repo / "core/harness/forbidden_attribution_patterns.txt", root / "harness/forbidden_attribution_patterns.txt")
    copy_file(repo / "core/harness/models.agy.env", root / "harness/models.env")
    sync_dir(repo / "core/rules", root / "rules")
    sync_dir(repo / "targets/antigravity/agents", root / "agents")
    copy_file(repo / "core/scripts/global-harness-guard.py", root / "scripts/global-harness-guard.py", executable=True)
    copy_file(repo / "core/scripts/openqodex-push-gate.py", root / "scripts/openqodex-push-gate.py", executable=True)
    copy_file(repo / "core/scripts/modern-web-bridge.py", root / "scripts/modern-web-bridge.py", executable=True)
    copy_file(repo / "targets/antigravity/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
    copy_file(repo / "targets/antigravity/openqodex-agy-review.py", root / "scripts/openqodex-agy-review.py", executable=True)
    copy_file(repo / "targets/antigravity/hallmark-agy-review.py", root / "scripts/hallmark-agy-review.py", executable=True)
    sync_dir(repo / "core/scripts/tests", root / "scripts/tests")
    sync_dir(repo / "core/skills", root / "skills")
    symlink_agent_skills(root / "skills")
    copy_file(repo / "core/templates/GEMINI.md.template", root / "templates/GEMINI.md.template")
    copy_file(repo / "core/templates/setup-project.sh", root / "templates/setup-project.sh", executable=True)
    hooks_dst = root / "hooks.json"
    if not dry_run and hooks_dst.is_file():
        shutil.copy2(hooks_dst, hooks_dst.with_name(f"hooks.json.{ts}.bak"))
    copy_file(repo / "targets/antigravity/hooks.json", hooks_dst)


if target in ("claude-code", "both"):
    install_claude_code()
if target in ("antigravity", "both"):
    install_antigravity()
print("Harness installation completed.")
PY

if [[ "$TARGET" == "claude-code" || "$TARGET" == "both" ]]; then
    if [[ "$INSTALL_CTX" -eq 1 ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            echo "[DRY-RUN] Would run: context-mode setup --agents claude-code --yes"
        elif command -v context-mode >/dev/null 2>&1; then
            context-mode setup --agents claude-code --yes
            # Re-run settings merge so global-harness-guard remains first in PreToolUse
            "$REPO_ROOT/install.sh" --target claude-code
        else
            echo "Warning: context-mode not found in PATH; install via 'npm i -g context-mode@${CONTEXT_MODE_VERSION}'." >&2
        fi
    fi

    if [[ "$INSTALL_MCP" -eq 1 ]]; then
        if [[ "$DRY_RUN" -eq 1 ]]; then
            echo "[DRY-RUN] Would register MCP servers: openqodex@${OPENQODEX_VERSION}, rea-agents@${REA_AGENTS_VERSION}"
        elif command -v claude >/dev/null 2>&1; then
            claude mcp add --scope user openqodex -- npx -y "openqodex@${OPENQODEX_VERSION}" mcp || true
            claude mcp add --scope user rea -- npx -y "rea-agents@${REA_AGENTS_VERSION}" mcp || true
        else
            echo "Warning: claude binary not found in PATH; skipping MCP registration." >&2
        fi
    fi
fi
