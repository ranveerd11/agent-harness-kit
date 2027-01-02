#!/usr/bin/env bash
# Idempotent, Cross-Platform Multi-Harness Engineering Installer
# Usage:
#   ./install.sh --target claude-code|antigravity|codex|opencode|t3code|grok-build|copilot|both|all|auto [--dry-run] [--uninstall] [--install-mcp] [--install-context-mode] [--with-sandbox] [--with-workflow-skills]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="auto"
DRY_RUN=0
UNINSTALL=0
INSTALL_MCP=0
INSTALL_CTX=0
WITH_SANDBOX=0
WITH_WORKFLOW_SKILLS=0

# shellcheck source=/dev/null
source "$REPO_ROOT/versions.lock"

usage() {
    cat <<'EOF' >&2
Usage:
  ./install.sh --target <targets> [--dry-run] [--uninstall] [--install-mcp] [--install-context-mode] [--with-sandbox] [--with-workflow-skills]

Targets (single value or comma-separated list):
  claude-code   Claude Code (~/.claude)
  antigravity   Antigravity CLI (~/.gemini/config)
  codex         OpenAI Codex CLI (${CODEX_HOME:-~/.codex})
  opencode      OpenCode (${XDG_CONFIG_HOME:-~/.config}/opencode)
  t3code        T3 Code control-plane bridge [stable] (${T3CODE_HOME:-~/.t3code})
  grok-build    Grok Build TUI + Desktop App (alias: cursor; ${GROK_HOME:-~/.grok} + ~/.cursor)
  copilot       GitHub Copilot (${COPILOT_HOME:-~/.copilot})
  both          Legacy alias for claude-code,antigravity
  all           All 7 supported targets
  auto          Auto-detect installed CLIs or existing config directories (default)

Options:
  --dry-run               Show planned changes without modifying files or accessing network
  --uninstall             Remove manifest-managed files and managed config blocks for selected targets
  --install-mcp           Register pinned openqodex and rea MCP servers (claude-code, antigravity, codex, opencode)
  --install-context-mode  Run 'context-mode setup --agents claude-code --yes' (claude-code)
  --with-sandbox          Generate declarative OS sandbox profile and verify backend availability
  --with-workflow-skills  Also install optional role/persona workflow skills alongside the core security skills
  -h, --help              Show this help message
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
        --uninstall)
            UNINSTALL=1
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
        --with-sandbox)
            WITH_SANDBOX=1
            shift
            ;;
        --with-workflow-skills)
            WITH_WORKFLOW_SKILLS=1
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

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 (>= 3.9) is required." >&2
    exit 1
fi

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || {
    echo "Error: Python 3.9 or higher is required." >&2
    exit 1
}

if [[ -r /proc/version ]] && grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
    echo "Note: WSL detected. Harness files will be installed under Linux HOME ($HOME), not /mnt/c."
fi

RESOLVED_TARGETS="$(python3 - "$REPO_ROOT" "$TARGET" "$DRY_RUN" "$UNINSTALL" "$INSTALL_MCP" "$OPENQODEX_VERSION" "$REA_AGENTS_VERSION" "$WITH_WORKFLOW_SKILLS" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
raw_target = sys.argv[2]
dry_run = sys.argv[3] == "1"
uninstall = sys.argv[4] == "1"
install_mcp = sys.argv[5] == "1"
openqodex_ver = sys.argv[6]
rea_agents_ver = sys.argv[7]
with_workflow_skills = sys.argv[8] == "1"
home = Path.home().resolve()
ts = time.strftime("%Y%m%d-%H%M%S")

VALID_TARGETS = ("claude-code", "antigravity", "codex", "opencode", "t3code", "grok-build", "copilot")
TARGET_ALIASES = {"cursor": "grok-build"}
MANAGED_BEGIN = "# BEGIN agent-harness-kit"
MANAGED_END = "# END agent-harness-kit"
SUPPORTED_MANIFEST_VERSION = 1


def log(msg: str) -> None:
    prefix = "[DRY-RUN] " if dry_run else ""
    sys.stderr.write(f"{prefix}{msg}\n")


def target_root(t: str) -> Path:
    if t == "claude-code":
        return (home / ".claude").resolve()
    if t == "antigravity":
        return (home / ".gemini" / "config").resolve()
    if t == "codex":
        env_dir = os.environ.get("CODEX_HOME", "").strip()
        return Path(env_dir).expanduser().resolve() if env_dir else (home / ".codex").resolve()
    if t == "opencode":
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        base = Path(xdg).expanduser().resolve() if xdg else (home / ".config").resolve()
        return (base / "opencode").resolve()
    if t == "t3code":
        env_dir = os.environ.get("T3CODE_HOME", "").strip()
        return Path(env_dir).expanduser().resolve() if env_dir else (home / ".t3code").resolve()
    if t == "grok-build":
        env_dir = os.environ.get("GROK_HOME", "").strip()
        return Path(env_dir).expanduser().resolve() if env_dir else (home / ".grok").resolve()
    if t == "copilot":
        env_dir = os.environ.get("COPILOT_HOME", "").strip()
        return Path(env_dir).expanduser().resolve() if env_dir else (home / ".copilot").resolve()
    raise ValueError(f"Unknown target: {t}")


def detect_auto_targets() -> list[str]:
    checks = {
        "claude-code": (("claude",), target_root("claude-code")),
        "antigravity": (("agy", "antigravity"), target_root("antigravity")),
        "codex": (("codex",), target_root("codex")),
        "opencode": (("opencode",), target_root("opencode")),
        "t3code": (("t3", "t3code"), target_root("t3code")),
        "grok-build": (("grok", "cursor"), target_root("grok-build")),
        "copilot": (("copilot",), target_root("copilot")),
    }
    found: list[str] = []
    for name in VALID_TARGETS:
        bins, cfg_dir = checks[name]
        if cfg_dir.is_dir() or any(shutil.which(b) is not None for b in bins):
            found.append(name)
    return found


def resolve_targets(spec: str) -> list[str]:
    tokens = [tok.strip() for tok in spec.split(",") if tok.strip()]
    if not tokens:
        sys.stderr.write("Error: --target cannot be empty.\n")
        sys.exit(2)
    resolved: list[str] = []
    for raw_tok in tokens:
        tok = TARGET_ALIASES.get(raw_tok, raw_tok)
        if tok == "both":
            for t in ("claude-code", "antigravity"):
                if t not in resolved:
                    resolved.append(t)
        elif tok == "all":
            for t in VALID_TARGETS:
                if t not in resolved:
                    resolved.append(t)
        elif tok == "auto":
            for t in detect_auto_targets():
                if t not in resolved:
                    resolved.append(t)
        elif tok in VALID_TARGETS:
            if tok not in resolved:
                resolved.append(tok)
        else:
            sys.stderr.write(
                f"Error: Invalid target '{raw_tok}'. Valid targets: {', '.join(VALID_TARGETS)}, cursor, both, all, auto.\n"
            )
            sys.exit(2)
    if not resolved:
        sys.stderr.write(
            "No installed harnesses detected by '--target auto'. "
            "Specify explicit targets (e.g., --target claude-code,codex,opencode).\n"
        )
        sys.exit(1)
    return resolved


def ensure_within_root(root: Path, dst: Path) -> None:
    root_res = root.resolve(strict=False)
    parent_res = dst.parent.resolve(strict=False)
    if parent_res != root_res and root_res not in parent_res.parents:
        raise RuntimeError(f"Refusing to write outside target root {root_res}: {dst}")
    if os.path.lexists(dst) and dst.is_symlink():
        try:
            target_res = dst.resolve(strict=False)
            if target_res != root_res and root_res not in target_res.parents:
                raise RuntimeError(f"Refusing to follow symlink escaping target root {root_res}: {dst} -> {target_res}")
        except OSError:
            pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(dst: Path, data: bytes, mode: int | None = None) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-harness-", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if mode is not None:
            os.chmod(tmp_name, mode)
        os.replace(tmp_name, dst)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class TargetSession:
    def __init__(self, target: str) -> None:
        self.target = target
        self.root = target_root(target)
        self.manifest_path = self.root / ".harness-manifest.json"
        self.files: dict[str, str] = {}
        self.symlinks: dict[str, str] = {}
        self.prev_manifest = self._load_manifest()

    def _load_manifest(self) -> dict:
        if self.manifest_path.is_file():
            try:
                data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError) as exc:
                sys.stderr.write(
                    f"Error: Refusing to overwrite unreadable/corrupt manifest {self.manifest_path}: {exc}\n"
                )
                sys.exit(1)
            if not isinstance(data, dict):
                sys.stderr.write(f"Error: Refusing to overwrite non-object manifest {self.manifest_path}.\n")
                sys.exit(1)
            ver = data.get("version", 1)
            if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1 or ver > SUPPORTED_MANIFEST_VERSION:
                sys.stderr.write(
                    f"Error: Unsupported manifest schema version '{ver}' in {self.manifest_path} "
                    f"(max supported: {SUPPORTED_MANIFEST_VERSION}); failing closed.\n"
                )
                sys.exit(1)
            return data
        return {"version": SUPPORTED_MANIFEST_VERSION, "target": self.target, "files": {}, "symlinks": {}}

    def _rel(self, dst: Path) -> str:
        return dst.relative_to(self.root).as_posix()

    def copy_file(
        self,
        src: Path,
        dst: Path,
        executable: bool = False,
        preserve_unmanaged: bool = False,
    ) -> None:
        rel = self._rel(dst)
        prev_files = self.prev_manifest.get("files") or {}
        prev_links = self.prev_manifest.get("symlinks") or {}
        if preserve_unmanaged and os.path.lexists(dst) and rel not in prev_files and rel not in prev_links:
            root_res = self.root.resolve(strict=False)
            parent_res = dst.parent.resolve(strict=False)
            if parent_res == root_res or root_res in parent_res.parents:
                log(f"[{self.target}] Preserve user-owned file: {dst}")
                return
        ensure_within_root(self.root, dst)
        data = src.read_bytes()
        digest = sha256_bytes(data)
        self.files[rel] = digest

        desired_mode = 0o755 if executable else 0o644
        if dst.is_file() and not dst.is_symlink():
            if sha256_bytes(dst.read_bytes()) == digest:
                cur_exec = bool(dst.stat().st_mode & 0o111)
                if cur_exec == executable:
                    return
        log(f"[{self.target}] Install file: {dst} <- {src.relative_to(repo)}")
        if dry_run:
            return
        if os.path.lexists(dst) and dst.is_symlink():
            dst.unlink()
        atomic_write_bytes(dst, data, mode=desired_mode)

    def sync_dir(self, src: Path, dst: Path, preserve_unmanaged: bool = False) -> None:
        for item in sorted(src.rglob("*")):
            if item.is_dir():
                continue
            if any(part in {".DS_Store", "__pycache__"} for part in item.parts) or item.suffix == ".pyc":
                continue
            rel_sub = item.relative_to(src)
            is_exec = bool(item.stat().st_mode & 0o111)
            self.copy_file(item, dst / rel_sub, executable=is_exec, preserve_unmanaged=preserve_unmanaged)

    def ensure_symlink(self, link_path: Path, link_target: str, fallback_src: Path | None = None) -> None:
        ensure_within_root(self.root, link_path)
        rel = self._rel(link_path)
        if os.path.lexists(link_path) and link_path.is_symlink() and os.readlink(link_path) == link_target:
            self.symlinks[rel] = link_target
            return
        log(f"[{self.target}] Ensure symlink: {link_path} -> {link_target}")
        self.symlinks[rel] = link_target
        if dry_run:
            return
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(link_path):
            link_path.unlink()
        try:
            link_path.symlink_to(link_target)
        except OSError:
            if fallback_src and fallback_src.is_file():
                self.symlinks.pop(rel, None)
                self.copy_file(fallback_src, link_path)
            else:
                raise

    def symlink_shared_agent_skills(self, target_skills_dir: Path) -> None:
        agents_skills = home / ".agents" / "skills"
        if not agents_skills.is_dir():
            return
        for entry in sorted(agents_skills.iterdir()):
            if not entry.is_dir() or not (entry / "SKILL.md").is_file():
                continue
            link_path = target_skills_dir / entry.name
            rel = self._rel(link_path)
            # Never overwrite a core skill or real directory owned by the user
            has_core_skill = any(f == rel or f.startswith(rel + "/") for f in self.files)
            if has_core_skill or (link_path.exists() and not link_path.is_symlink()):
                continue
            if os.path.lexists(link_path) and link_path.is_symlink() and os.readlink(link_path) == str(entry):
                self.symlinks[rel] = str(entry)
                continue
            log(f"[{self.target}] Symlink shared skill: {link_path} -> {entry}")
            self.symlinks[rel] = str(entry)
            if dry_run:
                continue
            target_skills_dir.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(link_path):
                link_path.unlink()
            try:
                link_path.symlink_to(entry)
            except OSError:
                self.symlinks.pop(rel, None)

    def _prune_empty_parents(self, removed_path: Path) -> None:
        skills_root = (self.root / "skills").resolve(strict=False)
        cur = removed_path.parent
        while cur != self.root and cur != skills_root:
            cur_res = cur.resolve(strict=False)
            if skills_root not in cur_res.parents:
                break
            try:
                cur.rmdir()
            except OSError:
                break
            cur = cur.parent

    def cleanup_stale(self) -> None:
        prev_files = self.prev_manifest.get("files") or {}
        prev_links = self.prev_manifest.get("symlinks") or {}
        for rel in sorted(set(prev_files) - set(self.files)):
            stale = self.root / rel
            if os.path.lexists(stale):
                log(f"[{self.target}] Remove stale file: {stale}")
                if not dry_run:
                    stale.unlink()
                    self._prune_empty_parents(stale)
        for rel in sorted(set(prev_links) - set(self.symlinks)):
            stale = self.root / rel
            if os.path.lexists(stale) and stale.is_symlink():
                log(f"[{self.target}] Remove stale symlink: {stale}")
                if not dry_run:
                    stale.unlink()

    def save_manifest(self) -> None:
        manifest = {
            "version": SUPPORTED_MANIFEST_VERSION,
            "target": self.target,
            "workflow_skills": with_workflow_skills,
            "files": dict(sorted(self.files.items())),
            "symlinks": dict(sorted(self.symlinks.items())),
        }
        payload = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        if self.manifest_path.is_file() and self.manifest_path.read_bytes() == payload:
            return
        log(f"[{self.target}] Write manifest: {self.manifest_path}")
        if dry_run:
            return
        atomic_write_bytes(self.manifest_path, payload, mode=0o644)


def merge_json_file(dst: Path, transform_fn, label: str) -> None:
    if dst.is_file():
        raw_existing = dst.read_text(encoding="utf-8")
        try:
            existing = json.loads(raw_existing)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"Error: Refusing to overwrite corrupt JSON config {dst}: {exc}\n")
            sys.exit(1)
        if not isinstance(existing, dict):
            sys.stderr.write(f"Error: Refusing to overwrite non-object JSON config {dst}.\n")
            sys.exit(1)
    else:
        raw_existing = ""
        existing = {}

    merged = transform_fn(dict(existing))
    new_text = json.dumps(merged, indent=2) + "\n"
    if dst.is_file() and raw_existing == new_text:
        return

    log(f"Merge JSON config ({label}): {dst}")
    if dry_run:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_file():
        backup = dst.with_name(f"{dst.name}.{ts}.bak")
        shutil.copy2(dst, backup)
        log(f"Backed up existing config to: {backup}")
    atomic_write_bytes(dst, new_text.encode("utf-8"), mode=0o644)


def merge_claude_settings(base_path: Path, dst_path: Path, remove: bool = False) -> None:
    base_cfg = json.loads(base_path.read_text(encoding="utf-8"))

    def _entry_cmds(entry: object) -> str:
        if not isinstance(entry, dict):
            return ""
        return " ".join(str(h.get("command", "")) for h in (entry.get("hooks") or []) if isinstance(h, dict))

    def _transform(merged: dict) -> dict:
        existing_hooks = merged.get("hooks") if isinstance(merged.get("hooks"), dict) else {}
        existing_pre = existing_hooks.get("PreToolUse") if isinstance(existing_hooks.get("PreToolUse"), list) else []
        filtered_pre = [
            e for e in existing_pre
            if "global-harness-guard.py" not in _entry_cmds(e)
            and "openqodex-push-gate.py" not in _entry_cmds(e)
        ]
        existing_post = existing_hooks.get("PostToolUse") if isinstance(existing_hooks.get("PostToolUse"), list) else []
        filtered_post = [
            e for e in existing_post
            if "post-tool-secret-scrubber.py" not in _entry_cmds(e)
        ]
        if remove:
            if filtered_pre:
                existing_hooks["PreToolUse"] = filtered_pre
            else:
                existing_hooks.pop("PreToolUse", None)
            if filtered_post:
                existing_hooks["PostToolUse"] = filtered_post
            else:
                existing_hooks.pop("PostToolUse", None)
            if existing_hooks:
                merged["hooks"] = existing_hooks
            else:
                merged.pop("hooks", None)
            return merged

        merged.setdefault("model", base_cfg["model"])
        existing_hooks["PreToolUse"] = list(base_cfg["hooks"]["PreToolUse"]) + filtered_pre
        if base_cfg["hooks"].get("PostToolUse"):
            existing_hooks["PostToolUse"] = list(base_cfg["hooks"]["PostToolUse"]) + filtered_post
        merged["hooks"] = existing_hooks

        perms = merged.get("permissions") if isinstance(merged.get("permissions"), dict) else {}
        deny_list = list(perms.get("deny")) if isinstance(perms.get("deny"), list) else []
        for rule in base_cfg["permissions"]["deny"]:
            if rule not in deny_list:
                deny_list.append(rule)
        perms["deny"] = deny_list
        merged["permissions"] = perms
        return merged

    if remove and not dst_path.is_file():
        return
    merge_json_file(dst_path, _transform, "claude-code")


def merge_opencode_config(base_path: Path, dst_path: Path, remove: bool = False) -> None:
    base_cfg = json.loads(base_path.read_text(encoding="utf-8"))

    def _transform(merged: dict) -> dict:
        if remove:
            perms = merged.get("permission")
            if isinstance(perms, dict) and isinstance(perms.get("bash"), dict):
                for k in base_cfg["permission"]["bash"]:
                    perms["bash"].pop(k, None)
                if not perms["bash"]:
                    perms.pop("bash", None)
                if not perms:
                    merged.pop("permission", None)
            return merged

        merged.setdefault("$schema", base_cfg["$schema"])
        perms = dict(merged.get("permission")) if isinstance(merged.get("permission"), dict) else {}
        bash_perms = dict(perms.get("bash")) if isinstance(perms.get("bash"), dict) else {}
        for k, v in base_cfg["permission"]["bash"].items():
            bash_perms.setdefault(k, v)
        perms["bash"] = bash_perms
        merged["permission"] = perms

        if install_mcp:
            mcp_cfg = dict(merged.get("mcp")) if isinstance(merged.get("mcp"), dict) else {}
            mcp_cfg.setdefault("openqodex", {"type": "local", "command": ["npx", "-y", f"openqodex@{openqodex_ver}", "mcp"]})
            mcp_cfg.setdefault("rea", {"type": "local", "command": ["npx", "-y", f"rea-agents@{rea_agents_ver}", "mcp"]})
            merged["mcp"] = mcp_cfg
        return merged

    if remove and not dst_path.is_file():
        return
    merge_json_file(dst_path, _transform, "opencode")


def merge_antigravity_mcp_config(dst_path: Path) -> None:
    def _transform(merged: dict) -> dict:
        servers = dict(merged.get("mcpServers")) if isinstance(merged.get("mcpServers"), dict) else {}
        servers.setdefault("openqodex", {"command": "npx", "args": ["-y", f"openqodex@{openqodex_ver}", "mcp"]})
        servers.setdefault("rea", {"command": "npx", "args": ["-y", f"rea-agents@{rea_agents_ver}", "mcp"]})
        merged["mcpServers"] = servers
        return merged

    merge_json_file(dst_path, _transform, "antigravity-mcp")


def merge_toml_managed_block(snippet_path: Path, dst_path: Path, remove: bool = False) -> None:
    if remove and not dst_path.is_file():
        return
    existing = dst_path.read_text(encoding="utf-8") if dst_path.is_file() else ""
    lines = existing.splitlines()
    out_lines: list[str] = []
    in_block = False
    for line in lines:
        if line.strip() == MANAGED_BEGIN:
            in_block = True
            continue
        if in_block and line.strip() == MANAGED_END:
            in_block = False
            continue
        if not in_block:
            out_lines.append(line)

    cleaned = "\n".join(out_lines).rstrip()
    if remove:
        new_text = (cleaned + "\n") if cleaned else ""
    else:
        snippet = snippet_path.read_text(encoding="utf-8").strip()
        block = f"{MANAGED_BEGIN}\n{snippet}\n{MANAGED_END}"
        new_text = f"{cleaned}\n\n{block}\n" if cleaned else f"{block}\n"

    if dst_path.is_file() and existing == new_text:
        return

    log(f"Update managed TOML block: {dst_path}")
    if dry_run:
        return
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if dst_path.is_file():
        backup = dst_path.with_name(f"{dst_path.name}.{ts}.bak")
        shutil.copy2(dst_path, backup)
        log(f"Backed up existing config to: {backup}")
    atomic_write_bytes(dst_path, new_text.encode("utf-8"), mode=0o644)


def install_common_core(sess: TargetSession, models_src: Path, include_skills: bool = True) -> None:
    root = sess.root
    sess.copy_file(repo / "core/harness/forbidden_attribution_patterns.txt", root / "harness/forbidden_attribution_patterns.txt")
    if models_src.is_file():
        sess.copy_file(models_src, root / "harness/models.env")
    sess.sync_dir(repo / "core/rules", root / "rules")
    sess.copy_file(repo / "core/scripts/global-harness-guard.py", root / "scripts/global-harness-guard.py", executable=True)
    sess.copy_file(repo / "core/scripts/harness_packs.py", root / "scripts/harness_packs.py")
    sess.copy_file(repo / "core/scripts/harness_audit.py", root / "scripts/harness_audit.py")
    sess.copy_file(repo / "core/scripts/harness_loop_breaker.py", root / "scripts/harness_loop_breaker.py")
    sess.copy_file(repo / "core/scripts/harness_scan.py", root / "scripts/harness_scan.py")
    sess.copy_file(repo / "core/scripts/harness_sandbox.py", root / "scripts/harness_sandbox.py")
    sess.copy_file(repo / "core/scripts/harness_allow_once.py", root / "scripts/harness_allow_once.py")
    sess.copy_file(repo / "core/scripts/harness_undo.py", root / "scripts/harness_undo.py")
    sess.copy_file(repo / "core/scripts/harness_sync.py", root / "scripts/harness_sync.py")
    sess.copy_file(repo / "core/scripts/post-tool-secret-scrubber.py", root / "scripts/post-tool-secret-scrubber.py", executable=True)
    sess.copy_file(repo / "core/scripts/openqodex-push-gate.py", root / "scripts/openqodex-push-gate.py", executable=True)
    if (home / ".agents" / "skills" / "modern-web-guidance").is_dir():
        sess.copy_file(repo / "core/scripts/modern-web-bridge.py", root / "scripts/modern-web-bridge.py", executable=True)
    sess.sync_dir(repo / "core/scripts/tests", root / "scripts/tests")
    if include_skills:
        sess.sync_dir(repo / "core/skills", root / "skills", preserve_unmanaged=True)
        if with_workflow_skills and (repo / "core/optional-skills").is_dir():
            sess.sync_dir(repo / "core/optional-skills", root / "skills", preserve_unmanaged=True)
        sess.symlink_shared_agent_skills(root / "skills")
    sess.copy_file(repo / "core/templates/AGENTS.md.template", root / "templates/AGENTS.md.template")
    sess.copy_file(repo / "core/templates/setup-project.sh", root / "templates/setup-project.sh", executable=True)


def merge_hooks_json_file(base_path: Path, dst_path: Path, target_label: str, remove: bool = False) -> None:
    base_cfg = json.loads(base_path.read_text(encoding="utf-8"))
    markers = ("global-harness-guard.py", "post-tool-secret-scrubber.py", "openqodex-push-gate.py")

    def _entry_text(entry: object) -> str:
        if not isinstance(entry, dict):
            return ""
        parts = [str(entry.get("command", "")), str(entry.get("bash", ""))]
        for h in (entry.get("hooks") or []):
            if isinstance(h, dict):
                parts.append(str(h.get("command", "")))
                parts.append(str(h.get("bash", "")))
        return " ".join(parts)

    def _transform(merged: dict) -> dict:
        if not remove and "version" in base_cfg:
            merged.setdefault("version", base_cfg["version"])
        existing_hooks = merged.get("hooks") if isinstance(merged.get("hooks"), dict) else {}
        base_hooks = base_cfg.get("hooks") if isinstance(base_cfg.get("hooks"), dict) else {}
        for event_name, base_entries in base_hooks.items():
            cur_list = existing_hooks.get(event_name) if isinstance(existing_hooks.get(event_name), list) else []
            filtered = [e for e in cur_list if not any(m in _entry_text(e) for m in markers)]
            if remove:
                if filtered:
                    existing_hooks[event_name] = filtered
                else:
                    existing_hooks.pop(event_name, None)
            else:
                existing_hooks[event_name] = list(base_entries) + filtered
        if existing_hooks:
            merged["hooks"] = existing_hooks
        else:
            merged.pop("hooks", None)
        return merged

    if remove and not dst_path.is_file():
        return
    merge_json_file(dst_path, _transform, target_label)


def install_target(t: str) -> None:
    sess = TargetSession(t)
    root = sess.root

    if t == "claude-code":
        sess.copy_file(repo / "targets/claude-code/CLAUDE.md", root / "CLAUDE.md")
        install_common_core(sess, repo / "core/harness/models.claude.env")
        sess.sync_dir(repo / "targets/claude-code/agents", root / "agents")
        sess.copy_file(repo / "targets/claude-code/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
        if (home / ".agents" / "skills" / "hallmark").is_dir():
            sess.copy_file(repo / "targets/claude-code/hallmark-claude-review.py", root / "scripts/hallmark-claude-review.py", executable=True)
        sess.copy_file(repo / "core/templates/CLAUDE.md.template", root / "templates/CLAUDE.md.template")
        merge_claude_settings(repo / "targets/claude-code/settings.base.json", root / "settings.json")

    elif t == "antigravity":
        sess.copy_file(repo / "targets/antigravity/AGENTS.md", root / "AGENTS.md")
        sess.ensure_symlink(root / "GEMINI.md", "AGENTS.md", fallback_src=repo / "targets/antigravity/AGENTS.md")
        install_common_core(sess, repo / "core/harness/models.agy.env")
        sess.sync_dir(repo / "targets/antigravity/agents", root / "agents")
        sess.copy_file(repo / "targets/antigravity/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
        sess.copy_file(repo / "targets/antigravity/openqodex-agy-review.py", root / "scripts/openqodex-agy-review.py", executable=True)
        if (home / ".agents" / "skills" / "hallmark").is_dir():
            sess.copy_file(repo / "targets/antigravity/hallmark-agy-review.py", root / "scripts/hallmark-agy-review.py", executable=True)
        sess.copy_file(repo / "core/templates/GEMINI.md.template", root / "templates/GEMINI.md.template")
        hooks_dst = root / "hooks.json"
        if not dry_run and hooks_dst.is_file():
            new_bytes = (repo / "targets/antigravity/hooks.json").read_bytes()
            if hooks_dst.read_bytes() != new_bytes:
                shutil.copy2(hooks_dst, hooks_dst.with_name(f"hooks.json.{ts}.bak"))
        sess.copy_file(repo / "targets/antigravity/hooks.json", hooks_dst)
        if install_mcp:
            merge_antigravity_mcp_config(root / "mcp_config.json")

    elif t == "codex":
        sess.copy_file(repo / "targets/codex/AGENTS.md", root / "AGENTS.md")
        install_common_core(sess, repo / "core/harness/models.codex.env")
        sess.copy_file(repo / "targets/codex/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
        merge_toml_managed_block(repo / "targets/codex/config.managed.toml", root / "config.toml")
        merge_hooks_json_file(repo / "targets/codex/hooks.json", root / "hooks.json", "codex")
        log("[codex] IMPORTANT: Approve the installed PreToolUse hook hash via '/hooks' in Codex CLI (or '--dangerously-bypass-hook-trust' in automation).")

    elif t == "opencode":
        sess.copy_file(repo / "targets/opencode/AGENTS.md", root / "AGENTS.md")
        install_common_core(sess, repo / "core/harness/models.opencode.env")
        sess.copy_file(repo / "targets/opencode/tier-dispatch.sh", root / "scripts/tier-dispatch.sh", executable=True)
        sess.copy_file(repo / "targets/opencode/plugins/global-harness-guard.ts", root / "plugins/global-harness-guard.ts")
        merge_opencode_config(repo / "targets/opencode/opencode.base.json", root / "opencode.json")

    elif t == "t3code":
        sess.copy_file(repo / "targets/t3code/AGENTS.md", root / "AGENTS.md")
        sess.copy_file(repo / "targets/t3code/t3code-harness.json", root / "t3code-harness.json")
        sess.copy_file(repo / "core/harness/forbidden_attribution_patterns.txt", root / "harness/forbidden_attribution_patterns.txt")
        sess.copy_file(repo / "core/scripts/global-harness-guard.py", root / "scripts/global-harness-guard.py", executable=True)
        sess.copy_file(repo / "core/scripts/harness_packs.py", root / "scripts/harness_packs.py")
        sess.copy_file(repo / "core/scripts/harness_audit.py", root / "scripts/harness_audit.py")
        sess.copy_file(repo / "core/scripts/harness_loop_breaker.py", root / "scripts/harness_loop_breaker.py")
        sess.copy_file(repo / "core/scripts/harness_scan.py", root / "scripts/harness_scan.py")
        sess.copy_file(repo / "core/scripts/harness_sandbox.py", root / "scripts/harness_sandbox.py")
        sess.copy_file(repo / "core/scripts/harness_allow_once.py", root / "scripts/harness_allow_once.py")
        sess.copy_file(repo / "core/scripts/harness_undo.py", root / "scripts/harness_undo.py")
        sess.copy_file(repo / "core/scripts/harness_sync.py", root / "scripts/harness_sync.py")
        sess.copy_file(repo / "targets/t3code/t3code-bridge.sh", root / "scripts/t3code-bridge.sh", executable=True)
        sess.copy_file(repo / "core/templates/AGENTS.md.template", root / "templates/AGENTS.md.template")
        sess.copy_file(repo / "core/templates/setup-project.sh", root / "templates/setup-project.sh", executable=True)

    elif t == "grok-build":
        sess.copy_file(repo / "targets/grok-build/AGENTS.md", root / "AGENTS.md")
        install_common_core(sess, repo / "core/harness/models.agy.env", include_skills=False)
        merge_hooks_json_file(repo / "targets/grok-build/hooks.tui.json", root / "hooks" / "agent-harness-guard.json", "grok-build")
        merge_hooks_json_file(repo / "targets/grok-build/hooks.desktop.json", home / ".cursor" / "hooks.json", "grok-build-desktop")
        log("[grok-build] Note: For project-level hooks, run '/hooks-trust' (or '--trust') inside your workspace.")

    elif t == "copilot":
        sess.copy_file(repo / "targets/copilot/AGENTS.md", root / "AGENTS.md")
        install_common_core(sess, repo / "core/harness/models.agy.env", include_skills=False)
        merge_hooks_json_file(repo / "targets/copilot/hooks.json", root / "hooks" / "agent-harness-guard.json", "copilot")

    sess.cleanup_stale()
    sess.save_manifest()


def uninstall_target(t: str) -> None:
    sess = TargetSession(t)
    root = sess.root
    if not sess.manifest_path.is_file():
        log(f"[{t}] No harness manifest found at {sess.manifest_path}; skipping.")
        return

    if t == "claude-code":
        merge_claude_settings(repo / "targets/claude-code/settings.base.json", root / "settings.json", remove=True)
    elif t == "codex":
        merge_toml_managed_block(repo / "targets/codex/config.managed.toml", root / "config.toml", remove=True)
        merge_hooks_json_file(repo / "targets/codex/hooks.json", root / "hooks.json", "codex", remove=True)
    elif t == "opencode":
        merge_opencode_config(repo / "targets/opencode/opencode.base.json", root / "opencode.json", remove=True)
    elif t == "grok-build":
        merge_hooks_json_file(repo / "targets/grok-build/hooks.tui.json", root / "hooks" / "agent-harness-guard.json", "grok-build", remove=True)
        merge_hooks_json_file(repo / "targets/grok-build/hooks.desktop.json", home / ".cursor" / "hooks.json", "grok-build-desktop", remove=True)
    elif t == "copilot":
        merge_hooks_json_file(repo / "targets/copilot/hooks.json", root / "hooks" / "agent-harness-guard.json", "copilot", remove=True)

    for rel in sorted((sess.prev_manifest.get("files") or {}).keys()):
        p = root / rel
        if os.path.lexists(p):
            log(f"[{t}] Remove file: {p}")
            if not dry_run:
                p.unlink()
                sess._prune_empty_parents(p)
    for rel in sorted((sess.prev_manifest.get("symlinks") or {}).keys()):
        p = root / rel
        if os.path.lexists(p) and p.is_symlink():
            log(f"[{t}] Remove symlink: {p}")
            if not dry_run:
                p.unlink()
    log(f"[{t}] Remove manifest: {sess.manifest_path}")
    if not dry_run and sess.manifest_path.is_file():
        sess.manifest_path.unlink()


targets = resolve_targets(raw_target)
for t in targets:
    if uninstall:
        uninstall_target(t)
    else:
        install_target(t)

action = "uninstallation" if uninstall else "installation"
log(f"Harness {action} completed for targets: {', '.join(targets)}")
print(" ".join(targets))
PY
)"

if [[ "$UNINSTALL" -eq 1 ]]; then
    exit 0
fi

for t in $RESOLVED_TARGETS; do
    if [[ "$INSTALL_CTX" -eq 1 ]]; then
        if [[ "$t" == "claude-code" ]]; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
                echo "[DRY-RUN] Would run: context-mode setup --agents claude-code --yes"
            elif command -v context-mode >/dev/null 2>&1; then
                context-mode setup --agents claude-code --yes
                if [[ "$WITH_WORKFLOW_SKILLS" -eq 1 ]]; then
                    "$REPO_ROOT/install.sh" --target claude-code --with-workflow-skills
                else
                    "$REPO_ROOT/install.sh" --target claude-code
                fi
            else
                echo "Warning: context-mode not found in PATH; install via 'npm i -g context-mode@${CONTEXT_MODE_VERSION}'." >&2
            fi
        else
            echo "Note: --install-context-mode currently applies to claude-code (skipped for $t)."
        fi
    fi

    if [[ "$INSTALL_MCP" -eq 1 ]]; then
        if [[ "$t" == "claude-code" ]]; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
                echo "[DRY-RUN] Would register Claude Code MCP servers: openqodex@${OPENQODEX_VERSION}, rea-agents@${REA_AGENTS_VERSION}"
            elif command -v claude >/dev/null 2>&1; then
                claude mcp add --scope user openqodex -- npx -y "openqodex@${OPENQODEX_VERSION}" mcp || true
                claude mcp add --scope user rea -- npx -y "rea-agents@${REA_AGENTS_VERSION}" mcp || true
            else
                echo "Warning: claude binary not found in PATH; skipping MCP registration." >&2
            fi
        elif [[ "$t" == "codex" ]]; then
            if [[ "$DRY_RUN" -eq 1 ]]; then
                echo "[DRY-RUN] Would register Codex MCP servers: openqodex@${OPENQODEX_VERSION}, rea-agents@${REA_AGENTS_VERSION}"
            elif command -v codex >/dev/null 2>&1; then
                codex mcp add openqodex -- npx -y "openqodex@${OPENQODEX_VERSION}" mcp || true
                codex mcp add rea -- npx -y "rea-agents@${REA_AGENTS_VERSION}" mcp || true
            else
                echo "Warning: codex binary not found in PATH; skipping MCP registration." >&2
            fi
        elif [[ "$t" == "antigravity" || "$t" == "opencode" ]]; then
            echo "MCP servers openqodex@${OPENQODEX_VERSION} and rea-agents@${REA_AGENTS_VERSION} configured in $t JSON config."
        else
            echo "Note: --install-mcp applies to claude-code, antigravity, codex, and opencode (skipped for $t)."
        fi
    fi
done

if [[ "$WITH_SANDBOX" -eq 1 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[DRY-RUN] Would generate OS sandbox profile and verify sandbox backend."
    else
        python3 - "$REPO_ROOT" <<'PY'
import importlib.util, sys
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
sb_path = repo / "core" / "scripts" / "harness_sandbox.py"
spec = importlib.util.spec_from_file_location("harness_sandbox_inst", sb_path)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
backend, binary = mod.detect_backend(preferred="auto", network="off")
out = mod.write_default_sandbox_profile(workspace=".")
print(f"OS Sandbox configured ({backend}: {binary}) -> {out}")
PY
    fi
fi
