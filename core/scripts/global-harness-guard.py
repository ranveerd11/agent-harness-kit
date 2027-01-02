#!/usr/bin/env python3
"""Multi-protocol PreToolUse, CLI, and Git commit-msg mechanical safety gate.

Supports:
- Claude Code hook payloads (snake_case `tool_name` / `tool_input`)
- Antigravity CLI hook payloads (camelCase `toolCall.name` / `toolCall.args`)
- OpenCode plugin payloads (`protocol: "opencode"` or `hook: "tool.execute.before"`, `tool` / `args`)
- Direct shell check mode (`--check-cmd "<command>"`)
- Git `commit-msg` hook mode (`--commit-msg <COMMIT_EDITMSG>`)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import importlib
import json
import os
import re
import shlex
import stat
import sys
import time
from pathlib import Path
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if not sys.path or sys.path[0] != _SCRIPT_DIR:
    sys.path.insert(0, _SCRIPT_DIR)

_SIBLING_CACHE: dict[str, Any] = {}
_LAST_EVAL_META: dict[str, Any] = {"rule_id": "", "exempted_by": None, "event_override": None}
_ALLOWED_SIBLINGS = frozenset(
    {
        "harness_packs",
        "harness_audit",
        "harness_loop_breaker",
        "harness_scan",
        "harness_sandbox",
        "harness_allow_once",
        "harness_undo",
        "harness_sync",
    }
)


def _import_sibling(module_name: str) -> Any:
    """Import a trusted sibling module from this script's directory and verify schema handshake."""
    if module_name not in _ALLOWED_SIBLINGS:
        raise RuntimeError(f"Unsupported sibling module requested: {module_name!r}")
    cached = _SIBLING_CACHE.get(module_name)
    if cached is not None:
        return cached
    expected_dir = Path(__file__).resolve().parent
    candidate = expected_dir / f"{module_name}.py"
    if not candidate.is_file():
        raise RuntimeError(f"Required sibling module missing: {candidate}")
    if not sys.path or sys.path[0] != str(expected_dir):
        sys.path.insert(0, str(expected_dir))
    existing = sys.modules.get(module_name)
    if existing is not None:
        existing_file = getattr(existing, "__file__", None)
        if not existing_file or Path(existing_file).resolve().parent != expected_dir:
            del sys.modules[module_name]
    mod = importlib.import_module(module_name)
    mod_file = getattr(mod, "__file__", None)
    if not mod_file or Path(mod_file).resolve().parent != expected_dir:
        raise RuntimeError(
            f"Sibling module '{module_name}' resolved outside script directory ({mod_file!r}); failing closed."
        )
    mod_ver = getattr(mod, "HARNESS_SCHEMA_VERSION", None)
    if mod_ver != HARNESS_SCHEMA_VERSION:
        raise RuntimeError(
            f"Sibling module '{module_name}' schema mismatch ({mod_ver!r} != {HARNESS_SCHEMA_VERSION!r}); failing closed."
        )
    _SIBLING_CACHE[module_name] = mod
    return mod

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

HARNESS_ROOT_RELDIRS = (
    ".claude",
    ".gemini/config",
    ".codex",
    ".config/opencode",
    ".t3code",
    ".grok",
    ".cursor",
    ".copilot",
)

READ_ONLY_ALLOWED_TOOLS = frozenset(
    {
        # Antigravity read-only tools
        "read_file",
        "grep_search",
        "find_by_name",
        "list_dir",
        "search_web",
        # Claude Code read-only tools
        "Read",
        "Grep",
        "Glob",
        "LS",
        "WebSearch",
        # OpenCode read-only tools
        "read",
        "grep",
        "glob",
        "list",
        "webfetch",
        "websearch",
    }
)

FILE_READ_TOOLS = frozenset({"read_file", "Read", "read", "view", "view_file"})
FILE_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "Write",
        "Edit",
        "MultiEdit",
        "NotebookEdit",
        "write",
        "edit",
        "patch",
        "multiedit",
        "create",
        "create_file",
        "str_replace_editor",
    }
)
SHELL_TOOL_NAMES = frozenset({"run_command", "Bash", "bash", "shell", "Shell", "run_in_terminal", "beforeShellExecution"})

PROTECTED_HARNESS_FILENAMES = frozenset(
    {
        "global-harness-guard.py",
        "global-harness-guard.ts",
        "harness_packs.py",
        "harness_audit.py",
        "harness_loop_breaker.py",
        "harness_scan.py",
        "harness_sandbox.py",
        "harness_allow_once.py",
        "harness_undo.py",
        "harness_sync.py",
        "post-tool-secret-scrubber.py",
        "openqodex-push-gate.py",
        "openqodex-push-gate.sh",
        "openqodex-agy-review.py",
        "hallmark-agy-review.py",
        "hallmark-claude-review.py",
        "modern-web-agy.py",
        "modern-web-bridge.py",
        "tier-dispatch.sh",
        "t3code-bridge.sh",
        "agy-context-mode-hook.py",
        "forbidden_attribution_patterns.txt",
        "models.env",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "agentic_coding_standards.md",
        "open_source_contributor.md",
        "settings.json",
        "hooks.json",
        "agent-harness-guard.json",
        "trusted_folders.toml",
        ".harness-manifest.json",
        "config.json",
        "mcp_config.json",
        "config.toml",
        "opencode.json",
        "opencode.jsonc",
        "t3code-harness.json",
    }
)

SAFE_ENV_FILENAMES = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.test", ".env.dist"}
)
SENSITIVE_FILENAMES = frozenset(
    {
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "oauth_creds.json",
        "antigravity-oauth-token",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)
SENSITIVE_HOME_DIRS = (".ssh", ".aws", ".gnupg")
PROTECTED_STATE_SUBDIRS = frozenset({"approvals", "challenges", "snapshots", "sync-backups"})
PROTECTED_STATE_FILES = frozenset({"install_secret"})
PROTECTED_CLI_BINARIES = frozenset({"shearpin", "harness-kit", "agent-harness-kit"})
PROTECTED_CLI_MODULES = frozenset({"harness_kit", "harness_kit.cli", "shearpin", "shearpin.cli"})
HUMAN_ONLY_CLI_SUBCOMMANDS = frozenset({"allow-once", "undo", "sync"})
HUMAN_ONLY_SIBLING_SCRIPTS = frozenset(
    {"harness_allow_once.py", "harness_undo.py", "harness_sync.py", "harness_sandbox.py"}
)
# Compile-time monotonic denylist of rule prefixes that allow-once or synced
# bundles can never override.
NON_OVERRIDABLE_RULE_PREFIXES = frozenset(
    {
        "core.rbac.",
        "core.secret.",
        "core.policy.self-protect",
        "core.harness.self-protect",
        "core.allow_once.self-approve",
        "core.human_only.",
        "core.env.spoof",
        "core.audit.required",
    }
)


def is_non_overridable_rule(rule_id: str) -> bool:
    rid = (rule_id or "").strip().lower()
    if not rid:
        return False
    return any(rid == prefix or rid.startswith(prefix) for prefix in NON_OVERRIDABLE_RULE_PREFIXES)
SHELL_READ_BINARIES = frozenset(
    {"cat", "head", "tail", "less", "more", "sed", "awk", "grep", "rg", "base64", "cp", "scp"}
)
SAFE_READ_ONLY_BINARIES = frozenset(
    {
        "cat",
        "head",
        "tail",
        "less",
        "more",
        "grep",
        "rg",
        "wc",
        "ls",
        "stat",
        "file",
        "diff",
        "cmp",
        "md5",
        "shasum",
        "sha256sum",
        "pytest",
    }
)
SAFE_READ_ONLY_GIT_SUBCMDS = frozenset(
    {"status", "diff", "log", "show", "ls-files", "rev-parse", "blame", "check-ignore"}
)
INTERPRETER_BIN_RE = re.compile(r"^(?:python|node|ruby|perl|php|deno|bun|lua|awk)[\d.]*$")
SHELL_LANGUAGES = frozenset({"shell", "sh", "bash", "zsh", "powershell"})
HOME_VAR_RE = re.compile(r"(?:\$\{HOME\}|\$HOME)(?=/|$)")
SHELL_MUTATE_BINARIES = frozenset({"rm", "mv", "cp", "ln", "chmod", "sed", "tee", "truncate"})

WRAPPER_BINARIES = frozenset(
    {
        "sudo",
        "env",
        "command",
        "nohup",
        "nice",
        "time",
        "timeout",
        "exec",
        "xargs",
        "stdbuf",
        "setsid",
        "doas",
        "ionice",
        "busybox",
    }
)
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "rbash", "pwsh"})
REMOTE_FETCH_BINARIES = frozenset(
    {"curl", "wget", "fetch", "http", "xh", "lynx", "aria2c", "nc", "ncat", "socat", "ssh", "scp"}
)
DECODE_BINARIES = frozenset({"base64", "openssl", "xxd", "uudecode"})
DANGEROUS_INLINE_EXEC_RE = re.compile(
    r"\b(?:exec|eval|system|subprocess|compile|__import__|popen|spawn|child_process)\b|"
    r"readFileSync\s*\(\s*0\s*\)|<STDIN>"
)
SAFE_INTERPRETER_MODULES = frozenset({"json.tool", "base64", "unittest", "pytest"})
POLICY_FILENAMES = ("policy.yaml", "policy.yml", "policy.toml", "policy.json")
REPO_POLICY_FILENAMES = (
    ".harness-policy.yaml",
    ".harness-policy.yml",
    ".harness-policy.toml",
    ".harness-policy.json",
)
POLICY_MAX_BYTES = 65536
POLICY_MAX_REGEX_LEN = 200
POLICY_MAX_RULES_PER_LIST = 100
POLICY_MAX_MATCH_INPUT = 8192
NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")
SHELL_KEYWORDS = frozenset({"!", "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done"})
REDIRECT_OUT_RE = re.compile(r"^(?:[0-9]*>|>>|>\|&?|&>>?|&>)$")
SUBSHELL_OR_EVAL_RE = re.compile(r"(\$\(|`|\beval\b)")
REDIRECT_TARGET_RE = re.compile(r"(?:>>?|>\|&?|&>>?|&>)\s*([^\s;&|]+)")
MCP_PATH_ARG_KEYS = ("file", "path", "file_path", "Path", "AbsolutePath", "TargetFile")
INLINE_QUOTED_STR_RE = re.compile(r"""(['"])([^'"\n]{1,300})\1""")
INLINE_WRITE_INDICATOR_RE = re.compile(
    r"\b(write_text|write_bytes|writeFile|writeFileSync|unlink|remove|rmtree|rename|replace|truncate|chmod|chown)\b|"
    r"""open\s*\([^)]*['"][wa+x]"""
)


@dataclass(frozen=True)
class ToolCall:
    protocol: str
    tool_name: str
    command: str
    file_path: str
    raw_args: dict


def _has_unresolvable_var(path_str: str) -> bool:
    return "$" in HOME_VAR_RE.sub("", path_str)


def _extract_inline_code_args(argv: list[str]) -> list[str]:
    binary = Path(argv[0]).name
    snippets: list[str] = []
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if (
            tok in {"-c", "-e", "-r", "--eval", "--print"}
            or (tok == "-p" and binary.startswith("node"))
        ) and idx + 1 < len(argv):
            snippets.append(argv[idx + 1])
            idx += 2
            continue
        if tok.startswith(("--eval=", "--print=")):
            snippets.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok.startswith("-") and not tok.startswith("--"):
            flags = tok[1:]
            matched = False
            for code_flag in ("c", "e", "r"):
                if code_flag in flags:
                    pos = flags.index(code_flag)
                    attached = flags[pos + 1 :]
                    if attached:
                        snippets.append(attached)
                    elif idx + 1 < len(argv):
                        snippets.append(argv[idx + 1])
                        idx += 1
                    matched = True
                    break
            if not matched and binary.startswith("node") and "p" in flags:
                pos = flags.index("p")
                attached = flags[pos + 1 :]
                if attached:
                    snippets.append(attached)
                elif idx + 1 < len(argv):
                    snippets.append(argv[idx + 1])
                    idx += 1
        idx += 1
    return snippets


def _normalize_candidate_path(path_str: str, base_cwd: str | None = None) -> Path:
    home_str = str(Path.home())
    expanded = HOME_VAR_RE.sub(home_str, path_str)
    expanded = os.path.expanduser(expanded)
    cand = Path(expanded)
    if not cand.is_absolute() and base_cwd:
        cand = Path(base_cwd) / cand
    return cand.resolve(strict=False)


def is_sensitive_secret_path(path_str: str, base_cwd: str | None = None) -> bool:
    if not path_str or not path_str.strip():
        return False
    candidate = _normalize_candidate_path(path_str.strip(), base_cwd=base_cwd)
    name = candidate.name
    if name in SENSITIVE_FILENAMES:
        return True
    if (name == ".env" or name.startswith(".env.")) and name not in SAFE_ENV_FILENAMES:
        return True
    home_resolved = Path.home().resolve(strict=False)
    for rel_dir in SENSITIVE_HOME_DIRS:
        secret_dir = (home_resolved / rel_dir).resolve(strict=False)
        if candidate == secret_dir or secret_dir in candidate.parents:
            return True
    return False


def contains_inline_secret_reference(code: str, base_cwd: str | None = None) -> bool:
    for _, lit in INLINE_QUOTED_STR_RE.findall(code):
        stripped = lit.strip()
        if not stripped:
            continue
        if is_sensitive_secret_path(stripped, base_cwd=base_cwd):
            return True
        lowered = stripped.lower()
        if any(seg in lowered for seg in ("/.ssh/", "/.aws/", "/.gnupg/", "~\\.ssh", "~/.ssh", "~/.aws", "~/.gnupg")):
            return True
    return False


def contains_inline_protected_policy_mutation(code: str, base_cwd: str | None = None) -> bool:
    if not INLINE_WRITE_INDICATOR_RE.search(code):
        return False
    for _, lit in INLINE_QUOTED_STR_RE.findall(code):
        if is_protected_policy_target(lit.strip(), base_cwd=base_cwd):
            return True
    return False


def contains_inline_protected_harness_mutation(code: str, base_cwd: str | None = None) -> bool:
    if not INLINE_WRITE_INDICATOR_RE.search(code):
        return False
    for _, lit in INLINE_QUOTED_STR_RE.findall(code):
        if is_protected_harness_target(lit.strip(), base_cwd=base_cwd):
            return True
    return False


def emit(protocol: str, decision: str, reason: str = "", *, is_error: bool = False) -> int:
    if protocol == "claude":
        if decision in {"deny", "ask"}:
            payload = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason or "Blocked by global harness safety gate.",
                }
            }
            sys.stdout.write(json.dumps(payload) + "\n")
            return 2 if is_error else 0
        sys.stdout.write("{}\n")
        return 0

    mapped_decision = decision
    mapped_reason = reason
    if decision == "ask":
        mapped_decision = "deny"
        if mapped_reason and not mapped_reason.lower().startswith("requires approval"):
            mapped_reason = f"Requires approval: {mapped_reason}"
        elif not mapped_reason:
            mapped_reason = "Requires approval: blocked by global harness safety gate."

    if protocol == "codex":
        if mapped_decision == "deny":
            sys.stderr.write((mapped_reason or "Blocked by global harness safety gate.") + "\n")
            return 2
        sys.stdout.write("{}\n")
        return 0

    if protocol == "grok":
        out_grok: dict[str, str] = {"decision": mapped_decision}
        if mapped_reason:
            out_grok["reason"] = mapped_reason
        sys.stdout.write(json.dumps(out_grok) + "\n")
        if mapped_decision == "deny":
            sys.stderr.write((mapped_reason or "Blocked by global harness safety gate.") + "\n")
            return 2
        return 0

    if protocol == "copilot":
        out_cop: dict[str, str] = {"permissionDecision": mapped_decision}
        if mapped_decision == "deny":
            out_cop["permissionDecisionReason"] = mapped_reason or "Blocked by global harness safety gate."
        sys.stdout.write(json.dumps(out_cop) + "\n")
        return 2 if is_error else 0

    payload_agy: dict[str, str] = {"decision": mapped_decision}
    if mapped_reason:
        payload_agy["reason"] = mapped_reason
    sys.stdout.write(json.dumps(payload_agy) + "\n")
    return 0


def _merge_decision(current: tuple[str, str], candidate: tuple[str, str]) -> tuple[str, str]:
    rank = {"allow": 0, "ask": 1, "deny": 2}
    if rank.get(candidate[0], 2) > rank.get(current[0], 0):
        return candidate
    return current


KNOWN_PACKS = frozenset({"core", "infra", "database", "cloud", "containers", "publish"})
PACK_ALIASES = {"package-publish": "publish"}
PACK_RULE_ID_RE = re.compile(r"^pack\.[a-z]+\.[a-z0-9-]+$")
OVERLY_BROAD_PACK_PROBES = (
    "",
    "x",
    "terraform",
    "terraform destroy",
    "terraform apply -auto-approve",
    "pulumi destroy",
    "kubectl delete deployment app",
    "helm uninstall app",
    "psql -c 'DROP TABLE t'",
    "aws s3 rb --force s3://b",
    "docker system prune -af",
    "npm publish",
    "cargo publish",
    "gh release create v1",
)


@dataclass(frozen=True)
class AuditConfig:
    enabled: bool = True
    hash_chain: bool = True
    required: bool = False


@dataclass(frozen=True)
class CircuitBreakerConfig:
    enabled: bool = True
    mode: Optional[str] = None  # None -> protocol default (advisory on codex, enforce otherwise)
    command_thrash_limit: int = 4
    edit_churn_limit: int = 6
    window_seconds: int = 600


@dataclass(frozen=True)
class SandboxConfig:
    required: bool = False
    backend: str = "auto"  # auto | srt | sandbox-exec | bwrap
    network: str = "off"  # off | allowlist | on
    allowed_domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class AllowOnceConfig:
    enabled: bool = True
    max_ttl_seconds: int = 300
    challenge_ttl_seconds: int = 300


@dataclass(frozen=True)
class UndoConfig:
    auto_snapshot: bool = False
    max_snapshots: int = 20
    max_age_days: int = 7
    max_bytes: int = 50 * 1024 * 1024


@dataclass(frozen=True)
class SyncConfig:
    require_sha: bool = True
    allowed_urls: tuple[str, ...] = ()


@dataclass(frozen=True)
class CompiledPolicyLayer:
    packs: frozenset[str] = frozenset()
    deny_commands: tuple[re.Pattern[str], ...] = ()
    deny_paths: tuple[str, ...] = ()
    deny_branches: tuple[str, ...] = ()
    ask_commands: tuple[re.Pattern[str], ...] = ()
    ask_paths: tuple[str, ...] = ()
    allow_commands: tuple[re.Pattern[str], ...] = ()
    allow_paths: tuple[str, ...] = ()
    allow_branches: tuple[str, ...] = ()
    allow_pack_rules: tuple[tuple[str, re.Pattern[str]], ...] = ()
    audit_enabled: Optional[bool] = None
    audit_hash_chain: Optional[bool] = None
    audit_required: Optional[bool] = None
    cb_enabled: Optional[bool] = None
    cb_mode: Optional[str] = None
    cb_command_thrash_limit: Optional[int] = None
    cb_edit_churn_limit: Optional[int] = None
    cb_window_seconds: Optional[int] = None
    sandbox_required: Optional[bool] = None
    sandbox_backend: Optional[str] = None
    sandbox_network: Optional[str] = None
    sandbox_allowed_domains: Optional[tuple[str, ...]] = None
    allow_once_enabled: Optional[bool] = None
    allow_once_max_ttl_seconds: Optional[int] = None
    allow_once_challenge_ttl_seconds: Optional[int] = None
    undo_auto_snapshot: Optional[bool] = None
    undo_max_snapshots: Optional[int] = None
    undo_max_age_days: Optional[int] = None
    undo_max_bytes: Optional[int] = None
    sync_require_sha: Optional[bool] = None
    sync_allowed_urls: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class EffectivePolicy:
    global_layer: CompiledPolicyLayer = field(default_factory=CompiledPolicyLayer)
    repo_layers: tuple[CompiledPolicyLayer, ...] = ()
    effective_packs: frozenset[str] = frozenset()
    repo_packs: frozenset[str] = frozenset()
    audit: AuditConfig = field(default_factory=AuditConfig)
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    sandbox: SandboxConfig = field(default_factory=SandboxConfig)
    allow_once: AllowOnceConfig = field(default_factory=AllowOnceConfig)
    undo: UndoConfig = field(default_factory=UndoConfig)
    sync: SyncConfig = field(default_factory=SyncConfig)


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val in {"[]", "{}"}:
        return [] if val == "[]" else {}
    if val.startswith(("|", ">", "&", "*", "!")):
        raise ValueError(f"Unsupported YAML syntax in value: {val!r}")
    if val.startswith('"'):
        if len(val) < 2 or not val.endswith('"'):
            raise ValueError(f"Unclosed double-quoted YAML scalar: {val!r}")
        return json.loads(val)
    if val.startswith("'"):
        if len(val) < 2 or not val.endswith("'"):
            raise ValueError(f"Unclosed single-quoted YAML scalar: {val!r}")
        return val[1:-1].replace("''", "'")
    if val.startswith("["):
        if not val.endswith("]"):
            raise ValueError(f"Unclosed inline YAML list: {val!r}")
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_sq = False
        in_dq = False
        escaped = False
        for ch in inner:
            if in_dq:
                buf.append(ch)
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_dq = False
                continue
            if in_sq:
                buf.append(ch)
                if ch == "'":
                    in_sq = False
                continue
            if ch == '"':
                in_dq = True
                buf.append(ch)
            elif ch == "'":
                in_sq = True
                buf.append(ch)
            elif ch == ",":
                items.append(_parse_yaml_scalar("".join(buf)))
                buf = []
            else:
                buf.append(ch)
        if in_sq or in_dq:
            raise ValueError(f"Unclosed quote in inline YAML list: {val!r}")
        items.append(_parse_yaml_scalar("".join(buf)))
        return items
    if val.startswith("{"):
        raise ValueError(f"Inline YAML mappings other than '{{}}' are unsupported: {val!r}")
    if ": " in val or " #" in val:
        raise ValueError(f"Unquoted YAML scalar cannot contain ': ' or ' #': {val!r}")
    lowered = val.lower()
    if lowered in {"yes", "no", "on", "off", "y", "n", "null", "~"}:
        raise ValueError(f"Ambiguous unquoted YAML 1.1 scalar {val!r} must be quoted")
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if re.match(r"^[+-]?0[xXoObB][0-9a-fA-F_]+$", val) or re.match(r"^[+-]?0[0-7]+$", val):
        raise ValueError(f"Octal/hex/binary integer literals are unsupported: {val!r}")
    if re.match(r"^[+-]?(?:0|[1-9][0-9]*)$", val):
        return int(val)
    return val


def _strip_yaml_inline_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    escaped = False
    for i, ch in enumerate(line):
        if in_dq:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_dq = False
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
            continue
        if ch == '"':
            in_dq = True
        elif ch == "'":
            in_sq = True
        elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
            return line[:i].rstrip()
    return line.rstrip()


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    raw_lines = text.replace("\r\n", "\n").split("\n")
    tokens: list[tuple[int, str, int]] = []
    for lineno, raw in enumerate(raw_lines, start=1):
        if not raw.strip():
            continue
        leading = len(raw) - len(raw.lstrip(" \t"))
        if "\t" in raw[:leading]:
            raise ValueError(f"YAML line {lineno}: tab indentation is forbidden")
        stripped = _strip_yaml_inline_comment(raw[leading:])
        if not stripped:
            continue
        if stripped in {"---", "..."} or stripped.startswith("%"):
            raise ValueError(f"YAML line {lineno}: document markers and directives are unsupported")
        tokens.append((leading, stripped, lineno))

    if not tokens:
        return {}

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, content, lineno = tokens[idx]
        if indent < min_indent:
            return {}, idx

        if content.startswith("- ") or content == "-":
            result_list: list[Any] = []
            while idx < len(tokens):
                c_indent, c_text, c_line = tokens[idx]
                if c_indent < indent:
                    break
                if c_indent != indent:
                    raise ValueError(f"YAML line {c_line}: inconsistent list indentation")
                if not (c_text.startswith("- ") or c_text == "-"):
                    break
                item_str = c_text[2:].strip() if c_text.startswith("- ") else ""
                idx += 1
                if not item_str:
                    if idx < len(tokens) and tokens[idx][0] > indent:
                        nested, idx = _parse_block(idx, tokens[idx][0])
                        result_list.append(nested)
                    else:
                        raise ValueError(f"YAML line {c_line}: empty list item is unsupported")
                elif (
                    not item_str.startswith(('"', "'", "[", "{"))
                    and (": " in item_str or item_str.endswith(":"))
                ):
                    key_part, rest = item_str.split(":", 1)
                    key = key_part.strip()
                    if not key or key == "<<":
                        raise ValueError(f"YAML line {c_line}: invalid or unsupported key {key!r}")
                    item_dict: dict[str, Any] = {}
                    val_part = rest.strip()
                    if not val_part:
                        if idx < len(tokens) and tokens[idx][0] > indent:
                            nested_val, idx = _parse_block(idx, tokens[idx][0])
                            item_dict[key] = nested_val
                        else:
                            item_dict[key] = {}
                    else:
                        item_dict[key] = _parse_yaml_scalar(val_part)
                    if idx < len(tokens) and tokens[idx][0] > indent and not (
                        tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"
                    ):
                        sib_indent = tokens[idx][0]
                        while idx < len(tokens):
                            s_indent, s_text, s_line = tokens[idx]
                            if s_indent < sib_indent:
                                break
                            if s_indent != sib_indent:
                                raise ValueError(f"YAML line {s_line}: inconsistent mapping indentation")
                            if s_text.startswith("- ") or s_text == "-":
                                break
                            if ":" not in s_text:
                                raise ValueError(f"YAML line {s_line}: expected 'key: value' mapping entry")
                            sk_part, s_rest = s_text.split(":", 1)
                            sk = sk_part.strip()
                            if not sk or sk == "<<":
                                raise ValueError(f"YAML line {s_line}: invalid or unsupported key {sk!r}")
                            if sk in item_dict:
                                raise ValueError(f"YAML line {s_line}: duplicate key {sk!r}")
                            sv_part = s_rest.strip()
                            idx += 1
                            if not sv_part:
                                if idx < len(tokens) and tokens[idx][0] > sib_indent:
                                    nested_val, idx = _parse_block(idx, tokens[idx][0])
                                    item_dict[sk] = nested_val
                                else:
                                    item_dict[sk] = {}
                            else:
                                item_dict[sk] = _parse_yaml_scalar(sv_part)
                    result_list.append(item_dict)
                else:
                    result_list.append(_parse_yaml_scalar(item_str))
            return result_list, idx

        result_dict: dict[str, Any] = {}
        while idx < len(tokens):
            c_indent, c_text, c_line = tokens[idx]
            if c_indent < indent:
                break
            if c_indent != indent:
                raise ValueError(f"YAML line {c_line}: inconsistent mapping indentation")
            if c_text.startswith("- ") or c_text == "-":
                break
            if ":" not in c_text:
                raise ValueError(f"YAML line {c_line}: expected 'key: value' mapping entry")
            key_part, rest = c_text.split(":", 1)
            key = key_part.strip()
            if not key or key == "<<":
                raise ValueError(f"YAML line {c_line}: invalid or unsupported key {key!r}")
            if key in result_dict:
                raise ValueError(f"YAML line {c_line}: duplicate key {key!r}")
            val_part = rest.strip()
            idx += 1
            if not val_part:
                if idx < len(tokens) and tokens[idx][0] > indent:
                    nested_val, idx = _parse_block(idx, tokens[idx][0])
                    result_dict[key] = nested_val
                else:
                    result_dict[key] = {}
            else:
                result_dict[key] = _parse_yaml_scalar(val_part)
        return result_dict, idx

    parsed, next_idx = _parse_block(0, 0)
    if next_idx != len(tokens):
        raise ValueError(f"YAML line {tokens[next_idx][2]}: unexpected trailing content")
    if not isinstance(parsed, dict):
        raise ValueError("Policy root must be a YAML mapping")
    return parsed


def _json_no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _parse_policy_file(path: Path) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    try:
        st = path.stat()
    except OSError as exc:
        return None, f"Cannot stat policy file '{path}': {exc}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"Policy file '{path}' is not a regular file."
    if st.st_size > POLICY_MAX_BYTES:
        return None, f"Policy file '{path}' exceeds {POLICY_MAX_BYTES} byte limit."
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"Cannot read policy file '{path}': {exc}"

    suffix = path.suffix.lower()
    try:
        if suffix == ".json":
            data = json.loads(raw_text, object_pairs_hook=_json_no_dup_pairs)
        elif suffix == ".toml":
            if tomllib is None:
                return (
                    None,
                    f"Policy file '{path.name}' uses TOML which requires Python 3.11+ "
                    f"(running Python {sys.version_info.major}.{sys.version_info.minor}); "
                    "use policy.json or policy.yaml instead.",
                )
            data = tomllib.loads(raw_text)
        elif suffix in {".yaml", ".yml"}:
            data = _parse_yaml_subset(raw_text)
        else:
            return None, f"Unsupported policy file extension '{suffix}' for '{path}'."
    except Exception as exc:
        return None, f"Malformed policy file '{path}': {exc}"

    if not isinstance(data, dict):
        return None, f"Policy file '{path}' root must be an object/mapping."
    return data, None


def _compile_policy_regex_list(items: Any, field_name: str, source: str) -> tuple[tuple[re.Pattern[str], ...], Optional[str]]:
    if items is None:
        return (), None
    if not isinstance(items, list):
        return (), f"Policy '{source}': '{field_name}' must be a list of regex strings."
    if len(items) > POLICY_MAX_RULES_PER_LIST:
        return (), f"Policy '{source}': '{field_name}' exceeds max {POLICY_MAX_RULES_PER_LIST} rules."
    compiled: list[re.Pattern[str]] = []
    for raw in items:
        if not isinstance(raw, str) or not raw:
            return (), f"Policy '{source}': '{field_name}' entries must be non-empty strings."
        if len(raw) > POLICY_MAX_REGEX_LEN:
            return (), f"Policy '{source}': regex in '{field_name}' exceeds {POLICY_MAX_REGEX_LEN} chars."
        if NESTED_QUANTIFIER_RE.search(raw):
            return (), f"Policy '{source}': nested quantifier regex rejected in '{field_name}': {raw!r}"
        try:
            compiled.append(re.compile(raw))
        except re.error as exc:
            return (), f"Policy '{source}': invalid regex in '{field_name}' ({raw!r}): {exc}"
    return tuple(compiled), None


def _validate_policy_glob_list(items: Any, field_name: str, source: str) -> tuple[tuple[str, ...], Optional[str]]:
    if items is None:
        return (), None
    if not isinstance(items, list):
        return (), f"Policy '{source}': '{field_name}' must be a list of strings."
    if len(items) > POLICY_MAX_RULES_PER_LIST:
        return (), f"Policy '{source}': '{field_name}' exceeds max {POLICY_MAX_RULES_PER_LIST} entries."
    out: list[str] = []
    for raw in items:
        if not isinstance(raw, str) or not raw.strip():
            return (), f"Policy '{source}': '{field_name}' entries must be non-empty strings."
        if len(raw) > POLICY_MAX_REGEX_LEN:
            return (), f"Policy '{source}': entry in '{field_name}' exceeds {POLICY_MAX_REGEX_LEN} chars."
        out.append(raw.strip())
    return tuple(out), None


def _canonicalize_pack_name(raw_name: str) -> Optional[str]:
    norm = raw_name.strip().lower()
    if norm in PACK_ALIASES:
        norm = PACK_ALIASES[norm]
    return norm if norm in KNOWN_PACKS else None


def _compile_pack_rule_exemptions(
    items: Any, source: str
) -> tuple[tuple[tuple[str, re.Pattern[str]], ...], Optional[str]]:
    if items is None:
        return (), None
    if not isinstance(items, list):
        return (), f"Policy '{source}': 'allow_safe_exceptions.pack_rules' must be a list of mappings."
    if len(items) > POLICY_MAX_RULES_PER_LIST:
        return (), f"Policy '{source}': 'allow_safe_exceptions.pack_rules' exceeds max {POLICY_MAX_RULES_PER_LIST} entries."
    out: list[tuple[str, re.Pattern[str]]] = []
    for entry in items:
        if not isinstance(entry, dict):
            return (), f"Policy '{source}': each 'pack_rules' entry must be a mapping with 'rule_id' and 'match'."
        unknown = set(entry.keys()) - {"rule_id", "match"}
        if unknown:
            return (), f"Policy '{source}': unknown 'pack_rules' key(s) {sorted(unknown)}."
        rule_id = entry.get("rule_id")
        match_pat = entry.get("match")
        if not isinstance(rule_id, str) or not PACK_RULE_ID_RE.match(rule_id.strip()):
            return (), f"Policy '{source}': invalid pack rule_id {rule_id!r} in 'pack_rules'."
        if not isinstance(match_pat, str) or not match_pat.strip():
            return (), f"Policy '{source}': 'match' in 'pack_rules' must be a non-empty regex string."
        if len(match_pat) > POLICY_MAX_REGEX_LEN:
            return (), f"Policy '{source}': regex in 'pack_rules' exceeds {POLICY_MAX_REGEX_LEN} chars."
        if NESTED_QUANTIFIER_RE.search(match_pat):
            return (), f"Policy '{source}': nested quantifier regex rejected in 'pack_rules': {match_pat!r}"
        try:
            compiled = re.compile(match_pat)
        except re.error as exc:
            return (), f"Policy '{source}': invalid regex in 'pack_rules' ({match_pat!r}): {exc}"
        if any(compiled.fullmatch(probe) for probe in OVERLY_BROAD_PACK_PROBES):
            return (), f"Policy '{source}': overly broad 'pack_rules' exemption rejected ({match_pat!r})."
        out.append((rule_id.strip(), compiled))
    return tuple(out), None


def _validate_bool_opt(raw: dict[str, Any], key: str, section: str, source: str) -> tuple[Optional[bool], Optional[str]]:
    if key not in raw:
        return None, None
    val = raw[key]
    if not isinstance(val, bool):
        return None, f"Policy '{source}': '{section}.{key}' must be a boolean."
    return val, None


def _validate_int_opt(
    raw: dict[str, Any], key: str, section: str, source: str, min_v: int, max_v: int
) -> tuple[Optional[int], Optional[str]]:
    if key not in raw:
        return None, None
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, int):
        return None, f"Policy '{source}': '{section}.{key}' must be an integer."
    if val < min_v or val > max_v:
        return None, f"Policy '{source}': '{section}.{key}' must be between {min_v} and {max_v}."
    return val, None


def _validate_and_compile_policy(
    raw: dict[str, Any], *, is_repo_local: bool, source: str
) -> tuple[Optional[CompiledPolicyLayer], Optional[str]]:
    version = raw.get("version")
    if isinstance(version, bool) or version != 1:
        return None, f"Policy '{source}': unsupported or missing 'version' ({version!r}); expected 1 (upgrade guard or fix policy)."

    allowed_top = {
        "version",
        "packs",
        "deny",
        "ask",
        "allow_safe_exceptions",
        "audit",
        "circuit_breaker",
        "sandbox",
        "allow_once",
        "undo",
        "sync",
    }
    unknown_top = set(raw.keys()) - allowed_top
    if unknown_top:
        return None, f"Policy '{source}': unknown top-level key(s) {sorted(unknown_top)}."

    packs_raw = raw.get("packs")
    canonical_packs: set[str] = set()
    if packs_raw is not None:
        if not isinstance(packs_raw, list) or not all(isinstance(p, str) for p in packs_raw):
            return None, f"Policy '{source}': 'packs' must be a list of strings."
        for raw_pack in packs_raw:
            canon = _canonicalize_pack_name(raw_pack)
            if canon is None:
                return None, f"Policy '{source}': unknown security pack {raw_pack!r}; failing closed."
            canonical_packs.add(canon)

    deny_raw = raw.get("deny") or {}
    if not isinstance(deny_raw, dict):
        return None, f"Policy '{source}': 'deny' must be a mapping."
    unknown_deny = set(deny_raw.keys()) - {"commands", "paths", "protected_branches"}
    if unknown_deny:
        return None, f"Policy '{source}': unknown 'deny' key(s) {sorted(unknown_deny)}."

    ask_raw = raw.get("ask") or {}
    if not isinstance(ask_raw, dict):
        return None, f"Policy '{source}': 'ask' must be a mapping."
    unknown_ask = set(ask_raw.keys()) - {"commands", "paths"}
    if unknown_ask:
        return None, f"Policy '{source}': unknown 'ask' key(s) {sorted(unknown_ask)}."

    exc_raw = raw.get("allow_safe_exceptions") or {}
    if not isinstance(exc_raw, dict):
        return None, f"Policy '{source}': 'allow_safe_exceptions' must be a mapping."
    unknown_exc = set(exc_raw.keys()) - {"commands", "paths", "allowed_branches", "pack_rules"}
    if unknown_exc:
        return None, f"Policy '{source}': unknown 'allow_safe_exceptions' key(s) {sorted(unknown_exc)}."

    if is_repo_local and any(bool(exc_raw.get(k)) for k in ("commands", "paths", "allowed_branches", "pack_rules")):
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot specify 'allow_safe_exceptions'."

    audit_raw = raw.get("audit") or {}
    if not isinstance(audit_raw, dict):
        return None, f"Policy '{source}': 'audit' must be a mapping."
    unknown_audit = set(audit_raw.keys()) - {"enabled", "hash_chain", "required"}
    if unknown_audit:
        return None, f"Policy '{source}': unknown 'audit' key(s) {sorted(unknown_audit)}."
    audit_enabled, err = _validate_bool_opt(audit_raw, "enabled", "audit", source)
    if err:
        return None, err
    audit_hash_chain, err = _validate_bool_opt(audit_raw, "hash_chain", "audit", source)
    if err:
        return None, err
    audit_required, err = _validate_bool_opt(audit_raw, "required", "audit", source)
    if err:
        return None, err
    if is_repo_local and (audit_enabled is False or audit_hash_chain is False or audit_required is False):
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot disable or weaken 'audit'."

    cb_raw = raw.get("circuit_breaker") or {}
    if not isinstance(cb_raw, dict):
        return None, f"Policy '{source}': 'circuit_breaker' must be a mapping."
    unknown_cb = set(cb_raw.keys()) - {
        "enabled",
        "mode",
        "command_thrash_limit",
        "edit_churn_limit",
        "window_seconds",
    }
    if unknown_cb:
        return None, f"Policy '{source}': unknown 'circuit_breaker' key(s) {sorted(unknown_cb)}."
    cb_enabled, err = _validate_bool_opt(cb_raw, "enabled", "circuit_breaker", source)
    if err:
        return None, err
    cb_mode: Optional[str] = None
    if "mode" in cb_raw:
        raw_mode = cb_raw["mode"]
        if not isinstance(raw_mode, str) or raw_mode not in {"enforce", "advisory"}:
            return None, f"Policy '{source}': 'circuit_breaker.mode' must be 'enforce' or 'advisory'."
        cb_mode = raw_mode
    cb_thrash, err = _validate_int_opt(cb_raw, "command_thrash_limit", "circuit_breaker", source, 2, 50)
    if err:
        return None, err
    cb_churn, err = _validate_int_opt(cb_raw, "edit_churn_limit", "circuit_breaker", source, 2, 50)
    if err:
        return None, err
    cb_window, err = _validate_int_opt(cb_raw, "window_seconds", "circuit_breaker", source, 30, 3600)
    if err:
        return None, err
    if is_repo_local and cb_enabled is False:
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot disable 'circuit_breaker'."

    sandbox_raw = raw.get("sandbox") or {}
    if not isinstance(sandbox_raw, dict):
        return None, f"Policy '{source}': 'sandbox' must be a mapping."
    unknown_sb = set(sandbox_raw.keys()) - {"required", "backend", "network", "allowed_domains"}
    if unknown_sb:
        return None, f"Policy '{source}': unknown 'sandbox' key(s) {sorted(unknown_sb)}."
    sb_required, err = _validate_bool_opt(sandbox_raw, "required", "sandbox", source)
    if err:
        return None, err
    if is_repo_local and sb_required is False:
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot set 'sandbox.required: false'."
    sb_backend: Optional[str] = None
    if "backend" in sandbox_raw:
        raw_be = sandbox_raw["backend"]
        if not isinstance(raw_be, str) or raw_be not in {"auto", "srt", "sandbox-exec", "bwrap"}:
            return None, f"Policy '{source}': 'sandbox.backend' must be auto, srt, sandbox-exec, or bwrap."
        sb_backend = raw_be
    sb_network: Optional[str] = None
    if "network" in sandbox_raw:
        raw_net = sandbox_raw["network"]
        if not isinstance(raw_net, str) or raw_net not in {"off", "allowlist", "on"}:
            return None, f"Policy '{source}': 'sandbox.network' must be off, allowlist, or on."
        sb_network = raw_net
    sb_domains: Optional[tuple[str, ...]] = None
    if "allowed_domains" in sandbox_raw:
        dom_list, err = _validate_policy_glob_list(sandbox_raw["allowed_domains"], "sandbox.allowed_domains", source)
        if err:
            return None, err
        sb_domains = dom_list

    ao_raw = raw.get("allow_once") or {}
    if not isinstance(ao_raw, dict):
        return None, f"Policy '{source}': 'allow_once' must be a mapping."
    unknown_ao = set(ao_raw.keys()) - {"enabled", "max_ttl_seconds", "challenge_ttl_seconds"}
    if unknown_ao:
        return None, f"Policy '{source}': unknown 'allow_once' key(s) {sorted(unknown_ao)}."
    ao_enabled, err = _validate_bool_opt(ao_raw, "enabled", "allow_once", source)
    if err:
        return None, err
    ao_max_ttl, err = _validate_int_opt(ao_raw, "max_ttl_seconds", "allow_once", source, 10, 300)
    if err:
        return None, err
    ao_chal_ttl, err = _validate_int_opt(ao_raw, "challenge_ttl_seconds", "allow_once", source, 30, 300)
    if err:
        return None, err

    undo_raw = raw.get("undo") or {}
    if not isinstance(undo_raw, dict):
        return None, f"Policy '{source}': 'undo' must be a mapping."
    unknown_undo = set(undo_raw.keys()) - {"auto_snapshot", "max_snapshots", "max_age_days", "max_bytes"}
    if unknown_undo:
        return None, f"Policy '{source}': unknown 'undo' key(s) {sorted(unknown_undo)}."
    undo_auto, err = _validate_bool_opt(undo_raw, "auto_snapshot", "undo", source)
    if err:
        return None, err
    if is_repo_local and undo_auto is False:
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot set 'undo.auto_snapshot: false'."
    undo_max_snaps, err = _validate_int_opt(undo_raw, "max_snapshots", "undo", source, 1, 100)
    if err:
        return None, err
    undo_max_days, err = _validate_int_opt(undo_raw, "max_age_days", "undo", source, 1, 30)
    if err:
        return None, err
    undo_max_bytes, err = _validate_int_opt(undo_raw, "max_bytes", "undo", source, 1024 * 1024, 512 * 1024 * 1024)
    if err:
        return None, err

    sync_raw = raw.get("sync") or {}
    if not isinstance(sync_raw, dict):
        return None, f"Policy '{source}': 'sync' must be a mapping."
    unknown_sync = set(sync_raw.keys()) - {"require_sha", "allowed_urls"}
    if unknown_sync:
        return None, f"Policy '{source}': unknown 'sync' key(s) {sorted(unknown_sync)}."
    sync_req_sha, err = _validate_bool_opt(sync_raw, "require_sha", "sync", source)
    if err:
        return None, err
    if is_repo_local and sync_req_sha is False:
        return None, f"Policy '{source}': monotonicity violation - repo-local policy cannot set 'sync.require_sha: false'."
    sync_urls: Optional[tuple[str, ...]] = None
    if "allowed_urls" in sync_raw:
        url_list, err = _validate_policy_glob_list(sync_raw["allowed_urls"], "sync.allowed_urls", source)
        if err:
            return None, err
        sync_urls = url_list

    deny_cmds, err = _compile_policy_regex_list(deny_raw.get("commands"), "deny.commands", source)
    if err:
        return None, err
    deny_paths, err = _validate_policy_glob_list(deny_raw.get("paths"), "deny.paths", source)
    if err:
        return None, err
    deny_branches, err = _validate_policy_glob_list(deny_raw.get("protected_branches"), "deny.protected_branches", source)
    if err:
        return None, err

    ask_cmds, err = _compile_policy_regex_list(ask_raw.get("commands"), "ask.commands", source)
    if err:
        return None, err
    ask_paths, err = _validate_policy_glob_list(ask_raw.get("paths"), "ask.paths", source)
    if err:
        return None, err

    allow_cmds, err = _compile_policy_regex_list(exc_raw.get("commands"), "allow_safe_exceptions.commands", source)
    if err:
        return None, err
    allow_paths, err = _validate_policy_glob_list(exc_raw.get("paths"), "allow_safe_exceptions.paths", source)
    if err:
        return None, err
    allow_branches, err = _validate_policy_glob_list(exc_raw.get("allowed_branches"), "allow_safe_exceptions.allowed_branches", source)
    if err:
        return None, err
    allow_pack_rules, err = _compile_pack_rule_exemptions(exc_raw.get("pack_rules"), source)
    if err:
        return None, err

    return (
        CompiledPolicyLayer(
            packs=frozenset(canonical_packs),
            deny_commands=deny_cmds,
            deny_paths=deny_paths,
            deny_branches=deny_branches,
            ask_commands=ask_cmds,
            ask_paths=ask_paths,
            allow_commands=allow_cmds,
            allow_paths=allow_paths,
            allow_branches=allow_branches,
            allow_pack_rules=allow_pack_rules,
            audit_enabled=audit_enabled,
            audit_hash_chain=audit_hash_chain,
            audit_required=audit_required,
            cb_enabled=cb_enabled,
            cb_mode=cb_mode,
            cb_command_thrash_limit=cb_thrash,
            cb_edit_churn_limit=cb_churn,
            cb_window_seconds=cb_window,
            sandbox_required=sb_required,
            sandbox_backend=sb_backend,
            sandbox_network=sb_network,
            sandbox_allowed_domains=sb_domains,
            allow_once_enabled=ao_enabled,
            allow_once_max_ttl_seconds=ao_max_ttl,
            allow_once_challenge_ttl_seconds=ao_chal_ttl,
            undo_auto_snapshot=undo_auto,
            undo_max_snapshots=undo_max_snaps,
            undo_max_age_days=undo_max_days,
            undo_max_bytes=undo_max_bytes,
            sync_require_sha=sync_req_sha,
            sync_allowed_urls=sync_urls,
        ),
        None,
    )


def _find_git_root(start_dir: Path) -> Optional[Path]:
    curr = start_dir.resolve(strict=False)
    for _ in range(20):
        if (curr / ".git").exists():
            return curr
        if curr.parent == curr:
            break
        curr = curr.parent
    return None


def load_effective_policy(default_cwd: Optional[str] = None) -> tuple[Optional[EffectivePolicy], Optional[str]]:
    global_layer = CompiledPolicyLayer()
    env_policy = os.environ.get("HFY_POLICY_FILE", "").strip()
    if env_policy:
        p = Path(env_policy).expanduser()
        if not p.exists():
            return None, f"HFY_POLICY_FILE '{env_policy}' does not exist; failing closed."
        raw, err = _parse_policy_file(p)
        if err or raw is None:
            return None, err
        compiled, err = _validate_and_compile_policy(raw, is_repo_local=False, source=str(p))
        if err or compiled is None:
            return None, err
        global_layer = compiled
    else:
        home = Path.home().resolve(strict=False)
        xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).resolve(strict=False)
        policy_dir = xdg_config / "agent-harness-kit"
        if policy_dir.is_dir():
            found_global = [policy_dir / name for name in POLICY_FILENAMES if (policy_dir / name).exists()]
            if len(found_global) > 1:
                names = ", ".join(p.name for p in found_global)
                return None, f"Multiple global policy files found in '{policy_dir}' ({names}); keep only one."
            if len(found_global) == 1:
                raw, err = _parse_policy_file(found_global[0])
                if err or raw is None:
                    return None, err
                compiled, err = _validate_and_compile_policy(raw, is_repo_local=False, source=str(found_global[0]))
                if err or compiled is None:
                    return None, err
                global_layer = compiled

    repo_layers: list[CompiledPolicyLayer] = []
    cwd_path = Path(default_cwd or os.getcwd()).resolve(strict=False)
    git_root = _find_git_root(cwd_path)
    search_dirs: list[Path] = []
    if git_root is not None:
        curr = cwd_path
        while True:
            search_dirs.append(curr)
            if curr == git_root or curr.parent == curr:
                break
            curr = curr.parent
        search_dirs.reverse()
    else:
        search_dirs = [cwd_path]

    for sdir in search_dirs:
        if not sdir.is_dir():
            continue
        found_repo = [sdir / name for name in REPO_POLICY_FILENAMES if (sdir / name).exists()]
        if len(found_repo) > 1:
            names = ", ".join(p.name for p in found_repo)
            return None, f"Multiple repo-local policy files found in '{sdir}' ({names}); keep only one."
        if len(found_repo) == 1:
            raw, err = _parse_policy_file(found_repo[0])
            if err or raw is None:
                return None, err
            compiled, err = _validate_and_compile_policy(raw, is_repo_local=True, source=str(found_repo[0]))
            if err or compiled is None:
                return None, err
            repo_layers.append(compiled)

    repo_packs: set[str] = set()
    audit_enabled = True if global_layer.audit_enabled is None else global_layer.audit_enabled
    audit_hash_chain = True if global_layer.audit_hash_chain is None else global_layer.audit_hash_chain
    audit_required = False if global_layer.audit_required is None else global_layer.audit_required

    cb_enabled = True if global_layer.cb_enabled is None else global_layer.cb_enabled
    cb_mode = global_layer.cb_mode
    cb_thrash = 4 if global_layer.cb_command_thrash_limit is None else global_layer.cb_command_thrash_limit
    cb_churn = 6 if global_layer.cb_edit_churn_limit is None else global_layer.cb_edit_churn_limit
    cb_window = 600 if global_layer.cb_window_seconds is None else global_layer.cb_window_seconds

    net_rank = {"off": 0, "allowlist": 1, "on": 2}
    sb_required = False if global_layer.sandbox_required is None else global_layer.sandbox_required
    sb_backend = "auto" if global_layer.sandbox_backend is None else global_layer.sandbox_backend
    sb_network = "off" if global_layer.sandbox_network is None else global_layer.sandbox_network
    sb_domains: Optional[tuple[str, ...]] = global_layer.sandbox_allowed_domains

    ao_enabled = True if global_layer.allow_once_enabled is None else global_layer.allow_once_enabled
    ao_max_ttl = 300 if global_layer.allow_once_max_ttl_seconds is None else global_layer.allow_once_max_ttl_seconds
    ao_chal_ttl = 300 if global_layer.allow_once_challenge_ttl_seconds is None else global_layer.allow_once_challenge_ttl_seconds

    undo_auto = False if global_layer.undo_auto_snapshot is None else global_layer.undo_auto_snapshot
    undo_max_snaps = 20 if global_layer.undo_max_snapshots is None else global_layer.undo_max_snapshots
    undo_max_days = 7 if global_layer.undo_max_age_days is None else global_layer.undo_max_age_days
    undo_max_bytes = (50 * 1024 * 1024) if global_layer.undo_max_bytes is None else global_layer.undo_max_bytes

    sync_req_sha = True if global_layer.sync_require_sha is None else global_layer.sync_require_sha
    sync_urls: Optional[tuple[str, ...]] = global_layer.sync_allowed_urls

    for layer in repo_layers:
        repo_packs.update(layer.packs)
        if layer.audit_enabled is True:
            audit_enabled = True
        if layer.audit_hash_chain is True:
            audit_hash_chain = True
        if layer.audit_required is True:
            audit_required = True
        if layer.cb_enabled is True:
            cb_enabled = True
        if layer.cb_mode == "advisory" and cb_mode == "enforce":
            return None, "Monotonicity violation: repo-local policy cannot downgrade circuit_breaker.mode from 'enforce' to 'advisory'."
        if layer.cb_mode == "enforce":
            cb_mode = "enforce"
        elif layer.cb_mode == "advisory" and cb_mode is None:
            cb_mode = "advisory"
        if layer.cb_command_thrash_limit is not None:
            cb_thrash = min(cb_thrash, layer.cb_command_thrash_limit)
        if layer.cb_edit_churn_limit is not None:
            cb_churn = min(cb_churn, layer.cb_edit_churn_limit)
        if layer.cb_window_seconds is not None:
            cb_window = max(cb_window, layer.cb_window_seconds)

        if layer.sandbox_required is True:
            sb_required = True
        if layer.sandbox_backend is not None and sb_backend == "auto":
            sb_backend = layer.sandbox_backend
        if layer.sandbox_network is not None:
            if net_rank[layer.sandbox_network] > net_rank[sb_network]:
                return None, (
                    f"Monotonicity violation: repo-local policy cannot widen sandbox.network "
                    f"from '{sb_network}' to '{layer.sandbox_network}'."
                )
            sb_network = layer.sandbox_network
        if layer.sandbox_allowed_domains is not None:
            if sb_domains is not None:
                extra = set(layer.sandbox_allowed_domains) - set(sb_domains)
                if extra:
                    return None, (
                        f"Monotonicity violation: repo-local sandbox.allowed_domains cannot add "
                        f"domains outside global allowlist ({sorted(extra)})."
                    )
                sb_domains = tuple(d for d in sb_domains if d in set(layer.sandbox_allowed_domains))
            else:
                sb_domains = layer.sandbox_allowed_domains

        if layer.allow_once_enabled is True and ao_enabled is False:
            return None, "Monotonicity violation: repo-local policy cannot re-enable allow_once when disabled globally."
        if layer.allow_once_enabled is False:
            ao_enabled = False
        if layer.allow_once_max_ttl_seconds is not None:
            if layer.allow_once_max_ttl_seconds > ao_max_ttl:
                return None, "Monotonicity violation: repo-local policy cannot raise allow_once.max_ttl_seconds."
            ao_max_ttl = min(ao_max_ttl, layer.allow_once_max_ttl_seconds)
        if layer.allow_once_challenge_ttl_seconds is not None:
            if layer.allow_once_challenge_ttl_seconds > ao_chal_ttl:
                return None, "Monotonicity violation: repo-local policy cannot raise allow_once.challenge_ttl_seconds."
            ao_chal_ttl = min(ao_chal_ttl, layer.allow_once_challenge_ttl_seconds)

        if layer.undo_auto_snapshot is True:
            undo_auto = True
        if layer.undo_max_snapshots is not None:
            undo_max_snaps = min(undo_max_snaps, layer.undo_max_snapshots)
        if layer.undo_max_age_days is not None:
            undo_max_days = min(undo_max_days, layer.undo_max_age_days)
        if layer.undo_max_bytes is not None:
            undo_max_bytes = min(undo_max_bytes, layer.undo_max_bytes)

        if layer.sync_require_sha is True:
            sync_req_sha = True
        if layer.sync_allowed_urls is not None:
            if sync_urls is not None:
                extra_u = set(layer.sync_allowed_urls) - set(sync_urls)
                if extra_u:
                    return None, "Monotonicity violation: repo-local sync.allowed_urls cannot widen global allowlist."
                sync_urls = tuple(u for u in sync_urls if u in set(layer.sync_allowed_urls))
            else:
                sync_urls = layer.sync_allowed_urls

    effective_packs = global_layer.packs | frozenset(repo_packs)
    return (
        EffectivePolicy(
            global_layer=global_layer,
            repo_layers=tuple(repo_layers),
            effective_packs=effective_packs,
            repo_packs=frozenset(repo_packs),
            audit=AuditConfig(
                enabled=audit_enabled,
                hash_chain=audit_hash_chain,
                required=audit_required,
            ),
            circuit_breaker=CircuitBreakerConfig(
                enabled=cb_enabled,
                mode=cb_mode,
                command_thrash_limit=cb_thrash,
                edit_churn_limit=cb_churn,
                window_seconds=cb_window,
            ),
            sandbox=SandboxConfig(
                required=sb_required,
                backend=sb_backend,
                network=sb_network,
                allowed_domains=sb_domains or (),
            ),
            allow_once=AllowOnceConfig(
                enabled=ao_enabled,
                max_ttl_seconds=ao_max_ttl,
                challenge_ttl_seconds=ao_chal_ttl,
            ),
            undo=UndoConfig(
                auto_snapshot=undo_auto,
                max_snapshots=undo_max_snaps,
                max_age_days=undo_max_days,
                max_bytes=undo_max_bytes,
            ),
            sync=SyncConfig(
                require_sha=sync_req_sha,
                allowed_urls=sync_urls or (),
            ),
        ),
        None,
    )


def _matches_path_glob(path_str: str, base_cwd: Optional[str], pattern: str) -> bool:
    candidate = _normalize_candidate_path(path_str.strip(), base_cwd=base_cwd)
    cand_posix = candidate.as_posix()
    name = candidate.name
    if fnmatch.fnmatch(cand_posix, pattern) or fnmatch.fnmatch(name, pattern):
        return True
    if base_cwd:
        try:
            rel = candidate.relative_to(Path(base_cwd).resolve(strict=False)).as_posix()
            if fnmatch.fnmatch(rel, pattern):
                return True
        except ValueError:
            pass
    return False


def evaluate_policy_path(path_str: str, base_cwd: Optional[str], policy: Optional[EffectivePolicy]) -> tuple[str, str]:
    if not policy or not path_str or not path_str.strip():
        return "allow", ""
    for layer in policy.repo_layers:
        for pat in layer.deny_paths:
            if _matches_path_glob(path_str, base_cwd, pat):
                return "deny", f"Path '{path_str}' is blocked by repo-local policy ('{pat}')."
    g = policy.global_layer
    exempt = any(_matches_path_glob(path_str, base_cwd, pat) for pat in g.allow_paths)
    if not exempt:
        for pat in g.deny_paths:
            if _matches_path_glob(path_str, base_cwd, pat):
                return "deny", f"Path '{path_str}' is blocked by global policy ('{pat}')."
    for layer in policy.repo_layers:
        for pat in layer.ask_paths:
            if _matches_path_glob(path_str, base_cwd, pat):
                return "ask", f"Path '{path_str}' requires approval per repo-local policy ('{pat}')."
    if not exempt:
        for pat in g.ask_paths:
            if _matches_path_glob(path_str, base_cwd, pat):
                return "ask", f"Path '{path_str}' requires approval per global policy ('{pat}')."
    return "allow", ""


def evaluate_policy_command_segment(norm_seg: str, policy: Optional[EffectivePolicy]) -> tuple[str, str]:
    if not policy or not norm_seg:
        return "allow", ""
    has_cmd_rules = bool(policy.global_layer.deny_commands or policy.global_layer.ask_commands) or any(
        layer.deny_commands or layer.ask_commands for layer in policy.repo_layers
    )
    if has_cmd_rules and len(norm_seg) > POLICY_MAX_MATCH_INPUT:
        return (
            "deny",
            f"Command segment exceeds {POLICY_MAX_MATCH_INPUT}-byte policy inspection limit; failing closed.",
        )
    for layer in policy.repo_layers:
        for pat in layer.deny_commands:
            if pat.search(norm_seg):
                return "deny", f"Command blocked by repo-local policy pattern '{pat.pattern}'."
    g = policy.global_layer
    exempt = any(pat.fullmatch(norm_seg) for pat in g.allow_commands)
    if not exempt:
        for pat in g.deny_commands:
            if pat.search(norm_seg):
                return "deny", f"Command blocked by global policy pattern '{pat.pattern}'."
    for layer in policy.repo_layers:
        for pat in layer.ask_commands:
            if pat.search(norm_seg):
                return "ask", f"Command requires approval per repo-local policy pattern '{pat.pattern}'."
    if not exempt:
        for pat in g.ask_commands:
            if pat.search(norm_seg):
                return "ask", f"Command requires approval per global policy pattern '{pat.pattern}'."
    return "allow", ""


def evaluate_policy_protected_branch(push_args: list[str], policy: Optional[EffectivePolicy]) -> Optional[str]:
    if not policy:
        return None
    positionals: list[str] = []
    skip_next = False
    opts_with_val = {"--repo", "--receive-pack", "--exec", "-o", "--push-option"}
    for tok in push_args:
        if skip_next:
            skip_next = False
            continue
        if tok in opts_with_val:
            skip_next = True
            continue
        if tok.startswith("-"):
            continue
        positionals.append(tok)

    refspecs = positionals[1:] if len(positionals) >= 2 else []
    branches: list[str] = []
    for ref in refspecs:
        target = ref.split(":", 1)[1] if ":" in ref else ref
        target = target.lstrip("+")
        if target.startswith("refs/heads/"):
            target = target[len("refs/heads/") :]
        if target:
            branches.append(target)

    for br in branches:
        for layer in policy.repo_layers:
            for pat in layer.deny_branches:
                if fnmatch.fnmatch(br, pat):
                    return f"Pushing to protected branch '{br}' is blocked by repo-local policy ('{pat}')."
        g = policy.global_layer
        exempt = any(fnmatch.fnmatch(br, pat) for pat in g.allow_branches)
        if not exempt:
            for pat in g.deny_branches:
                if fnmatch.fnmatch(br, pat):
                    return f"Pushing to protected branch '{br}' is blocked by global policy ('{pat}')."
    return None


def preprocess_shell_command(command_line: str) -> str:
    """Normalize CRLF, strip POSIX backslash-newline continuations outside single quotes,
    and strip unquoted shell comments that begin at a word boundary (preserving mid-word '#').
    """
    text = command_line.replace("\r\n", "\n")
    out: list[str] = []
    in_single = False
    in_double = False
    at_word_start = True
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
                at_word_start = False
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                out.append(ch)
                out.append(nxt)
                i += 2
                continue
            out.append(ch)
            if ch == '"':
                in_double = False
                at_word_start = False
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "\n":
                i += 2
                continue
            out.append(ch)
            out.append(nxt)
            at_word_start = False
            i += 2
            continue

        if ch == "'":
            in_single = True
            at_word_start = False
            out.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            at_word_start = False
            out.append(ch)
            i += 1
            continue

        if ch == "#" and at_word_start:
            while i < n and text[i] != "\n":
                i += 1
            continue

        out.append(ch)
        at_word_start = ch in " \t\r\n;&|(){}"
        i += 1

    return "".join(out)


def _extract_unquoted_substitutions(cleaned: str) -> list[str]:
    """Extract inner command strings from backticks and $(...) outside single quotes."""
    subs: list[str] = []
    n = len(cleaned)
    i = 0
    in_single = False
    while i < n:
        ch = cleaned[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == "`":
            j = i + 1
            while j < n:
                if cleaned[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if cleaned[j] == "`":
                    break
                j += 1
            if j < n:
                inner = cleaned[i + 1 : j].strip()
                if inner:
                    subs.append(inner)
                i = j + 1
                continue
        if ch == "$" and i + 1 < n and cleaned[i + 1] == "(":
            depth = 1
            j = i + 2
            sub_sq = False
            sub_dq = False
            while j < n and depth > 0:
                c = cleaned[j]
                if sub_sq:
                    if c == "'":
                        sub_sq = False
                elif sub_dq:
                    if c == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c == '"':
                        sub_dq = False
                else:
                    if c == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if c == "'":
                        sub_sq = True
                    elif c == '"':
                        sub_dq = True
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                inner = cleaned[i + 2 : j - 1].strip()
                if inner:
                    subs.append(inner)
                i = j
                continue
        i += 1
    return subs


def _tokenize_shell_lines(command_line: str) -> list[str]:
    cleaned = preprocess_shell_command(command_line)
    if not cleaned.strip():
        return []
    lexer = shlex.shlex(cleaned, posix=True, punctuation_chars=";&|><()\n")
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    lexer.whitespace_split = True
    raw_tokens = list(lexer)
    # Join newlines immediately following |, |&, &&, || (including shlex-merged tokens like '|\n')
    tokens: list[str] = []
    for tok in raw_tokens:
        if "\n" in tok and set(tok) <= {"|", "&", "\n"}:
            stripped_nl = tok.replace("\n", "")
            if stripped_nl in {"|", "|&", "&&", "||"}:
                tokens.append(stripped_nl)
                continue
        if tok == "\n" and tokens and tokens[-1] in {"|", "|&", "&&", "||"}:
            continue
        tokens.append(tok)
    return tokens


def split_shell_pipelines(command_line: str) -> list[list[list[str]]]:
    """Split shell command into lists of pipelines, where each pipeline is a list of
    argv stages separated by '|' or '|&'. Preserves downstream group commands like
    `curl u | (bash)` and `curl u | { sh; }`, and ignores '|' inside `case ... in a|b)`.
    """
    tokens = _tokenize_shell_lines(command_line)
    if not tokens:
        return []

    pipelines: list[list[list[str]]] = []
    cur_pipe: list[list[str]] = []
    cur_stage: list[str] = []
    in_case_header = False
    in_case_pattern = False
    after_pipe = False

    def flush_stage() -> None:
        nonlocal cur_stage
        if cur_stage:
            cur_pipe.append(cur_stage)
            cur_stage = []

    def flush_pipe() -> None:
        nonlocal cur_pipe
        flush_stage()
        if cur_pipe:
            pipelines.append(cur_pipe)
            cur_pipe = []

    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]

        # Track `case $x in a|b) cmd ;; esac` so pattern `|` is never misclassified as pipe
        if not cur_stage and tok == "case":
            in_case_header = True
            i += 1
            continue
        if in_case_header:
            if tok == "in":
                in_case_header = False
                in_case_pattern = True
            i += 1
            continue
        if in_case_pattern:
            if tok == ")":
                in_case_pattern = False
            elif tok == "esac":
                in_case_pattern = False
            i += 1
            continue
        if tok == ";;":
            flush_pipe()
            in_case_pattern = True
            after_pipe = False
            i += 1
            continue
        if tok == "esac":
            flush_pipe()
            in_case_pattern = False
            after_pipe = False
            i += 1
            continue

        # Process substitution `<(` stays attached to current stage so segment check sees it
        if tok == "<(" or tok == ">(" or tok == "<<<":
            cur_stage.append(tok)
            after_pipe = False
            i += 1
            continue

        # Pipe operator
        if tok in {"|", "|&"}:
            flush_stage()
            after_pipe = True
            i += 1
            continue

        # Group openers immediately after `|` remain part of the downstream pipeline
        if after_pipe and tok in {"(", "{"}:
            after_pipe = False
            i += 1
            continue

        # Command list separators
        if tok in {";", "&&", "||", "&", "\n", "(", ")", "{", "}"} or (
            set(tok) <= {";", "&", "|", "(", ")", "\n"}
        ):
            flush_pipe()
            after_pipe = False
            i += 1
            continue

        if not cur_stage and tok in SHELL_KEYWORDS:
            i += 1
            continue

        cur_stage.append(tok)
        after_pipe = False
        i += 1

    flush_pipe()
    return pipelines


def split_shell_segments(command_line: str) -> list[list[str]]:
    segments: list[list[str]] = []
    for pipeline in split_shell_pipelines(command_line):
        for stage in pipeline:
            segments.append(stage)
    return segments


def _apply_cd_target(current_cwd: str, cwd_unresolvable: bool, dest: str) -> tuple[str, bool]:
    if dest == "-" or _has_unresolvable_var(dest):
        return current_cwd, True
    expanded_dest = os.path.expanduser(HOME_VAR_RE.sub(str(Path.home()), dest))
    if Path(expanded_dest).is_absolute():
        return str(Path(expanded_dest).resolve(strict=False)), False
    if cwd_unresolvable:
        return current_cwd, True
    return str(_normalize_candidate_path(dest, base_cwd=current_cwd)), False


def _unwrap_command_prefix_ex(argv: list[str]) -> tuple[list[str], bool, list[str]]:
    tokens = list(argv)
    spoofed_role = False
    chdirs: list[str] = []
    protected_env_vars = {
        "HFY_TIER_ROLE",
        "HFY_TIER_DEPTH",
        "HFY_PATTERNS_FILE",
        "HFY_PROTECT_HARNESS",
        "HFY_POLICY_FILE",
        "HFY_AUDIT_FILE",
        "HFY_AUDIT_DISABLED",
        "HFY_STATE_DIR",
        "HFY_TEST_STATE_DIR",
        "HFY_SESSION_ID",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "PYTHONSTARTUP",
        "HFY_SANDBOX_DISABLE",
        "HFY_SANDBOX_BACKEND",
        "HFY_ALLOW_ONCE_DISABLE",
        "HFY_ALLOW_ONCE_DIR",
        "HFY_SNAPSHOT_DIR",
        "HFY_SYNC_DIR",
        "HARNESS_KIT_BUNDLE_ROOT",
        "SHEARPIN_BUNDLE_ROOT",
    }
    while tokens:
        idx = 0
        while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
            key = tokens[idx].split("=", 1)[0]
            if key in protected_env_vars:
                spoofed_role = True
            if key.isidentifier():
                idx += 1
                continue
            break
        tokens = tokens[idx:]
        if not tokens:
            return [], spoofed_role, chdirs
        head = Path(tokens[0]).name
        if head in {"unset", "export"} and any(v in t for t in tokens[1:] for v in protected_env_vars):
            spoofed_role = True
        if head not in WRAPPER_BINARIES:
            return tokens, spoofed_role, chdirs
        tokens = tokens[1:]
        sudo_shell = False
        while tokens and tokens[0].startswith("-"):
            flag = tokens.pop(0)
            if head == "sudo":
                if flag in {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "--user", "--group"} and tokens:
                    tokens.pop(0)
                elif flag in {"-s", "-i", "--shell", "--login"}:
                    sudo_shell = True
            elif head == "doas" and flag == "-u" and tokens:
                tokens.pop(0)
            elif head == "stdbuf" and flag in {"-i", "-o", "-e"} and tokens:
                tokens.pop(0)
            elif head == "ionice" and flag in {"-c", "-n"} and tokens:
                tokens.pop(0)
            elif head == "xargs":
                if flag in {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a"} and tokens:
                    tokens.pop(0)
            elif head == "env":
                if flag == "--":
                    break
                if flag == "-":
                    spoofed_role = True
                elif flag == "--ignore-environment":
                    spoofed_role = True
                elif flag == "--unset" or flag.startswith("--unset="):
                    removed_var = tokens.pop(0) if flag == "--unset" and tokens else (flag.split("=", 1)[1] if "=" in flag else "")
                    if removed_var in protected_env_vars:
                        spoofed_role = True
                elif flag == "--chdir" or flag.startswith("--chdir="):
                    if flag == "--chdir":
                        if not tokens:
                            raise ValueError("env --chdir requires a directory argument")
                        chdirs.append(tokens.pop(0))
                    else:
                        chdirs.append(flag.split("=", 1)[1])
                elif flag == "--split-string" or flag.startswith("--split-string="):
                    if flag == "--split-string":
                        if not tokens:
                            raise ValueError("env --split-string requires a value")
                        sub_str = tokens.pop(0)
                    else:
                        sub_str = flag.split("=", 1)[1]
                    tokens = shlex.split(sub_str) + tokens
                    continue
                elif flag.startswith("--"):
                    if flag not in {"--debug", "--null"}:
                        raise ValueError(f"Unsupported env option '{flag}'")
                else:
                    chars = flag[1:]
                    for pos, ch in enumerate(chars):
                        rest_chars = chars[pos + 1 :]
                        if ch == "i":
                            spoofed_role = True
                        elif ch == "u":
                            removed_var = rest_chars if rest_chars else (tokens.pop(0) if tokens else "")
                            if removed_var in protected_env_vars:
                                spoofed_role = True
                            break
                        elif ch == "C":
                            if rest_chars:
                                chdirs.append(rest_chars)
                            elif tokens:
                                chdirs.append(tokens.pop(0))
                            else:
                                raise ValueError("env -C requires a directory argument")
                            break
                        elif ch == "S":
                            if rest_chars:
                                sub_str = rest_chars
                            elif tokens:
                                sub_str = tokens.pop(0)
                            else:
                                raise ValueError("env -S requires a split-string argument")
                            tokens = shlex.split(sub_str) + tokens
                            break
                        elif ch in {"v", "0"}:
                            continue
                        else:
                            raise ValueError(f"Unsupported env short flag '-{ch}'")
                    continue
            elif head == "nice" and flag in {"-n", "--adjustment"} and tokens:
                tokens.pop(0)
            elif head == "timeout" and flag in {"-k", "-s", "--kill-after", "--signal"} and tokens:
                tokens.pop(0)
        if head == "timeout" and tokens and re.match(r"^\d+(\.\d+)?[smhd]?$", tokens[0]):
            tokens.pop(0)
        if sudo_shell and not tokens:
            return ["sh"], spoofed_role, chdirs
    return tokens, spoofed_role, chdirs


def unwrap_command_prefix(argv: list[str]) -> tuple[list[str], bool]:
    tokens, spoofed, _ = _unwrap_command_prefix_ex(argv)
    return tokens, spoofed


def resolve_patterns_path() -> Path | None:
    raw_path = os.environ.get("HFY_PATTERNS_FILE")
    if raw_path:
        p = Path(raw_path)
        return p if p.is_file() else None
    harness_root = os.environ.get("HARNESS_ROOT")
    if harness_root:
        p = Path(harness_root) / "harness" / "forbidden_attribution_patterns.txt"
        return p if p.is_file() else None
    script_parent = Path(__file__).resolve().parent.parent
    candidates = [
        script_parent / "harness" / "forbidden_attribution_patterns.txt",
        script_parent / "references" / "forbidden_attribution_patterns.txt",
    ]
    home = Path.home()
    for rel in HARNESS_ROOT_RELDIRS:
        candidates.append(home / rel / "harness" / "forbidden_attribution_patterns.txt")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def load_attribution_patterns() -> tuple[list[re.Pattern[str]], bool]:
    path = resolve_patterns_path()
    if path is None:
        return [], False
    compiled: list[re.Pattern[str]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            compiled.append(re.compile(stripped, re.IGNORECASE))
    except (OSError, re.error):
        return [], False
    return compiled, bool(compiled)


def matches_forbidden_attribution(text: str, patterns: list[re.Pattern[str]]) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def extract_git_subcommand(argv: list[str]) -> tuple[str, list[str], list[str]]:
    global_opts: list[str] = []
    idx = 1
    opts_with_value = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
    while idx < len(argv):
        tok = argv[idx]
        if tok in opts_with_value:
            global_opts.extend(argv[idx : idx + 2])
            idx += 2
        elif any(tok.startswith(f"{opt}=") for opt in opts_with_value):
            global_opts.append(tok)
            idx += 1
        elif tok.startswith("-"):
            global_opts.append(tok)
            idx += 1
        else:
            return tok, global_opts, argv[idx + 1 :]
    return "", global_opts, []


def _resolve_message_file(target: str, base_cwd: str | None, cwd_unresolvable: bool) -> tuple[Path | None, str | None]:
    if _has_unresolvable_var(target):
        return None, f"Cannot safely resolve message file '{target}' containing unresolvable shell variable."
    home_str = str(Path.home())
    expanded = HOME_VAR_RE.sub(home_str, target)
    expanded = os.path.expanduser(expanded)
    cand = Path(expanded)
    if not cand.is_absolute():
        if cwd_unresolvable or not base_cwd:
            return None, f"Cannot safely resolve relative message file '{target}' from unresolvable working directory."
        cand = Path(base_cwd) / cand
    resolved = cand.resolve(strict=False)
    if not resolved.is_file():
        return None, f"Message file not found: {target}"
    return resolved, None


def check_git_commit(
    args: list[str],
    patterns: list[re.Pattern[str]],
    raw_cmd: str,
    base_cwd: str | None = None,
    cwd_unresolvable: bool = False,
) -> str | None:
    if SUBSHELL_OR_EVAL_RE.search(raw_cmd):
        return "Dynamic subshell/command substitution in 'git commit' is blocked; pass literal -m or -F <file>."

    messages: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok.startswith("--no-ver"):
            return "Bypassing verification hooks (--no-verify) is forbidden by global harness."
        if tok in {"-C", "-c", "--reuse-message", "--reedit-message"} or tok.startswith(("--reuse-message=", "--reedit-message=")):
            return f"Reusing commit message via '{tok}' bypasses static attribution inspection; pass explicit -m or -F <file>."
        if tok in {"-t", "--template"} and idx + 1 < len(args):
            fpath, err = _resolve_message_file(args[idx + 1], base_cwd, cwd_unresolvable)
            if err or fpath is None:
                return f"Commit template {err}"
            messages.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            idx += 2
            continue
        if tok.startswith("--template="):
            fpath, err = _resolve_message_file(tok.split("=", 1)[1], base_cwd, cwd_unresolvable)
            if err or fpath is None:
                return f"Commit template {err}"
            messages.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            idx += 1
            continue
        if tok in {"-m", "--message"} and idx + 1 < len(args):
            messages.append(args[idx + 1])
            idx += 2
            continue
        if tok.startswith("--message="):
            messages.append(tok.split("=", 1)[1])
            idx += 1
            continue
        if tok.startswith("-") and not tok.startswith("--"):
            flags = tok[1:]
            if "m" in flags:
                m_pos = flags.index("m")
                prefix_flags = flags[:m_pos]
                if "n" in prefix_flags:
                    return "Bypassing verification hooks (-n) is forbidden by global harness."
                rest_after_m = flags[m_pos + 1 :]
                if rest_after_m:
                    messages.append(rest_after_m)
                    idx += 1
                elif idx + 1 < len(args):
                    messages.append(args[idx + 1])
                    idx += 2
                else:
                    idx += 1
                continue
            if "n" in flags:
                return "Bypassing verification hooks (-n) is forbidden by global harness."
            if "C" in flags or "c" in flags:
                return f"Reusing commit message via '{tok}' bypasses static attribution inspection; pass explicit -m or -F <file>."
        if tok in {"-F", "--file"} and idx + 1 < len(args):
            target = args[idx + 1]
            if target == "-":
                return "Reading commit message from stdin (-F -) is blocked; pass -m or a file path."
            fpath, err = _resolve_message_file(target, base_cwd, cwd_unresolvable)
            if err or fpath is None:
                return f"Commit {err}"
            messages.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            idx += 2
            continue
        if tok.startswith("--file="):
            target = tok.split("=", 1)[1]
            if target == "-":
                return "Reading commit message from stdin (--file=-) is blocked; pass -m or a file path."
            fpath, err = _resolve_message_file(target, base_cwd, cwd_unresolvable)
            if err or fpath is None:
                return f"Commit {err}"
            messages.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            idx += 1
            continue
        idx += 1

    for msg in messages:
        if matches_forbidden_attribution(msg, patterns):
            return "Commit message contains forbidden tool attribution violating Global Rule 1."
    return None


def check_git_push(args: list[str]) -> str | None:
    for tok in args:
        if (
            (tok.startswith("-") and not tok.startswith("--") and ("f" in tok[1:] or "d" in tok[1:]))
            or tok.startswith("--forc")
            or tok.startswith("--no-ver")
            or tok.startswith("--del")
            or tok.startswith("--mirror")
        ):
            return f"Force, delete, mirror, or unverified push ('{tok}') is blocked by global harness."
        if (tok.startswith("+") or tok.startswith(":")) and len(tok) > 1:
            return f"Force or delete refspec push ('{tok}') is blocked by global harness."
    return None


def check_git_segment(
    argv: list[str],
    patterns: list[re.Pattern[str]],
    patterns_loaded: bool,
    raw_cmd: str,
    base_cwd: str | None = None,
    cwd_unresolvable: bool = False,
    policy: Optional[EffectivePolicy] = None,
) -> str | None:
    subcmd, global_opts, rest = extract_git_subcommand(argv)
    if not subcmd:
        return None

    git_cwd = base_cwd
    git_unresolvable = cwd_unresolvable
    idx = 0
    while idx < len(global_opts):
        opt = global_opts[idx]
        val = global_opts[idx + 1] if idx + 1 < len(global_opts) else ""
        combined = f"{opt}={val}" if opt == "-c" else opt
        if "core.hookspath" in combined.lower():
            return "Overriding git core.hooksPath is blocked by global harness."
        if opt == "-C" and idx + 1 < len(global_opts):
            c_dir = global_opts[idx + 1]
            if _has_unresolvable_var(c_dir):
                git_unresolvable = True
            else:
                git_cwd = str(_normalize_candidate_path(c_dir, base_cwd=git_cwd))
            idx += 2
            continue
        if opt.startswith("-C="):
            c_dir = opt.split("=", 1)[1]
            if _has_unresolvable_var(c_dir):
                git_unresolvable = True
            else:
                git_cwd = str(_normalize_candidate_path(c_dir, base_cwd=git_cwd))
        idx += 1

    if subcmd == "commit":
        if not patterns_loaded:
            return "Attribution pattern file missing or empty; commits fail closed."
        return check_git_commit(rest, patterns, raw_cmd, base_cwd=git_cwd, cwd_unresolvable=git_unresolvable)
    if subcmd == "push":
        builtin_push = check_git_push(rest)
        if builtin_push:
            return builtin_push
        return evaluate_policy_protected_branch(rest, policy)
    if subcmd == "reset" and "--hard" in rest:
        return "Destructive 'git reset --hard' is blocked by global harness."
    if subcmd == "clean" and any(t.startswith("-") and "f" in t for t in rest):
        return "Destructive 'git clean -f' is blocked by global harness."
    return None


def check_gh_segment(
    argv: list[str],
    patterns: list[re.Pattern[str]],
    patterns_loaded: bool,
    raw_cmd: str,
    base_cwd: str | None = None,
    cwd_unresolvable: bool = False,
) -> str | None:
    if len(argv) >= 3 and argv[1] in {"pr", "issue"} and argv[2] in {"create", "edit", "comment"}:
        if not patterns_loaded:
            return "Attribution pattern file missing or empty; PR/issue writes fail closed."
        if SUBSHELL_OR_EVAL_RE.search(raw_cmd):
            return "Dynamic subshell/command substitution in 'gh pr/issue' is blocked; pass literal --body or --body-file."
        texts: list[str] = []
        idx = 3
        while idx < len(argv):
            tok = argv[idx]
            if tok in {"--title", "-t", "--body", "-b"} and idx + 1 < len(argv):
                texts.append(argv[idx + 1])
                idx += 2
                continue
            if tok.startswith("--title=") or tok.startswith("--body="):
                texts.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if (tok.startswith("-b") or tok.startswith("-t")) and len(tok) > 2 and not tok.startswith("--"):
                texts.append(tok[2:])
                idx += 1
                continue
            if tok in {"--body-file", "-F"} and idx + 1 < len(argv):
                target = argv[idx + 1]
                if target == "-":
                    return "Reading PR/issue body from stdin (-F -) is blocked; pass --body or a file path."
                fpath, err = _resolve_message_file(target, base_cwd, cwd_unresolvable)
                if err or fpath is None:
                    return f"PR/issue body {err}"
                texts.append(fpath.read_text(encoding="utf-8", errors="ignore"))
                idx += 2
                continue
            if tok.startswith("--body-file="):
                target = tok.split("=", 1)[1]
                if target == "-":
                    return "Reading PR/issue body from stdin (--body-file=-) is blocked; pass --body or a file path."
                fpath, err = _resolve_message_file(target, base_cwd, cwd_unresolvable)
                if err or fpath is None:
                    return f"PR/issue body {err}"
                texts.append(fpath.read_text(encoding="utf-8", errors="ignore"))
                idx += 1
                continue
            idx += 1
        for text in texts:
            if matches_forbidden_attribution(text, patterns):
                return "PR/issue payload contains forbidden tool attribution violating Global Rule 1."
    return None


def check_protected_harness_segment(argv: list[str], base_cwd: str | None = None) -> str | None:
    allow_edit = os.environ.get("HFY_ALLOW_HARNESS_EDIT") == "1"
    for idx, tok in enumerate(argv):
        if REDIRECT_OUT_RE.match(tok) and idx + 1 < len(argv):
            target = argv[idx + 1]
            if is_protected_policy_target(target, base_cwd=base_cwd):
                return f"Redirecting output into protected policy file '{target}' is blocked by global harness."
            if not allow_edit and is_protected_harness_target(target, base_cwd=base_cwd):
                return f"Redirecting output into protected harness file '{target}' is blocked by global harness."

    binary = Path(argv[0]).name
    if binary in SAFE_READ_ONLY_BINARIES:
        return None
    if binary == "git":
        subcmd, _, _ = extract_git_subcommand(argv)
        if subcmd in SAFE_READ_ONLY_GIT_SUBCMDS:
            return None

    for tok in argv[1:]:
        if REDIRECT_OUT_RE.match(tok):
            continue
        candidates = [tok]
        if "=" in tok:
            candidates.append(tok.split("=", 1)[1])
        for cand in candidates:
            if cand.startswith("-") or not cand:
                continue
            if is_protected_policy_target(cand, base_cwd=base_cwd):
                return f"Mutating protected policy file '{cand}' via '{binary}' is blocked by global harness."
            if not allow_edit and is_protected_harness_target(cand, base_cwd=base_cwd):
                return f"Mutating protected harness file '{cand}' via '{binary}' is blocked by global harness."
    return None


def _normalize_pkg_or_bin(tok: str) -> str:
    """Extract canonical package/binary name from specifiers like shearpin@0.3.0, shearpin>0.1, shearpin@git+https://..., or /path/shearpin."""
    raw = tok.strip()
    if not raw:
        return ""
    if raw.startswith("@") and "/" in raw:
        # Scoped npm package: @scope/pkg@version -> pkg
        raw = raw.split("/", 1)[1]
    else:
        # Strip PEP 508 / version / direct-URL suffixes before path basename splitting
        for sep in ("==", ">=", "<=", "!=", "~=", "@", ">", "<", "[", ";"):
            if sep in raw:
                raw = raw.split(sep, 1)[0]
        if "/" in raw:
            raw = Path(raw).name
    for sep in ("==", ">=", "<=", "!=", "~=", "@", ">", "<", "[", ";"):
        if sep in raw:
            raw = raw.split(sep, 1)[0]
    return raw.strip().lower()


def _slice_after_subcommand(
    tokens: list[str],
    subcommands: tuple[tuple[str, ...], ...],
    global_value_flags: set[str] | None = None,
) -> tuple[tuple[str, ...] | None, list[str] | None]:
    """Locate the first matching runner subcommand sequence left-to-right before `--`,
    skipping known global value-taking flags so flag values like `-C x` never match."""
    vflags = global_value_flags or set()
    pos = 0
    while pos < len(tokens):
        tok = tokens[pos]
        if tok == "--":
            break
        if tok in vflags:
            pos += 2
            continue
        if tok.startswith("--") and "=" in tok:
            pos += 1
            continue
        for seq in subcommands:
            n = len(seq)
            if pos + n <= len(tokens) and tuple(tokens[pos : pos + n]) == seq:
                return seq, tokens[pos + n :]
        pos += 1
    return None, None


def _extract_protected_cli_rest_from_runner(
    binary: str, argv: list[str]
) -> tuple[list[str] | None, list[str], list[str]]:
    """Unwrap package/script runners targeting ShearPin.

    Returns (protected_cli_rest, delegated_inner_argv, inline_shell_payloads).
    """
    tokens = list(argv[1:])
    shell_payloads: list[str] = []
    if binary == "uv":
        _, sliced = _slice_after_subcommand(
            tokens,
            (("tool", "run"), ("run",), ("x",)),
            {"--directory", "-C", "--project", "--config-file", "--cache-dir", "--python", "-p", "--color", "--link-mode"},
        )
        if sliced is None:
            return None, [], []
        tokens = sliced
        value_flags = {
            "--from", "--with", "--with-editable", "--with-requirements",
            "--python", "-p", "--index-url", "--extra-index-url",
            "--directory", "-C", "--project",
        }
    elif binary == "uvx":
        value_flags = {
            "--from", "--with", "--with-editable", "--with-requirements",
            "--python", "-p", "--index-url", "--extra-index-url",
        }
    elif binary == "pipx":
        _, sliced = _slice_after_subcommand(tokens, (("run",),), set())
        if sliced is None:
            return None, [], []
        tokens = sliced
        value_flags = {"--spec", "--python", "--index-url", "--pip-args"}
    elif binary in {"npx", "bunx"}:
        value_flags = {"-p", "--package", "--registry", "--shell", "--userconfig"}
    elif binary == "npm":
        _, sliced = _slice_after_subcommand(
            tokens,
            (("exec",), ("x",)),
            {"--prefix", "-C", "--userconfig", "--registry", "--loglevel", "--cache", "--workspace", "-w"},
        )
        if sliced is None:
            return None, [], []
        tokens = sliced
        value_flags = {"-p", "--package", "--registry", "--shell", "--userconfig", "--workspace", "-w"}
    elif binary in {"pnpm", "yarn"}:
        _, sliced = _slice_after_subcommand(
            tokens,
            (("dlx",),),
            {"--dir", "-C", "--cwd", "--filter", "--loglevel"},
        )
        if sliced is None:
            return None, [], []
        tokens = sliced
        value_flags = {"-p", "--package"}
    elif binary == "bun":
        # Check whether a protected script appears before any `x` subcommand;
        # only treat as `bunx` when `x` is the first subcommand before any script path.
        first_script_pos = next(
            (
                p for p, tok in enumerate(tokens)
                if not tok.startswith("-")
                and (
                    _normalize_pkg_or_bin(tok) in PROTECTED_CLI_BINARIES
                    or Path(tok).stem.lower() in PROTECTED_CLI_BINARIES
                    or Path(tok).name.lower() in PROTECTED_CLI_BINARIES
                )
            ),
            None,
        )
        matched_seq, sliced_prefix = _slice_after_subcommand(
            tokens[:first_script_pos] if first_script_pos is not None else tokens,
            (("x",), ("run",)),
            {"--cwd", "--config", "-c", "--env-file"},
        )
        if matched_seq == ("x",) and sliced_prefix is not None:
            # Treat `bun x ...` identically to `bunx ...`, preserving tokens from first_script_pos onward
            binary = "bunx"
            tokens = sliced_prefix + (tokens[first_script_pos:] if first_script_pos is not None else [])
            value_flags = {"-p", "--package", "--registry", "--shell", "--userconfig"}
        else:
            # Scan full original tokens so trailing args like `run` or `x` can never truncate the script path
            for pos, tok in enumerate(tokens):
                if tok in {"-e", "--eval", "-p", "--print"}:
                    return None, [], []
                if tok.startswith("-"):
                    continue
                norm = _normalize_pkg_or_bin(tok)
                stem = Path(tok).stem.lower()
                name = Path(tok).name.lower()
                if norm in PROTECTED_CLI_BINARIES or stem in PROTECTED_CLI_BINARIES or name in PROTECTED_CLI_BINARIES:
                    return tokens[pos + 1 :], [], []
            return None, [], []
    elif binary in {"node", "deno"}:
        # Scan full original tokens so trailing args like `run` or unlisted flags can never hide the script path
        for pos, tok in enumerate(tokens):
            if tok in {"-e", "--eval", "-p", "--print"}:
                return None, [], []
            if tok.startswith("-"):
                continue
            norm = _normalize_pkg_or_bin(tok)
            stem = Path(tok).stem.lower()
            name = Path(tok).name.lower()
            if norm in PROTECTED_CLI_BINARIES or stem in PROTECTED_CLI_BINARIES or name in PROTECTED_CLI_BINARIES:
                return tokens[pos + 1 :], [], []
        return None, [], []
    else:
        return None, [], []

    # Collect -c/--call and pnpm --shell-mode/-s across all tokens before `--`
    # so unlisted value-taking flags (e.g. `npx --cache /tmp -c ...`) cannot hide shell payloads.
    pnpm_shell_mode = False
    if binary in {"npx", "bunx", "npm", "pnpm"}:
        scan_i = 0
        while scan_i < len(tokens):
            t = tokens[scan_i]
            if t == "--":
                break
            if binary == "pnpm" and (t in {"--shell-mode", "-s"} or t.startswith("--shell-mode=")):
                if not t.lower().endswith("=false"):
                    pnpm_shell_mode = True
                scan_i += 1
                continue
            if binary in {"npx", "bunx", "npm"}:
                if t in {"-c", "--call"}:
                    if scan_i + 1 < len(tokens):
                        shell_payloads.append(tokens[scan_i + 1])
                    scan_i += 2
                    continue
                if t.startswith("--call="):
                    shell_payloads.append(t.split("=", 1)[1])
                    scan_i += 1
                    continue
                if t.startswith("-") and not t.startswith("--") and "c" in t[1:]:
                    c_pos = t.index("c", 1)
                    attached = t[c_pos + 1 :]
                    if attached:
                        shell_payloads.append(attached)
                        scan_i += 1
                    elif scan_i + 1 < len(tokens):
                        shell_payloads.append(tokens[scan_i + 1])
                        scan_i += 2
                    else:
                        scan_i += 1
                    continue
            scan_i += 1

    idx = 0
    matched_from_spec = False
    while idx < len(tokens):
        t = tokens[idx]
        if t == "--":
            idx += 1
            break
        if binary == "pnpm" and (t in {"--shell-mode", "-s"} or t.startswith("--shell-mode=")):
            idx += 1
            continue
        if binary in {"npx", "bunx", "npm"}:
            if t in {"-c", "--call"}:
                idx += 2
                continue
            if t.startswith("--call="):
                idx += 1
                continue
            if t.startswith("-") and not t.startswith("--") and "c" in t[1:]:
                c_pos = t.index("c", 1)
                idx += 1 if t[c_pos + 1 :] else 2
                continue
        if t in value_flags:
            if idx + 1 < len(tokens) and _normalize_pkg_or_bin(tokens[idx + 1]) in PROTECTED_CLI_BINARIES:
                matched_from_spec = True
            idx += 2
            continue
        if t.startswith("--") and "=" in t:
            flag_k, flag_v = t.split("=", 1)
            if flag_k in value_flags and _normalize_pkg_or_bin(flag_v) in PROTECTED_CLI_BINARIES:
                matched_from_spec = True
            idx += 1
            continue
        if t.startswith("-"):
            idx += 1
            continue
        break

    if pnpm_shell_mode and idx < len(tokens):
        # pnpm dlx --shell-mode / -s executes the command argument(s) via a shell
        shell_payloads.append(" ".join(tokens[idx:]))

    if idx < len(tokens):
        cand = _normalize_pkg_or_bin(tokens[idx])
        if cand in PROTECTED_CLI_BINARIES:
            return tokens[idx + 1 :], [], shell_payloads
        # Fallback scan after idx so unlisted value-taking runner flags
        # (e.g. `uvx -w pip shearpin ...`, `npx --cache /tmp shearpin ...`) cannot hide the target CLI.
        for pos in range(idx + 1, len(tokens)):
            tok = tokens[pos]
            if tok.startswith("-"):
                continue
            norm = _normalize_pkg_or_bin(tok)
            stem = Path(tok).stem.lower()
            if norm in PROTECTED_CLI_BINARIES or stem in PROTECTED_CLI_BINARIES:
                return tokens[pos + 1 :], tokens[idx:], shell_payloads
        # Delegate remaining argv (e.g. `uv run python3 -m harness_kit allow-once`) recursively
        return (tokens[idx:] if matched_from_spec else None), tokens[idx:], shell_payloads
    return None, [], shell_payloads


def check_human_only_cli_segment(argv: list[str], _depth: int = 0) -> str | None:
    """Unconditionally block agent shell calls to human-only control-plane CLIs."""
    if not argv:
        return None
    if _depth > 4:
        return "[core.human_only.depth] Excessive nested runner/shell depth is blocked by global harness."
    binary = Path(argv[0]).name
    rest: list[str] | None = None
    if binary.lower() in PROTECTED_CLI_BINARIES:
        rest = argv[1:]
    elif binary == "eval" and _depth > 0:
        return "[core.human_only.eval] Nested 'eval' inside runner/shell payload is unconditionally blocked."
    elif binary in SHELL_BINARIES:
        c_payload = extract_shell_c_payload(argv)
        if c_payload is not None:
            try:
                inner_segs = split_shell_segments(c_payload)
            except ValueError:
                return "[core.human_only.shell] Unparseable shell -c payload inside runner is blocked."
            for seg in inner_segs:
                unwrapped, spoofed = unwrap_command_prefix(seg)
                if spoofed:
                    return "[core.env.spoof] Environment spoofing inside nested shell -c is blocked."
                inner_err = check_human_only_cli_segment(unwrapped, _depth=_depth + 1)
                if inner_err:
                    return inner_err
        return None
    elif binary.startswith("python"):
        py_value_flags = {"-W", "-X", "-Q", "--check-hash-based-pycs"}
        human_only_mod_names = frozenset({"harness_allow_once", "harness_undo", "harness_sync", "harness_sandbox"})
        idx = 1
        while idx < len(argv):
            tok = argv[idx]
            if tok == "--":
                idx += 1
                if idx < len(argv):
                    script_name = Path(argv[idx]).name
                    if script_name == "harness_allow_once.py":
                        return "[core.allow_once.self-approve] Agent invocation of harness_allow_once.py is unconditionally blocked."
                    if script_name in HUMAN_ONLY_SIBLING_SCRIPTS:
                        return f"[core.human_only.script] Agent invocation of '{script_name}' is unconditionally blocked."
                break
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:] and "m" not in tok[1:]):
                break
            if tok in py_value_flags:
                idx += 2
                continue
            # Handle -m <mod>, -m<mod>, and combined short flags like -um <mod> / -um<mod>
            if tok.startswith("-") and not tok.startswith("--") and "m" in tok[1:]:
                m_pos = tok.index("m", 1)
                attached_mod = tok[m_pos + 1 :]
                if attached_mod:
                    mod_name = attached_mod
                    mod_rest = argv[idx + 1 :]
                elif idx + 1 < len(argv):
                    mod_name = argv[idx + 1]
                    mod_rest = argv[idx + 2 :]
                else:
                    break
                leaf_mod = mod_name.rsplit(".", 1)[-1]
                if mod_name in PROTECTED_CLI_MODULES:
                    rest = mod_rest
                elif leaf_mod == "harness_allow_once":
                    return "[core.allow_once.self-approve] Agent invocation of harness_allow_once module is unconditionally blocked."
                elif leaf_mod in human_only_mod_names:
                    return f"[core.human_only.script] Agent invocation of '{leaf_mod}' module is unconditionally blocked."
                break
            if not tok.startswith("-"):
                script_name = Path(tok).name
                if script_name == "harness_allow_once.py":
                    return "[core.allow_once.self-approve] Agent invocation of harness_allow_once.py is unconditionally blocked."
                if script_name in HUMAN_ONLY_SIBLING_SCRIPTS:
                    return f"[core.human_only.script] Agent invocation of '{script_name}' is unconditionally blocked."
                break
            idx += 1
    else:
        rest, inner_argv, shell_payloads = _extract_protected_cli_rest_from_runner(binary.lower(), argv)
        for payload in shell_payloads:
            try:
                inner_segs = split_shell_segments(payload)
            except ValueError:
                return "[core.human_only.runner] Unparseable shell payload in npx/bunx -c/--call is blocked."
            for seg in inner_segs:
                unwrapped, spoofed = unwrap_command_prefix(seg)
                if spoofed:
                    return "[core.env.spoof] Environment spoofing inside npx/bunx -c/--call is blocked."
                inner_err = check_human_only_cli_segment(unwrapped, _depth=_depth + 1)
                if inner_err:
                    return inner_err
        if inner_argv:
            unwrapped_inner, spoofed_inner = unwrap_command_prefix(inner_argv)
            if spoofed_inner:
                return "[core.env.spoof] Environment spoofing inside runner command is blocked."
            inner_err = check_human_only_cli_segment(unwrapped_inner, _depth=_depth + 1)
            if inner_err:
                return inner_err

    if rest is not None:
        subcmd = ""
        sub_args: list[str] = []
        for idx, tok in enumerate(rest):
            if not tok.startswith("-"):
                subcmd = tok
                sub_args = rest[idx + 1 :]
                break
        if subcmd == "allow-once":
            return "[core.allow_once.self-approve] Agent invocation of 'shearpin allow-once' is unconditionally blocked; run in an interactive human terminal."
        if subcmd in {"undo", "sync"}:
            return f"[core.human_only.{subcmd}] Agent invocation of 'shearpin {subcmd}' is unconditionally blocked; run in an interactive human terminal."
        if subcmd == "sandbox" and any(a in {"--disable", "--no-sandbox", "--off"} for a in sub_args):
            return "[core.human_only.sandbox] Disabling OS sandboxing from an agent command is blocked."

    # Catch direct script invocation of human-only sibling files (e.g. ./harness_allow_once.py)
    if binary == "harness_allow_once.py":
        return "[core.allow_once.self-approve] Agent invocation of harness_allow_once.py is unconditionally blocked."
    if binary in HUMAN_ONLY_SIBLING_SCRIPTS:
        return f"[core.human_only.script] Agent invocation of '{binary}' is unconditionally blocked."
    return None


def check_fs_segment(argv: list[str], base_cwd: str | None = None) -> str | None:
    binary = Path(argv[0]).name
    non_flag_args = [t for t in argv[1:] if not t.startswith("-")]
    if binary == "rm":
        home_str = str(Path.home())
        for target in non_flag_args:
            normalized = target.rstrip("/")
            if normalized in {"", "/", ".", "..", "~", "*", "./*", "$HOME", "${HOME}", home_str}:
                return f"Destructive filesystem target '{target}' is blocked by global harness."
    if binary in SHELL_READ_BINARIES:
        for target in non_flag_args:
            if is_sensitive_secret_path(target, base_cwd=base_cwd):
                return f"Reading sensitive secret file '{target}' via shell command is blocked by global harness."
            if is_sensitive_state_read_target(target, base_cwd=base_cwd):
                return f"[core.harness.self-protect] Reading protected harness state '{target}' via shell command is blocked."
    if INTERPRETER_BIN_RE.match(binary):
        for code in _extract_inline_code_args(argv):
            if contains_inline_secret_reference(code, base_cwd=base_cwd):
                return f"Inline '{binary}' snippet referencing sensitive secret file is blocked by global harness."
            if contains_inline_protected_policy_mutation(code, base_cwd=base_cwd):
                return f"Inline '{binary}' snippet mutating protected policy file is blocked by global harness."
            low_code = code.lower()
            if "allow-once" in low_code or "harness_allow_once" in low_code:
                return "[core.allow_once.self-approve] Inline code referencing allow-once is unconditionally blocked."
            if any(tok in low_code for tok in ("install_secret", "/challenges", "/approvals", "/snapshots", "/sync-backups")):
                return "[core.harness.self-protect] Inline code referencing protected harness state is blocked."
            if os.environ.get("HFY_ALLOW_HARNESS_EDIT") != "1":
                if contains_inline_protected_harness_mutation(code, base_cwd=base_cwd):
                    return f"Inline '{binary}' snippet mutating protected harness file is blocked by global harness."
                if binary.startswith("python"):
                    for fname in PROTECTED_HARNESS_FILENAMES:
                        if fname in code:
                            return f"Inline Python referencing protected harness file '{fname}' is blocked by global harness."
    return None


def extract_shell_c_payload(argv: list[str]) -> str | None:
    for idx, tok in enumerate(argv[1:], start=1):
        if tok == "-c" and idx + 1 < len(argv):
            return argv[idx + 1]
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            if idx + 1 < len(argv):
                return argv[idx + 1]
    return None


def _is_shell_reading_stdin(argv: list[str]) -> bool:
    if extract_shell_c_payload(argv) is not None:
        return False
    args = argv[1:]
    if not args:
        return True
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            rest = args[idx + 1 :]
            return not rest or rest[0] in {"-", "/dev/stdin"} or rest[0].startswith("/dev/fd/")
        if tok in {"-s", "-"}:
            return True
        if tok.startswith("-") and not tok.startswith("--") and "s" in tok[1:]:
            return True
        if tok in {"-o", "+o"} and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        if tok in {"/dev/stdin"} or tok.startswith("/dev/fd/"):
            return True
        return False
    return True


def _is_remote_fetcher_stage(argv: list[str]) -> bool:
    if not argv:
        return False
    binary = Path(argv[0]).name
    if binary in REMOTE_FETCH_BINARIES:
        return True
    if binary == "gh" and len(argv) >= 2 and argv[1] == "api":
        return True
    return False


def _is_decoder_stage(argv: list[str]) -> bool:
    if not argv:
        return False
    binary = Path(argv[0]).name
    return binary in DECODE_BINARIES


def _check_downstream_interpreter(argv: list[str]) -> tuple[str, str]:
    binary = Path(argv[0]).name
    args = argv[1:]
    if not args:
        return "deny", f"Piping remote/decoded data directly into '{binary}' stdin is blocked by global harness."

    inline_snippets = _extract_inline_code_args(argv)
    if inline_snippets:
        for snippet in inline_snippets:
            if DANGEROUS_INLINE_EXEC_RE.search(snippet):
                return "deny", f"Piping remote/decoded data into inline '{binary}' execution is blocked by global harness."
        return "ask", f"Piping remote/decoded data into inline '{binary}' requires approval."

    for tok in args:
        if tok in {"-", "/dev/stdin"} or tok.startswith("/dev/fd/"):
            return "deny", f"Piping remote/decoded data into '{binary} {tok}' is blocked by global harness."

    opts_with_value = {"-W", "-X", "--check-hash-based-pycs", "-r", "--require", "--import", "--loader", "-I"}
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "-m" and idx + 1 < len(args):
            mod_name = args[idx + 1]
            if mod_name in SAFE_INTERPRETER_MODULES:
                return "allow", ""
            return "ask", f"Piping remote/decoded data into '{binary} -m {mod_name}' requires approval."
        if tok in opts_with_value and idx + 1 < len(args):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        # Non-flag script file operand (e.g. `cat x | python3 process.py`)
        return "allow", ""
    return "deny", f"Piping remote/decoded data into '{binary}' stdin is blocked by global harness."


def _check_pipeline(stages: list[list[str]]) -> tuple[str, str]:
    if len(stages) < 2:
        return "allow", ""
    unwrapped: list[list[str]] = []
    for st in stages:
        try:
            u, _, _ = _unwrap_command_prefix_ex(st)
        except ValueError as exc:
            return "deny", f"Unparseable pipeline wrapper syntax blocked: {exc}"
        unwrapped.append(u)

    best: tuple[str, str] = ("allow", "")
    has_upstream_fetch_or_decode = False
    for idx, argv in enumerate(unwrapped):
        if idx > 0 and argv:
            binary = Path(argv[0]).name
            if binary in SHELL_BINARIES and _is_shell_reading_stdin(argv):
                return "deny", f"Pipe-to-shell execution into '{binary}' is blocked by global harness."
            if has_upstream_fetch_or_decode and INTERPRETER_BIN_RE.match(binary):
                best = _merge_decision(best, _check_downstream_interpreter(argv))
                if best[0] == "deny":
                    return best
        if _is_remote_fetcher_stage(argv) or _is_decoder_stage(argv):
            has_upstream_fetch_or_decode = True
    return best


def _check_dynamic_shell_segment(argv: list[str]) -> Optional[str]:
    binary = "." if argv[0] == "." else Path(argv[0]).name
    if binary not in SHELL_BINARIES and binary not in {"source", ".", "eval", "exec"}:
        return None
    for tok in argv[1:]:
        if tok in {"<(", "<<<", "/dev/stdin"} or tok.startswith(("<(", "/dev/fd/")):
            return f"Dynamic process substitution or stdin execution ('{tok}') into '{binary}' is blocked by global harness."
    if binary in SHELL_BINARIES:
        c_payload = extract_shell_c_payload(argv)
        if c_payload is not None:
            stripped = c_payload.lstrip()
            if stripped.startswith(("$", "`")):
                return f"Dynamic shell '-c' payload starting with expansion in '{binary}' is blocked by global harness."
    return None


def evaluate_command(
    command_line: str,
    depth: int = 0,
    default_cwd: str | None = None,
    cwd_unresolvable: bool = False,
    policy: Optional[EffectivePolicy] = None,
    policy_loaded: bool = False,
) -> tuple[str, str]:
    if depth > 3:
        return "deny", "Excessive nested shell wrapper depth blocked."
    if not command_line.strip():
        return "allow", ""

    if not policy_loaded:
        loaded_pol, pol_err = load_effective_policy(default_cwd=default_cwd)
        if pol_err:
            return "deny", pol_err
        policy = loaded_pol
        policy_loaded = True

    try:
        pipelines = split_shell_pipelines(command_line)
    except ValueError as exc:
        return "deny", f"Unparseable shell command syntax blocked by safety gate: {exc}"

    patterns, patterns_loaded = load_attribution_patterns()
    if not patterns_loaded:
        return "deny", "Forbidden attribution patterns file is missing or empty; failing closed."

    current_cwd = default_cwd or os.getcwd()
    cwd_unresolvable = bool(cwd_unresolvable)
    best_decision: tuple[str, str] = ("allow", "")

    allow_edit = os.environ.get("HFY_ALLOW_HARNESS_EDIT") == "1"
    for redir_match in REDIRECT_TARGET_RE.finditer(command_line):
        redir_target = redir_match.group(1).strip("'\"")
        if is_protected_policy_target(redir_target, base_cwd=current_cwd):
            return "deny", f"Shell redirection to protected policy file '{redir_target}' is blocked."
        if not allow_edit and is_protected_harness_target(redir_target, base_cwd=current_cwd):
            return "deny", f"Shell redirection to protected harness file '{redir_target}' is blocked."
        pol_redir = evaluate_policy_path(redir_target, current_cwd, policy)
        best_decision = _merge_decision(best_decision, pol_redir)
        if best_decision[0] == "deny":
            return best_decision

    # Inspect unquoted command substitutions (`...` and $(...)) recursively
    cleaned_cmd = preprocess_shell_command(command_line)
    for sub_cmd in _extract_unquoted_substitutions(cleaned_cmd):
        sub_dec = evaluate_command(
            sub_cmd,
            depth + 1,
            default_cwd=current_cwd,
            cwd_unresolvable=cwd_unresolvable,
            policy=policy,
            policy_loaded=True,
        )
        best_decision = _merge_decision(best_decision, sub_dec)
        if best_decision[0] == "deny":
            return best_decision

    _domain_packs_active = bool(policy and (policy.effective_packs - {"core"}))
    _packs_mod = _import_sibling("harness_packs") if _domain_packs_active else None

    for pipeline in pipelines:
        pipe_dec = _check_pipeline(pipeline)
        best_decision = _merge_decision(best_decision, pipe_dec)
        if best_decision[0] == "deny":
            return best_decision

        if _packs_mod is not None and policy is not None:
            p_dec, p_rule, p_reason, p_exempt = _packs_mod.evaluate_pipeline(
                pipeline,
                raw_command=command_line,
                active_packs=policy.effective_packs,
                global_packs=policy.global_layer.packs,
                repo_packs=policy.repo_packs,
                allow_pack_rules=policy.global_layer.allow_pack_rules,
                base_cwd=current_cwd,
            )
            if p_rule:
                _LAST_EVAL_META["rule_id"] = p_rule
                _LAST_EVAL_META["exempted_by"] = p_exempt
            if p_dec == "deny":
                return "deny", p_reason

        for raw_argv in pipeline:
            try:
                argv, spoofed, chdirs = _unwrap_command_prefix_ex(raw_argv)
            except ValueError as exc:
                return "deny", f"Unparseable command wrapper syntax blocked by safety gate: {exc}"
            if spoofed:
                return "deny", "Overriding or clearing harness environment variables is forbidden."
            if not argv:
                continue
            binary = Path(argv[0]).name

            if binary == "eval":
                return "deny", "Direct 'eval' execution is blocked by global harness."

            dyn_err = _check_dynamic_shell_segment(argv)
            if dyn_err:
                return "deny", dyn_err

            if binary == "cd":
                cd_idx = 1
                while cd_idx < len(argv) and argv[cd_idx].startswith("-") and argv[cd_idx] != "-":
                    opt = argv[cd_idx]
                    cd_idx += 1
                    if opt == "--":
                        break
                if cd_idx >= len(argv):
                    current_cwd = str(Path.home())
                    cwd_unresolvable = False
                else:
                    current_cwd, cwd_unresolvable = _apply_cd_target(current_cwd, cwd_unresolvable, argv[cd_idx])
                continue

            seg_cwd = current_cwd
            seg_unresolvable = cwd_unresolvable
            for cdir in chdirs:
                seg_cwd, seg_unresolvable = _apply_cd_target(seg_cwd, seg_unresolvable, cdir)

            if binary in SHELL_BINARIES:
                pol_shell_dec = evaluate_policy_command_segment(shlex.join(argv), policy)
                best_decision = _merge_decision(best_decision, pol_shell_dec)
                if best_decision[0] == "deny":
                    return best_decision
                c_payload = extract_shell_c_payload(argv)
                if c_payload is not None:
                    sub_dec = evaluate_command(
                        c_payload,
                        depth + 1,
                        default_cwd=seg_cwd,
                        cwd_unresolvable=seg_unresolvable,
                        policy=policy,
                        policy_loaded=True,
                    )
                    best_decision = _merge_decision(best_decision, sub_dec)
                    if best_decision[0] == "deny":
                        return best_decision
                continue

            prot_reason = check_protected_harness_segment(argv, base_cwd=seg_cwd)
            if prot_reason:
                return "deny", prot_reason

            human_only_reason = check_human_only_cli_segment(argv)
            if human_only_reason:
                return "deny", human_only_reason

            reason: str | None = None
            if binary == "git":
                reason = check_git_segment(
                    argv,
                    patterns,
                    patterns_loaded,
                    command_line,
                    base_cwd=seg_cwd,
                    cwd_unresolvable=seg_unresolvable,
                    policy=policy,
                )
            elif binary == "gh":
                reason = check_gh_segment(
                    argv, patterns, patterns_loaded, command_line, base_cwd=seg_cwd, cwd_unresolvable=seg_unresolvable
                )
            else:
                reason = check_fs_segment(argv, base_cwd=seg_cwd)

            if reason:
                return "deny", reason

            # Opt-in fail-closed Domain Security Packs (Sprint 1 Workstream 1.1)
            norm_seg = shlex.join(argv)
            if _packs_mod is not None and policy is not None:
                pk_dec, pk_rule, pk_reason, pk_exempt = _packs_mod.evaluate_segment(
                    argv,
                    norm_seg,
                    raw_command=command_line,
                    active_packs=policy.effective_packs,
                    global_packs=policy.global_layer.packs,
                    repo_packs=policy.repo_packs,
                    allow_pack_rules=policy.global_layer.allow_pack_rules,
                    base_cwd=seg_cwd,
                )
                if pk_rule:
                    _LAST_EVAL_META["rule_id"] = pk_rule
                    _LAST_EVAL_META["exempted_by"] = pk_exempt
                if pk_dec == "deny":
                    return "deny", pk_reason

            # Declarative policy checks on normalized segment and path operands
            pol_cmd_dec = evaluate_policy_command_segment(norm_seg, policy)
            best_decision = _merge_decision(best_decision, pol_cmd_dec)
            if best_decision[0] == "deny":
                return best_decision

            if binary in SHELL_READ_BINARIES or binary in SHELL_MUTATE_BINARIES:
                for tok in argv[1:]:
                    if tok.startswith("-"):
                        continue
                    pol_path_dec = evaluate_policy_path(tok, seg_cwd, policy)
                    best_decision = _merge_decision(best_decision, pol_path_dec)
                    if best_decision[0] == "deny":
                        return best_decision

    return best_decision


DIRECT_MCP_CTX_EXEC_RE = re.compile(r"(?:^|[_-])ctx_execute$")
DIRECT_MCP_CTX_BATCH_RE = re.compile(r"(?:^|[_-])ctx_batch$")
DIRECT_MCP_TOOL_RE = re.compile(r"^(?:mcp__|.*(?:^|[_-])(?:ctx_execute|ctx_batch|ctx_index|ctx_search|ctx_stats)$)")


def _inspect_mcp_payload(
    mcp_tool: str,
    mcp_args: object,
    default_cwd: str | None = None,
    policy: Optional[EffectivePolicy] = None,
) -> tuple[str, str]:
    if not isinstance(mcp_args, dict):
        return "allow", ""

    best: tuple[str, str] = ("allow", "")
    for key in MCP_PATH_ARG_KEYS:
        val = mcp_args.get(key)
        if isinstance(val, str):
            if is_sensitive_secret_path(val, base_cwd=default_cwd):
                return "deny", f"MCP tool '{mcp_tool}' reading sensitive credential path '{val}' is blocked by global harness."
            best = _merge_decision(best, evaluate_policy_path(val, default_cwd, policy))
            if best[0] == "deny":
                return best

    if DIRECT_MCP_CTX_EXEC_RE.search(mcp_tool):
        code = mcp_args.get("code")
        lang = str(mcp_args.get("language") or "").strip().lower()
        if isinstance(code, str):
            if lang in SHELL_LANGUAGES:
                best = _merge_decision(
                    best,
                    evaluate_command(code, default_cwd=default_cwd, policy=policy, policy_loaded=True),
                )
                if best[0] == "deny":
                    return best
            if contains_inline_secret_reference(code, base_cwd=default_cwd):
                return "deny", "MCP ctx_execute code referencing sensitive credential path is blocked by global harness."
            if contains_inline_protected_policy_mutation(code, base_cwd=default_cwd):
                return "deny", "MCP ctx_execute code mutating protected policy file is blocked by global harness."
            if os.environ.get("HFY_ALLOW_HARNESS_EDIT") != "1" and contains_inline_protected_harness_mutation(
                code, base_cwd=default_cwd
            ):
                return "deny", "MCP ctx_execute code mutating protected harness file is blocked by global harness."
    elif DIRECT_MCP_CTX_BATCH_RE.search(mcp_tool):
        commands = mcp_args.get("commands")
        if isinstance(commands, list):
            for cmd in commands:
                cmd_str = cmd if isinstance(cmd, str) else (cmd.get("command") if isinstance(cmd, dict) else None)
                if not isinstance(cmd_str, str):
                    return "deny", "MCP ctx_batch command entry has unsupported format; failing closed."
                best = _merge_decision(
                    best,
                    evaluate_command(cmd_str, default_cwd=default_cwd, policy=policy, policy_loaded=True),
                )
                if best[0] == "deny":
                    return best

    return best


def check_mcp_tool_call(
    tool_args: dict,
    default_cwd: str | None = None,
    policy: Optional[EffectivePolicy] = None,
) -> tuple[str, str]:
    mcp_tool = str(tool_args.get("ToolName") or "")
    mcp_args = tool_args.get("Arguments")
    return _inspect_mcp_payload(mcp_tool, mcp_args, default_cwd=default_cwd, policy=policy)


def is_protected_policy_target(file_path: str, base_cwd: str | None = None) -> bool:
    if not file_path or not file_path.strip():
        return False
    resolved = _normalize_candidate_path(file_path.strip(), base_cwd=base_cwd)
    if resolved.name in REPO_POLICY_FILENAMES:
        return True
    env_pol = os.environ.get("HFY_POLICY_FILE", "").strip()
    if env_pol:
        env_resolved = Path(env_pol).expanduser().resolve(strict=False)
        if resolved == env_resolved:
            return True
    home = Path.home().resolve(strict=False)
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).resolve(strict=False)
    for app_dir in ("agent-harness-kit", "shearpin"):
        policy_root = (xdg_config / app_dir).resolve(strict=False)
        if (policy_root == resolved or policy_root in resolved.parents) and (
            resolved.name in POLICY_FILENAMES or resolved.name.startswith("policy.")
        ):
            return True
    return is_protected_state_target(file_path, base_cwd=base_cwd)


def is_sensitive_state_read_target(file_path: str, base_cwd: str | None = None) -> bool:
    """Block agent reads of approval tokens, challenge nonces, install_secret, snapshots, and sync backups."""
    if not file_path or not file_path.strip():
        return False
    resolved = _normalize_candidate_path(file_path.strip(), base_cwd=base_cwd)
    home = Path.home().resolve(strict=False)
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (home / ".local" / "state")).expanduser().resolve(strict=False)
    for app_dir in ("agent-harness-kit", "shearpin"):
        state_root = (xdg_state / app_dir).resolve(strict=False)
        if resolved == state_root or state_root not in resolved.parents:
            continue
        try:
            rel = resolved.relative_to(state_root)
        except ValueError:
            continue
        parts = rel.parts
        if parts and (parts[0] in PROTECTED_STATE_SUBDIRS or parts[0] in PROTECTED_STATE_FILES):
            return True
    return False


def is_protected_state_target(file_path: str, base_cwd: str | None = None) -> bool:
    """Unconditionally protect local audit log and circuit-breaker session state."""
    if not file_path or not file_path.strip():
        return False
    resolved = _normalize_candidate_path(file_path.strip(), base_cwd=base_cwd)
    env_audit = os.environ.get("HFY_AUDIT_FILE", "").strip()
    if env_audit:
        audit_res = Path(env_audit).expanduser().resolve(strict=False)
        if resolved == audit_res or resolved == audit_res.with_name(audit_res.name + ".lock"):
            return True
    home = Path.home().resolve(strict=False)
    xdg_state = Path(os.environ.get("XDG_STATE_HOME") or (home / ".local" / "state")).expanduser().resolve(strict=False)
    for app_dir in ("agent-harness-kit", "shearpin"):
        state_root = (xdg_state / app_dir).resolve(strict=False)
        if resolved == state_root or state_root in resolved.parents:
            return True
    return False


def is_protected_harness_target(file_path: str, base_cwd: str | None = None) -> bool:
    if not file_path or not file_path.strip():
        return False
    resolved = _normalize_candidate_path(file_path.strip(), base_cwd=base_cwd)
    parts = resolved.parts
    # Protect repo-level Copilot hooks (.github/hooks/agent-harness-guard.json)
    if resolved.name == "agent-harness-guard.json" and resolved.parent.name == "hooks" and resolved.parent.parent.name == ".github":
        return True
    # Protect Claude Code plugin manifests, plugin hooks/hooks.json, and npm wrapper integrity files
    if ".claude-plugin" in parts:
        return True
    if resolved.name == "hooks.json" and resolved.parent.name == "hooks":
        return True
    for idx in range(len(parts) - 2):
        if parts[idx] == "packages" and parts[idx + 1] == "npm" and parts[idx + 2] == "shearpin":
            return True
    home = Path.home().resolve(strict=False)
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).resolve(strict=False)
    protected_roots = [
        (home / ".claude").resolve(strict=False),
        (home / ".gemini" / "config").resolve(strict=False),
        Path(os.environ.get("CODEX_HOME") or (home / ".codex")).expanduser().resolve(strict=False),
        (xdg_config / "opencode").resolve(strict=False),
        Path(os.environ.get("T3CODE_HOME") or (home / ".t3code")).expanduser().resolve(strict=False),
        Path(os.environ.get("GROK_HOME") or (home / ".grok")).expanduser().resolve(strict=False),
        (home / ".cursor").resolve(strict=False),
        Path(os.environ.get("COPILOT_HOME") or (home / ".copilot")).expanduser().resolve(strict=False),
    ]
    harness_root_env = os.environ.get("HARNESS_ROOT", "").strip()
    if harness_root_env:
        protected_roots.append(Path(harness_root_env).expanduser().resolve(strict=False))
    in_protected_root = any(root == resolved or root in resolved.parents for root in protected_roots)
    if not in_protected_root:
        return False
    return resolved.name in PROTECTED_HARNESS_FILENAMES


def check_commit_msg_file(file_path: Path) -> int:
    if not file_path.is_file():
        return 0
    patterns, loaded = load_attribution_patterns()
    if not loaded:
        sys.stderr.write("Commit rejected: attribution pattern file missing or empty.\n")
        return 1
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    non_comments = "\n".join(
        line for line in content.splitlines() if not line.lstrip().startswith("#")
    )
    if matches_forbidden_attribution(non_comments, patterns):
        sys.stderr.write(
            "Commit rejected: message contains forbidden attribution violating Global Rule 1.\n"
        )
        return 1
    return 0


def _extract_file_path(args: dict) -> str:
    for key in ("file_path", "Path", "TargetFile", "path", "filePath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _parse_protocol_flag(cli_args: list[str]) -> tuple[Optional[str], list[str]]:
    proto: Optional[str] = None
    rest: list[str] = []
    idx = 0
    while idx < len(cli_args):
        tok = cli_args[idx]
        if tok == "--protocol" and idx + 1 < len(cli_args):
            proto = cli_args[idx + 1].strip().lower()
            idx += 2
            continue
        if tok.startswith("--protocol="):
            proto = tok.split("=", 1)[1].strip().lower()
            idx += 1
            continue
        rest.append(tok)
        idx += 1
    return proto, rest


def parse_tool_call(payload: dict, explicit_protocol: Optional[str] = None) -> ToolCall | None:
    if explicit_protocol == "copilot" or ("toolName" in payload and "toolArgs" in payload):
        raw_ta = payload.get("toolArgs")
        if isinstance(raw_ta, str):
            try:
                parsed_ta = json.loads(raw_ta)
            except json.JSONDecodeError:
                return None
            if not isinstance(parsed_ta, dict):
                return None
            args = parsed_ta
        elif isinstance(raw_ta, dict):
            args = raw_ta
        else:
            return None
        cmd = args.get("command")
        if cmd is None:
            cmd = args.get("cmd")
        return ToolCall(
            protocol="copilot",
            tool_name=str(payload.get("toolName") or ""),
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )

    if explicit_protocol == "grok" or payload.get("hookEventName") == "beforeShellExecution" or (
        "toolName" in payload and "toolInput" in payload
    ):
        ev = str(payload.get("hookEventName") or "")
        if ev == "beforeShellExecution" or ("command" in payload and "toolName" not in payload and "tool_name" not in payload):
            cmd = payload.get("command")
            return ToolCall(
                protocol="grok",
                tool_name="beforeShellExecution",
                command=cmd if isinstance(cmd, str) else "__INVALID__",
                file_path="",
                raw_args=payload,
            )
        t_name = str(payload.get("toolName") or payload.get("tool_name") or "")
        raw_in = payload.get("toolInput")
        if raw_in is None:
            raw_in = payload.get("tool_input")
        args = raw_in if isinstance(raw_in, dict) else {}
        cmd = args.get("command")
        if cmd is None:
            cmd = args.get("CommandLine")
        return ToolCall(
            protocol="grok",
            tool_name=t_name,
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )

    if "toolCall" in payload and isinstance(payload["toolCall"], dict):
        tc = payload["toolCall"]
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        cmd = args.get("CommandLine")
        return ToolCall(
            protocol=explicit_protocol or "agy",
            tool_name=str(tc.get("name") or ""),
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )
    if "tool_name" in payload:
        args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        cmd = args.get("command")
        proto = explicit_protocol if explicit_protocol in {"claude", "codex", "grok"} else "claude"
        return ToolCall(
            protocol=proto,
            tool_name=str(payload.get("tool_name") or ""),
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )
    if payload.get("protocol") == "opencode" or payload.get("hook") == "tool.execute.before":
        args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
        cmd = args.get("command")
        return ToolCall(
            protocol="opencode",
            tool_name=str(payload.get("tool") or ""),
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )
    return None


def _infer_rule_id(decision: str, reason: str, explicit_rule_id: str) -> str:
    if explicit_rule_id:
        return explicit_rule_id
    if decision == "allow":
        return ""
    m = re.match(r"^\[([a-z0-9._-]+)\]", reason or "")
    if m:
        return m.group(1)
    low = (reason or "").lower()
    if "read-only tier role" in low:
        return "core.rbac.read-only"
    if "overriding or clearing harness environment" in low:
        return "core.env.spoof"
    if "sensitive secret" in low or "sensitive credential" in low:
        return "core.secret.path"
    if "protected policy" in low:
        return "core.policy.self-protect"
    if "protected harness" in low:
        return "core.harness.self-protect"
    if "pipe-to-shell" in low or "stdin execution" in low:
        return "core.shell.pipe-to-shell"
    if "force-push" in low or "git push" in low:
        return "core.git.push"
    if "git reset" in low or "git clean" in low:
        return "core.git.destructive"
    if "attribution" in low:
        return "core.attribution.forbidden"
    if "policy" in low:
        return "core.policy.custom"
    return f"core.guard.{decision}"


def _extract_session_id(payload: dict) -> str:
    for key in ("session_id", "sessionId", "conversation_id", "conversationId"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    return ""


def _record_pre_tool_audit(
    *,
    policy: Optional[EffectivePolicy],
    harness: str,
    repo_root: str,
    session_id: str,
    tier_role: str,
    tool_name: str,
    raw_command: str,
    decision: str,
    reason: str,
    t0_mono: float,
) -> tuple[str, str]:
    """Record PreToolUse audit entry. Fails closed only when audit.required=True."""
    if policy is not None and not policy.audit.enabled:
        return decision, reason
    required = bool(policy.audit.required) if policy is not None else False
    hash_chain = bool(policy.audit.hash_chain) if policy is not None else True
    rule_id = _infer_rule_id(decision, reason, str(_LAST_EVAL_META.get("rule_id") or ""))
    exempted_by = _LAST_EVAL_META.get("exempted_by")
    latency_ms = (time.monotonic() - t0_mono) * 1000.0
    event_name = str(_LAST_EVAL_META.get("event_override") or "PreToolUse")
    try:
        audit_mod = _import_sibling("harness_audit")
        ok, err_msg = audit_mod.record_audit_event(
            event=event_name,
            harness=harness,
            repo_root=repo_root,
            session_id=session_id,
            tier_role=tier_role,
            tool_name=tool_name,
            raw_command=raw_command,
            decision=decision,
            rule_id=rule_id,
            latency_ms=latency_ms,
            enforcement="enforced",
            exempted_by=exempted_by,
            hash_chain=hash_chain,
            required=required,
        )
        if not ok and required:
            return "deny", f"[core.audit.required] {err_msg}"
    except Exception as exc:
        if required:
            return "deny", f"[core.audit.required] Audit module failed ({exc}); failing closed."
        sys.stderr.write(f"Warning: audit logging unavailable: {exc}\n")
    return decision, reason


def _run_main(cli_args: list[str]) -> int:
    t0_mono = time.monotonic()
    _LAST_EVAL_META["rule_id"] = ""
    _LAST_EVAL_META["exempted_by"] = None
    _LAST_EVAL_META["event_override"] = None
    explicit_proto, rest_args = _parse_protocol_flag(cli_args)
    if len(rest_args) == 2 and rest_args[0] == "--commit-msg":
        return check_commit_msg_file(Path(rest_args[1]))
    if len(rest_args) == 2 and rest_args[0] == "--check-cmd":
        decision, reason = evaluate_command(rest_args[1])
        if decision == "allow":
            return 0
        sys.stderr.write(f"Blocked by global harness: {reason}\n")
        return 1

    err_proto = explicit_proto or "agy"
    raw_stdin = sys.stdin.read()
    try:
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            return emit(err_proto, "deny", "Invalid hook payload root type.", is_error=True)
    except json.JSONDecodeError:
        return emit(err_proto, "deny", "Malformed JSON stdin payload rejected by global safety gate.", is_error=True)

    tc = parse_tool_call(payload, explicit_protocol=explicit_proto)
    if tc is None:
        return emit(err_proto, "deny", "Unrecognized or invalid hook payload schema rejected by global safety gate.", is_error=(err_proto != "copilot"))

    tier_role = os.environ.get("HFY_TIER_ROLE", "").strip().lower()
    session_id = _extract_session_id(payload)

    workspaces = payload.get("workspacePaths") or []
    default_cwd = (
        payload.get("cwd")
        if isinstance(payload.get("cwd"), str) and payload.get("cwd")
        else (
            payload.get("workingDirectory")
            if isinstance(payload.get("workingDirectory"), str) and payload.get("workingDirectory")
            else (
                workspaces[0]
                if (isinstance(workspaces, list) and workspaces and isinstance(workspaces[0], str))
                else os.getcwd()
            )
        )
    )
    cwd_path = Path(default_cwd).resolve(strict=False)
    repo_root = str(_find_git_root(cwd_path) or cwd_path)
    raw_preview_input = tc.command or tc.file_path or json.dumps(tc.raw_args, sort_keys=True)[:512]

    def _finish(decision: str, reason: str = "", pol: Optional[EffectivePolicy] = None) -> int:
        # Thin Sprint 2 seam: allow-once break-glass check / challenge emission
        if (
            decision == "deny"
            and tc.tool_name in SHELL_TOOL_NAMES
            and tc.command
            and tc.command != "__INVALID__"
            and (pol is None or pol.allow_once.enabled)
        ):
            eff_rule = _infer_rule_id(decision, reason, str(_LAST_EVAL_META.get("rule_id") or ""))
            if not is_non_overridable_rule(eff_rule):
                ao_path = Path(__file__).resolve().parent / "harness_allow_once.py"
                if ao_path.is_file():
                    try:
                        ao_mod = _import_sibling("harness_allow_once")
                        if getattr(ao_mod, "ACTIVE", False):
                            chal_ttl = pol.allow_once.challenge_ttl_seconds if pol is not None else 300
                            ao_dec, ao_reason, ao_meta = ao_mod.check_or_issue_challenge(
                                repo_root=repo_root,
                                cwd=default_cwd,
                                command=tc.command,
                                rule_id=eff_rule,
                                reason=reason,
                                harness=tc.protocol,
                                session_id=session_id,
                                challenge_ttl_seconds=chal_ttl,
                            )
                            decision, reason = ao_dec, ao_reason
                            if isinstance(ao_meta, dict):
                                if ao_meta.get("rule_id"):
                                    _LAST_EVAL_META["rule_id"] = ao_meta["rule_id"]
                                if ao_meta.get("exempted_by"):
                                    _LAST_EVAL_META["exempted_by"] = ao_meta["exempted_by"]
                                if ao_meta.get("event_override"):
                                    _LAST_EVAL_META["event_override"] = ao_meta["event_override"]
                    except Exception as exc:
                        decision, reason = "deny", f"[core.allow_once.error] Allow-once module error ({exc}); failing closed."

        if decision == "allow" and (pol is None or pol.circuit_breaker.enabled):
            cb_cfg = pol.circuit_breaker if pol is not None else CircuitBreakerConfig()
            explicit_enforce = pol is not None and pol.circuit_breaker.mode == "enforce"
            eff_mode = cb_cfg.mode if cb_cfg.mode is not None else ("advisory" if tc.protocol == "codex" else "enforce")
            cb_file_exists = (Path(__file__).resolve().parent / "harness_loop_breaker.py").is_file()
            if cb_file_exists or explicit_enforce:
                try:
                    cb_mod = _import_sibling("harness_loop_breaker")
                    cb_dec, cb_rule, cb_reason = cb_mod.check_and_record_pre_tool(
                        harness=tc.protocol,
                        repo_root=repo_root,
                        session_id=session_id,
                        tool_name=tc.tool_name,
                        command=tc.command,
                        file_path=tc.file_path,
                        mode=eff_mode,
                        command_thrash_limit=cb_cfg.command_thrash_limit,
                        edit_churn_limit=cb_cfg.edit_churn_limit,
                        window_seconds=cb_cfg.window_seconds,
                    )
                    if cb_rule:
                        _LAST_EVAL_META["rule_id"] = cb_rule
                    if cb_dec != "allow":
                        decision, reason = cb_dec, cb_reason
                except Exception as exc:
                    if explicit_enforce or cb_file_exists:
                        decision, reason = "deny", f"[breaker.module-error] Circuit breaker module error ({exc}); failing closed."
                    else:
                        sys.stderr.write(f"Warning: circuit breaker unavailable: {exc}\n")

        # Thin Sprint 2 seam: opt-in pre-mutation snapshot (off by default, fail-open for snapshot step only)
        if (
            decision == "allow"
            and pol is not None
            and pol.undo.auto_snapshot
            and tc.tool_name in (SHELL_TOOL_NAMES | FILE_WRITE_TOOLS)
        ):
            undo_path = Path(__file__).resolve().parent / "harness_undo.py"
            if undo_path.is_file():
                try:
                    undo_mod = _import_sibling("harness_undo")
                    if getattr(undo_mod, "ACTIVE", False):
                        undo_mod.maybe_capture_pre_mutation_snapshot(
                            repo_root=repo_root,
                            tool_name=tc.tool_name,
                            command=tc.command,
                            file_path=tc.file_path,
                            max_snapshots=pol.undo.max_snapshots,
                            max_age_days=pol.undo.max_age_days,
                            max_bytes=pol.undo.max_bytes,
                        )
                except Exception as exc:
                    sys.stderr.write(f"Warning: pre-mutation snapshot skipped: {exc}\n")

        final_dec, final_reason = _record_pre_tool_audit(
            policy=pol,
            harness=tc.protocol,
            repo_root=repo_root,
            session_id=session_id,
            tier_role=tier_role,
            tool_name=tc.tool_name,
            raw_command=raw_preview_input,
            decision=decision,
            reason=reason,
            t0_mono=t0_mono,
        )
        return emit(tc.protocol, final_dec, final_reason)

    if tier_role in {"scout", "advisor"} and tc.tool_name not in READ_ONLY_ALLOWED_TOOLS:
        return _finish("deny", f"Read-only tier role '{tier_role}' cannot invoke tool '{tc.tool_name}'.")

    policy, policy_err = load_effective_policy(default_cwd=default_cwd)
    if policy_err:
        return _finish("deny", policy_err)

    if tc.tool_name in FILE_READ_TOOLS or tc.tool_name in FILE_WRITE_TOOLS:
        if tc.file_path and is_sensitive_secret_path(tc.file_path, base_cwd=default_cwd):
            return _finish("deny", f"Accessing sensitive secret file '{tc.file_path}' is blocked by global harness.", policy)
        if tc.file_path and is_sensitive_state_read_target(tc.file_path, base_cwd=default_cwd):
            return _finish("deny", f"[core.harness.self-protect] Accessing protected harness state '{tc.file_path}' is blocked.", policy)

    if tc.tool_name in FILE_WRITE_TOOLS:
        if tc.file_path and is_protected_policy_target(tc.file_path, base_cwd=default_cwd):
            return _finish("deny", f"Protected policy file '{tc.file_path}' cannot be modified by an agent.", policy)
        protect_enabled = (
            os.environ.get("HFY_PROTECT_HARNESS") == "1"
            or os.environ.get("HFY_ALLOW_HARNESS_EDIT") != "1"
        )
        if protect_enabled and is_protected_harness_target(tc.file_path, base_cwd=default_cwd):
            return _finish("deny", f"Protected harness file '{tc.file_path}' cannot be modified by an agent.", policy)

    if tc.tool_name in FILE_READ_TOOLS or tc.tool_name in FILE_WRITE_TOOLS:
        pol_dec, pol_reason = evaluate_policy_path(tc.file_path, default_cwd, policy)
        if pol_dec != "allow":
            return _finish(pol_dec, pol_reason, policy)

    if tc.tool_name == "call_mcp_tool":
        decision, reason = check_mcp_tool_call(tc.raw_args, default_cwd=default_cwd, policy=policy)
        return _finish(decision, reason, policy)

    if DIRECT_MCP_TOOL_RE.match(tc.tool_name):
        decision, reason = _inspect_mcp_payload(tc.tool_name, tc.raw_args, default_cwd=default_cwd, policy=policy)
        return _finish(decision, reason, policy)

    if tc.tool_name not in SHELL_TOOL_NAMES:
        return _finish("allow", "", policy)

    if tc.command == "__INVALID__":
        return _finish("deny", "Invalid command argument type.", policy)

    decision, reason = evaluate_command(tc.command, default_cwd=default_cwd, policy=policy, policy_loaded=True)
    return _finish(decision, reason, policy)


def main(argv: list[str] | None = None) -> int:
    cli_args = argv if argv is not None else sys.argv[1:]
    try:
        return _run_main(cli_args)
    except Exception as exc:  # fail closed on any unexpected internal error
        sys.stdout.write(json.dumps({"decision": "deny", "reason": f"Internal guard error: {exc}"}) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
