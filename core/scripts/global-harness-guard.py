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

from dataclasses import dataclass
import json
import os
import re
import shlex
import sys
from pathlib import Path

HARNESS_ROOT_RELDIRS = (
    ".claude",
    ".gemini/config",
    ".codex",
    ".config/opencode",
    ".t3code",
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

FILE_READ_TOOLS = frozenset({"read_file", "Read", "read"})
FILE_WRITE_TOOLS = frozenset(
    {"write_file", "edit_file", "Write", "Edit", "MultiEdit", "NotebookEdit", "write", "edit", "patch", "multiedit"}
)
SHELL_TOOL_NAMES = frozenset({"run_command", "Bash", "bash", "shell"})

PROTECTED_HARNESS_FILENAMES = frozenset(
    {
        "global-harness-guard.py",
        "global-harness-guard.ts",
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
INTERPRETER_BIN_RE = re.compile(r"^(?:python|node|ruby|perl|php)[\d.]*$")
SHELL_LANGUAGES = frozenset({"shell", "sh", "bash", "zsh", "powershell"})
HOME_VAR_RE = re.compile(r"(?:\$\{HOME\}|\$HOME)(?=/|$)")
SHELL_MUTATE_BINARIES = frozenset({"rm", "mv", "cp", "ln", "chmod", "sed", "tee", "truncate"})

WRAPPER_BINARIES = frozenset({"sudo", "env", "command", "nohup", "nice", "time", "timeout", "exec"})
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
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


def contains_inline_protected_harness_mutation(code: str, base_cwd: str | None = None) -> bool:
    if not INLINE_WRITE_INDICATOR_RE.search(code):
        return False
    for _, lit in INLINE_QUOTED_STR_RE.findall(code):
        if is_protected_harness_target(lit.strip(), base_cwd=base_cwd):
            return True
    return False


def emit(protocol: str, decision: str, reason: str = "") -> int:
    if protocol == "claude":
        if decision == "deny":
            payload = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason or "Blocked by global harness safety gate.",
                }
            }
            sys.stdout.write(json.dumps(payload) + "\n")
            return 0
        sys.stdout.write("{}\n")
        return 0

    payload_agy: dict[str, str] = {"decision": decision}
    if reason:
        payload_agy["reason"] = reason
    sys.stdout.write(json.dumps(payload_agy) + "\n")
    return 0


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


def split_shell_segments(command_line: str) -> list[list[str]]:
    cleaned = preprocess_shell_command(command_line)
    if not cleaned.strip():
        return []
    lexer = shlex.shlex(cleaned, posix=True, punctuation_chars=";&|><()\n")
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    lexer.whitespace_split = True
    tokens = list(lexer)
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if set(tok) <= {";", "&", "|", "(", ")", "\n"} or tok in {"{", "}"}:
            if current:
                segments.append(current)
                current = []
        elif not current and tok in SHELL_KEYWORDS:
            continue
        else:
            current.append(tok)
    if current:
        segments.append(current)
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
    protected_env_vars = {"HFY_TIER_ROLE", "HFY_TIER_DEPTH", "HFY_PATTERNS_FILE", "HFY_PROTECT_HARNESS"}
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
        while tokens and tokens[0].startswith("-"):
            flag = tokens.pop(0)
            if head == "sudo" and flag in {"-u", "-g", "-C", "--user", "--group"} and tokens:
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
        return check_git_push(rest)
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
    if os.environ.get("HFY_ALLOW_HARNESS_EDIT") == "1":
        return None
    for idx, tok in enumerate(argv):
        if REDIRECT_OUT_RE.match(tok) and idx + 1 < len(argv):
            target = argv[idx + 1]
            if is_protected_harness_target(target, base_cwd=base_cwd):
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
            if is_protected_harness_target(cand, base_cwd=base_cwd):
                return f"Mutating protected harness file '{cand}' via '{binary}' is blocked by global harness."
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
    if INTERPRETER_BIN_RE.match(binary):
        for code in _extract_inline_code_args(argv):
            if contains_inline_secret_reference(code, base_cwd=base_cwd):
                return f"Inline '{binary}' snippet referencing sensitive secret file is blocked by global harness."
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


def evaluate_command(
    command_line: str,
    depth: int = 0,
    default_cwd: str | None = None,
    cwd_unresolvable: bool = False,
) -> tuple[str, str]:
    if depth > 3:
        return "deny", "Excessive nested shell wrapper depth blocked."
    if not command_line.strip():
        return "allow", ""

    try:
        segments = split_shell_segments(command_line)
    except ValueError as exc:
        return "deny", f"Unparseable shell command syntax blocked by safety gate: {exc}"

    patterns, patterns_loaded = load_attribution_patterns()
    if not patterns_loaded:
        return "deny", "Forbidden attribution patterns file is missing or empty; failing closed."

    current_cwd = default_cwd or os.getcwd()
    cwd_unresolvable = bool(cwd_unresolvable)

    if os.environ.get("HFY_ALLOW_HARNESS_EDIT") != "1":
        for redir_match in REDIRECT_TARGET_RE.finditer(command_line):
            redir_target = redir_match.group(1).strip("'\"")
            if is_protected_harness_target(redir_target, base_cwd=current_cwd):
                return "deny", f"Shell redirection to protected harness file '{redir_target}' is blocked."

    for raw_argv in segments:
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
            c_payload = extract_shell_c_payload(argv)
            if c_payload is not None:
                sub_dec, sub_reason = evaluate_command(
                    c_payload, depth + 1, default_cwd=seg_cwd, cwd_unresolvable=seg_unresolvable
                )
                if sub_dec != "allow":
                    return sub_dec, sub_reason
            continue

        prot_reason = check_protected_harness_segment(argv, base_cwd=seg_cwd)
        if prot_reason:
            return "deny", prot_reason

        reason: str | None = None
        if binary == "git":
            reason = check_git_segment(
                argv, patterns, patterns_loaded, command_line, base_cwd=seg_cwd, cwd_unresolvable=seg_unresolvable
            )
        elif binary == "gh":
            reason = check_gh_segment(
                argv, patterns, patterns_loaded, command_line, base_cwd=seg_cwd, cwd_unresolvable=seg_unresolvable
            )
        else:
            reason = check_fs_segment(argv, base_cwd=seg_cwd)

        if reason:
            return "deny", reason

    return "allow", ""


DIRECT_MCP_CTX_EXEC_RE = re.compile(r"(?:^|[_-])ctx_execute$")
DIRECT_MCP_CTX_BATCH_RE = re.compile(r"(?:^|[_-])ctx_batch$")
DIRECT_MCP_TOOL_RE = re.compile(r"^(?:mcp__|.*(?:^|[_-])(?:ctx_execute|ctx_batch|ctx_index|ctx_search|ctx_stats)$)")


def _inspect_mcp_payload(mcp_tool: str, mcp_args: object, default_cwd: str | None = None) -> tuple[str, str]:
    if not isinstance(mcp_args, dict):
        return "allow", ""

    for key in MCP_PATH_ARG_KEYS:
        val = mcp_args.get(key)
        if isinstance(val, str) and is_sensitive_secret_path(val, base_cwd=default_cwd):
            return "deny", f"MCP tool '{mcp_tool}' reading sensitive credential path '{val}' is blocked by global harness."

    if DIRECT_MCP_CTX_EXEC_RE.search(mcp_tool):
        code = mcp_args.get("code")
        lang = str(mcp_args.get("language") or "").strip().lower()
        if isinstance(code, str):
            if lang in SHELL_LANGUAGES:
                dec, reason = evaluate_command(code, default_cwd=default_cwd)
                if dec != "allow":
                    return dec, reason
            if contains_inline_secret_reference(code, base_cwd=default_cwd):
                return "deny", "MCP ctx_execute code referencing sensitive credential path is blocked by global harness."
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
                dec, reason = evaluate_command(cmd_str, default_cwd=default_cwd)
                if dec != "allow":
                    return dec, reason

    return "allow", ""


def check_mcp_tool_call(tool_args: dict, default_cwd: str | None = None) -> tuple[str, str]:
    mcp_tool = str(tool_args.get("ToolName") or "")
    mcp_args = tool_args.get("Arguments")
    return _inspect_mcp_payload(mcp_tool, mcp_args, default_cwd=default_cwd)


def is_protected_harness_target(file_path: str, base_cwd: str | None = None) -> bool:
    if not file_path or not file_path.strip():
        return False
    resolved = _normalize_candidate_path(file_path.strip(), base_cwd=base_cwd)
    home = Path.home().resolve(strict=False)
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME") or (home / ".config")).resolve(strict=False)
    protected_roots = [
        (home / ".claude").resolve(strict=False),
        (home / ".gemini" / "config").resolve(strict=False),
        (home / ".codex").resolve(strict=False),
        (xdg_config / "opencode").resolve(strict=False),
        (home / ".t3code").resolve(strict=False),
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


def parse_tool_call(payload: dict) -> ToolCall | None:
    if "toolCall" in payload and isinstance(payload["toolCall"], dict):
        tc = payload["toolCall"]
        args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        cmd = args.get("CommandLine")
        return ToolCall(
            protocol="agy",
            tool_name=str(tc.get("name") or ""),
            command=cmd if isinstance(cmd, str) else ("" if cmd is None else "__INVALID__"),
            file_path=_extract_file_path(args),
            raw_args=args,
        )
    if "tool_name" in payload:
        args = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
        cmd = args.get("command")
        return ToolCall(
            protocol="claude",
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


def _run_main(cli_args: list[str]) -> int:
    if len(cli_args) == 2 and cli_args[0] == "--commit-msg":
        return check_commit_msg_file(Path(cli_args[1]))
    if len(cli_args) == 2 and cli_args[0] == "--check-cmd":
        decision, reason = evaluate_command(cli_args[1])
        if decision == "allow":
            return 0
        sys.stderr.write(f"Blocked by global harness: {reason}\n")
        return 1

    raw_stdin = sys.stdin.read()
    try:
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            return emit("agy", "deny", "Invalid hook payload root type.")
    except json.JSONDecodeError:
        return emit("agy", "deny", "Malformed JSON stdin payload rejected by global safety gate.")

    tc = parse_tool_call(payload)
    if tc is None:
        return emit("agy", "deny", "Unrecognized hook payload schema rejected by global safety gate.")

    tier_role = os.environ.get("HFY_TIER_ROLE", "").strip().lower()
    if tier_role in {"scout", "advisor"} and tc.tool_name not in READ_ONLY_ALLOWED_TOOLS:
        return emit(tc.protocol, "deny", f"Read-only tier role '{tier_role}' cannot invoke tool '{tc.tool_name}'.")

    workspaces = payload.get("workspacePaths") or []
    default_cwd = (
        payload.get("cwd")
        if isinstance(payload.get("cwd"), str) and payload.get("cwd")
        else (
            workspaces[0]
            if (isinstance(workspaces, list) and workspaces and isinstance(workspaces[0], str))
            else os.getcwd()
        )
    )

    if tc.tool_name in FILE_READ_TOOLS or tc.tool_name in FILE_WRITE_TOOLS:
        if tc.file_path and is_sensitive_secret_path(tc.file_path, base_cwd=default_cwd):
            return emit(tc.protocol, "deny", f"Accessing sensitive secret file '{tc.file_path}' is blocked by global harness.")

    if tc.tool_name in FILE_WRITE_TOOLS:
        protect_enabled = (
            os.environ.get("HFY_PROTECT_HARNESS") == "1"
            or os.environ.get("HFY_ALLOW_HARNESS_EDIT") != "1"
        )
        if protect_enabled and is_protected_harness_target(tc.file_path, base_cwd=default_cwd):
            return emit(tc.protocol, "deny", f"Protected harness file '{tc.file_path}' cannot be modified by an agent.")

    if tc.tool_name == "call_mcp_tool":
        decision, reason = check_mcp_tool_call(tc.raw_args, default_cwd=default_cwd)
        return emit(tc.protocol, decision, reason)

    if DIRECT_MCP_TOOL_RE.match(tc.tool_name):
        decision, reason = _inspect_mcp_payload(tc.tool_name, tc.raw_args, default_cwd=default_cwd)
        return emit(tc.protocol, decision, reason)

    if tc.tool_name not in SHELL_TOOL_NAMES:
        return emit(tc.protocol, "allow")

    if tc.command == "__INVALID__":
        return emit(tc.protocol, "deny", "Invalid command argument type.")

    decision, reason = evaluate_command(tc.command, default_cwd=default_cwd)
    return emit(tc.protocol, decision, reason)


def main(argv: list[str] | None = None) -> int:
    cli_args = argv if argv is not None else sys.argv[1:]
    try:
        return _run_main(cli_args)
    except Exception as exc:  # fail closed on any unexpected internal error
        sys.stdout.write(json.dumps({"decision": "deny", "reason": f"Internal guard error: {exc}"}) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
