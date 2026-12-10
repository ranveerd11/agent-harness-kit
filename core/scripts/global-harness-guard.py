#!/usr/bin/env python3
"""Dual-protocol PreToolUse and Git commit-msg mechanical safety gate.

Supports both:
- Claude Code hook payloads (snake_case `tool_name` / `tool_input`)
- Antigravity CLI hook payloads (camelCase `toolCall.name` / `toolCall.args`)
- Git `commit-msg` hook mode (`--commit-msg <COMMIT_EDITMSG>`)
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

DEFAULT_PATTERNS_CANDIDATES = (
    Path.home() / ".claude" / "harness" / "forbidden_attribution_patterns.txt",
    Path.home() / ".gemini" / "config" / "harness" / "forbidden_attribution_patterns.txt",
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
    }
)

FILE_WRITE_TOOLS = frozenset({"write_file", "edit_file", "Write", "Edit", "MultiEdit", "NotebookEdit"})

PROTECTED_HARNESS_FILENAMES = frozenset(
    {
        "global-harness-guard.py",
        "openqodex-push-gate.py",
        "openqodex-push-gate.sh",
        "forbidden_attribution_patterns.txt",
    }
)

WRAPPER_BINARIES = frozenset({"sudo", "env", "command", "nohup", "nice", "time", "timeout", "exec"})
SHELL_BINARIES = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
SUBSHELL_OR_EVAL_RE = re.compile(r"(\$\(|`|\beval\b)")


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
    lexer = shlex.shlex(cleaned, posix=True, punctuation_chars=";&|><\n")
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    lexer.whitespace_split = True
    tokens = list(lexer)
    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if set(tok) <= {";", "&", "|", "\n"}:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def unwrap_command_prefix(argv: list[str]) -> tuple[list[str], bool]:
    tokens = list(argv)
    spoofed_role = False
    while tokens:
        idx = 0
        while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
            key = tokens[idx].split("=", 1)[0]
            if key in {"HFY_TIER_ROLE", "HFY_TIER_DEPTH", "HFY_PATTERNS_FILE", "HFY_PROTECT_HARNESS"}:
                spoofed_role = True
            if key.isidentifier():
                idx += 1
                continue
            break
        tokens = tokens[idx:]
        if not tokens:
            return [], spoofed_role
        head = Path(tokens[0]).name
        if head in {"unset", "export"} and any(
            v in t
            for t in tokens[1:]
            for v in ("HFY_TIER_ROLE", "HFY_TIER_DEPTH", "HFY_PATTERNS_FILE", "HFY_PROTECT_HARNESS")
        ):
            spoofed_role = True
        if head not in WRAPPER_BINARIES:
            return tokens, spoofed_role
        tokens = tokens[1:]
        while tokens and tokens[0].startswith("-"):
            flag = tokens.pop(0)
            if head == "sudo" and flag in {"-u", "-g", "-C"} and tokens:
                tokens.pop(0)
            elif head == "env" and flag == "-u" and tokens:
                removed_var = tokens.pop(0)
                if removed_var in {"HFY_TIER_ROLE", "HFY_TIER_DEPTH", "HFY_PATTERNS_FILE", "HFY_PROTECT_HARNESS"}:
                    spoofed_role = True
            elif head == "env" and flag in {"-i", "--ignore-environment"}:
                spoofed_role = True
            elif head == "timeout" and not flag.startswith("--") and tokens:
                break
        if head == "timeout" and tokens and re.match(r"^\d+[smhd]?$", tokens[0]):
            tokens.pop(0)
    return tokens, spoofed_role


def resolve_patterns_path() -> Path | None:
    raw_path = os.environ.get("HFY_PATTERNS_FILE")
    if raw_path:
        p = Path(raw_path)
        return p if p.is_file() else None
    script_neighbor = Path(__file__).resolve().parent.parent / "harness" / "forbidden_attribution_patterns.txt"
    for cand in (script_neighbor, *DEFAULT_PATTERNS_CANDIDATES):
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


def check_git_commit(args: list[str], patterns: list[re.Pattern[str]], raw_cmd: str) -> str | None:
    if SUBSHELL_OR_EVAL_RE.search(raw_cmd):
        return "Dynamic subshell/command substitution in 'git commit' is blocked; pass literal -m or -F <file>."

    messages: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok.startswith("--no-ver"):
            return "Bypassing verification hooks (--no-verify) is forbidden by global harness."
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
        if tok in {"-F", "--file"} and idx + 1 < len(args):
            target = args[idx + 1]
            if target == "-":
                return "Reading commit message from stdin (-F -) is blocked; pass -m or a file path."
            fpath = Path(target)
            if not fpath.is_file():
                return f"Commit message file not found: {target}"
            messages.append(fpath.read_text(encoding="utf-8", errors="ignore"))
            idx += 2
            continue
        if tok.startswith("--file="):
            fpath = Path(tok.split("=", 1)[1])
            if not fpath.is_file():
                return f"Commit message file not found: {fpath}"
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
            (tok.startswith("-") and not tok.startswith("--") and "f" in tok[1:])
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
) -> str | None:
    subcmd, global_opts, rest = extract_git_subcommand(argv)
    if not subcmd:
        return None

    for idx, opt in enumerate(global_opts):
        val = global_opts[idx + 1] if idx + 1 < len(global_opts) else ""
        combined = f"{opt}={val}" if opt == "-c" else opt
        if "core.hookspath" in combined.lower():
            return "Overriding git core.hooksPath is blocked by global harness."

    if subcmd == "commit":
        if not patterns_loaded:
            return "Attribution pattern file missing or empty; commits fail closed."
        return check_git_commit(rest, patterns, raw_cmd)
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
                fpath = Path(argv[idx + 1])
                if not fpath.is_file():
                    return f"PR/issue body file not found: {fpath}"
                texts.append(fpath.read_text(encoding="utf-8", errors="ignore"))
                idx += 2
                continue
            if tok.startswith("--body-file="):
                fpath = Path(tok.split("=", 1)[1])
                if not fpath.is_file():
                    return f"PR/issue body file not found: {fpath}"
                texts.append(fpath.read_text(encoding="utf-8", errors="ignore"))
                idx += 1
                continue
            idx += 1
        for text in texts:
            if matches_forbidden_attribution(text, patterns):
                return "PR/issue payload contains forbidden tool attribution violating Global Rule 1."
    return None


def check_fs_segment(argv: list[str]) -> str | None:
    binary = Path(argv[0]).name
    if binary == "rm":
        home_str = str(Path.home())
        targets = [t for t in argv[1:] if not t.startswith("-")]
        for target in targets:
            normalized = target.rstrip("/")
            if normalized in {"", "/", ".", "..", "~", "*", "./*", "$HOME", "${HOME}", home_str}:
                return f"Destructive filesystem target '{target}' is blocked by global harness."
    return None


def extract_shell_c_payload(argv: list[str]) -> str | None:
    for idx, tok in enumerate(argv[1:], start=1):
        if tok == "-c" and idx + 1 < len(argv):
            return argv[idx + 1]
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            if idx + 1 < len(argv):
                return argv[idx + 1]
    return None


def evaluate_command(command_line: str, depth: int = 0) -> tuple[str, str]:
    if depth > 3:
        return "deny", "Excessive nested shell wrapper depth blocked."
    if not command_line.strip():
        return "allow", ""

    try:
        segments = split_shell_segments(command_line)
    except ValueError as exc:
        return "deny", f"Unparseable shell command syntax blocked by safety gate: {exc}"

    patterns, patterns_loaded = load_attribution_patterns()

    for raw_argv in segments:
        argv, spoofed = unwrap_command_prefix(raw_argv)
        if spoofed:
            return "deny", "Overriding or clearing harness environment variables is forbidden."
        if not argv:
            continue
        binary = Path(argv[0]).name

        if binary == "eval":
            return "deny", "Direct 'eval' execution is blocked by global harness."

        if binary in SHELL_BINARIES:
            c_payload = extract_shell_c_payload(argv)
            if c_payload is not None:
                sub_dec, sub_reason = evaluate_command(c_payload, depth + 1)
                if sub_dec != "allow":
                    return sub_dec, sub_reason
            continue

        reason: str | None = None
        if binary == "git":
            reason = check_git_segment(argv, patterns, patterns_loaded, command_line)
        elif binary == "gh":
            reason = check_gh_segment(argv, patterns, patterns_loaded, command_line)
        else:
            reason = check_fs_segment(argv)

        if reason:
            return "deny", reason

    return "allow", ""


def is_protected_harness_target(file_path: str) -> bool:
    if not file_path:
        return False
    p = Path(file_path).expanduser()
    try:
        resolved = p.resolve()
    except OSError:
        resolved = p
    home = Path.home().resolve()
    protected_roots = (home / ".claude", home / ".gemini" / "config")
    in_protected_root = any(root == resolved or root in resolved.parents for root in protected_roots)
    if not in_protected_root:
        return False
    return resolved.name in PROTECTED_HARNESS_FILENAMES or resolved.name in {"settings.json", "hooks.json"}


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


def parse_hook_payload(payload: dict) -> tuple[str, str, dict]:
    if "toolCall" in payload and isinstance(payload["toolCall"], dict):
        tc = payload["toolCall"]
        return "agy", str(tc.get("name") or ""), tc.get("args") if isinstance(tc.get("args"), dict) else {}
    if "tool_name" in payload:
        return (
            "claude",
            str(payload.get("tool_name") or ""),
            payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {},
        )
    return "unknown", "", {}


def main(argv: list[str] | None = None) -> int:
    cli_args = argv if argv is not None else sys.argv[1:]
    if len(cli_args) == 2 and cli_args[0] == "--commit-msg":
        return check_commit_msg_file(Path(cli_args[1]))

    raw_stdin = sys.stdin.read()
    try:
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            return emit("agy", "deny", "Invalid hook payload root type.")
    except json.JSONDecodeError:
        return emit("agy", "deny", "Malformed JSON stdin payload rejected by global safety gate.")

    protocol, tool_name, args = parse_hook_payload(payload)
    if protocol == "unknown":
        return emit("agy", "deny", "Unrecognized hook payload schema rejected by global safety gate.")

    tier_role = os.environ.get("HFY_TIER_ROLE", "").strip().lower()
    if tier_role in {"scout", "advisor"} and tool_name not in READ_ONLY_ALLOWED_TOOLS:
        return emit(protocol, "deny", f"Read-only tier role '{tier_role}' cannot invoke tool '{tool_name}'.")

    if os.environ.get("HFY_PROTECT_HARNESS") == "1" and tool_name in FILE_WRITE_TOOLS:
        target = str(args.get("file_path") or args.get("Path") or args.get("TargetFile") or "")
        if is_protected_harness_target(target):
            return emit(protocol, "deny", f"Protected harness file '{target}' cannot be modified while HFY_PROTECT_HARNESS=1.")

    if tool_name not in {"run_command", "Bash"}:
        return emit(protocol, "allow")

    command_line = args.get("CommandLine") if protocol == "agy" else args.get("command")
    if command_line is None:
        command_line = ""
    if not isinstance(command_line, str):
        return emit(protocol, "deny", "Invalid command argument type.")

    decision, reason = evaluate_command(command_line)
    return emit(protocol, decision, reason)


if __name__ == "__main__":
    raise SystemExit(main())
