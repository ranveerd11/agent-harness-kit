#!/usr/bin/env python3
"""Dual-protocol OpenQodex Pre-Push Gate Hook (Claude Code + Antigravity CLI).

Detects git push across wrappers, subshells, multi-line quotes, and continuations,
blocks agent-spoofed OPENQODEX_SKIP=1, and delegates verification to `openqodex hook check`.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

WRAPPER_BINS = {"sudo", "env", "command", "nohup", "nice", "time", "timeout", "exec"}
SHELL_BINS = {"sh", "bash", "zsh", "dash", "ksh"}
SHELL_KEYWORDS = {"!", "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done"}
GIT_OPTS_WITH_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
INDIRECTION_RE = re.compile(r"(\$\(|`|\beval\b|\bxargs\b)")


def emit(protocol: str, decision: str, reason: str = "") -> int:
    if protocol == "claude":
        if decision in {"deny", "ask"}:
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason or "Push gated by OpenQodex.",
                }
            }
            sys.stdout.write(json.dumps(out) + "\n")
            return 0
        sys.stdout.write("{}\n")
        return 0

    out_agy: dict[str, str] = {"decision": decision}
    if reason:
        out_agy["reason"] = reason
    sys.stdout.write(json.dumps(out_agy) + "\n")
    return 0


def preprocess_shell(cmd: str) -> str:
    text = cmd.replace("\r\n", "\n")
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


def split_segments(cmd: str) -> list[list[str]]:
    cleaned = preprocess_shell(cmd)
    if not cleaned.strip():
        return []
    lexer = shlex.shlex(cleaned, posix=True, punctuation_chars=";&|><(){}\n")
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    lexer.whitespace_split = True
    tokens = list(lexer)
    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if set(tok) <= {";", "&", "|", "(", ")", "{", "}", "\n"} or tok in SHELL_KEYWORDS:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _resolve_dir(base_cwd: str, dest: str) -> str:
    if dest == "-":
        return base_cwd
    cand = Path(dest).expanduser()
    return str(cand if cand.is_absolute() else (Path(base_cwd) / cand))


def unwrap_prefix(argv: list[str]) -> tuple[list[str], bool, list[str]]:
    tokens = list(argv)
    spoofed = False
    chdirs: list[str] = []
    while tokens:
        idx = 0
        while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
            key = tokens[idx].split("=", 1)[0]
            if key == "OPENQODEX_SKIP":
                spoofed = True
            if key.isidentifier():
                idx += 1
                continue
            break
        tokens = tokens[idx:]
        if not tokens:
            return [], spoofed, chdirs
        head = Path(tokens[0]).name
        if head in {"export", "unset"} and any("OPENQODEX_SKIP" in t for t in tokens[1:]):
            spoofed = True
        if head not in WRAPPER_BINS:
            return tokens, spoofed, chdirs
        tokens = tokens[1:]
        while tokens and tokens[0].startswith("-"):
            flag = tokens.pop(0)
            if head == "sudo" and flag in {"-u", "-g", "-C", "--user", "--group"} and tokens:
                tokens.pop(0)
            elif head == "env":
                if flag == "--":
                    break
                if flag == "--unset" or flag.startswith("--unset="):
                    removed_var = tokens.pop(0) if flag == "--unset" and tokens else (flag.split("=", 1)[1] if "=" in flag else "")
                    if removed_var == "OPENQODEX_SKIP":
                        spoofed = True
                elif flag == "--chdir" or flag.startswith("--chdir="):
                    if flag == "--chdir" and tokens:
                        chdirs.append(tokens.pop(0))
                    elif "=" in flag:
                        chdirs.append(flag.split("=", 1)[1])
                elif flag == "--split-string" or flag.startswith("--split-string="):
                    if flag == "--split-string" and tokens:
                        sub_str = tokens.pop(0)
                    elif "=" in flag:
                        sub_str = flag.split("=", 1)[1]
                    else:
                        sub_str = ""
                    if sub_str:
                        try:
                            tokens = shlex.split(sub_str) + tokens
                        except ValueError:
                            return ["git", "push"], spoofed, chdirs
                    continue
                elif flag.startswith("--"):
                    continue
                else:
                    chars = flag[1:]
                    for pos, ch in enumerate(chars):
                        rest_chars = chars[pos + 1 :]
                        if ch == "u":
                            removed_var = rest_chars if rest_chars else (tokens.pop(0) if tokens else "")
                            if removed_var == "OPENQODEX_SKIP":
                                spoofed = True
                            break
                        if ch == "C":
                            target_dir = rest_chars if rest_chars else (tokens.pop(0) if tokens else "")
                            if target_dir:
                                chdirs.append(target_dir)
                            break
                        if ch == "S":
                            sub_str = rest_chars if rest_chars else (tokens.pop(0) if tokens else "")
                            if sub_str:
                                try:
                                    tokens = shlex.split(sub_str) + tokens
                                except ValueError:
                                    return ["git", "push"], spoofed, chdirs
                            break
                    continue
            elif head == "nice" and flag in {"-n", "--adjustment"} and tokens:
                tokens.pop(0)
            elif head == "timeout" and flag in {"-k", "-s", "--kill-after", "--signal"} and tokens:
                tokens.pop(0)
        if head == "timeout" and tokens and re.match(r"^\d+(\.\d+)?[smhd]?$", tokens[0]):
            tokens.pop(0)
    return tokens, spoofed, chdirs


def find_git_push(cmd: str, default_cwd: str, depth: int = 0) -> tuple[bool, bool, str, list[str]]:
    if depth > 3:
        return True, False, default_cwd, []

    if re.search(r"\bgit\b", cmd) and re.search(r"\bpush\b", cmd) and INDIRECTION_RE.search(cmd):
        return True, False, default_cwd, []

    try:
        segments = split_segments(cmd)
    except ValueError:
        if "git" in cmd and "push" in cmd:
            return True, False, default_cwd, []
        return False, False, default_cwd, []

    current_cwd = default_cwd
    for raw in segments:
        argv, spoofed, chdirs = unwrap_prefix(raw)
        if spoofed:
            return True, True, current_cwd, []
        if not argv:
            continue
        binary = Path(argv[0]).name
        if binary == "cd":
            cd_idx = 1
            while cd_idx < len(argv) and argv[cd_idx].startswith("-") and argv[cd_idx] != "-":
                opt = argv[cd_idx]
                cd_idx += 1
                if opt == "--":
                    break
            if cd_idx >= len(argv):
                current_cwd = str(Path.home())
            else:
                current_cwd = _resolve_dir(current_cwd, argv[cd_idx])
            continue
        seg_cwd = current_cwd
        for cdir in chdirs:
            seg_cwd = _resolve_dir(seg_cwd, cdir)
        if binary in SHELL_BINS:
            found_c = False
            for idx, tok in enumerate(argv[1:], start=1):
                if (
                    tok == "-c"
                    or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:])
                ) and idx + 1 < len(argv):
                    found_c = True
                    hp, sp, scwd, pargs = find_git_push(argv[idx + 1], seg_cwd, depth + 1)
                    if hp or sp:
                        return hp, sp, scwd, pargs
            if not found_c and re.search(r"\bgit\b", cmd) and re.search(r"\bpush\b", cmd):
                return True, False, seg_cwd, []
            continue
        if "$" in argv[0] and "push" in argv[1:]:
            return True, False, seg_cwd, []
        if binary == "git":
            idx = 1
            git_cwd = seg_cwd
            while idx < len(argv):
                tok = argv[idx]
                if tok == "-C" and idx + 1 < len(argv):
                    cand = Path(argv[idx + 1]).expanduser()
                    git_cwd = str(cand if cand.is_absolute() else (Path(git_cwd) / cand))
                    idx += 2
                elif tok.startswith("-C="):
                    cand = Path(tok.split("=", 1)[1]).expanduser()
                    git_cwd = str(cand if cand.is_absolute() else (Path(git_cwd) / cand))
                    idx += 1
                elif tok in GIT_OPTS_WITH_VAL:
                    idx += 2
                elif any(tok.startswith(f"{o}=") for o in GIT_OPTS_WITH_VAL):
                    idx += 1
                elif tok.startswith("-"):
                    idx += 1
                else:
                    if tok == "push":
                        return True, False, git_cwd, argv[idx + 1 :]
                    break

    return False, False, current_cwd, []


SHELL_LANGUAGES = {"shell", "sh", "bash", "zsh", "powershell"}


def _extract_mcp_commands(mcp_tool: str, mcp_args: object) -> tuple[list[str], str | None]:
    if not isinstance(mcp_args, dict):
        return [], None

    if mcp_tool == "ctx_execute" or mcp_tool.endswith("_ctx_execute") or mcp_tool.endswith("__ctx_execute"):
        lang = str(mcp_args.get("language") or "").strip().lower()
        code = mcp_args.get("code")
        if lang in SHELL_LANGUAGES and isinstance(code, str):
            return [code], None
        return [], None

    if mcp_tool == "ctx_batch" or mcp_tool.endswith("_ctx_batch") or mcp_tool.endswith("__ctx_batch"):
        raw_cmds = mcp_args.get("commands")
        if not isinstance(raw_cmds, list):
            return [], None
        extracted: list[str] = []
        for entry in raw_cmds:
            cmd_str = entry if isinstance(entry, str) else (entry.get("command") if isinstance(entry, dict) else None)
            if not isinstance(cmd_str, str):
                return [], "OpenQodex Push Gate: MCP ctx_batch command entry has unsupported format; confirm before proceeding."
            extracted.append(cmd_str)
        return extracted, None

    return [], None


def _check_openqodex_push(protocol: str, target_cwd: str, push_args: list[str]) -> tuple[str, str]:
    oq_bin = os.environ.get("OPENQODEX_BIN", "").strip()
    oq_cmd = [oq_bin, "hook", "check"] if oq_bin else ["npx", "-y", "openqodex@0.32.0", "hook", "check"]

    normalized_push = " ".join(["git", "push", *push_args])
    hook_input = json.dumps(
        {
            "tool_name": "Bash",
            "tool_input": {"command": normalized_push},
            "cwd": target_cwd,
        }
    )

    try:
        proc = subprocess.run(
            oq_cmd,
            input=hook_input,
            text=True,
            capture_output=True,
            timeout=12,
        )
    except Exception as exc:
        return "ask", f"OpenQodex Push Gate failed to execute check ({exc}); confirm before pushing."

    if proc.returncode != 0:
        return "ask", f"OpenQodex Push Gate exited {proc.returncode}; confirm before pushing."

    stdout = proc.stdout.strip()
    if not stdout:
        return "allow", ""

    try:
        resp = json.loads(stdout)
    except json.JSONDecodeError:
        return "ask", "OpenQodex Push Gate returned non-JSON output; confirm before pushing."

    hso = resp.get("hookSpecificOutput") or {}
    perm_decision = hso.get("permissionDecision")
    reason_msg = (
        hso.get("permissionDecisionReason")
        or hso.get("additionalContext")
        or resp.get("systemMessage")
        or ""
    )

    if protocol == "claude":
        review_hint = f'~/.claude/scripts/tier-dispatch.sh openqodex-review --cwd "{target_cwd}"'
    elif protocol == "opencode":
        review_hint = f'~/.config/opencode/scripts/tier-dispatch.sh openqodex-review --cwd "{target_cwd}"'
    else:
        review_hint = f'~/.gemini/config/scripts/tier-dispatch.sh openqodex-review --cwd "{target_cwd}"'

    if perm_decision in {"deny", "ask"}:
        return "ask", f"OpenQodex Push Gate: {reason_msg or 'Push blocked by OpenQodex.'}"

    if re.search(r"has not reviewed|could not tell|blocks this push|unreviewed|blocked", reason_msg, re.IGNORECASE):
        return (
            "ask",
            f"OpenQodex Push Gate: {reason_msg} Run '{review_hint}' first, or confirm to push anyway.",
        )

    return "allow", ""


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return emit("agy", "ask", "OpenQodex Push Gate: Malformed hook payload; confirm before proceeding.")
    except json.JSONDecodeError:
        return emit("agy", "ask", "OpenQodex Push Gate: Malformed JSON payload; confirm before proceeding.")

    if "toolCall" in payload and isinstance(payload["toolCall"], dict):
        protocol = "agy"
        tool_name = str(payload["toolCall"].get("name") or "")
        args = payload["toolCall"].get("args") or {}
        cmd = args.get("CommandLine") if isinstance(args, dict) else None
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
    elif "tool_name" in payload:
        protocol = "claude"
        tool_name = str(payload.get("tool_name") or "")
        args = payload.get("tool_input") or {}
        cmd = args.get("command") if isinstance(args, dict) else None
        default_cwd = str(payload.get("cwd") or os.getcwd())
    elif payload.get("protocol") == "opencode" or payload.get("hook") == "tool.execute.before":
        protocol = "opencode"
        tool_name = str(payload.get("tool") or "")
        args = payload.get("args") or {}
        cmd = args.get("command") if isinstance(args, dict) else None
        default_cwd = str(payload.get("cwd") or os.getcwd())
    else:
        return emit("agy", "ask", "OpenQodex Push Gate: Missing tool payload.")

    if tool_name in {"run_command", "Bash", "bash", "shell"}:
        if not isinstance(cmd, str):
            return emit(protocol, "ask", "OpenQodex Push Gate: Invalid command argument.")
        commands = [cmd]
    elif tool_name == "call_mcp_tool" and isinstance(args, dict):
        commands, err = _extract_mcp_commands(str(args.get("ToolName") or ""), args.get("Arguments"))
        if err:
            return emit(protocol, "ask", err)
        if not commands:
            return emit(protocol, "allow")
    elif tool_name.endswith("ctx_execute") or tool_name.endswith("ctx_batch"):
        commands, err = _extract_mcp_commands(tool_name, args)
        if err:
            return emit(protocol, "ask", err)
        if not commands:
            return emit(protocol, "allow")
    else:
        return emit(protocol, "allow")

    detected_pushes: list[tuple[str, list[str]]] = []
    for candidate_cmd in commands:
        has_push, spoofed_skip, target_cwd, push_args = find_git_push(candidate_cmd, default_cwd)
        if spoofed_skip:
            return emit(protocol, "deny", "Setting OPENQODEX_SKIP inside agent command string is forbidden by Global Rule 3.")
        if has_push:
            detected_pushes.append((target_cwd, push_args))

    if not detected_pushes:
        return emit(protocol, "allow")

    if os.environ.get("OPENQODEX_SKIP") == "1":
        return emit(protocol, "allow")

    for target_cwd, push_args in detected_pushes:
        decision, reason = _check_openqodex_push(protocol, target_cwd, push_args)
        if decision != "allow":
            return emit(protocol, decision, reason)

    return emit(protocol, "allow")


if __name__ == "__main__":
    raise SystemExit(main())
