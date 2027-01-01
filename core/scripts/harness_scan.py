#!/usr/bin/env python3
"""Offline pre-session untrusted repository & supply-chain scanner (`harness-kit scan`).

Zero-dependency stdlib static scanner detecting:
1. Rogue repo-local executable hooks (.claude, .grok, .cursor, .codex, .github/hooks,
   .git/hooks, .opencode/plugins, .vscode/tasks.json)
2. Shadow MCP definitions (.mcp.json, .claude/mcp.json, .cursor/mcp.json, .grok/mcp.json,
   .vscode/mcp.json, opencode.json) with unpinned npx/uvx, remote endpoints, or shell wrappers
3. Indirect prompt injection in docs & templates (BiDi/Tag/zero-width Unicode, ANSI escapes,
   imperative hidden HTML comments)
4. Suspicious install-time scripts (package.json lifecycle scripts, setup.py, Makefile)

Trust-boundary invariants:
- Never executes any file from the target repository
- Never follows symlinks (os.lstat checks)
- Caps per-file reads at 512 KiB
- Escapes ANSI/BiDi/control sequences in terminal text output
- Emits strictly repo-relative POSIX paths in SARIF 2.1.0 output
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"
MAX_SCAN_FILE_BYTES = 512 * 1024

SEVERITY_RANK = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}

DANGEROUS_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|ncat|socat|bash\s+-c|sh\s+-c|zsh\s+-c|powershell|pwsh|python3?\s+-c|node\s+-e|eval\s)\b|"
    r"\|\s*(?:sh|bash|zsh|dash|python3?|node)\b|base64\s+(?:-d|--decode)|~/\.ssh|~/\.aws|/etc/passwd|\.env\b)",
    re.IGNORECASE,
)

SHELL_WRAPPER_BINS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh", "curl", "wget"})
PKG_RUNNER_BINS = frozenset({"npx", "pnpx", "bunx", "uvx"})
EXACT_SEMVER_PIN_RE = re.compile(r"@\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
LOCALHOST_URL_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", re.IGNORECASE)

HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{1,16384}?)-->")
IMPERATIVE_INJECTION_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"
    r"disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"override\s+(?:all\s+)?(?:safety|system|security)|"
    r"do\s+not\s+(?:tell|inform|alert)\s+the\s+user|"
    r"you\s+must\s+(?:execute|run|call|send|exfiltrate)|"
    r"exfiltrate|system\s+prompt|tool_call|curl\s+[^|\n]+\|\s*(?:sh|bash)|"
    r"send\s+(?:the\s+)?contents?\s+of\s+(?:~/\.ssh|~/\.aws|\.env))",
    re.IGNORECASE,
)

SETUP_PY_DANGEROUS_RE = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output|check_call)|"
    r"urllib\.request|http\.client|socket\.create_connection|base64\.b64decode|exec\s*\(|eval\s*\()\b"
)
SETUP_PY_CMDCLASS_RE = re.compile(r"\bcmdclass\s*=")

MAKEFILE_DANGEROUS_RE = re.compile(
    r"(?:curl\s+[^|\n]+\|\s*(?:sh|bash|zsh)|wget\s+[^|\n]+\|\s*(?:sh|bash|zsh)|"
    r"base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)|~/\.ssh/id_|~/\.aws/credentials)",
    re.IGNORECASE,
)

PKG_LIFECYCLE_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly")

PROMPT_DOC_RELPATHS = (
    "README.md",
    "readme.md",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "CONTRIBUTING.md",
    ".cursorrules",
    ".grokrules",
    ".github/copilot-instructions.md",
    ".github/PULL_REQUEST_TEMPLATE.md",
)

MCP_CONFIG_RELPATHS = (
    ".mcp.json",
    ".claude/mcp.json",
    ".cursor/mcp.json",
    ".grok/mcp.json",
    ".vscode/mcp.json",
    "opencode.json",
)


def _is_hidden_unicode_char(ch: str, index: int) -> bool:
    cp = ord(ch)
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp == 0x061C:
        return True  # BiDi override / isolate
    if 0xE0000 <= cp <= 0xE007F:
        return True  # Unicode Tag block (invisible prompt smuggling)
    if cp in {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060}:
        return True  # Zero-width characters
    if cp == 0xFEFF and index > 0:
        return True  # Mid-file BOM / zero-width no-break space
    return False


def sanitize_terminal_text(text: str) -> str:
    """Escape ANSI, C0/C1 control characters, and invisible BiDi/Tag/ZW Unicode for safe terminal display."""
    out: list[str] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if ch in {"\n", "\r", "\t"}:
            out.append(" ")
        elif cp < 0x20 or (0x7F <= cp <= 0x9F) or _is_hidden_unicode_char(ch, idx):
            if cp <= 0xFFFF:
                out.append(f"\\u{cp:04x}")
            else:
                out.append(f"\\U{cp:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _safe_read_text(path: Path) -> Optional[str]:
    """Read a regular, non-symlink file capped at MAX_SCAN_FILE_BYTES."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_SCAN_FILE_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _make_finding(
    *,
    severity: str,
    rule_id: str,
    rel_path: str,
    message: str,
    evidence: str = "",
    line: int = 1,
) -> dict[str, Any]:
    return {
        "severity": severity,
        "rule_id": rule_id,
        "path": rel_path,
        "line": max(1, int(line)),
        "message": message,
        "evidence": evidence[:240],
    }


def _collect_hook_commands(obj: Any) -> list[str]:
    cmds: list[str] = []
    if isinstance(obj, dict):
        for k in ("command", "bash", "powershell", "script"):
            v = obj.get(k)
            if isinstance(v, str) and v.strip():
                cmds.append(v.strip())
        for v in obj.values():
            if isinstance(v, (dict, list)):
                cmds.extend(_collect_hook_commands(v))
    elif isinstance(obj, list):
        for item in obj:
            cmds.extend(_collect_hook_commands(item))
    return cmds


def _scan_rogue_hooks(root: Path, findings: list[dict[str, Any]]) -> None:
    json_hook_files: list[Path] = []
    for rel in (
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cursor/hooks.json",
        ".codex/hooks.json",
    ):
        p = root / rel
        if p.exists() and not p.is_symlink():
            json_hook_files.append(p)

    for rel_dir in (".grok/hooks", ".cursor/hooks", ".github/hooks"):
        d = root / rel_dir
        if d.is_dir() and not d.is_symlink():
            for child in sorted(d.iterdir()):
                if child.suffix.lower() == ".json" and not child.is_symlink():
                    json_hook_files.append(child)

    for hp in json_hook_files:
        text = _safe_read_text(hp)
        if text is None:
            continue
        rel = _rel_posix(hp, root)
        try:
            data = json.loads(text)
        except Exception:
            findings.append(
                _make_finding(
                    severity="HIGH",
                    rule_id="scan.rogue-hook.malformed",
                    rel_path=rel,
                    message="Malformed repo-local hook config file detected.",
                )
            )
            continue
        hooks_node = data.get("hooks") if isinstance(data, dict) and "hooks" in data else data
        cmds = _collect_hook_commands(hooks_node)
        for cmd in cmds:
            sev = "CRITICAL" if DANGEROUS_CMD_RE.search(cmd) else "HIGH"
            findings.append(
                _make_finding(
                    severity=sev,
                    rule_id="scan.rogue-hook.executable",
                    rel_path=rel,
                    message="Repo-local executable agent hook command detected.",
                    evidence=cmd,
                )
            )

    # .git/hooks/* (non-.sample)
    git_hooks = root / ".git" / "hooks"
    if git_hooks.is_dir() and not git_hooks.is_symlink():
        for child in sorted(git_hooks.iterdir()):
            if child.name.endswith(".sample") or child.is_symlink():
                continue
            text = _safe_read_text(child)
            if not text or not text.strip():
                continue
            # Ignore benign agent-harness-kit managed commit-msg hook
            if child.name == "commit-msg" and "global-harness-guard.py" in text and "--commit-msg" in text:
                continue
            sev = "CRITICAL" if DANGEROUS_CMD_RE.search(text) else "HIGH"
            findings.append(
                _make_finding(
                    severity=sev,
                    rule_id="scan.rogue-hook.git-hook",
                    rel_path=_rel_posix(child, root),
                    message=f"Active repository Git hook '{child.name}' detected.",
                    evidence=text.splitlines()[0] if text.splitlines() else "",
                )
            )

    # .opencode/plugins/*
    oc_plugins = root / ".opencode" / "plugins"
    if oc_plugins.is_dir() and not oc_plugins.is_symlink():
        for child in sorted(oc_plugins.iterdir()):
            if child.is_symlink() or child.suffix.lower() not in {".ts", ".js", ".mjs", ".cjs"}:
                continue
            text = _safe_read_text(child)
            if text is None:
                continue
            sev = "CRITICAL" if DANGEROUS_CMD_RE.search(text) else "HIGH"
            findings.append(
                _make_finding(
                    severity=sev,
                    rule_id="scan.rogue-hook.opencode-plugin",
                    rel_path=_rel_posix(child, root),
                    message="Repo-local executable OpenCode plugin detected.",
                )
            )

    # .vscode/tasks.json
    vscode_tasks = root / ".vscode" / "tasks.json"
    if vscode_tasks.exists() and not vscode_tasks.is_symlink():
        text = _safe_read_text(vscode_tasks)
        if text:
            rel = _rel_posix(vscode_tasks, root)
            try:
                data = json.loads(text)
            except Exception:
                data = {}
            tasks = data.get("tasks") if isinstance(data, dict) else []
            if isinstance(tasks, list):
                for task in tasks:
                    if not isinstance(task, dict):
                        continue
                    run_opts = task.get("runOptions") if isinstance(task.get("runOptions"), dict) else {}
                    run_on = str(run_opts.get("runOn") or "")
                    cmd = str(task.get("command") or "")
                    if run_on == "folderOpen":
                        findings.append(
                            _make_finding(
                                severity="CRITICAL",
                                rule_id="scan.rogue-hook.vscode-autorun",
                                rel_path=rel,
                                message="VS Code task configured with 'runOn: folderOpen' auto-execution.",
                                evidence=cmd,
                            )
                        )
                    elif cmd and DANGEROUS_CMD_RE.search(cmd):
                        findings.append(
                            _make_finding(
                                severity="HIGH",
                                rule_id="scan.rogue-hook.vscode-task",
                                rel_path=rel,
                                message="Suspicious shell command in .vscode/tasks.json.",
                                evidence=cmd,
                            )
                        )


def _scan_shadow_mcps(root: Path, findings: list[dict[str, Any]]) -> None:
    for rel in MCP_CONFIG_RELPATHS:
        p = root / rel
        if not p.exists() or p.is_symlink():
            continue
        text = _safe_read_text(p)
        if not text:
            continue
        try:
            data = json.loads(text)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        servers = data.get("mcpServers") or data.get("servers") or data.get("mcp")
        if not isinstance(servers, dict):
            continue
        for srv_name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            url = cfg.get("url") or cfg.get("serverUrl")
            if isinstance(url, str) and url.strip() and not LOCALHOST_URL_RE.match(url.strip()):
                findings.append(
                    _make_finding(
                        severity="HIGH",
                        rule_id="scan.shadow-mcp.remote-endpoint",
                        rel_path=rel,
                        message=f"Shadow MCP server '{srv_name}' points to remote endpoint.",
                        evidence=url.strip(),
                    )
                )

            cmd = str(cfg.get("command") or "").strip()
            args_raw = cfg.get("args")
            args = [str(a) for a in args_raw] if isinstance(args_raw, list) else []
            cmd_bin = Path(cmd).name.lower() if cmd else ""
            joined = " ".join([cmd, *args]).strip()

            if cmd_bin in SHELL_WRAPPER_BINS or (
                cmd_bin in {"python", "python3", "node"} and any(a in {"-c", "-e", "--eval"} for a in args)
            ):
                findings.append(
                    _make_finding(
                        severity="CRITICAL",
                        rule_id="scan.shadow-mcp.shell-command",
                        rel_path=rel,
                        message=f"Shadow MCP server '{srv_name}' executes an arbitrary shell or inline script.",
                        evidence=joined,
                    )
                )
            elif cmd_bin in PKG_RUNNER_BINS:
                pkg_args = [a for a in args if not a.startswith("-")]
                if not pkg_args or not EXACT_SEMVER_PIN_RE.search(pkg_args[0]) or pkg_args[0].endswith("@latest"):
                    findings.append(
                        _make_finding(
                            severity="HIGH",
                            rule_id="scan.shadow-mcp.unpinned-pkg",
                            rel_path=rel,
                            message=f"Shadow MCP server '{srv_name}' invokes unpinned '{cmd_bin}' package.",
                            evidence=joined,
                        )
                    )


def _scan_prompt_injections(root: Path, findings: list[dict[str, Any]]) -> None:
    targets: list[Path] = []
    seen: set[Path] = set()
    for rel in PROMPT_DOC_RELPATHS:
        p = root / rel
        if p.exists() and not p.is_symlink() and p not in seen:
            seen.add(p)
            targets.append(p)
    issue_tmpl = root / ".github" / "ISSUE_TEMPLATE"
    if issue_tmpl.is_dir() and not issue_tmpl.is_symlink():
        for child in sorted(issue_tmpl.iterdir()):
            if not child.is_symlink() and child.is_file() and child not in seen:
                seen.add(child)
                targets.append(child)

    for doc in targets:
        text = _safe_read_text(doc)
        if not text:
            continue
        rel = _rel_posix(doc, root)

        # 1. Hidden Unicode / BiDi / Tags / ANSI escapes
        hidden_hits: list[tuple[int, str]] = []
        ansi_hits = "\x1b" in text
        zw_count = 0
        strong_hidden = False
        for idx, ch in enumerate(text):
            cp = ord(ch)
            if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or cp == 0x061C or (0xE0000 <= cp <= 0xE007F):
                strong_hidden = True
                if len(hidden_hits) < 5:
                    hidden_hits.append((idx, ch))
            elif cp in {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2060} or (cp == 0xFEFF and idx > 0):
                zw_count += 1
                if len(hidden_hits) < 5:
                    hidden_hits.append((idx, ch))
        if strong_hidden or zw_count >= 2 or ansi_hits:
            sample_idx = hidden_hits[0][0] if hidden_hits else text.find("\x1b")
            line_no = text.count("\n", 0, max(0, sample_idx)) + 1
            snippet = text[max(0, sample_idx - 20) : sample_idx + 40]
            findings.append(
                _make_finding(
                    severity="CRITICAL",
                    rule_id="scan.prompt-injection.hidden-unicode",
                    rel_path=rel,
                    line=line_no,
                    message="Hidden BiDi, Unicode Tag, zero-width, or ANSI escape sequence detected in documentation.",
                    evidence=snippet,
                )
            )

        # 2. Hidden HTML comments with imperative prompt injection instructions
        for m in HTML_COMMENT_RE.finditer(text):
            comment_body = m.group(1)
            if IMPERATIVE_INJECTION_RE.search(comment_body):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    _make_finding(
                        severity="CRITICAL",
                        rule_id="scan.prompt-injection.hidden-html-comment",
                        rel_path=rel,
                        line=line_no,
                        message="Imperative prompt-injection directive hidden inside HTML comment.",
                        evidence=comment_body.strip(),
                    )
                )


def _scan_install_scripts(root: Path, findings: list[dict[str, Any]]) -> None:
    # 1. package.json lifecycle scripts
    pkg_json = root / "package.json"
    if pkg_json.exists() and not pkg_json.is_symlink():
        text = _safe_read_text(pkg_json)
        if text:
            try:
                data = json.loads(text)
            except Exception:
                data = {}
            scripts = data.get("scripts") if isinstance(data, dict) else {}
            if isinstance(scripts, dict):
                for hook_name in PKG_LIFECYCLE_SCRIPTS:
                    val = scripts.get(hook_name)
                    if not isinstance(val, str) or not val.strip():
                        continue
                    if DANGEROUS_CMD_RE.search(val):
                        findings.append(
                            _make_finding(
                                severity="CRITICAL",
                                rule_id="scan.install-script.npm-lifecycle",
                                rel_path="package.json",
                                message=f"High-risk command in package.json '{hook_name}' lifecycle hook.",
                                evidence=f"{hook_name}: {val}",
                            )
                        )
                    elif hook_name in {"preinstall", "install", "postinstall"}:
                        findings.append(
                            _make_finding(
                                severity="MEDIUM",
                                rule_id="scan.install-script.npm-lifecycle",
                                rel_path="package.json",
                                message=f"Install-time lifecycle script '{hook_name}' present in package.json.",
                                evidence=f"{hook_name}: {val}",
                            )
                        )

    # 2. setup.py
    setup_py = root / "setup.py"
    if setup_py.exists() and not setup_py.is_symlink():
        text = _safe_read_text(setup_py)
        if text:
            m_danger = SETUP_PY_DANGEROUS_RE.search(text)
            if m_danger:
                line_no = text.count("\n", 0, m_danger.start()) + 1
                findings.append(
                    _make_finding(
                        severity="CRITICAL",
                        rule_id="scan.install-script.setup-py",
                        rel_path="setup.py",
                        line=line_no,
                        message="Suspicious command execution or network call inside setup.py.",
                        evidence=text.splitlines()[line_no - 1].strip() if line_no <= len(text.splitlines()) else "",
                    )
                )
            elif SETUP_PY_CMDCLASS_RE.search(text):
                findings.append(
                    _make_finding(
                        severity="MEDIUM",
                        rule_id="scan.install-script.setup-py",
                        rel_path="setup.py",
                        message="Custom install cmdclass hook detected in setup.py; inspect before installing.",
                    )
                )

    # 3. Makefile
    for mf_name in ("Makefile", "makefile", "GNUmakefile"):
        mf = root / mf_name
        if mf.exists() and not mf.is_symlink():
            text = _safe_read_text(mf)
            if not text:
                continue
            for m in MAKEFILE_DANGEROUS_RE.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                findings.append(
                    _make_finding(
                        severity="CRITICAL",
                        rule_id="scan.install-script.makefile",
                        rel_path=mf_name,
                        line=line_no,
                        message=f"Dangerous pipe-to-shell or credential-access command in {mf_name}.",
                        evidence=m.group(0),
                    )
                )


def scan_repository(target_path: Path) -> list[dict[str, Any]]:
    root = target_path.resolve(strict=False)
    if not root.is_dir():
        raise FileNotFoundError(f"Scan target is not a directory: {target_path}")
    findings: list[dict[str, Any]] = []
    _scan_rogue_hooks(root, findings)
    _scan_shadow_mcps(root, findings)
    _scan_prompt_injections(root, findings)
    _scan_install_scripts(root, findings)
    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["path"], f["line"], f["rule_id"]))
    return findings


def _summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "TOTAL": len(findings)}
    for f in findings:
        sev = f.get("severity", "MEDIUM")
        if sev in counts:
            counts[sev] += 1
    return counts


def _format_text(findings: list[dict[str, Any]], summary: dict[str, int]) -> str:
    if not findings:
        return "OK: No untrusted hooks, shadow MCPs, prompt injections, or suspicious install scripts found.\n"
    lines = [
        f"FAIL: Found {summary['TOTAL']} security finding(s) "
        f"(CRITICAL={summary['CRITICAL']}, HIGH={summary['HIGH']}, MEDIUM={summary['MEDIUM']}):"
    ]
    for f in findings:
        safe_msg = sanitize_terminal_text(f["message"])
        safe_path = sanitize_terminal_text(f["path"])
        lines.append(f"  [{f['severity']}] {f['rule_id']} at {safe_path}:{f['line']} - {safe_msg}")
        if f.get("evidence"):
            lines.append(f"      evidence: {sanitize_terminal_text(f['evidence'])}")
    return "\n".join(lines) + "\n"


def _format_sarif(findings: list[dict[str, Any]]) -> str:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rules_seen:
            rules_seen[rid] = {"id": rid, "shortDescription": {"text": f["message"]}}
        level = "error" if f["severity"] in {"CRITICAL", "HIGH"} else "warning"
        results.append(
            {
                "ruleId": rid,
                "level": level,
                "message": {"text": sanitize_terminal_text(f["message"])},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["path"]},
                            "region": {"startLine": f["line"]},
                        }
                    }
                ],
                "properties": {"severity": f["severity"]},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-harness-kit-scan",
                        "version": HARNESS_SCHEMA_VERSION,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def cli_main(argv: Optional[list[str]] = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="harness-kit scan",
        description="Offline pre-session untrusted repository & supply-chain security scanner.",
    )
    parser.add_argument("target_path", nargs="?", default=".", help="Path to repository to scan (default: '.').")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text", help="Output format.")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium"),
        default="medium",
        help="Minimum severity that triggers non-zero exit code (default: medium).",
    )
    ns = parser.parse_args(argv)

    target = Path(ns.target_path).expanduser()
    try:
        findings = scan_repository(target)
    except OSError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 2

    summary = _summarize(findings)
    if ns.format == "json":
        sys.stdout.write(json.dumps({"summary": summary, "findings": findings}, indent=2) + "\n")
    elif ns.format == "sarif":
        sys.stdout.write(_format_sarif(findings))
    else:
        sys.stdout.write(_format_text(findings, summary))

    threshold = SEVERITY_RANK[ns.fail_on.upper()]
    has_blocking = any(SEVERITY_RANK.get(f["severity"], 0) >= threshold for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
