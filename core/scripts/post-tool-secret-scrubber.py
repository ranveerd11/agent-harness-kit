#!/usr/bin/env python3
"""Fail-open cross-harness PostToolUse secret scrubber hook.

Supports:
- Antigravity CLI (`--protocol agy`): reads `result`, emits `{"overwriteResult": "<redacted>"}`
- Claude Code (`--protocol claude`): reads `tool_response` (str/dict/list), preserves shape and emits
  `{"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": <redacted>}}`
  (plus `updatedMCPToolOutput` for `mcp__*` tools)
- Grok Build (`--protocol grok`): reads `toolOutput` / `tool_output` / `output`, emits
  `{"updatedToolOutput": "<redacted>"}`

Invariant: This hook ALWAYS fails open (exits 0 and prints `{}`) on malformed
JSON, unsupported payload types, or any unexpected error so non-blocking
redaction never interrupts workflows. For payloads > 2 MiB, it scans bounded
1 MiB head and tail windows (leaving the middle beyond 2 MiB unscanned) to
guarantee bounded latency within hook timeouts.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

MAX_SCAN_CHARS = 2_000_000
OVERSIZE_WINDOW_CHARS = 1_000_000

# Strictly ordered from most specific prefix to most generic, with bounded
# quantifiers to eliminate ReDoS risk and minimum lengths to avoid false positives.
PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:\\n)?")
PEM_MAX_BLOCK_CHARS = 16384

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])"),
        "[REDACTED:ANTHROPIC_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_-])"),
        "[REDACTED:STRIPE_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{32,128}(?![A-Za-z0-9_-])"),
        "[REDACTED:API_KEY]",
    ),
    (
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{30,255})(?![A-Za-z0-9_])"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9._-])ya29\.[0-9A-Za-z._-]{30,256}(?![A-Za-z0-9._-])"),
        "[REDACTED:GOOGLE_OAUTH_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,200}(?![A-Za-z0-9-])"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
        "[REDACTED:SENDGRID_KEY]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-])"),
        "[REDACTED:NPM_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])pypi-AgEI[A-Za-z0-9_-]{30,256}(?![A-Za-z0-9_-])"),
        "[REDACTED:PYPI_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{34,128}(?![A-Za-z0-9_-])"),
        "[REDACTED:HF_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])"),
        "[REDACTED:GITLAB_TOKEN]",
    ),
    (
        re.compile(r"(?<![A-Za-z0-9_-])dop_v1_[a-f0-9]{64}(?![A-Za-z0-9_-])"),
        "[REDACTED:DO_TOKEN]",
    ),
    (
        re.compile(r"\b(AccountKey|SharedAccessKey)=([A-Za-z0-9+/=]{32,128})"),
        r"\1=[REDACTED:AZURE_KEY]",
    ),
    (
        re.compile(r"([?&]sv=[^&\s]{4,32}[^\s]{0,256}[?&]sig=)([A-Za-z0-9%+/=]{32,128})"),
        r"\1[REDACTED:AZURE_SAS]",
    ),
    (
        re.compile(
            r"(?i)(Authorization\s*:\s*Bearer\s+)eyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,1024}(?![A-Za-z0-9_-])"
        ),
        r"\1[REDACTED:JWT]",
    ),
    (
        re.compile(
            r"((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:@/\s]{1,64}:)[^@/\s]{4,128}(@)"
        ),
        r"\1[REDACTED:URL_PASSWORD]\2",
    ),
)

# Line-oriented .env secret assignment pattern (runs LAST so provider-specific labels win).
# Requires the variable name to END in a high-confidence secret suffix (excluding *_MIN_LENGTH, *_TTL, *_FILE, etc.).
ENV_SECRET_LINE_RE = re.compile(
    r"(?m)^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]{0,60}_(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY)[ \t]*=[ \t]*)"
    r"([\"']?)([^\s\"'#\r\n]{8,256})(\2)[ \t]*$"
)
ENV_SECRET_EXACT_KEY_RE = re.compile(
    r"(?m)^([ \t]*(?:export[ \t]+)?(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY)[ \t]*=[ \t]*)"
    r"([\"']?)([^\s\"'#\r\n]{8,256})(\2)[ \t]*$"
)
ENV_SAFE_PLACEHOLDER_RE = re.compile(
    r"^(?:changeme|example|placeholder|your[_-].*|xxx+|000+|\*+|true|false|null|none|\$\{.*|\$\(.*|<.*>|\[REDACTED:[A-Z0-9_]+\])$",
    re.IGNORECASE,
)


def _scrub_env_match(match: re.Match[str]) -> str:
    prefix, quote, val, end_quote = match.group(1), match.group(2), match.group(3), match.group(4)
    if ENV_SAFE_PLACEHOLDER_RE.match(val):
        return match.group(0)
    return f"{prefix}{quote}[REDACTED:ENV_SECRET]{end_quote}"


def _scrub_pem_blocks(text: str) -> str:
    """Strictly O(N) linear-time PEM block scrubber (immune to ReDoS / quadratic backtracking)."""
    if "PRIVATE KEY-----" not in text:
        return text
    parts: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m_begin = PEM_BEGIN_RE.search(text, pos)
        if m_begin is None:
            parts.append(text[pos:])
            break
        parts.append(text[pos : m_begin.start()])
        parts.append("[REDACTED:PRIVATE_KEY]")
        end_limit = min(n, m_begin.end() + PEM_MAX_BLOCK_CHARS)
        m_end = PEM_END_RE.search(text, m_begin.end(), end_limit)
        if m_end is None:
            # Truncated / unclosed PEM key: redact through end of chunk in O(1)
            break
        pos = m_end.end()
    return "".join(parts)


def _scrub_chunk(text: str) -> str:
    redacted = _scrub_pem_blocks(text)
    for pattern, replacement in SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    redacted = ENV_SECRET_LINE_RE.sub(_scrub_env_match, redacted)
    redacted = ENV_SECRET_EXACT_KEY_RE.sub(_scrub_env_match, redacted)
    return redacted


def scrub_text(text: str) -> tuple[str, bool]:
    if not text:
        return text, False
    if len(text) <= MAX_SCAN_CHARS:
        redacted = _scrub_chunk(text)
        return redacted, redacted != text

    # Oversized (> 2 MiB): scan bounded head and tail windows so secrets at either end are caught quickly
    head = text[:OVERSIZE_WINDOW_CHARS]
    middle = text[OVERSIZE_WINDOW_CHARS:-OVERSIZE_WINDOW_CHARS]
    tail = text[-OVERSIZE_WINDOW_CHARS:]
    head_s = _scrub_chunk(head)
    tail_s = _scrub_chunk(tail)
    if head_s == head and tail_s == tail:
        return text, False
    return head_s + middle + tail_s, True


def _scrub_structured(value: Any) -> tuple[Any, bool]:
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, list):
        changed_any = False
        out_list: list[Any] = []
        for item in value:
            s_item, changed = _scrub_structured(item)
            out_list.append(s_item)
            if changed:
                changed_any = True
        return out_list, changed_any
    if isinstance(value, dict):
        changed_any = False
        out_dict: dict[str, Any] = {}
        for k, v in value.items():
            s_v, changed = _scrub_structured(v)
            out_dict[k] = s_v
            if changed:
                changed_any = True
        return out_dict, changed_any
    return value, False


def _detect_protocol(payload: dict[str, Any], explicit_protocol: str | None) -> str:
    if explicit_protocol in {"agy", "claude", "grok"}:
        return explicit_protocol
    if "tool_name" in payload or "tool_response" in payload:
        return "claude"
    if "toolOutput" in payload or "tool_output" in payload:
        return "grok"
    if "toolCall" in payload or "result" in payload:
        return "agy"
    if payload.get("hook_event_name") == "PostToolUse":
        return "claude"
    if payload.get("hookEventName") in {"PostToolUse", "AfterShellExecution", "postToolUse", "afterShellExecution"} and "output" in payload:
        return "grok"
    return "agy"


def _parse_protocol_arg(argv: list[str]) -> str | None:
    idx = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--protocol" and idx + 1 < len(argv):
            return argv[idx + 1].strip().lower()
        if tok.startswith("--protocol="):
            return tok.split("=", 1)[1].strip().lower()
        idx += 1
    return None


def _emit(payload: dict[str, Any]) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    try:
        cli_args = argv if argv is not None else sys.argv[1:]
        explicit_proto = _parse_protocol_arg(cli_args)

        raw = sys.stdin.read()
        if not raw or not raw.strip():
            return _emit({})
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return _emit({})

        protocol = _detect_protocol(payload, explicit_proto)

        if protocol == "claude":
            if "tool_response" not in payload or payload["tool_response"] is None:
                return _emit({})
            redacted_val, changed = _scrub_structured(payload["tool_response"])
            if not changed:
                return _emit({})
            hso: dict[str, Any] = {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": redacted_val,
            }
            tool_name = str(payload.get("tool_name") or "")
            if tool_name.startswith("mcp__"):
                hso["updatedMCPToolOutput"] = redacted_val
            return _emit({"hookSpecificOutput": hso})

        if protocol == "grok":
            raw_out = payload.get("toolOutput")
            if raw_out is None:
                raw_out = payload.get("tool_output")
            if raw_out is None:
                raw_out = payload.get("output")
            if not isinstance(raw_out, str) or not raw_out:
                return _emit({})
            redacted, changed = scrub_text(raw_out)
            if changed:
                return _emit({"updatedToolOutput": redacted})
            return _emit({})

        # Default: Antigravity (`agy`)
        result = payload.get("result")
        if not isinstance(result, str) or not result:
            return _emit({})
        redacted, changed = scrub_text(result)
        if changed:
            return _emit({"overwriteResult": redacted})
        return _emit({})
    except Exception:
        return _emit({})


if __name__ == "__main__":
    raise SystemExit(main())
