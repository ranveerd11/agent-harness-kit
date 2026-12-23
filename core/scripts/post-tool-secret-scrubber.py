#!/usr/bin/env python3
"""Fail-open PostToolUse secret scrubber hook for Antigravity CLI (v1.5.21+).

Inspects tool output (`result`) and emits `{"overwriteResult": "<redacted>"}`
before the model sees high-confidence credentials (private keys, cloud/API/PAT
tokens, JWT Bearer tokens, and URL-embedded passwords).

Invariant: This hook ALWAYS fails open (exits 0 and prints `{}`) on malformed
JSON, oversized payloads (> 2 MiB), or any unexpected error so non-blocking
redaction never interrupts workflows. It is defense-in-depth for tool stdout
and complements (not replaces) PreToolUse secret-file read blocks.
"""

from __future__ import annotations

import json
import re
import sys

MAX_SCAN_CHARS = 2_000_000

# Strictly ordered from most specific prefix to most generic, with bounded
# quantifiers to eliminate ReDoS risk and minimum lengths to avoid false positives.
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*$"),
        "[REDACTED:PRIVATE_KEY]",
    ),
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


def scrub_text(text: str) -> tuple[str, bool]:
    if not text or len(text) > MAX_SCAN_CHARS:
        return text, False
    redacted = text
    for pattern, replacement in SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted, redacted != text


def _emit(payload: dict) -> int:
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def main() -> int:
    try:
        raw = sys.stdin.read()
        if not raw or not raw.strip():
            return _emit({})
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return _emit({})
        result = payload.get("result")
        if not isinstance(result, str) or not result:
            return _emit({})
        if len(result) > MAX_SCAN_CHARS:
            sys.stderr.write("post-tool-secret-scrubber: skipped oversized output\n")
            return _emit({})
        redacted, changed = scrub_text(result)
        if changed:
            return _emit({"overwriteResult": redacted})
        return _emit({})
    except Exception as exc:
        sys.stderr.write(f"post-tool-secret-scrubber: fail-open on {type(exc).__name__}\n")
        return _emit({})


if __name__ == "__main__":
    raise SystemExit(main())
