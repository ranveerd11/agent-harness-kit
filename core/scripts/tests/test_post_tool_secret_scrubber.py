"""TDD unit and contract tests for PostToolUse secret scrubber hook (Antigravity CLI v1.5.21+)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCRUBBER_PATH = TESTS_DIR.parent / "post-tool-secret-scrubber.py"


def _run_scrubber(payload: dict | str) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    proc = subprocess.run(
        [sys.executable, str(SCRUBBER_PATH)],
        input=raw,
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def _post_tool_fixture(result: str, tool_name: str = "run_command") -> dict:
    """Matches Antigravity docs/hooks.md PostToolUse stdin contract."""
    return {
        "hookEventName": "PostToolUse",
        "toolCall": {"id": "toolu_01", "name": tool_name, "args": {"CommandLine": "env"}},
        "stepIdx": 5,
        "result": result,
        "error": "",
        "cwd": "/tmp/project",
        "conversationId": "conv-123",
        "rootConversationId": "conv-123",
        "workspacePaths": ["/tmp/project"],
    }


class TestPostToolSecretScrubber:
    def test_leaves_benign_output_unchanged(self):
        benign = (
            "Command exited with code 0.\n\n"
            "Installed scikit-learn (sk-learn), task-force, https://example.com/docs/a:b\n"
            "Token prefix docs: AIza-short, ya29.tiny, sk-short\n"
        )
        assert _run_scrubber(_post_tool_fixture(benign)) == {}

    def test_redacts_high_confidence_secrets_with_specific_labels(self):
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        gh_pat = "ghp_" + "A" * 36
        ant_key = "sk-ant-" + "B" * 32
        oai_key = "sk-proj-" + "C" * 32
        stripe_key = "sk_live_" + "D" * 24
        gen_sk = "sk-" + "E" * 40
        g_api = "AIza" + "F" * 34 + "-"
        g_oauth = "ya29." + "G" * 40
        slack = "xoxb-" + "1234567890-abcdefghij"
        jwt = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            + "eyJ" + "A" * 600 + "."
            + "S" * 342
        )
        db_url = "postgresql://admin:s3cr3tPass!@db.internal:5432/app"

        raw = "\n".join(
            [
                f"AWS={aws_key}",
                f"GH={gh_pat}",
                f"ANT={ant_key}",
                f"OAI={oai_key}",
                f"STRIPE={stripe_key}",
                f"SK={gen_sk}",
                f"GAPI={g_api}",
                f"GOAUTH={g_oauth}",
                f"SLACK={slack}",
                f"Authorization: Bearer {jwt}",
                f"DATABASE_URL={db_url}",
            ]
        )
        out = _run_scrubber(_post_tool_fixture(raw))
        assert set(out.keys()) == {"overwriteResult"}
        scrubbed = out["overwriteResult"]

        for secret in (aws_key, gh_pat, ant_key, oai_key, stripe_key, gen_sk, g_api, g_oauth, slack, jwt, "s3cr3tPass!"):
            assert secret not in scrubbed, f"Secret leaked in scrubbed output: {secret[:8]}..."

        assert "[REDACTED:ANTHROPIC_KEY]" in scrubbed
        assert "[REDACTED:OPENAI_KEY]" in scrubbed
        assert "[REDACTED:STRIPE_KEY]" in scrubbed
        assert "[REDACTED:API_KEY]" in scrubbed
        assert "[REDACTED:AWS_ACCESS_KEY]" in scrubbed
        assert "[REDACTED:GITHUB_TOKEN]" in scrubbed
        assert "[REDACTED:GOOGLE_API_KEY]" in scrubbed
        assert "[REDACTED:GOOGLE_OAUTH_TOKEN]" in scrubbed
        assert "[REDACTED:SLACK_TOKEN]" in scrubbed
        assert "Authorization: Bearer [REDACTED:JWT]" in scrubbed
        assert "postgresql://admin:[REDACTED:URL_PASSWORD]@db.internal:5432/app" in scrubbed

    def test_redacts_complete_and_truncated_pem_private_keys(self):
        complete = (
            "header\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEAt0secretbodyline1\n"
            "MIIEpAIBAAKCAQEAt0secretbodyline2\n"
            "-----END RSA PRIVATE KEY-----\n"
            "footer"
        )
        out1 = _run_scrubber(_post_tool_fixture(complete))
        assert "overwriteResult" in out1
        assert "secretbodyline1" not in out1["overwriteResult"]
        assert "footer" in out1["overwriteResult"]

        truncated = (
            "header\n"
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU...truncated"
        )
        out2 = _run_scrubber(_post_tool_fixture(truncated))
        assert "overwriteResult" in out2
        assert "b3BlbnNzaC" not in out2["overwriteResult"]
        assert "[REDACTED:PRIVATE_KEY]" in out2["overwriteResult"]

        # Unclosed PEM followed by >16,384 chars of trailing output must still be redacted
        long_truncated = (
            "header\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "SECRETKEYLINE\n"
            + ("x" * 20_000)
        )
        out3 = _run_scrubber(_post_tool_fixture(long_truncated))
        assert "overwriteResult" in out3
        assert "SECRETKEYLINE" not in out3["overwriteResult"]
        assert "[REDACTED:PRIVATE_KEY]" in out3["overwriteResult"]

    def test_fails_open_on_malformed_json_non_string_and_oversized_result(self):
        assert _run_scrubber("{bad-json") == {}
        assert _run_scrubber({"hookEventName": "PostToolUse", "result": {"nested": 1}}) == {}
        assert _run_scrubber({"hookEventName": "PostToolUse"}) == {}
        # Oversized payload (> 2MB) fails open quickly without hanging
        huge = "a" * 2_100_000
        assert _run_scrubber(_post_tool_fixture(huge)) == {}

    def test_hooks_json_fail_open_wrapper_and_matcher(self, tmp_path):
        repo_root = TESTS_DIR.parent.parent.parent
        hooks_path = repo_root / "targets" / "antigravity" / "hooks.json"
        if not hooks_path.is_file():
            hooks_path = Path.home() / ".gemini" / "config" / "hooks.json"
        cfg = json.loads(hooks_path.read_text(encoding="utf-8"))
        assert "post-tool-secret-scrubber" in cfg
        entry = cfg["post-tool-secret-scrubber"]["PostToolUse"][0]
        matcher = entry["matcher"]
        assert "run_command" in matcher and "call_mcp_tool" in matcher
        assert "read_file" not in matcher

        cmd = entry["hooks"][0]["command"]
        # Missing script must fail open with exit 0 and '{}'
        missing_cmd = cmd.replace("post-tool-secret-scrubber.py", "missing-scrubber-nonexistent.py")
        proc = subprocess.run(
            ["sh", "-c", missing_cmd],
            input=json.dumps(_post_tool_fixture("hello")),
            text=True,
            capture_output=True,
            check=True,
        )
        assert json.loads(proc.stdout.strip()) == {}
