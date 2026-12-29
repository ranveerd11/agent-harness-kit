"""TDD unit and contract tests for PostToolUse secret scrubber hook (Antigravity CLI v1.5.21+)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCRUBBER_PATH = TESTS_DIR.parent / "post-tool-secret-scrubber.py"


def _run_scrubber(payload: dict | str, extra_args: list[str] | None = None) -> dict:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    cmd = [sys.executable, str(SCRUBBER_PATH), *(extra_args or [])]
    proc = subprocess.run(
        cmd,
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

    def test_claude_code_post_tool_use_adapters_and_shape_preservation(self):
        gh_pat = "ghp_" + "A" * 36
        # 1. Bash dict tool_response preserves dict shape under hookSpecificOutput.updatedToolOutput
        bash_payload = {
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_response": {"stdout": f"TOKEN={gh_pat}", "stderr": "", "exit_code": 0},
        }
        out_bash = _run_scrubber(bash_payload, ["--protocol", "claude"])
        hso = out_bash.get("hookSpecificOutput", {})
        assert hso.get("hookEventName") == "PostToolUse"
        assert isinstance(hso.get("updatedToolOutput"), dict)
        assert gh_pat not in hso["updatedToolOutput"]["stdout"]
        assert "[REDACTED:GITHUB_TOKEN]" in hso["updatedToolOutput"]["stdout"]
        assert hso["updatedToolOutput"]["exit_code"] == 0

        # 2. MCP tool emits both updatedToolOutput and legacy updatedMCPToolOutput
        mcp_payload = {
            "hook_event_name": "PostToolUse",
            "tool_name": "mcp__demo__fetch",
            "tool_response": [{"type": "text", "text": f"key={gh_pat}"}],
        }
        out_mcp = _run_scrubber(mcp_payload)
        hso_m = out_mcp.get("hookSpecificOutput", {})
        assert hso_m.get("hookEventName") == "PostToolUse"
        assert isinstance(hso_m.get("updatedToolOutput"), list)
        assert "[REDACTED:GITHUB_TOKEN]" in hso_m["updatedToolOutput"][0]["text"]
        assert hso_m.get("updatedMCPToolOutput") == hso_m["updatedToolOutput"]

        # 3. Benign claude response returns {}
        assert _run_scrubber({"tool_name": "Bash", "tool_response": {"stdout": "all good"}}) == {}

    def test_grok_protocol_and_explicit_protocol_override(self):
        aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        grok_payload = {"hookEventName": "PostToolUse", "toolOutput": f"AWS={aws_key}"}
        out_g = _run_scrubber(grok_payload, ["--protocol", "grok"])
        assert set(out_g.keys()) == {"updatedToolOutput"}
        assert "[REDACTED:AWS_ACCESS_KEY]" in out_g["updatedToolOutput"]

        # Ambiguous payload carrying both 'result' and 'toolOutput' follows explicit --protocol
        ambiguous = {"result": f"AWS={aws_key}", "toolOutput": f"AWS={aws_key}"}
        assert "overwriteResult" in _run_scrubber(ambiguous, ["--protocol", "agy"])
        assert "updatedToolOutput" in _run_scrubber(ambiguous, ["--protocol", "grok"])

    def test_expanded_cloud_saas_and_env_patterns_without_false_positives(self):
        gcp_json = (
            '{"type": "service_account", "project_id": "demo", '
            '"private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0\\n-----END PRIVATE KEY-----\\n"}'
        )
        azure_conn = "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=" + ("A" * 86) + "=="
        azure_sas = "https://demo.blob.core.windows.net/c?sv=2022-11-02&se=2026-12-31&sig=" + ("B" * 44)
        sendgrid = "SG." + ("C" * 22) + "." + ("D" * 43)
        npm_tok = "npm_" + ("E" * 36)
        pypi_tok = "pypi-AgEI" + ("F" * 40)
        hf_tok = "hf_" + ("G" * 36)
        gitlab_tok = "glpat-" + ("H" * 24)
        do_tok = "dop_v1_" + ("a" * 64)
        env_dump = "\n".join(
            [
                "export MY_APP_SECRET=SuperSecretValue12345!",
                'DB_PASSWORD="anotherSecretPassword99"',
                "PASSWORD_MIN_LENGTH=8",
                "TOKEN_TTL=3600",
                "KEY_FILE=/etc/ssl/public.crt",
                "API_KEY=changeme",
                "AUTH_TOKEN=${MY_TOKEN}",
                "USE_SECRET=true",
            ]
        )

        raw = "\n".join([gcp_json, azure_conn, azure_sas, sendgrid, npm_tok, pypi_tok, hf_tok, gitlab_tok, do_tok, env_dump])
        out = _run_scrubber(_post_tool_fixture(raw), ["--protocol", "agy"])
        scrubbed = out["overwriteResult"]

        for leaked in ("MIIEvQIBADANBgkqhkiG9w0", "A" * 86, "B" * 44, sendgrid, npm_tok, pypi_tok, hf_tok, gitlab_tok, do_tok, "SuperSecretValue12345!", "anotherSecretPassword99"):
            assert leaked not in scrubbed, f"Leaked: {leaked[:12]}"

        assert "[REDACTED:AZURE_KEY]" in scrubbed
        assert "[REDACTED:AZURE_SAS]" in scrubbed
        assert "[REDACTED:SENDGRID_KEY]" in scrubbed
        assert "[REDACTED:NPM_TOKEN]" in scrubbed
        assert "[REDACTED:PYPI_TOKEN]" in scrubbed
        assert "[REDACTED:HF_TOKEN]" in scrubbed
        assert "[REDACTED:GITLAB_TOKEN]" in scrubbed
        assert "[REDACTED:DO_TOKEN]" in scrubbed
        assert "export MY_APP_SECRET=[REDACTED:ENV_SECRET]" in scrubbed
        assert 'DB_PASSWORD="[REDACTED:ENV_SECRET]"' in scrubbed

        # Non-secret config lines must NOT be redacted
        assert "PASSWORD_MIN_LENGTH=8" in scrubbed
        assert "TOKEN_TTL=3600" in scrubbed
        assert "KEY_FILE=/etc/ssl/public.crt" in scrubbed
        assert "API_KEY=changeme" in scrubbed
        assert "AUTH_TOKEN=${MY_TOKEN}" in scrubbed
        assert "USE_SECRET=true" in scrubbed

    def test_oversized_payload_redacts_head_and_tail_quickly(self):
        gh_pat = "ghp_" + "Z" * 36
        huge_with_tail = ("a" * 2_050_000) + f"\nLEAK={gh_pat}\n"
        t0 = time.monotonic()
        out = _run_scrubber(_post_tool_fixture(huge_with_tail), ["--protocol", "agy"])
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0, f"Oversized scan too slow: {elapsed:.2f}s"
        assert "overwriteResult" in out
        assert gh_pat not in out["overwriteResult"]
        assert "[REDACTED:GITHUB_TOKEN]" in out["overwriteResult"]

    def test_truncated_escaped_pem_redacts_linearly_without_redos(self):
        # 300 escaped \n sequences inside an unclosed GCP JSON private_key must NOT backtrack
        evil = '{"private_key": "-----BEGIN PRIVATE KEY-----' + ("\\nMIIEvQIBADAN" * 300)
        t0 = time.monotonic()
        out = _run_scrubber(_post_tool_fixture(evil), ["--protocol", "agy"])
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, f"Truncated escaped PEM backtracked: {elapsed:.2f}s"
        assert "overwriteResult" in out
        assert "MIIEvQIBADAN" not in out["overwriteResult"]
        assert "[REDACTED:PRIVATE_KEY]" in out["overwriteResult"]

        # 1,000 repeated unmatched BEGIN headers must stay strictly O(N) linear
        repeated_begins = ("-----BEGIN RSA PRIVATE KEY-----\n" + ("x" * 100)) * 1000
        t1 = time.monotonic()
        out2 = _run_scrubber(_post_tool_fixture(repeated_begins), ["--protocol", "agy"])
        assert (time.monotonic() - t1) < 1.0
        assert out2 == {"overwriteResult": "[REDACTED:PRIVATE_KEY]"}

    def test_claude_settings_post_tool_use_wrapper_and_installer_idempotency(self, tmp_path):
        repo_root = TESTS_DIR.parent.parent.parent
        settings_base = repo_root / "targets" / "claude-code" / "settings.base.json"
        cfg = json.loads(settings_base.read_text(encoding="utf-8"))
        assert "PostToolUse" in cfg["hooks"]
        post_entry = cfg["hooks"]["PostToolUse"][0]
        cmd = post_entry["hooks"][0]["command"]
        assert "post-tool-secret-scrubber.py" in cmd
        assert "--protocol claude" in cmd

        # Missing script must fail open: exit 0, stdout '{}', empty stderr
        missing_cmd = cmd.replace("post-tool-secret-scrubber.py", "nonexistent-scrubber.py")
        proc = subprocess.run(
            ["bash", "-c", missing_cmd],
            input=json.dumps({"tool_name": "Bash", "tool_response": {"stdout": "ok"}}),
            text=True,
            capture_output=True,
            check=True,
        )
        assert json.loads(proc.stdout.strip()) == {}
        assert proc.stderr == ""

        # Installer idempotency + uninstall preserves user PostToolUse hook
        fake_home = tmp_path / "home"
        claude_dir = fake_home / ".claude"
        claude_dir.mkdir(parents=True)
        user_settings = {
            "hooks": {
                "PostToolUse": [
                    {"matcher": "Write", "hooks": [{"type": "command", "command": "echo user-hook"}]}
                ]
            }
        }
        (claude_dir / "settings.json").write_text(json.dumps(user_settings), encoding="utf-8")
        env = {"HOME": str(fake_home), "PATH": "/usr/bin:/bin:/usr/local/bin"}

        subprocess.run(
            ["bash", str(repo_root / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["bash", str(repo_root / "install.sh"), "--target", "claude-code"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        installed_cfg = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
        scrubber_entries = [
            e for e in installed_cfg["hooks"]["PostToolUse"]
            if any("post-tool-secret-scrubber.py" in h.get("command", "") for h in e.get("hooks", []))
        ]
        assert len(scrubber_entries) == 1
        assert len(installed_cfg["hooks"]["PostToolUse"]) == 2  # scrubber + user-hook

        subprocess.run(
            ["bash", str(repo_root / "install.sh"), "--target", "claude-code", "--uninstall"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        after_uninstall = json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))
        assert len(after_uninstall["hooks"]["PostToolUse"]) == 1
        assert after_uninstall["hooks"]["PostToolUse"][0]["matcher"] == "Write"
