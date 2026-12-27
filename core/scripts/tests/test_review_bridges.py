"""Unit tests for review bridges, modern-web-bridge.py, AGY dispatcher, and OpenCode TS plugin."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_fake_reviewer_bin(tmp_path: Path, name: str, stdout_text: str = "ship\n- looks great\n") -> Path:
    fake = tmp_path / f"fake_{name}"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '--help' in sys.argv:\n"
        "    print('--print-timeout --json-schema --output-format')\n"
        "    sys.exit(0)\n"
        f"sys.stdout.write({stdout_text!r})\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake


class TestHallmarkReviewBridges:
    def test_hero_stage_matches_sloplint_infix_hero_png_on_both_targets(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        refs = fake_home / ".agents" / "skills" / "hallmark" / "references"
        refs.mkdir(parents=True)
        (refs / "review-hero.md").write_text("# hero review\n", encoding="utf-8")
        (refs / "review-finish.md").write_text("# finish review\n", encoding="utf-8")

        proj = tmp_path / "proj"
        shots = proj / ".hallmark" / "shots"
        shots.mkdir(parents=True)
        target_html = proj / "index.html"
        target_html.write_text("<h1>Hello</h1>\n", encoding="utf-8")
        (shots / "index-hero-desktop.png").write_bytes(b"\x89PNG\r\n\x1a\n")

        fake_bin = _make_fake_reviewer_bin(tmp_path, "reviewer", "ship\n- crisp hero\n")

        for rel_script, env_var in [
            ("targets/claude-code/hallmark-claude-review.py", "CLAUDE_BIN"),
            ("targets/antigravity/hallmark-agy-review.py", "AGY_BIN"),
        ]:
            env = {**os.environ, "HOME": str(fake_home), env_var: str(fake_bin)}
            proc = subprocess.run(
                [sys.executable, str(REPO_ROOT / rel_script), "--stage", "hero", "--cwd", str(proj), "--target", str(target_html)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert proc.returncode == 0, f"{rel_script}: {proc.stderr}"
            assert proc.stdout.splitlines()[0].strip() == "ship", f"{rel_script} returned: {proc.stdout}"

    def test_hallmark_validation_path_escape_recapture_and_fail_closed(self, tmp_path):
        if REPO_ROOT is None:
            return
        fake_home = tmp_path / "home"
        refs = fake_home / ".agents" / "skills" / "hallmark" / "references"
        refs.mkdir(parents=True)
        (refs / "review-hero.md").write_text("# hero\n", encoding="utf-8")
        (refs / "review-finish.md").write_text("# finish\n", encoding="utf-8")

        proj = tmp_path / "proj"
        proj.mkdir()
        target_html = proj / "index.html"
        target_html.write_text("<h1>Hello</h1>\n", encoding="utf-8")
        outside = tmp_path / "outside.html"
        outside.write_text("<h1>Outside</h1>\n", encoding="utf-8")

        weird_bin = _make_fake_reviewer_bin(tmp_path, "weird", "Looks mostly fine!\n")

        for rel_script, env_var in [
            ("targets/claude-code/hallmark-claude-review.py", "CLAUDE_BIN"),
            ("targets/antigravity/hallmark-agy-review.py", "AGY_BIN"),
        ]:
            script = str(REPO_ROOT / rel_script)
            env = {**os.environ, "HOME": str(fake_home), env_var: str(weird_bin)}

            # Invalid stage rejected
            p_stage = subprocess.run(
                [sys.executable, script, "--stage", "bogus", "--cwd", str(proj), "--target", str(target_html)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_stage.returncode == 2

            # Target escaping --cwd rejected
            p_esc = subprocess.run(
                [sys.executable, script, "--stage", "finish", "--cwd", str(proj), "--target", str(outside)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_esc.returncode == 2

            # Missing screenshots -> recapture
            p_recap = subprocess.run(
                [sys.executable, script, "--stage", "finish", "--cwd", str(proj), "--target", str(target_html)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_recap.returncode == 0
            assert p_recap.stdout.splitlines()[0].strip() == "recapture"

            # Unrecognized first word normalizes fail-closed to 'fix'
            shots = proj / ".hallmark" / "shots"
            shots.mkdir(parents=True, exist_ok=True)
            (shots / "finish-desktop.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            p_fix = subprocess.run(
                [sys.executable, script, "--stage", "finish", "--cwd", str(proj), "--target", str(target_html)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert p_fix.returncode == 0
            assert p_fix.stdout.splitlines()[0].strip() == "fix"
            (shots / "finish-desktop.png").unlink()


class TestOpenQodexAgyReviewBridge:
    def test_extract_validate_and_probe_flags(self, tmp_path):
        if REPO_ROOT is None:
            return
        mod = _load_module("openqodex_agy_review", REPO_ROOT / "targets" / "antigravity" / "openqodex-agy-review.py")

        sample = {
            "version": 1,
            "change_id": "abc123def456",
            "summary": "Clean diff.",
            "reviewer": "subagent",
            "findings": [
                {
                    "severity": "major",
                    "category": "security",
                    "confidence": 0.9,
                    "file_path": "app.py",
                    "line_number": 10,
                    "line_end": 12,
                    "title": "Unchecked input.",
                    "description": "Validate before use.",
                }
            ],
            "dropped": [{"candidate": "c1", "reason": "false positive"}],
        }

        # Enveloped structured_output with trailing NDJSON metadata
        enveloped = json.dumps({"structured_output": sample}) + '\n{"meta": "trailing"}\n'
        extracted = mod.extract_findings_object(enveloped)
        validated = mod.validate_findings_schema(extracted, "abc123def456")
        assert validated["findings"][0]["title"] == "Unchecked input"

        # Nested response string fallback
        nested = json.dumps({"response": f"```json\n{json.dumps(sample)}\n```"})
        assert mod.extract_findings_object(nested)["change_id"] == "abc123def456"

        # Non-JSON raises ValueError
        with pytest.raises(ValueError):
            mod.extract_findings_object("no json here")

        # Schema rejections
        bad_id = {**sample, "change_id": "wrong"}
        with pytest.raises(ValueError):
            mod.validate_findings_schema(bad_id, "abc123def456")

        bad_sev = {**sample, "findings": [{**sample["findings"][0], "severity": "blocker"}]}
        with pytest.raises(ValueError):
            mod.validate_findings_schema(bad_sev, "abc123def456")

        bad_line_end = {**sample, "findings": [{**sample["findings"][0], "line_end": 5}]}
        with pytest.raises(ValueError):
            mod.validate_findings_schema(bad_line_end, "abc123def456")

        # Flag probing against fake agy binary
        fake_agy = _make_fake_reviewer_bin(tmp_path, "agy_probe")
        flags = mod.probe_agy_flags(str(fake_agy))
        assert {"--print-timeout", "--json-schema", "--output-format"} <= flags


class TestModernWebBridge:
    def test_integrity_and_legacy_scan_arg_validation(self, tmp_path):
        if REPO_ROOT is None:
            return
        mod = _load_module("modern_web_bridge", REPO_ROOT / "core" / "scripts" / "modern-web-bridge.py")

        mwg_root = tmp_path / "mwg"
        mwg_root.mkdir()
        bin_file = mwg_root / "modern-web.mjs"
        bin_file.write_text("console.log('ok');\n", encoding="utf-8")
        digest = hashlib.sha256(bin_file.read_bytes()).hexdigest()
        (mwg_root / ".mwg.lock.json").write_text(json.dumps({"files": {"modern-web.mjs": digest}}), encoding="utf-8")

        assert mod.verify_integrity(mwg_root) is None

        # Tampered file fails SHA-256 verification
        bin_file.write_text("console.log('tampered');\n", encoding="utf-8")
        err = mod.verify_integrity(mwg_root)
        assert err and "SHA-256 mismatch" in err

        # legacy-scan validation
        proj = tmp_path / "web-app"
        proj.mkdir()
        ok, reason = mod.validate_legacy_scan_args(["--json", "--guide", "forms", str(proj)], tmp_path)
        assert ok, reason

        for bad_args in [
            ["/"],
            [str(Path.home())],
            [str(tmp_path / ".ssh")],
            ["--unknown-flag", str(proj)],
            [str(proj), str(tmp_path)],
        ]:
            ok_bad, _ = mod.validate_legacy_scan_args(bad_args, tmp_path)
            assert not ok_bad, f"Expected rejection for {bad_args}"

        # Disallowed subcommand exits 2
        assert mod.main(["exec-evil"]) == 2


class TestAntigravityTierDispatch:
    def test_validate_models_recursion_guard_and_checkpoints(self, tmp_path):
        if REPO_ROOT is None:
            return
        rec = tmp_path / "agy_rec.json"
        fake_agy = tmp_path / "fake_agy"
        fake_agy.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            f"rec = {str(rec)!r}\n"
            "args = sys.argv[1:]\n"
            "if args == ['--help']:\n"
            "    print('--print-timeout')\n"
            "    sys.exit(0)\n"
            "if args == ['models']:\n"
            "    print('gemini-4-neon-medium   Neon Medium')\n"
            "    print('gemini-helium-high     Helium High')\n"
            "    print('gemini-4-neon-high     Neon High')\n"
            "    print('claude-sonnet-5-5-medium Sonnet')\n"
            "    print('gemini-4-neon-xhigh    Neon XHigh')\n"
            "    sys.exit(0)\n"
            "with open(rec, 'w', encoding='utf-8') as fh:\n"
            "    json.dump({'argv': args, 'depth': os.environ.get('HFY_TIER_DEPTH'), 'role': os.environ.get('HFY_TIER_ROLE')}, fh)\n"
            "print('PASS')\n",
            encoding="utf-8",
        )
        fake_agy.chmod(0o755)

        dispatch = str(REPO_ROOT / "targets" / "antigravity" / "tier-dispatch.sh")
        env = {
            **os.environ,
            "AGY_BIN": str(fake_agy),
            "HFY_MODELS_ENV": str(REPO_ROOT / "core" / "harness" / "models.agy.env"),
        }
        env.pop("HFY_TIER_DEPTH", None)

        p_val = subprocess.run(["bash", dispatch, "validate-models"], env=env, capture_output=True, text=True, timeout=15)
        assert p_val.returncode == 0, p_val.stderr
        assert "Verified models:" in p_val.stdout

        p_sc = subprocess.run(
            ["bash", dispatch, "scout", "--cwd", str(tmp_path), "--", "map repo"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_sc.returncode == 0, p_sc.stderr
        data = json.loads(rec.read_text(encoding="utf-8"))
        assert data["depth"] == "1" and data["role"] == "scout"
        assert "--print-timeout" in data["argv"]

        p_rec = subprocess.run(
            ["bash", dispatch, "scout", "--cwd", str(tmp_path), "--", "map"],
            env={**env, "HFY_TIER_DEPTH": "1"},
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_rec.returncode == 3


class TestOpenCodeTypeScriptPlugin:
    def test_opencode_ts_plugin_runtime_fail_closed(self, tmp_path):
        if REPO_ROOT is None:
            return
        node_bin = shutil.which("node")
        if not node_bin:
            pytest.skip("node not installed")

        # Verify node supports TypeScript execution (Node >= 22.6)
        probe = subprocess.run(
            [node_bin, "-e", "process.exit(parseInt(process.versions.node.split('.')[0], 10) >= 22 ? 0 : 1)"],
            capture_output=True,
            timeout=5,
        )
        if probe.returncode != 0:
            pytest.skip("node >= 22 required for native TypeScript execution")

        fake_xdg = tmp_path / "xdg"
        oc_root = fake_xdg / "opencode"
        (oc_root / "scripts").mkdir(parents=True)
        (oc_root / "harness").mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "core" / "scripts" / "global-harness-guard.py", oc_root / "scripts" / "global-harness-guard.py")
        shutil.copy2(
            REPO_ROOT / "core" / "harness" / "forbidden_attribution_patterns.txt",
            oc_root / "harness" / "forbidden_attribution_patterns.txt",
        )

        plugin_path = (REPO_ROOT / "targets" / "opencode" / "plugins" / "global-harness-guard.ts").resolve()
        harness_js = f"""
import {{ GlobalHarnessGuardPlugin }} from {json.dumps(plugin_path.as_uri())};
const hooks = await GlobalHarnessGuardPlugin();
const before = hooks["tool.execute.before"];

// 1. Benign bash allowed
await before({{ tool: "bash" }}, {{ args: {{ command: "git status" }} }});

// 2. Dangerous bash throws (fail-closed)
let denied = false;
try {{
  await before({{ tool: "bash" }}, {{ args: {{ command: "git commit --no-verify -m x" }} }});
}} catch (err) {{
  denied = String(err.message || err).includes("no-verify");
}}
if (!denied) {{
  console.error("Expected deny for git commit --no-verify");
  process.exit(1);
}}
console.log("OPENCODE_PLUGIN_OK");
"""
        env = {**os.environ, "XDG_CONFIG_HOME": str(fake_xdg)}
        env.pop("HFY_TIER_ROLE", None)
        proc = subprocess.run(
            [node_bin, "--input-type=module", "-e", harness_js],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
        assert "OPENCODE_PLUGIN_OK" in proc.stdout
