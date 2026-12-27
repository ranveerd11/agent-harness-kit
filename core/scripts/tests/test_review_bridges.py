"""Unit tests for Hallmark, OpenQodex, and Modern Web Guidance review bridges."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent.parent.parent if (TESTS_DIR.parent.parent.parent / "install.sh").is_file() else None


def _make_fake_reviewer_bin(tmp_path: Path, name: str, stdout_text: str = "ship\n- looks great\n") -> Path:
    fake = tmp_path / f"fake_{name}"
    fake.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '--help' in sys.argv:\n"
        "    print('--print-timeout')\n"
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
        # sloplint.mjs naming format: <page>-hero-desktop.png
        (shots / "index-hero-desktop.png").write_bytes(b"\x89PNG\r\n\x1a\n")

        fake_bin = _make_fake_reviewer_bin(tmp_path, "reviewer", "ship\n- crisp hero\n")

        for rel_script, env_var in [
            ("targets/claude-code/hallmark-claude-review.py", "CLAUDE_BIN"),
            ("targets/antigravity/hallmark-agy-review.py", "AGY_BIN"),
        ]:
            env = {
                **os.environ,
                "HOME": str(fake_home),
                env_var: str(fake_bin),
            }
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / rel_script),
                    "--stage",
                    "hero",
                    "--cwd",
                    str(proj),
                    "--target",
                    str(target_html),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert proc.returncode == 0, f"{rel_script}: {proc.stderr}"
            assert proc.stdout.splitlines()[0].strip() == "ship", f"{rel_script} returned: {proc.stdout}"
