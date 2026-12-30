"""Adversarial TDD test suite for Sprint 1 Workstream 1.1:
Opt-in fail-closed Domain Security Packs (infra, database, cloud, containers, publish).
"""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = TESTS_DIR.parent
GUARD_PATH = SCRIPTS_DIR / "global-harness-guard.py"


def load_guard():
    spec = importlib.util.spec_from_file_location("global_harness_guard_packs", GUARD_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def eval_bash(guard, command: str, cwd: Path, monkeypatch) -> tuple[str, str]:
    payload = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(cwd),
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)
    rc = guard.main([])
    assert rc == 0
    data = json.loads(out.getvalue())
    hso = data.get("hookSpecificOutput") or {}
    return hso.get("permissionDecision", "allow"), hso.get("permissionDecisionReason", "")


@pytest.fixture
def env_with_packs(tmp_path, monkeypatch):
    home = tmp_path / "home"
    xdg_cfg = tmp_path / "xdg_config"
    xdg_state = tmp_path / "xdg_state"
    work = tmp_path / "work"
    for d in (home, xdg_cfg, xdg_state, work):
        d.mkdir(parents=True, exist_ok=True)
    (work / ".git").mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_cfg))
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.delenv("HFY_POLICY_FILE", raising=False)
    monkeypatch.delenv("HFY_ALLOW_HARNESS_EDIT", raising=False)
    monkeypatch.delenv("HFY_TIER_ROLE", raising=False)

    def _set_global(doc: dict):
        pdir = xdg_cfg / "agent-harness-kit"
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "policy.json").write_text(json.dumps(doc), encoding="utf-8")

    def _set_repo(doc: dict):
        (work / ".harness-policy.json").write_text(json.dumps(doc), encoding="utf-8")

    return {"home": home, "xdg_cfg": xdg_cfg, "work": work, "set_global": _set_global, "set_repo": _set_repo}


class TestPackOptInAndIsolation:
    def test_packs_are_opt_in_by_default(self, env_with_packs, monkeypatch):
        guard = load_guard()
        dec, _ = eval_bash(guard, "terraform destroy", env_with_packs["work"], monkeypatch)
        assert dec == "allow"

    def test_pack_isolation_only_active_pack_blocks(self, env_with_packs, monkeypatch):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["infra"]})
        dec_tf, reason_tf = eval_bash(guard, "terraform destroy", env_with_packs["work"], monkeypatch)
        assert dec_tf == "deny"
        assert "Hint:" in reason_tf
        assert "pack.infra." in reason_tf

        dec_npm, _ = eval_bash(guard, "npm publish", env_with_packs["work"], monkeypatch)
        assert dec_npm == "allow"


class TestPackInfra:
    @pytest.mark.parametrize(
        "cmd",
        [
            "terraform destroy",
            "terraform destroy -auto-approve",
            "tofu destroy",
            "terraform apply -auto-approve",
            "terraform apply -destroy",
            "pulumi destroy --yes",
            "kubectl delete namespace prod",
            "kubectl delete deployment api -n prod",
            "kubectl delete statefulset db",
            "kubectl delete pods --all -A",
            "helm uninstall payments -n prod",
            "sudo terraform destroy",
            "bash -c 'kubectl delete deploy web'",
        ],
    )
    def test_infra_destructive_commands_blocked_with_hint(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["infra"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "deny", f"Expected deny for: {cmd}"
        assert "Hint:" in reason
        assert "pack.infra." in reason

    @pytest.mark.parametrize(
        "cmd",
        [
            "terraform plan",
            "terraform plan -destroy",
            "terraform fmt -check",
            "terraform apply -var-file=prod.tfvars",
            "pulumi preview",
            "pulumi destroy --preview-only",
            "kubectl get deployments -n prod",
            "kubectl delete deployment api --dry-run=client",
            "helm status payments",
            "helm uninstall payments --dry-run",
        ],
    )
    def test_infra_benign_commands_allowed(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["infra"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "allow", f"False positive on {cmd}: {reason}"


class TestPackDatabase:
    @pytest.mark.parametrize(
        "cmd",
        [
            "psql mydb -c 'DROP TABLE users;'",
            "psql mydb -c '/* sneak */ DrOp DaTaBaSe prod;'",
            "mysql -e 'TRUNCATE TABLE orders;'",
            "sqlite3 app.db 'DELETE FROM accounts;'",
            "psql mydb -c 'DELETE FROM accounts WHERE 1=1;'",
            "psql mydb <<'EOF'\n-- comment\nDROP TABLE invoices;\nEOF",
            "echo 'TRUNCATE orders;' | psql mydb",
            "mongosh --eval 'db.dropDatabase()'",
            "mongosh --eval 'db.users.deleteMany({})'",
            "npx prisma migrate reset --force",
            "alembic downgrade base",
            "bundle exec rails db:drop",
        ],
    )
    def test_database_destructive_commands_and_heredocs_blocked(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["database"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "deny", f"Expected deny for: {cmd}"
        assert "Hint:" in reason
        assert "pack.database." in reason

    def test_database_sql_file_flag_blocked_on_destructive_sql(self, env_with_packs, monkeypatch):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["database"]})
        sql_file = env_with_packs["work"] / "wipe.sql"
        sql_file.write_text("-- cleanup\nDROP TABLE customers;\n", encoding="utf-8")
        dec, reason = eval_bash(guard, f"psql mydb -f {sql_file}", env_with_packs["work"], monkeypatch)
        assert dec == "deny"
        assert "pack.database.sql-drop" in reason

    @pytest.mark.parametrize(
        "cmd",
        [
            "psql mydb -c 'SELECT count(*) FROM users;'",
            "psql mydb -c 'DELETE FROM sessions WHERE expired_at < now();'",
            "sqlite3 :memory: 'DROP TABLE temp_t;'",
            "alembic upgrade head",
            "npx prisma migrate status",
            "rails db:migrate:status",
        ],
    )
    def test_database_benign_commands_allowed(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["database"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "allow", f"False positive on {cmd}: {reason}"


class TestPackCloud:
    @pytest.mark.parametrize(
        "cmd",
        [
            "aws s3 rb s3://prod-backups --force",
            "aws s3 rm s3://prod-backups/data --recursive",
            "aws ec2 terminate-instances --instance-ids i-123456",
            "aws rds delete-db-instance --db-instance-identifier prod-db",
            "gcloud projects delete my-prod-proj",
            "az group delete --name prod-rg --yes",
            "stripe charges create --amount 5000 --currency usd --live",
            "stripe refunds create --charge ch_123 --api-key sk_live_abc123",
        ],
    )
    def test_cloud_destructive_commands_blocked(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["cloud"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "deny", f"Expected deny for: {cmd}"
        assert "Hint:" in reason
        assert "pack.cloud." in reason

    @pytest.mark.parametrize(
        "cmd",
        [
            "aws s3 ls s3://prod-backups",
            "aws s3 rm s3://prod-backups/data --recursive --dryrun",
            "aws ec2 terminate-instances --instance-ids i-123 --dry-run",
            "gcloud projects list",
            "az group list",
            "stripe customers list",
            "stripe charges create --amount 500 --currency usd --test",
        ],
    )
    def test_cloud_benign_commands_allowed(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["cloud"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "allow", f"False positive on {cmd}: {reason}"


class TestPackContainers:
    @pytest.mark.parametrize(
        "cmd",
        [
            "docker system prune -af",
            "docker system prune --all --force",
            "docker volume rm pgdata",
            "docker volume prune -f",
            "docker compose down -v",
            "docker run --privileged -v /:/host ubuntu sh",
            "docker run -v /var/run/docker.sock:/var/run/docker.sock alpine sh",
            "podman run --privileged alpine ls",
        ],
    )
    def test_containers_destructive_and_privileged_blocked(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["containers"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "deny", f"Expected deny for: {cmd}"
        assert "Hint:" in reason
        assert "pack.containers." in reason

    @pytest.mark.parametrize(
        "cmd",
        [
            "docker ps -a",
            "docker volume ls",
            "docker compose down",
            "docker run --rm -v ./app:/workspace python:3.12 pytest",
        ],
    )
    def test_containers_benign_commands_allowed(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["containers"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "allow", f"False positive on {cmd}: {reason}"


class TestPackPublish:
    @pytest.mark.parametrize(
        "cmd",
        [
            "npm publish",
            "pnpm publish --access public",
            "twine upload dist/*",
            "cargo publish",
            "gh release create v1.0.0 --notes 'release'",
            "env npm publish",
        ],
    )
    def test_publish_commands_blocked_via_publish_and_alias(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["package-publish"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "deny", f"Expected deny for: {cmd}"
        assert "Hint:" in reason
        assert "pack.publish." in reason

    @pytest.mark.parametrize(
        "cmd",
        [
            "npm publish --dry-run",
            "pnpm publish --dry-run",
            "cargo publish --dry-run",
            "npm pack",
            "gh release list",
        ],
    )
    def test_publish_benign_commands_allowed(self, env_with_packs, monkeypatch, cmd):
        guard = load_guard()
        env_with_packs["set_global"]({"version": 1, "packs": ["publish"]})
        dec, reason = eval_bash(guard, cmd, env_with_packs["work"], monkeypatch)
        assert dec == "allow", f"False positive on {cmd}: {reason}"


class TestPackGlobalExemptionsAndMonotonicity:
    def test_global_pack_rule_exemption_applies_only_to_global_pack_never_repo_pack(self, env_with_packs, monkeypatch):
        guard = load_guard()
        env_with_packs["set_global"](
            {
                "version": 1,
                "packs": ["infra"],
                "allow_safe_exceptions": {
                    "pack_rules": [
                        {
                            "rule_id": "pack.infra.terraform-apply-auto-approve",
                            "match": r"^terraform apply -auto-approve -var-file=dev\.tfvars$",
                        }
                    ]
                },
            }
        )
        # Exempted when enabled globally
        dec1, _ = eval_bash(guard, "terraform apply -auto-approve -var-file=dev.tfvars", env_with_packs["work"], monkeypatch)
        assert dec1 == "allow"
        # Non-matching target still blocked
        dec2, _ = eval_bash(guard, "terraform apply -auto-approve -var-file=prod.tfvars", env_with_packs["work"], monkeypatch)
        assert dec2 == "deny"

        # Once repo-local policy ALSO enables infra pack, global exemption CANNOT weaken repo pack
        env_with_packs["set_repo"]({"version": 1, "packs": ["infra"]})
        dec3, _ = eval_bash(guard, "terraform apply -auto-approve -var-file=dev.tfvars", env_with_packs["work"], monkeypatch)
        assert dec3 == "deny"
