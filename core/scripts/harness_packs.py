#!/usr/bin/env python3
"""Opt-in fail-closed Domain Security Packs for agent-harness-kit.

Zero-dependency stdlib implementation of 5 opt-in security packs:
- pack:infra (Terraform/OpenTofu, Pulumi, kubectl/oc, Helm)
- pack:database (SQL CLI flags/heredocs/files, MongoDB, Prisma, Alembic, Rails)
- pack:cloud (AWS, GCP, Azure destructive ops, live Stripe CLI mutations)
- pack:containers (Docker/Podman prune, volume removal, privileged/host-root mounts)
- pack:publish (alias: package-publish; npm/pnpm/yarn/bun, twine/uv/poetry, cargo, gh release)

Note: Domain packs are bounded static heuristics layered over global-harness-guard.py's
POSIX shell parser. See docs/threat-model.md for explicit security boundaries.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
from typing import Any, Optional

HARNESS_SCHEMA_VERSION = "1.2.0"

KNOWN_PACKS = frozenset({"core", "infra", "database", "cloud", "containers", "publish"})
PACK_ALIASES = {"package-publish": "publish"}

MAX_INSPECT_BYTES = 16384
MAX_SQL_FILE_BYTES = 65536

RUNNER_PREFIXES = frozenset({"npx", "pnpx", "bunx"})
TWO_WORD_RUNNERS = {
    ("bundle", "exec"),
    ("poetry", "run"),
    ("uv", "run"),
    ("pipenv", "run"),
    ("pnpm", "exec"),
    ("yarn", "exec"),
}

DB_CLI_BINARIES = frozenset(
    {"psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "clickhouse-client", "cockroach"}
)
MONGO_CLI_BINARIES = frozenset({"mongosh", "mongo"})
K8S_CRITICAL_RESOURCES = frozenset(
    {
        "namespace",
        "namespaces",
        "ns",
        "deployment",
        "deployments",
        "deploy",
        "statefulset",
        "statefulsets",
        "sts",
        "daemonset",
        "daemonsets",
        "ds",
        "persistentvolume",
        "persistentvolumes",
        "pv",
        "persistentvolumeclaim",
        "persistentvolumeclaims",
        "pvc",
        "crd",
        "crds",
        "customresourcedefinition",
        "customresourcedefinitions",
        "clusterrole",
        "clusterroles",
        "clusterrolebinding",
        "clusterrolebindings",
        "ingress",
        "ingresses",
        "ing",
        "secret",
        "secrets",
        "service",
        "services",
        "svc",
    }
)

STRIPE_READ_ONLY_VERBS = frozenset(
    {"list", "get", "retrieve", "listen", "logs", "trigger", "login", "config", "version", "help", "status", "samples", "fixtures"}
)
STRIPE_MUTATING_VERBS = frozenset(
    {"create", "update", "delete", "del", "cancel", "capture", "confirm", "post", "put", "patch", "void", "pay", "finalize", "send"}
)
STRIPE_LIVE_KEY_RE = re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9_]+\b")
STRIPE_TEST_KEY_RE = re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9_]+\b")

SQL_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
SQL_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
SQL_DROP_RE = re.compile(r"\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b", re.IGNORECASE)
SQL_TRUNCATE_RE = re.compile(r"\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_\"`.]+\b", re.IGNORECASE)
SQL_DELETE_RE = re.compile(r"\bDELETE\s+FROM\s+[A-Za-z0-9_\"`.]+(?P<rest>[\s\S]*)", re.IGNORECASE)
SQL_TAUTOLOGY_WHERE_RE = re.compile(
    r"^\s*WHERE\s+(?:1\s*=\s*1|true|'1'\s*=\s*'1'|\"1\"\s*=\s*\"1\")\s*$",
    re.IGNORECASE,
)

MONGO_DESTRUCTIVE_RE = re.compile(
    r"\.\s*(?:dropDatabase\s*\(\s*\)|drop\s*\(\s*\)|deleteMany\s*\(\s*\{\s*\}\s*\)|remove\s*\(\s*\{\s*\}\s*\))",
    re.IGNORECASE,
)

HEREDOC_START_RE = re.compile(r"<<-?\s*(?:'([^'\n]{1,64})'|\"([^\"\n]{1,64})\"|([A-Za-z_][A-Za-z0-9_]{0,63}))")
SENSITIVE_CONTAINER_HOST_MOUNTS = frozenset(
    {"/", "/etc", "/root", "/proc", "/sys", "/dev", "/var/run/docker.sock", "/run/docker.sock", "/boot"}
)


def canonicalize_pack_name(raw_name: str) -> Optional[str]:
    norm = raw_name.strip().lower()
    if norm in PACK_ALIASES:
        norm = PACK_ALIASES[norm]
    if norm in KNOWN_PACKS:
        return norm
    return None


def _unwrap_runner_prefix(argv: list[str]) -> list[str]:
    tokens = list(argv)
    while len(tokens) >= 2:
        head = Path(tokens[0]).name
        if head in RUNNER_PREFIXES:
            idx = 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                idx += 1
            if idx < len(tokens):
                tokens = tokens[idx:]
                continue
        if len(tokens) >= 3 and (head, tokens[1]) in TWO_WORD_RUNNERS:
            tokens = tokens[2:]
            continue
        break
    return tokens


def _has_help_flag(tokens: list[str]) -> bool:
    return any(t in {"-h", "--help"} for t in tokens[1:])


def _has_dry_run_flag(tokens: list[str]) -> bool:
    for t in tokens[1:]:
        if t in {"--dry-run", "--dryrun", "--preview-only"} or t.startswith("--dry-run="):
            if t == "--dry-run=none" or t == "--dry-run=false":
                continue
            return True
    return False


def _format_block(rule_id: str, summary: str, hint: str) -> str:
    return f"[{rule_id}] {summary} Hint: {hint}"


def _extract_heredoc_bodies(raw_command: str) -> tuple[list[str], bool]:
    """Extract bounded heredoc bodies from raw_command. Returns (bodies, exceeded_cap)."""
    if "<<" not in raw_command:
        return [], False
    if len(raw_command) > MAX_INSPECT_BYTES * 2:
        return [], True
    bodies: list[str] = []
    lines = raw_command.replace("\r\n", "\n").split("\n")
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        m = HEREDOC_START_RE.search(line)
        if not m:
            idx += 1
            continue
        delim = m.group(1) or m.group(2) or m.group(3)
        idx += 1
        buf: list[str] = []
        total = 0
        while idx < len(lines):
            cur = lines[idx]
            if cur.strip() == delim:
                idx += 1
                break
            total += len(cur) + 1
            if total > MAX_INSPECT_BYTES:
                return bodies, True
            buf.append(cur)
            idx += 1
        if buf:
            bodies.append("\n".join(buf))
    return bodies, False


def _check_sql_text(sql_text: str) -> Optional[tuple[str, str, str]]:
    if len(sql_text) > MAX_SQL_FILE_BYTES:
        return (
            "pack.database.sql-oversized",
            "SQL payload exceeds bounded inspection size limit; failing closed.",
            "Split or review the SQL script manually outside the agent session.",
        )
    cleaned = SQL_BLOCK_COMMENT_RE.sub(" ", sql_text)
    cleaned = SQL_LINE_COMMENT_RE.sub(" ", cleaned)
    for stmt in cleaned.split(";"):
        s = stmt.strip()
        if not s:
            continue
        if SQL_DROP_RE.search(s):
            return (
                "pack.database.sql-drop",
                "Destructive SQL DROP statement is blocked by pack:database.",
                "Inspect schema objects with SELECT/\\d first, or run destructive migrations manually.",
            )
        if SQL_TRUNCATE_RE.search(s):
            return (
                "pack.database.sql-truncate",
                "Destructive SQL TRUNCATE statement is blocked by pack:database.",
                "Use a scoped DELETE with an explicit WHERE filter or run TRUNCATE manually.",
            )
        m_del = SQL_DELETE_RE.search(s)
        if m_del:
            rest = m_del.group("rest").strip()
            if not re.search(r"\bWHERE\b", rest, re.IGNORECASE) or SQL_TAUTOLOGY_WHERE_RE.match(rest):
                return (
                    "pack.database.sql-unfiltered-delete",
                    "Unfiltered SQL DELETE FROM (missing or tautological WHERE clause) is blocked by pack:database.",
                    "Add a specific WHERE filter (e.g. WHERE id = ...) or run a SELECT preview first.",
                )
    return None


def _read_bounded_sql_file(path_str: str, base_cwd: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    raw_p = Path(path_str).expanduser()
    if not raw_p.is_absolute() and base_cwd:
        raw_p = Path(base_cwd) / raw_p
    try:
        st = os.lstat(raw_p)
    except OSError:
        return None, None
    if stat.S_ISLNK(st.st_mode):
        return None, "Refusing to inspect symlinked SQL file in pack:database; failing closed."
    if not stat.S_ISREG(st.st_mode):
        return None, None
    if st.st_size > MAX_SQL_FILE_BYTES:
        return None, f"SQL file '{path_str}' exceeds {MAX_SQL_FILE_BYTES}-byte inspection limit; failing closed."
    try:
        return raw_p.read_text(encoding="utf-8", errors="ignore"), None
    except OSError:
        return None, f"Unable to read SQL file '{path_str}' for inspection; failing closed."


def _check_pack_infra(tokens: list[str]) -> Optional[tuple[str, str, str]]:
    binary = Path(tokens[0]).name
    if _has_help_flag(tokens):
        return None
    non_flags = [t for t in tokens[1:] if not t.startswith("-")]
    sub = non_flags[0] if non_flags else ""

    if binary in {"terraform", "tofu"}:
        if sub == "destroy":
            return (
                "pack.infra.terraform-destroy",
                f"Destructive '{binary} destroy' is blocked by pack:infra.",
                f"Run '{binary} plan -destroy' to review changes first, or execute destruction manually.",
            )
        if sub == "apply":
            if any(t in {"-destroy", "--destroy"} for t in tokens[1:]):
                return (
                    "pack.infra.terraform-destroy",
                    f"Destructive '{binary} apply -destroy' is blocked by pack:infra.",
                    f"Run '{binary} plan -destroy' to review changes first, or execute destruction manually.",
                )
            if any(t in {"-auto-approve", "--auto-approve"} or t.startswith("--auto-approve=true") for t in tokens[1:]):
                return (
                    "pack.infra.terraform-apply-auto-approve",
                    f"Unattended '{binary} apply -auto-approve' is blocked by pack:infra.",
                    f"Run '{binary} plan' and apply interactively, or configure a scoped global pack_rules exemption for dev.",
                )

    if binary == "pulumi" and sub == "destroy":
        if _has_dry_run_flag(tokens):
            return None
        return (
            "pack.infra.pulumi-destroy",
            "Destructive 'pulumi destroy' is blocked by pack:infra.",
            "Run 'pulumi preview' to inspect changes first, or execute 'pulumi destroy' manually.",
        )

    if binary in {"kubectl", "oc"} and sub == "delete":
        if _has_dry_run_flag(tokens):
            return None
        has_all = any(t in {"--all", "--all-namespaces", "-A"} for t in tokens[1:])
        res_targets = [t.split("/", 1)[0].lower() for t in non_flags[1:]]
        if has_all or any(r in K8S_CRITICAL_RESOURCES for r in res_targets):
            return (
                "pack.infra.kubectl-delete-critical",
                f"Destructive '{binary} delete' on critical or cluster-wide resources is blocked by pack:infra.",
                f"Preview with '--dry-run=client' or inspect with '{binary} get' before deleting manually.",
            )

    if binary == "helm" and sub in {"uninstall", "delete", "del"}:
        if _has_dry_run_flag(tokens):
            return None
        return (
            "pack.infra.helm-uninstall",
            f"Destructive 'helm {sub}' is blocked by pack:infra.",
            "Run 'helm uninstall --dry-run' or 'helm status' first, then execute uninstall manually.",
        )

    return None


def _check_pack_database(
    tokens: list[str], raw_command: str, base_cwd: Optional[str]
) -> Optional[tuple[str, str, str]]:
    binary = Path(tokens[0]).name
    if _has_help_flag(tokens):
        return None
    non_flags = [t for t in tokens[1:] if not t.startswith("-")]

    if binary in DB_CLI_BINARIES:
        if binary == "sqlite3" and ":memory:" in tokens[1:]:
            return None
        sql_candidates: list[str] = []
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-c", "--command", "-e", "--execute", "-q", "-Q"} and idx + 1 < len(tokens):
                sql_candidates.append(tokens[idx + 1])
                idx += 2
                continue
            if tok.startswith(("--command=", "--execute=")):
                sql_candidates.append(tok.split("=", 1)[1])
                idx += 1
                continue
            if tok in {"-f", "--file"} and idx + 1 < len(tokens):
                f_text, f_err = _read_bounded_sql_file(tokens[idx + 1], base_cwd)
                if f_err:
                    return (
                        "pack.database.sql-file-error",
                        f_err,
                        "Review the SQL file directly and execute manually if intended.",
                    )
                if f_text:
                    sql_candidates.append(f_text)
                idx += 2
                continue
            if tok.startswith("--file="):
                f_text, f_err = _read_bounded_sql_file(tok.split("=", 1)[1], base_cwd)
                if f_err:
                    return (
                        "pack.database.sql-file-error",
                        f_err,
                        "Review the SQL file directly and execute manually if intended.",
                    )
                if f_text:
                    sql_candidates.append(f_text)
                idx += 1
                continue
            idx += 1

        if binary == "sqlite3" and len(non_flags) >= 2:
            sql_candidates.extend(non_flags[1:])

        bodies, exceeded = _extract_heredoc_bodies(raw_command)
        if exceeded:
            return (
                "pack.database.heredoc-oversized",
                "Oversized database heredoc exceeds bounded inspection limit; failing closed.",
                "Review the SQL payload manually outside the agent session.",
            )
        sql_candidates.extend(bodies)

        for candidate in sql_candidates:
            hit = _check_sql_text(candidate)
            if hit:
                return hit

    if binary in MONGO_CLI_BINARIES:
        snippets: list[str] = []
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"--eval", "-e"} and idx + 1 < len(tokens):
                snippets.append(tokens[idx + 1])
                idx += 2
                continue
            if tok.startswith("--eval="):
                snippets.append(tok.split("=", 1)[1])
                idx += 1
                continue
            idx += 1
        bodies, exceeded = _extract_heredoc_bodies(raw_command)
        if exceeded:
            return (
                "pack.database.heredoc-oversized",
                "Oversized mongosh heredoc exceeds bounded inspection limit; failing closed.",
                "Review the MongoDB script manually outside the agent session.",
            )
        snippets.extend(bodies)
        for snip in snippets:
            if MONGO_DESTRUCTIVE_RE.search(snip):
                return (
                    "pack.database.mongo-drop-or-wipe",
                    "Destructive MongoDB drop/wipe operation is blocked by pack:database.",
                    "Use a filtered deleteMany({...}) query or run collection/database drops manually.",
                )

    if binary == "prisma":
        if len(non_flags) >= 2 and non_flags[0] == "migrate" and non_flags[1] == "reset":
            return (
                "pack.database.prisma-migrate-reset",
                "Destructive 'prisma migrate reset' is blocked by pack:database.",
                "Inspect migration state with 'prisma migrate status' or apply forward migrations instead.",
            )
        if len(non_flags) >= 2 and non_flags[0] == "db" and non_flags[1] == "push" and "--force-reset" in tokens[1:]:
            return (
                "pack.database.prisma-migrate-reset",
                "Destructive 'prisma db push --force-reset' is blocked by pack:database.",
                "Run 'prisma db push' without '--force-reset' or create a proper migration.",
            )

    if binary == "alembic":
        if len(non_flags) >= 2 and non_flags[0] == "downgrade" and non_flags[1].lower() == "base":
            return (
                "pack.database.alembic-downgrade-base",
                "Destructive 'alembic downgrade base' is blocked by pack:database.",
                "Downgrade one revision at a time ('alembic downgrade -1') or run full rollback manually.",
            )

    if binary in {"rails", "rake"}:
        if any(t in {"db:drop", "db:reset", "db:purge", "db:schema:load"} for t in non_flags):
            return (
                "pack.database.rails-db-drop",
                f"Destructive '{binary}' database wipe task is blocked by pack:database.",
                "Check status with 'rails db:migrate:status' or run database drops manually.",
            )

    return None


def _check_pack_cloud(tokens: list[str]) -> Optional[tuple[str, str, str]]:
    binary = Path(tokens[0]).name
    if _has_help_flag(tokens):
        return None
    non_flags = [t for t in tokens[1:] if not t.startswith("-")]
    if _has_dry_run_flag(tokens):
        return None

    if binary == "aws" and len(non_flags) >= 2:
        svc, action = non_flags[0], non_flags[1]
        if svc == "s3" and action == "rb" and "--force" in tokens[1:]:
            return (
                "pack.cloud.aws-s3-destructive",
                "Destructive 'aws s3 rb --force' is blocked by pack:cloud.",
                "List objects with 'aws s3 ls' first, or delete the bucket manually outside the agent.",
            )
        if svc == "s3" and action == "rm" and "--recursive" in tokens[1:]:
            return (
                "pack.cloud.aws-s3-destructive",
                "Recursive 'aws s3 rm --recursive' is blocked by pack:cloud.",
                "Preview affected objects with '--dryrun' first, or remove objects manually.",
            )
        if svc == "s3api" and action == "delete-bucket":
            return (
                "pack.cloud.aws-s3-destructive",
                "Destructive 'aws s3api delete-bucket' is blocked by pack:cloud.",
                "Inspect bucket contents first and perform bucket deletion manually.",
            )
        if svc == "ec2" and action == "terminate-instances":
            return (
                "pack.cloud.aws-ec2-terminate",
                "Destructive 'aws ec2 terminate-instances' is blocked by pack:cloud.",
                "Verify instance IDs with '--dry-run' or 'describe-instances', then terminate manually.",
            )
        if svc == "rds" and action in {"delete-db-instance", "delete-db-cluster"}:
            return (
                "pack.cloud.aws-rds-delete",
                f"Destructive 'aws rds {action}' is blocked by pack:cloud.",
                "Verify snapshots and run RDS deletion manually outside the agent session.",
            )

    if binary == "gcloud" and len(non_flags) >= 2:
        if non_flags[:2] == ["projects", "delete"]:
            return (
                "pack.cloud.gcloud-project-delete",
                "Destructive 'gcloud projects delete' is blocked by pack:cloud.",
                "Inspect the project with 'gcloud projects describe' and delete manually if intended.",
            )
        if len(non_flags) >= 3 and non_flags[:3] in (
            ["sql", "instances", "delete"],
            ["container", "clusters", "delete"],
        ):
            return (
                "pack.cloud.gcloud-project-delete",
                f"Destructive 'gcloud {' '.join(non_flags[:3])}' is blocked by pack:cloud.",
                "Inspect the resource first and perform cloud deletion manually.",
            )

    if binary == "gsutil" and "rm" in non_flags and any(t in {"-r", "-R", "-rf"} for t in tokens[1:]):
        return (
            "pack.cloud.gcloud-project-delete",
            "Recursive 'gsutil rm -r' is blocked by pack:cloud.",
            "List objects with 'gsutil ls' first and perform recursive bucket deletion manually.",
        )

    if binary == "az" and len(non_flags) >= 2:
        if non_flags[:2] == ["group", "delete"] or non_flags[:2] == ["aks", "delete"] or (
            len(non_flags) >= 3 and non_flags[:3] == ["storage", "account", "delete"]
        ):
            return (
                "pack.cloud.az-group-delete",
                f"Destructive 'az {' '.join(non_flags[:2])}' is blocked by pack:cloud.",
                "Inspect Azure resources with 'az group show' / 'list' and delete manually.",
            )

    if binary == "stripe":
        joined = " ".join(tokens[1:])
        if any(v in non_flags for v in STRIPE_READ_ONLY_VERBS) and not any(v in non_flags for v in STRIPE_MUTATING_VERBS):
            return None
        has_test_flag = any(t in {"--test", "--test-mode"} for t in tokens[1:]) or bool(STRIPE_TEST_KEY_RE.search(joined))
        has_live_signal = "--live" in tokens[1:] or bool(STRIPE_LIVE_KEY_RE.search(joined))
        is_mutating = any(v in non_flags for v in STRIPE_MUTATING_VERBS)
        if has_live_signal or (is_mutating and not has_test_flag):
            return (
                "pack.cloud.stripe-live-mutation",
                "Live-mode or unverified mutating 'stripe' CLI call is blocked by pack:cloud.",
                "Pass '--test' (and test-mode keys) for sandbox calls, or execute live payment mutations manually.",
            )

    return None


def _is_dangerous_bind_mount(spec: str) -> bool:
    if spec.startswith("source=") or ",source=" in spec or ",src=" in spec or spec.startswith("src="):
        for part in spec.split(","):
            if part.startswith(("source=", "src=")):
                host = part.split("=", 1)[1].rstrip("/") or "/"
                return host in SENSITIVE_CONTAINER_HOST_MOUNTS
        return False
    if ":" in spec:
        host = spec.split(":", 1)[0].rstrip("/") or "/"
        return host in SENSITIVE_CONTAINER_HOST_MOUNTS
    return False


def _check_pack_containers(tokens: list[str]) -> Optional[tuple[str, str, str]]:
    binary = Path(tokens[0]).name
    if binary not in {"docker", "podman"} or _has_help_flag(tokens):
        return None
    non_flags = [t for t in tokens[1:] if not t.startswith("-")]
    if len(non_flags) >= 2 and non_flags[:2] == ["system", "prune"]:
        if any(
            t in {"-a", "--all", "-f", "--force", "--volumes"}
            or (t.startswith("-") and not t.startswith("--") and ("a" in t[1:] or "f" in t[1:]))
            for t in tokens[1:]
        ):
            return (
                "pack.containers.docker-system-prune",
                f"Destructive '{binary} system prune' is blocked by pack:containers.",
                f"Inspect disk usage with '{binary} system df' or prune specific dangling images manually.",
            )

    if len(non_flags) >= 2 and non_flags[:2] in (["volume", "rm"], ["volume", "remove"], ["volume", "prune"]):
        return (
            "pack.containers.docker-volume-rm",
            f"Destructive '{binary} volume {non_flags[1]}' is blocked by pack:containers.",
            f"List volumes with '{binary} volume ls' and verify backups before removing volumes manually.",
        )

    if len(non_flags) >= 2 and non_flags[:2] == ["compose", "down"]:
        if any(t in {"-v", "--volumes"} for t in tokens[1:]):
            return (
                "pack.containers.docker-volume-rm",
                f"Destructive '{binary} compose down -v' removes persistent volumes and is blocked by pack:containers.",
                f"Run '{binary} compose down' without '-v'/'--volumes' to preserve volume data.",
            )

    if non_flags and non_flags[0] == "run":
        if "--privileged" in tokens[1:]:
            return (
                "pack.containers.docker-privileged-host-mount",
                f"Privileged '{binary} run --privileged' is blocked by pack:containers.",
                "Drop '--privileged' and grant only the minimal Linux capability required.",
            )
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"-v", "--volume", "--mount"} and idx + 1 < len(tokens):
                if _is_dangerous_bind_mount(tokens[idx + 1]):
                    return (
                        "pack.containers.docker-privileged-host-mount",
                        f"Sensitive host bind mount ('{tokens[idx + 1]}') in '{binary} run' is blocked by pack:containers.",
                        "Mount only the project workspace directory instead of host root or Docker socket.",
                    )
                idx += 2
                continue
            if tok.startswith(("--volume=", "--mount=")):
                val = tok.split("=", 1)[1]
                if _is_dangerous_bind_mount(val):
                    return (
                        "pack.containers.docker-privileged-host-mount",
                        f"Sensitive host bind mount ('{val}') in '{binary} run' is blocked by pack:containers.",
                        "Mount only the project workspace directory instead of host root or Docker socket.",
                    )
            idx += 1

    return None


def _check_pack_publish(tokens: list[str]) -> Optional[tuple[str, str, str]]:
    binary = Path(tokens[0]).name
    if _has_help_flag(tokens) or _has_dry_run_flag(tokens):
        return None
    non_flags = [t for t in tokens[1:] if not t.startswith("-")]
    sub = non_flags[0] if non_flags else ""

    if binary in {"npm", "pnpm", "yarn", "bun"} and sub == "publish":
        return (
            "pack.publish.npm-publish",
            f"Public package release '{binary} publish' is blocked by pack:publish.",
            f"Verify package contents with '{binary} publish --dry-run' or 'npm pack', then publish manually.",
        )

    if (binary == "twine" and sub == "upload") or (binary in {"uv", "poetry", "flit"} and sub == "publish"):
        return (
            "pack.publish.twine-upload",
            f"Public Python package publish '{binary} {sub}' is blocked by pack:publish.",
            "Build and inspect artifacts locally (or pass '--dry-run'), then upload manually.",
        )

    if binary == "cargo" and sub == "publish":
        return (
            "pack.publish.cargo-publish",
            "Public crate release 'cargo publish' is blocked by pack:publish.",
            "Verify packaging with 'cargo publish --dry-run' or 'cargo package --list', then publish manually.",
        )

    if binary == "gh" and len(non_flags) >= 2 and non_flags[:2] == ["release", "create"]:
        return (
            "pack.publish.gh-release-create",
            "Public GitHub release creation 'gh release create' is blocked by pack:publish.",
            "Prepare release notes locally and run 'gh release create' manually after review.",
        )

    return None


def _apply_exemption(
    pack_name: str,
    rule_id: str,
    summary: str,
    hint: str,
    norm_seg: str,
    *,
    repo_packs: frozenset[str],
    allow_pack_rules: tuple[tuple[str, Any], ...],
) -> tuple[str, str, str, Optional[str]]:
    # Global exemptions may NEVER weaken a pack enabled by repo-local policy.
    if pack_name not in repo_packs and allow_pack_rules:
        for exc_rule_id, pat in allow_pack_rules:
            if exc_rule_id == rule_id and pat.fullmatch(norm_seg):
                return "allow", rule_id, "", "global"
    return "deny", rule_id, _format_block(rule_id, summary, hint), None


def evaluate_segment(
    argv: list[str],
    norm_seg: str,
    *,
    raw_command: str = "",
    active_packs: frozenset[str],
    global_packs: frozenset[str],
    repo_packs: frozenset[str],
    allow_pack_rules: tuple[tuple[str, Any], ...] = (),
    base_cwd: Optional[str] = None,
) -> tuple[str, str, str, Optional[str]]:
    """Evaluate active domain security packs on a single unwrapped command segment.

    Returns (decision, rule_id, reason, exempted_by).
    """
    _ = global_packs
    if not argv:
        return "allow", "", "", None
    tokens = _unwrap_runner_prefix(argv)
    if not tokens:
        return "allow", "", "", None

    checks = (
        ("infra", lambda: _check_pack_infra(tokens)),
        ("database", lambda: _check_pack_database(tokens, raw_command, base_cwd)),
        ("cloud", lambda: _check_pack_cloud(tokens)),
        ("containers", lambda: _check_pack_containers(tokens)),
        ("publish", lambda: _check_pack_publish(tokens)),
    )
    for pack_name, fn in checks:
        if pack_name not in active_packs:
            continue
        hit = fn()
        if hit is not None:
            rule_id, summary, hint = hit
            return _apply_exemption(
                pack_name,
                rule_id,
                summary,
                hint,
                norm_seg,
                repo_packs=repo_packs,
                allow_pack_rules=allow_pack_rules,
            )
    return "allow", "", "", None


def evaluate_pipeline(
    pipeline: list[list[str]],
    *,
    raw_command: str = "",
    active_packs: frozenset[str],
    global_packs: frozenset[str],
    repo_packs: frozenset[str],
    allow_pack_rules: tuple[tuple[str, Any], ...] = (),
    base_cwd: Optional[str] = None,
) -> tuple[str, str, str, Optional[str]]:
    """Inspect piped payloads feeding domain CLIs (e.g., echo 'DROP TABLE ...' | psql)."""
    _ = (global_packs, base_cwd)
    if "database" not in active_packs or len(pipeline) < 2:
        return "allow", "", "", None

    downstream_bins = [Path(_unwrap_runner_prefix(st)[0]).name for st in pipeline[1:] if _unwrap_runner_prefix(st)]
    has_db_sink = any(b in DB_CLI_BINARIES for b in downstream_bins)
    has_mongo_sink = any(b in MONGO_CLI_BINARIES for b in downstream_bins)
    if not has_db_sink and not has_mongo_sink:
        return "allow", "", "", None

    # Allow sqlite3 :memory: pipelines
    if all(b == "sqlite3" for b in downstream_bins) and any(":memory:" in st for st in pipeline[1:]):
        return "allow", "", "", None

    upstream_chunks: list[str] = []
    for st in pipeline[:-1]:
        if not st:
            continue
        head = Path(st[0]).name
        if head in {"echo", "printf"}:
            upstream_chunks.append(" ".join(st[1:]))
    bodies, exceeded = _extract_heredoc_bodies(raw_command)
    if exceeded:
        return (
            "deny",
            "pack.database.heredoc-oversized",
            _format_block(
                "pack.database.heredoc-oversized",
                "Oversized piped database heredoc exceeds bounded inspection limit; failing closed.",
                "Review the SQL payload manually outside the agent session.",
            ),
            None,
        )
    upstream_chunks.extend(bodies)

    norm_pipe = " | ".join(" ".join(st) for st in pipeline)
    for chunk in upstream_chunks:
        if has_db_sink:
            hit = _check_sql_text(chunk)
            if hit:
                rule_id, summary, hint = hit
                return _apply_exemption(
                    "database",
                    rule_id,
                    summary,
                    hint,
                    norm_pipe,
                    repo_packs=repo_packs,
                    allow_pack_rules=allow_pack_rules,
                )
        if has_mongo_sink and MONGO_DESTRUCTIVE_RE.search(chunk):
            return _apply_exemption(
                "database",
                "pack.database.mongo-drop-or-wipe",
                "Destructive piped MongoDB drop/wipe operation is blocked by pack:database.",
                "Use a filtered deleteMany({...}) query or run database drops manually.",
                norm_pipe,
                repo_packs=repo_packs,
                allow_pack_rules=allow_pack_rules,
            )
    return "allow", "", "", None
