# Phase 4 Sprint: Rust Sub-2ms Core, Safe Auto-Approve & 25+ Declarative Packs

- **Parent Strategy**: [Competitor Analysis & Product Strategy](../competitor_analysis.md)
- **Tracking Issue**: [#23](https://github.com/ranveerd11/agent-harness-kit/issues/23) (Workstreams: #19, #20, #21, #22)
- **Prerequisite**: [Phase 3 Sprint - Rebrand, Distribution Unblock & Surface Alignment](phase-3-rebrand-distribution-and-surface-alignment.md)
- **Target Window**: Weeks 3-6
- **Strategic Theme**: Execute **Option 2 (Single Static Rust Binary)** to slash Tier-0 cold-start latency from `46.1ms` (Python) to `<2ms`, introduce opt-in AST-verified safe read-only auto-approve to eliminate developer permission fatigue, scale Domain Security Packs from 5 to 25+ via a declarative schema, and eliminate all script duplication across `packages/`.

---

## Sprint Goals

1. Port the Tier-0 hot path to a single static Rust binary (`shearpin`) achieving **`<2ms` p95 cold-start latency** across macOS, Linux, and Windows while preserving 100% behavioral parity with all 152 Python tests and 50/50 adversarial benchmark cases.
2. Solve developer permission fatigue by shipping an opt-in **Safe Read-Only Auto-Approve** mode (`auto_approve_safe_reads: true`) using the POSIX/AST shell parser.
3. Refactor Domain Security Packs into a declarative, community-extensible TOML/JSON pack engine and expand coverage from **5 packs to 25+ packs**.
4. Eliminate the 11 duplicated Python scripts in `packages/fail-closed-agent-guard/scripts/` with a single-source-of-truth build and CI parity pipeline.

---

## Workstreams & Deliverables

### 4.1 Single Static Rust Binary (`rust/shearpin-core` & `rust/shearpin-cli`)
- Initialize a clean Cargo workspace (`rust/`) with zero network calls and minimal, audited crates (`serde`, `serde_json`, `toml`, `regex`, `sha2`, `hmac`, `fs2`, `clap`):
  - **Multi-Protocol Adapter**: Full parity for all 7 target protocols (`claude-code`, `antigravity`, `codex`, `opencode`, `grok-build` TUI + Desktop, `copilot`, `t3code`) plus `--check-cmd` and `--commit-msg`.
  - **Stateful POSIX Preprocessor & Single-Pass Lexer**: Port exact multi-line smuggling defense, mid-word `#` comment handling, CRLF/continuation stripping, wrapper unwrapping (`sudo`, `env`, `timeout`, `nice`, `nohup`, `exec`), recursive `-c` subshell inspection (depth 3), pipe-to-shell blocking, and fail-closed parse errors.
  - **Security Invariants**: Port secret-path blocking, harness self-protection across all 7 roots, mechanical read-only subagent RBAC (`HFY_TIER_DEPTH`/`HFY_TIER_ROLE`), monotonic policy loader, loop circuit breaker, `allow-once` nonce-HMAC verification, and SHA-256 hash-chained `audit.jsonl` writer (with `fs2` file locking).
  - **PostToolUse Secret Scrubber**: Port ReDoS-safe bounded regex redaction (guaranteed linear-time matching via Rust `regex` crate!) with fail-open guarantees.
- **Cross-Platform Build & Packaging Pipeline**:
  - Reserve and publish the `shearpin` crate on `crates.io` (moved from Phase 3 so the reservation coincides with the real Rust workspace).
  - Use `cargo-dist` to build signed static release binaries for `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, and `x86_64-pc-windows-msvc`.
  - Ship pre-built PyPI wheels via `maturin` (`bin` bindings) so `uvx shearpin` and `pipx install shearpin` execute the native Rust binary directly with zero Python interpreter overhead on hot hooks.
  - Ship platform-specific npm optional-dependency packages (`@shearpin/darwin-arm64`, `@shearpin/linux-x64`, etc.) for instant `npx shearpin`.
- **Differential Parity Gate**: Run the full 152-test suite and 50-case adversarial benchmark against the Rust binary in CI; enforce p95 cold-start latency `<2ms` on macOS/Linux runners.

### 4.2 Opt-In AST-Verified Safe Read-Only Auto-Approve Mode
- Inspired by developer adoption of permission-fatigue reducers (`Dippy`), add an opt-in policy section in `policy.toml` / `policy.yaml`:
  ```yaml
  auto_approve:
    enabled: false          # explicit opt-in; never enabled by default
    profile: "read-only"    # read-only | dev-test
    extra_allow_commands: []
  ```
- Implement a strict **fail-closed allowlist evaluator** on top of the Rust POSIX AST/lexer:
  - Only emits explicit allow (`permissionDecision: "allow"` on Claude Code / Copilot / Grok Build) when **every** pipeline segment is proven side-effect-free:
    - Zero output redirections (`>`, `>>`, `<>`), zero command substitutions (`$(...)`, backticks), zero `eval`/`exec`/`bash -c`, zero `xargs`, zero secret-path arguments, zero env mutations.
    - Matches strictly vetted read-only commands and subcommands (e.g., `git status`, `git diff`, `git log`, `git show`, `git branch --list`, `ls`, `pwd`, `cat`/`head`/`tail` on non-secret repo files, `rg`/`grep`/`fd`, `wc`, `jq`, and under `dev-test`: `pytest`, `cargo test|check|clippy`, `npm test`, `vitest`, `go test`).
  - Any unknown flag, write option (`sed -i`, `find -delete`, `find -exec`, `git checkout`, `git clean`), or parse ambiguity immediately falls back to normal harness prompt/deny behavior.
  - Record auto-approved decisions distinctly in `audit.jsonl` (`decision: "auto_allow"`).
- Add a dedicated adversarial test suite (`test_auto_approve_adversarial`) attempting to smuggle mutations inside read-only commands (`git log --output=...`, `find . -exec rm {} +`, `rg --pre=...`, `pytest -o ...`).

### 4.3 Declarative Domain Security Packs (5 -> 25+ Packs)
- Design a versioned, declarative pack schema (`packs/v1/*.toml`) compiled directly into the Rust binary (via `include_str!` / build-time compilation) while supporting user-installed local packs under `~/.config/shearpin/packs/` (strictly monotonic: packs can only add `deny`/`ask` rules).
- Keep specialized deep validators (SQL AST/heredoc/`-f` bounded file inspection, container mount-path canonicalization, Stripe live-key detection) as composable native matchers referenced by pack rules.
- Expand from 5 packs to **25+ high-signal production packs**:
  - **Cloud (6)**: `aws-s3`, `aws-compute-iam`, `aws-rds`, `gcp`, `azure`, `cloudflare-wrangler`
  - **PaaS & Hosting (3)**: `vercel`, `fly-io`, `supabase-neon`
  - **Infra & Orchestration (5)**: `terraform-opentofu`, `pulumi`, `kubernetes`, `helm`, `argocd`
  - **Databases & Migrations (6)**: `sql-core` (`psql`/`mysql`/`sqlite3`/`clickhouse`), `mongodb`, `redis`, `kafka`, `orm-migrations` (Prisma/Drizzle/Alembic/Rails/Django), `elasticsearch`
  - **Containers & Runtime (2)**: `docker-podman`, `systemd-host`
  - **VCS, CI & Publishing (4)**: `github-cli`, `gitlab-cli`, `package-publish` (`npm`/`pnpm`/`pypi`/`uv`/`cargo`/`brew`), `payments-stripe`
- Ship `shearpin packs list`, `shearpin packs explain <rule_id>`, and `shearpin packs test <pack.toml>` plus a **"Contribute a Pack in 20 Lines"** guide (`docs/contributing-packs.md`).

### 4.4 Single-Source-of-Truth Build Pipeline & Legacy Deduplication
- Remove manual duplication of the 11 Python scripts between `core/scripts/` and `packages/fail-closed-agent-guard/scripts/`.
- Generate `packages/fail-closed-agent-guard/` deterministically via a single build target (`make build-aaif`) that invokes the `shearpin` binary (with verified thin wrapper fallback) and assert zero drift in CI.
- Refactor `site/scripts/generate-golden.py` to generate differential golden test vectors directly from the Rust `shearpin` CLI so the web playground stays 100% locked to the production engine.

---

## Verification & Definition of Done

- [ ] Benchmark confirms Rust `shearpin` cold-start p95 latency **`<2ms`** (down from `46.1ms`) across `git status`, complex multi-line shell commands, and all 25+ packs enabled.
- [ ] Rust engine scores **`50/50`** on `benchmarks/run_benchmark.py` and passes all 152 migrated behavioral & security tests.
- [ ] Safe auto-approve adversarial suite passes with **0 false auto-approvals** across `find -exec`, `rg --pre`, `git -c`, redirections, subshells, and secret paths.
- [ ] All 25+ packs include positive block tests, benign false-positive tests, and actionable remediation hints.
- [ ] `cargo-dist`, `maturin` wheels, Homebrew, and npm platform packages build and pass smoke tests in CI across macOS, Linux, and Windows.
- [ ] Zero verbatim duplicated guard scripts remain in Git.

---

## Non-Goals (Deferred to Phase 5/6)

- Runtime MCP schema pinning and indirect prompt-injection inspection (Phase 5).
- Local web Control UI and ROI stats dashboard (Phase 5).
- Linux Landlock, credential-brokering proxy, and PowerShell parser (Phase 5).
- Hosted Team/Enterprise control plane and SOC 2 compliance exports (Phase 6).
