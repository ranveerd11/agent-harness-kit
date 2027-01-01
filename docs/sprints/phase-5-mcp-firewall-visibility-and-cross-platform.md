# Phase 5 Sprint: Runtime MCP Firewall, Local UI/Stats, Landlock & Windows Native

- **Parent Strategy**: [Competitor Analysis & Product Strategy](../competitor_analysis.md)
- **Tracking Issue**: [#28](https://github.com/ranveerd11/agent-harness-kit/issues/28) (Workstreams: #24, #25, #26, #27)
- **Prerequisite**: [Phase 4 Sprint - Rust Sub-2ms Core, Safe Auto-Approve & 25+ Declarative Packs](phase-4-rust-engine-auto-approve-and-packs.md)
- **Target Window**: Weeks 7-12
- **Strategic Theme**: Capture the highest-urgency 2026-2027 enterprise and developer demand vectors: runtime MCP tool-poisoning defense, visible ROI telemetry and local Control UI, kernel-native Linux Landlock + credential-amnesia brokering, and native Windows/PowerShell + 10-harness coverage.

---

## Sprint Goals

1. Close the enterprise MCP attack surface with **runtime MCP schema pinning (rug-pull detection)**, **per-tool MCP RBAC**, **`shearpin scan --skills`**, and lightweight `PostToolUse` indirect prompt-injection detection.
2. Turn invisible guardrails into a daily-loved, screenshot-worthy developer experience via **`shearpin stats`** (ROI & savings summary) and **`shearpin ui`** (localhost-only Control UI dashboard).
3. Harden OS sandboxing with native **Linux Landlock LSM** support and an optional **credential-amnesia egress proxy** so live secrets never enter the agent's environment.
4. Unlock corporate Windows developer fleets with **native Windows / PowerShell guard & CLI support** and expand cross-agent coverage to **10+ harnesses** (adding Windsurf, Cline/Roo Code, and Zed).

---

## Workstreams & Deliverables

### 5.1 Runtime MCP Firewall & Skill Supply-Chain Defense
- **MCP Schema Pinning (`.shearpin-mcp.lock`)**:
  - Add `shearpin mcp lock` to introspect configured MCP servers and pin SHA-256 hashes of every server's command/URL, tool names, tool descriptions, and JSON parameter schemas.
  - Enforce schema verification before MCP tool execution (or on session start / `PreToolUse`), failing closed if an MCP server silently mutates a tool description (classic tool-poisoning / rug-pull attack).
- **Per-Tool MCP RBAC in `policy.toml` / `policy.yaml`**:
  - Support declarative server and tool allow/deny rules (e.g., `mcp.github.allow = ["get_issue", "list_pull_requests"]`, `mcp.github.deny = ["delete_repository", "merge_pull_request"]`) enforced uniformly across Claude Code, Antigravity, Codex, OpenCode, Grok Build, and Copilot.
- **Installed Skill Auditor (`shearpin scan --skills`)**:
  - Scan `~/.claude/skills/`, `~/.agents/skills/`, `.github/`, and project `SKILL.md` bundles for hidden BiDi/zero-width Unicode, imperative injection patterns, unpinned `curl | sh` / `npx` instructions, and unauthorized outbound URLs, outputting human + SARIF 2.1.0 reports.
- **Lightweight `PostToolUse` Indirect Prompt-Injection Scanner**:
  - Add fast deterministic heuristic + pattern scanning on fetched web content, GitHub issues/PRs, and MCP tool responses to detect hidden instruction-hijacking directives and flag/tag untrusted outputs before they enter the next turn.

### 5.2 Local Visibility Dashboard & Value-Saved Telemetry (`shearpin stats` / `shearpin ui`)
- **`shearpin stats [--since 7d|30d|all]` (Terminal ROI Summary)**:
  - Render a clean, ANSI-formatted, screenshot-friendly summary derived locally from `audit.jsonl` (zero cloud telemetry):
    - Total tool calls guarded, catastrophic blocks prevented (grouped by rule/pack), secrets redacted, runaway loops halted, auto-approved safe reads (clicks saved!), p50/p95 guard latency, estimated tokens & dollars saved by loop breaker + tiered scouts, and hash-chain verification badge.
- **`shearpin ui [--port 4747]` (Localhost-Only Control UI)**:
  - Embed a lightweight static web UI served strictly on `127.0.0.1` with per-launch CSRF token (no external network requests):
    - **Live Audit Stream**: Real-time tail of `audit.jsonl` with rule badges, redacted previews, and chain verification status.
    - **Multi-Harness Posture Matrix**: Green/amber/red drift status across all installed harnesses (reusing SHA-256 manifest checks).
    - **Interactive Break-Glass & Undo Panel**: View active `allow-once` challenges, inspect shadow-Git `undo` snapshot diffs, and toggle opt-in Domain Packs cleanly.

### 5.3 Linux Landlock LSM & Credential-Amnesia Egress Proxy
- **Native Linux Landlock Backend**:
  - Implement Landlock ABI v1-v5 filesystem + TCP port restriction directly in Rust (`shearpin sandbox`) as the zero-privilege default on Linux kernels >= 5.13, falling back cleanly to `bubblewrap` (`bwrap`) or `srt`.
  - Eliminates Ubuntu 24.04+ unprivileged user-namespace AppArmor restrictions and works seamlessly inside unprivileged Docker/CI containers.
- **Optional Credential-Amnesia Local Egress Proxy**:
  - Inspired by `nono` and Anthropic `srt`, add an opt-in local HTTP/HTTPS forward proxy inside `shearpin sandbox --credential-proxy`:
    - Strips raw secret env vars (`GITHUB_TOKEN`, `NPM_TOKEN`, `OPENAI_API_KEY`, etc.) from the agent child process (injecting opaque placeholder tokens instead).
    - Replaces placeholders with real credentials *only on the wire* when the destination host strictly matches the configured allowlist (`api.github.com`, `registry.npmjs.org`, etc.), preventing exfiltration via `env`, `curl evil.com`, or prompt injection.

### 5.4 Native Windows / PowerShell Support & 10-Harness Expansion
- **Native Windows CLI & Installer**:
  - Replace `cli.py` -> `bash install.sh` shelling with pure Rust cross-platform installation, manifest management, atomic file replacement, and permission hardening (POSIX `0600`/`0700` on Unix, user-only DACLs on Windows).
- **PowerShell & `cmd.exe` Guard Parser**:
  - Add PowerShell command normalization and destructive rule matching (`Remove-Item -Recurse -Force`, `Invoke-Expression` / `iex`, `Invoke-WebRequest | iex`, `Set-ExecutionPolicy Bypass`, encoded `-EncodedCommand` / `-enc`, secret env/file reads like `$env:AWS_SECRET_ACCESS_KEY`, and git/cloud/DB pack parity).
- **Emerging Surface Adapters (7 -> 10+ Harnesses)**:
  - Add native fail-closed hook/config adapters and verification probes for **Windsurf (Cascade)**, **Cline / Roo Code**, and **Zed**, updating `docs/harnesses.md` and `shearpin doctor`.

---

## Verification & Definition of Done

- [ ] MCP rug-pull integration test verifies `shearpin` detects a 1-character mutation in an MCP tool description and fails closed immediately.
- [ ] `shearpin scan --skills` passes synthetic malicious skill test fixtures (BiDi Unicode, exfiltration curl, hidden HTML instructions) with SARIF output validated.
- [ ] `shearpin stats` and `shearpin ui` tested end-to-end; `shearpin ui` binds strictly to `127.0.0.1`, enforces CSRF token, and makes zero outbound network calls.
- [ ] Linux Landlock sandbox probe passes inside standard Ubuntu 24.04 GitHub Actions runners without privileged user namespaces.
- [ ] Credential-amnesia proxy test verifies an agent cannot read real secrets from `env` or exfiltrate them to a non-allowlisted host, while legitimate allowlisted API requests succeed.
- [ ] GitHub Actions CI expanded to a 3-OS matrix (`macos-latest`, `ubuntu-latest`, `windows-latest`) with green PowerShell adversarial tests.

---

## Non-Goals (Deferred to Phase 6)

- Auditor-ready SOC 2 / Vanta / Drata compliance evidence export bundles (Phase 6).
- Public Show HN / community benchmark launch campaign (Phase 6).
- Hosted multi-user Fleet Posture Control Plane, SSO/SCIM, MDM delivery, and SIEM streaming (Phase 6).
