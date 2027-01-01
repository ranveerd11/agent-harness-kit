# Phase 6 Sprint: Public Launch, Compliance Evidence & Open-Core Control Plane

- **Parent Strategy**: [Competitor Analysis & Product Strategy](../competitor_analysis.md)
- **Tracking Issue**: [#32](https://github.com/ranveerd11/agent-harness-kit/issues/32) (Workstreams: #29, #30, #31)
- **Prerequisite**: [Phase 5 Sprint - Runtime MCP Firewall, Local UI/Stats, Landlock & Windows Native](phase-5-mcp-firewall-visibility-and-cross-platform.md)
- **Target Window**: Months 4-6
- **Strategic Theme**: Convert technical category leadership into broad community adoption and paying enterprise customers through auditor-ready compliance evidence packs (SOC 2 / ISO 27001 / Vanta / Drata), a high-signal public launch centered on reproducible adversarial benchmarks, and an open-core Team/Enterprise Fleet Control Plane.

---

## Sprint Goals

1. Unlock enterprise compliance budgets by shipping one-click **SOC 2 / ISO 27001 / Vanta / Drata AI Governance Evidence Packs** directly from local hash-chained audit logs and repo scans.
2. Execute a high-impact public developer launch built around verifiable security proofs (50-case adversarial benchmark, live "Try to Break ShearPin" red-team challenge, 60s demo GIF, and native plugin directory listings).
3. Architect and launch the **Open-Core Team & Enterprise Control Plane** (Fleet Posture Dashboard, signed MDM policy delivery, remote Slack/mobile `allow-once` approvals, SIEM streaming) while keeping the local CLI and security core **Apache-2.0 forever**.

---

## Workstreams & Deliverables

### 6.1 Compliance Evidence Bundles (`shearpin audit --export`)
- Directly address the compliance demand validated by 2026 AI governance acquisitions (e.g., Vanta / Pillar Security):
  - Add `shearpin audit --export <bundle-dir> --framework soc2|iso27001|vanta|drata --since 90d`.
  - Generate a self-contained, SHA-256 signed evidence archive containing:
    1. **Control Mapping Manifest**: Maps active ShearPin controls (fail-closed PreToolUse, OS sandbox, secret scrubbing, MCP schema pinning, monotonic team policy, RBAC) directly to SOC 2 Trust Services Criteria (`CC6.1`, `CC6.6`, `CC6.8`, `CC7.2`, `CC8.1`) and ISO 27001 Annex A controls.
    2. **Cryptographic Chain Verification Certificate**: Machine-verifiable proof that the audit trail for the reporting period has zero gaps or tampering (explicitly surfacing any `.degraded` gap if present - never hiding gaps).
    3. **Scrubbed Summary & Exceptions Report**: Counts of blocked high-risk commands, break-glass `allow-once` overrides (with operator timestamps & rule IDs), secret redactions, and `shearpin scan` posture.
    4. **Structured Exports**: JSON, CSV, and SARIF 2.1.0 artifacts ready for upload to Vanta, Drata, Secureframe, or enterprise GRC portals.
- Add CI integration in `check-action/action.yml` to attach compliance/scan evidence artifacts automatically on release workflows.

### 6.2 Public Developer Launch & Community Growth Engine
- **Flagship Technical Write-Up**: Publish *"Why Fail-Open AI Agent Guards Fail in Production (50-Case Adversarial Benchmark)"* with 1-command reproduction (`shearpin benchmark` / `make benchmark`), real shell-evasion breakdowns, and explicit **composability guides**:
  - *"Using ShearPin with `obra/superpowers`"*
  - *"Using ShearPin with `context-mode` and `rtk`"*
  - *"Using ShearPin across Claude Code + GitHub Copilot + Grok Build + Codex + OpenCode"*
- **Interactive Red-Team Challenge**: Promote the live `site/` "Try to Break ShearPin" lab with 1-click GitHub Security Advisory / bypass report submission and a public Hall of Fame for valid bypasses (turning community skepticism into rapid hardening and viral engagement).
- **Distribution & Discovery Campaign**:
  - Coordinated launch on **Hacker News (Show HN)**, **r/ClaudeAI**, **r/LocalLLaMA**, **r/netsec**, **r/devops**, and **X/Twitter** featuring the 60s terminal GIF and `shearpin stats` screenshots.
  - Submit PRs to major curated registries: `RyanAlberts/best-of-Agent-Harnesses`, `Picrew/awesome-agent-harness`, `anthropics/claude-plugins-official`, `skills.sh`, and `awesome-claude-code`.

### 6.3 Open-Core Team & Enterprise Control Plane (Beta)
- Maintain an unambiguous, trust-preserving open-core boundary (documented in `docs/open-core-boundary.md`):
  - **Always Free & Apache-2.0**: Local `shearpin` CLI, Rust Tier-0 guard, all 25+ community packs, safe auto-approve, OS sandboxing (Seatbelt/Landlock/bwrap/srt), credential-amnesia proxy, `allow-once`, `undo`, `scan`, `audit`, `stats`, local `ui`, Git-based `sync`, and `check-action`.
  - **Commercial Team / Enterprise Control Plane (Hosted Cloud or Self-Hosted BYOC)**:
    1. **Fleet Posture Dashboard**: Real-time visibility across every developer workstation showing installed agent harnesses, active ShearPin version, sandbox status, policy hash compliance, and drift alerts.
    2. **Zero-Touch MDM & Signed Policy Push**: Distribute Ed25519-signed org policies and MCP allowlists via Jamf / Kandji / Intune / SSO without manual `shearpin sync` invocations.
    3. **Remote Break-Glass Approval Workflow**: Optional Slack / Microsoft Teams / mobile push approval for `allow-once` requests on production-scoped rules (e.g., peer-approved `terraform apply` or DB migration).
    4. **Enterprise SIEM & Telemetry Export**: Streaming webhook / OTel / Splunk / Datadog / Microsoft Sentinel connectors for real-time security alerts and long-term audit retention.
    5. **Automated Vanta / Drata API Sync**: Scheduled compliance evidence ingestion for continuous SOC 2 / ISO 27001 readiness.
- Ship initial design RFC, Ed25519 signed-policy verification hook inside the open-source CLI (`shearpin sync --verify-signature`), and a pilot-ready self-hosted control plane prototype for design partners.

---

## Verification & Definition of Done

- [ ] `shearpin audit --export --framework soc2` generates a verified, reproducible compliance archive with zero raw secret leakage and 100% test coverage on chain verification & gap reporting.
- [ ] Ed25519 signed policy verification (`--verify-signature`) tested against valid signatures, tampered payloads, expired bundles, and untrusted keys (failing closed on all failure paths).
- [ ] Launch materials published (benchmark post, composability guides, live red-team site, directory PRs opened).
- [ ] Open-core boundary document (`docs/open-core-boundary.md`) published and design-partner pilot architecture validated with 3-5 engineering teams running mixed coding agents.
