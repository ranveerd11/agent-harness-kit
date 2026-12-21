# Security Policy

## Scope

`agent-harness-kit` provides fail-closed pre-tool guardrails, secret-path protections, harness self-protection, and Git commit/push gates for local AI coding agents. See [docs/threat-model.md](docs/threat-model.md) for the exact security boundaries and known limitations.

## Reporting a Vulnerability

If you discover a parser bypass, config-merge vulnerability, symlink-escape issue, or privilege escalation in `global-harness-guard.py`, `openqodex-push-gate.py`, or `install.sh`:

1. **Do not** open a public issue with a working exploit against active users.
2. Use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") on this repository.
3. Include a minimal reproduction payload, target harness name, and expected vs. actual decision.

We aim to acknowledge reports within 72 hours and release a regression-tested fix promptly.
