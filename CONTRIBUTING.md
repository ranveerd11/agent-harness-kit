# Contributing to agent-harness-kit

Contributions are welcome, especially new harness targets, parser edge-case tests, and cross-platform improvements.

## Development Setup

```bash
git clone https://github.com/ranveerd11/agent-harness-kit.git
cd agent-harness-kit
make test
```

Requirements:
- Python >= 3.9 with `pytest` and `pyyaml` (or `uv`)
- Bash 3.2+ (macOS default Bash compatible; avoid GNU-only flags in shell scripts)
- Git

## Adding a New Harness Target

1. Add a model registry in `core/harness/models.<target>.env`.
2. Create `targets/<target>/` with:
   - Global instruction file (`AGENTS.md` or harness equivalent)
   - Base config or managed block template
   - `tier-dispatch.sh` (must support `validate-models`, `scout`, `advisor`, and recursion guard `HFY_TIER_DEPTH`)
   - Native hook/plugin adapter calling `core/scripts/global-harness-guard.py` fail-closed
3. Wire the target into `install.sh`, `core/templates/setup-project.sh`, and `verify-machine.sh`.
4. Add its protected config paths to `core/scripts/global-harness-guard.py`.
5. Add isolated temp-`HOME` install, idempotency, uninstall, and protocol guard tests under `core/scripts/tests/`.
6. Document the target in `docs/harnesses.md` and `README.md`.

## Pull Request Checklist

- Follow conventional commits (`feat(scope): summary`, `fix(scope): summary`).
- Include tests for every bug fix or new target.
- Do not include hardcoded local user paths (`/Users/...`, `/home/...`), personal emails, or Unicode em-dashes (`U+2014`).
- Run `make check` before opening a PR.
