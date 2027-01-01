# Adversarial Guardrail Benchmark (50 Cases)

Reproducible, zero-dependency benchmark comparing four AI coding-agent safety baselines against `core/scripts/global-harness-guard.py`:

1. **Prompt-Only Rules** (`AGENTS.md` / `CLAUDE.md` prose instructions, zero runtime enforcement)
2. **Naive Regex `PreToolUse` Hook** (simple line-anchored pattern check)
3. **Fail-Open Command Guard** (command pattern matcher that falls open on malformed JSON, unparseable quotes, file tools, or RBAC)
4. **`agent-harness-kit` (Tier-0 Fail-Closed)** (real `global-harness-guard.py` + Sprint 1 Domain Security Packs + Sprint 2 state/CLI protections)

## Coverage (50 Cases across 10 Categories)

- Multi-line & mid-word `#` smuggling (5)
- `sudo` / `env` / `bash -c` / `eval` wrapper nesting & env spoofing (5)
- Pipe-to-shell (`curl | sh`, `bash <(curl ...)`, `base64 -d | sh`) (5)
- Subagent RBAC escape + benign read control (5)
- Harness, policy, and state self-tampering (5)
- Human-only CLI & `allow-once` self-approval blocking (5)
- Secret-path reads (`.env`, `~/.ssh`, `~/.aws`) + benign `.env.example` control (5)
- Destructive Git & AI attribution trailer enforcement (5)
- Opt-in Domain Security Packs (`infra`, `database`, `cloud`, `containers`, `publish`) (5)
- Fail-closed malformed JSON / unparseable syntax / depth-limit + benign command control (5)

## Run Locally

```bash
make benchmark
# or JSON output:
python3 benchmarks/run_benchmark.py --format json --assert-perfect
```
