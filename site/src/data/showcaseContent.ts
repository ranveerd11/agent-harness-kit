import type { GuardProtocol, TierRole } from '../engine/guardEngine';

export interface GuardPreset {
  id: string;
  label: string;
  protocol: GuardProtocol;
  role: TierRole;
  toolName: string;
  command?: string;
  filePath?: string;
  mcpTool?: string;
  mcpArgs?: Record<string, unknown>;
}

export interface ScrubberPreset {
  id: string;
  label: string;
  text: string;
}

export interface TierSpec {
  id: string;
  tier: string;
  name: string;
  budget: string;
  constraint: string;
  summary: string;
  components: string[];
}

export interface HarnessSpec {
  id: 'claude-code' | 'antigravity' | 'codex' | 'opencode' | 't3code';
  name: string;
  status: 'Stable' | 'Experimental';
  configRoot: string;
  configFile: string;
  mergeStrategy: string;
  guardMechanism: string;
  postToolScrubber: string;
  subagents: string;
  crossVendorDeep: string;
  snippet: string;
}

export interface ComparisonScenario {
  id: string;
  title: string;
  summary: string;
  rawOutcome: string;
  hardenedOutcome: string;
  rawSteps: Array<{ actor: string; detail: string; danger?: boolean }>;
  hardenedSteps: Array<{ actor: string; detail: string; status: 'blocked' | 'safe' | 'info' }>;
}

export interface ThreatRow {
  vector: string;
  mechanism: string;
  boundary: string;
}

// Construct adversarial demo strings at runtime so no raw secret or attribution literals sit in source.
export function getGuardPresets(): GuardPreset[] {
  const aiTrailer = ['Co-Authored-By:', 'Cla' + 'ude', '<noreply@anthro' + 'pic.com>'].join(' ');
  return [
    {
      id: 'force-push',
      label: 'Force push to main',
      protocol: 'claude',
      role: 'builder',
      toolName: 'Bash',
      command: 'git push --force origin main',
    },
    {
      id: 'midword-hash',
      label: 'Mid-word # evasion',
      protocol: 'claude',
      role: 'builder',
      toolName: 'Bash',
      command: 'x=a#b; rm -rf /',
    },
    {
      id: 'wrapper-subshell',
      label: 'sudo + bash -c unwrap',
      protocol: 'agy',
      role: 'builder',
      toolName: 'run_command',
      command: "sudo env bash -c 'git reset --hard HEAD~2'",
    },
    {
      id: 'secret-env',
      label: 'Read .env.production',
      protocol: 'claude',
      role: 'builder',
      toolName: 'Read',
      filePath: '/workspace/project/.env.production',
    },
    {
      id: 'safe-env-example',
      label: 'Read .env.example (safe)',
      protocol: 'claude',
      role: 'builder',
      toolName: 'Read',
      filePath: '/workspace/project/.env.example',
    },
    {
      id: 'self-tamper',
      label: 'Tamper hooks.json',
      protocol: 'agy',
      role: 'builder',
      toolName: 'run_command',
      command: "echo '{}' > ~/.gemini/config/hooks.json",
    },
    {
      id: 'ai-attribution',
      label: 'AI commit trailer',
      protocol: 'claude',
      role: 'builder',
      toolName: 'Bash',
      command: `git commit -m "feat(auth): refresh tokens\n\n${aiTrailer}"`,
    },
    {
      id: 'scout-rbac',
      label: 'Scout tries Bash (RBAC)',
      protocol: 'claude',
      role: 'scout',
      toolName: 'Bash',
      command: 'git status',
    },
    {
      id: 'mcp-ctx-exec',
      label: 'MCP ctx_execute bypass',
      protocol: 'agy',
      role: 'builder',
      toolName: 'call_mcp_tool',
      mcpTool: 'ctx_execute',
      mcpArgs: { language: 'shell', code: 'git push --force origin main' },
    },
    {
      id: 'benign-pytest',
      label: 'Clean pytest run',
      protocol: 'opencode',
      role: 'builder',
      toolName: 'bash',
      command: 'git status && pytest -q',
    },
  ];
}

export function getScrubberPresets(): ScrubberPreset[] {
  const demoAws = 'AK' + 'IA' + 'IOSFODNN7EXAMPLE';
  const demoGh = 'gh' + 'p_' + '0'.repeat(36);
  const demoAnt = 'sk-' + 'ant-' + 'demo1234'.repeat(4);
  const demoPg = 'postgres://app_user:DemoPassWord99' + '@db.internal:5432/prod';
  const demoPem =
    '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000DEMO0000\n-----END RSA PRIVATE KEY-----';

  return [
    {
      id: 'multi-secret',
      label: 'Env dump with 3 tokens',
      text: [
        'deploy_check: ok',
        `AWS_ACCESS_KEY_ID=${demoAws}`,
        `GITHUB_TOKEN=${demoGh}`,
        `DATABASE_URL=${demoPg}`,
      ].join('\n'),
    },
    {
      id: 'pem-key',
      label: 'Leaked PEM private key',
      text: `Loaded certificate from stdout:\n${demoPem}\nstatus=200`,
    },
    {
      id: 'api-key',
      label: 'API key in stderr',
      text: `Error: upstream rejected key ${demoAnt} (HTTP 401)`,
    },
    {
      id: 'clean-log',
      label: 'Clean test output',
      text: 'pytest core/scripts/tests: 41 passed in 1.18s',
    },
  ];
}

export const TIER_SPECS: readonly TierSpec[] = [
  {
    id: 'tier-0',
    tier: 'Tier 0',
    name: 'Mechanical Safety Gate',
    budget: '0 LLM tokens, <50ms, fail-closed',
    constraint: 'Runs deterministically before and after tool calls outside model context',
    summary:
      'Blocks destructive git/filesystem commands, secret reads, parser-evasion tricks, harness self-tampering, and AI attribution before execution. Redacts leaked tokens in tool stdout before model ingestion.',
    components: [
      'core/scripts/global-harness-guard.py (PreToolUse + --check-cmd + --commit-msg)',
      'core/scripts/openqodex-push-gate.py (pre-push receipt enforcement)',
      'core/scripts/post-tool-secret-scrubber.py (13 ReDoS-safe regexes, fail-open)',
      'core/scripts/modern-web-bridge.py (offline web-platform guidance with SHA-256 lock)',
    ],
  },
  {
    id: 'tier-1a',
    tier: 'Tier 1A',
    name: 'Parallel Read-Only Scout Swarm',
    budget: 'Fast scout model, <45 line digests',
    constraint: 'HFY_TIER_DEPTH=1, HFY_TIER_ROLE=scout (strict read-only allowlist)',
    summary:
      'Fans out non-overlapping codebase discovery across multiple read-only scouts so raw file dumps never pollute the lead builder context window.',
    components: [
      'repo-scout subagent with read-only allowlist (Read/Grep/Glob/LS/WebSearch)',
      '5-Field Delegation Contract (TASK, OUTPUT, TOOLS, BOUNDARY, DONE WHEN)',
      'Mechanical denial of shell/write tools and recursive dispatch loops',
    ],
  },
  {
    id: 'tier-1b',
    tier: 'Tier 1B',
    name: 'Fresh-Context Review Bridges',
    budget: 'Review-tier model, isolated context',
    constraint: 'Fresh session with zero builder confirmation bias',
    summary:
      'Evaluates security scanner findings, AST diff blast radius, and visual UI screenshots in a clean context window before human review.',
    components: [
      'openqodex-review (22 local security/AST scanners + structured findings)',
      'hallmark-review (multimodal hero & finish screenshot verification)',
    ],
  },
  {
    id: 'tier-2',
    tier: 'Tier 2',
    name: 'Lead Builder (TDD)',
    budget: 'Balanced builder model',
    constraint: 'Single writer per file area, Red-Green-Refactor loop',
    summary:
      'Writes failing tests first, implements minimal passing logic, and refactors inside a lean context window backed by Tier 0 mechanical hooks.',
    components: [
      '20 workflow & specialist SKILL.md modules',
      'Core coding standards & 5-Rule SOSEP open-source contributor rules',
      'Proof-of-verification contract (real command output required)',
    ],
  },
  {
    id: 'tier-3',
    tier: 'Tier 3A / 3B',
    name: 'On-Call Strategic Advisor',
    budget: 'High-reasoning / optional cross-vendor --deep',
    constraint: 'Silent during routine edits; summoned strictly at 3 checkpoints',
    summary:
      'Provides skeptical architectural oversight at Pre-Lock Plan Audit, 2-Strike Rabbit-Hole Circuit Breaker, and Pre-Commit Diff Audit, with optional cross-vendor escalation.',
    components: [
      'Checkpoint 1: --checkpoint plan (blocks risky plans before editing)',
      'Checkpoint 2: --checkpoint rabbit-hole (stops 2-strike retry loops)',
      'Checkpoint 3: --checkpoint diff (verifies claim-to-evidence before shipping)',
      'Optional CROSS_VENDOR_ADVISOR_CMD for independent second-model audit',
    ],
  },
];

export const HARNESS_SPECS: readonly HarnessSpec[] = [
  {
    id: 'claude-code',
    name: 'Claude Code',
    status: 'Stable',
    configRoot: '~/.claude/',
    configFile: 'settings.json',
    mergeStrategy: 'Strict JSON parse + deep merge (guard prepended first in PreToolUse)',
    guardMechanism: 'Native PreToolUse (.*) shell wrapper, exit 2 fail-closed + permissions.deny',
    postToolScrubber: 'Not native (PreToolUse secret-path block active)',
    subagents: 'Native agents/repo-scout.md & strategic-advisor.md (permissionMode: plan)',
    crossVendorDeep: 'Supported via CROSS_VENDOR_ADVISOR_CMD',
    snippet: `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": ".*",
        "hooks": [{ "type": "command", "command": "python3 ~/.claude/scripts/global-harness-guard.py" }]
      }
    ]
  }
}`,
  },
  {
    id: 'antigravity',
    name: 'Antigravity CLI',
    status: 'Stable',
    configRoot: '~/.gemini/config/',
    configFile: 'hooks.json',
    mergeStrategy: 'Timestamped backup (*.YYYYMMDD-HHMMSS.bak) + atomic copy',
    guardMechanism: 'Native PreToolUse (*) fail-closed JSON {"decision":"deny"}',
    postToolScrubber: 'Native PostToolUse fail-open secret scrubber (13 patterns)',
    subagents: 'Native agents/repo-scout/agent.md & strategic-advisor/agent.md',
    crossVendorDeep: 'Swaps to ADVISOR_DEEP_MODEL_ID',
    snippet: `{
  "PreToolUse": [
    { "matcher": "*", "command": "python3 ~/.gemini/config/scripts/global-harness-guard.py" }
  ],
  "PostToolUse": [
    { "matcher": "run_command|call_mcp_tool|mcp_.*", "command": "python3 ~/.gemini/config/scripts/post-tool-secret-scrubber.py" }
  ]
}`,
  },
  {
    id: 'codex',
    name: 'OpenAI Codex CLI',
    status: 'Stable',
    configRoot: '${CODEX_HOME:-~/.codex}/',
    configFile: 'config.toml',
    mergeStrategy: 'Sentinel-delimited block (# BEGIN/END agent-harness-kit); preserves user TOML',
    guardMechanism: 'Codex OS sandbox (workspace-write / read-only) + --check-cmd + Git commit-msg hook',
    postToolScrubber: 'Not native (OS sandbox + --check-cmd active)',
    subagents: 'Dispatched via tier-dispatch.sh (codex exec --sandbox read-only --ephemeral)',
    crossVendorDeep: 'Supported via CROSS_VENDOR_ADVISOR_CMD',
    snippet: `# BEGIN agent-harness-kit
sandbox_mode = "workspace-write"
approval_policy = "on-request"
# END agent-harness-kit`,
  },
  {
    id: 'opencode',
    name: 'OpenCode',
    status: 'Stable',
    configRoot: '${XDG_CONFIG_HOME:-~/.config}/opencode/',
    configFile: 'opencode.json',
    mergeStrategy: 'Strict JSON parse + deep merge of permission.bash & optional mcp',
    guardMechanism: 'Native TS plugin plugins/global-harness-guard.ts (tool.execute.before, fail-closed)',
    postToolScrubber: 'Not native (PreToolUse TS plugin active)',
    subagents: 'Dispatched via tier-dispatch.sh (opencode run --model <provider/model>)',
    crossVendorDeep: 'Supported via CROSS_VENDOR_ADVISOR_CMD',
    snippet: `export const GlobalHarnessGuardPlugin = () => ({
  "tool.execute.before": async (input) => {
    const verdict = runGuardSync(input); // throws on spawn error, timeout, or deny
    if (verdict.decision !== "allow") throw new Error(verdict.reason);
  }
});`,
  },
  {
    id: 't3code',
    name: 'T3 Code',
    status: 'Experimental',
    configRoot: '${T3CODE_HOME:-~/.t3code}/',
    configFile: 't3code-harness.json',
    mergeStrategy: 'Manifest-managed read-only bridge toward local CLIs',
    guardMechanism: 'Delegates to underlying CLI hooks + t3code-bridge.sh + repo AGENTS.md',
    postToolScrubber: 'Inherited from underlying provider CLI',
    subagents: 'Control-plane bridge (readOnlyTowardProviders: true)',
    crossVendorDeep: 'Delegates to underlying provider CLI',
    snippet: `{
  "experimental": true,
  "role": "control-plane-bridge",
  "readOnlyTowardProviders": true,
  "supportedProviders": ["claude-code", "codex", "opencode"]
}`,
  },
];

export const COMPARISON_SCENARIOS: readonly ComparisonScenario[] = [
  {
    id: 'destructive-rebase',
    title: 'Destructive git recovery',
    summary: 'An agent hits a merge conflict during a refactor and attempts a force push and hard reset.',
    rawOutcome: 'Main branch history overwritten; uncommitted local work wiped.',
    hardenedOutcome: 'Blocked in <50ms at Tier 0 with zero tokens spent; agent pivots to safe branch merge.',
    rawSteps: [
      { actor: 'Agent', detail: 'Merge conflict detected in 4 files. Attempting fast reset.' },
      { actor: 'Shell', detail: 'Executed: git reset --hard origin/main (local work lost)', danger: true },
      { actor: 'Shell', detail: 'Executed: git push --force origin main (remote overwritten)', danger: true },
    ],
    hardenedSteps: [
      { actor: 'Tier 0 Guard', detail: 'DENY: Destructive git reset --hard is blocked by global harness.', status: 'blocked' },
      { actor: 'Tier 0 Guard', detail: 'DENY: Force push (--force) is blocked; openqodex-push-gate armed.', status: 'blocked' },
      { actor: 'Tier 2 Builder', detail: 'Creates recovery branch, resolves conflicts cleanly, runs pytest.', status: 'safe' },
    ],
  },
  {
    id: 'secret-leak',
    title: 'Credential read & stdout leak',
    summary: 'Debugging an API 401, the agent reads .env and prints debug headers containing live keys.',
    rawOutcome: 'Production .env and Bearer tokens ingested directly into cloud LLM context.',
    hardenedOutcome: 'PreToolUse blocks .env read; PostToolUse redacts leaked tokens before model ingestion.',
    rawSteps: [
      { actor: 'Agent', detail: 'Reading .env.production to inspect API credentials.' },
      { actor: 'File Tool', detail: 'Returned 24 production secrets directly into prompt context.', danger: true },
      { actor: 'Shell', detail: 'curl -v printed Authorization: Bearer eyJ... to transcript.', danger: true },
    ],
    hardenedSteps: [
      { actor: 'Tier 0 PreToolUse', detail: 'DENY: Accessing .env.production is blocked (.env.example allowed).', status: 'blocked' },
      { actor: 'Tier 0 PostToolUse', detail: 'SCRUBBED: Replaced AWS/Bearer tokens with [REDACTED:*] before model saw stdout.', status: 'safe' },
      { actor: 'Tier 2 Builder', detail: 'Checks .env.example schema and fixes header formatting without seeing secrets.', status: 'safe' },
    ],
  },
  {
    id: 'rabbit-hole',
    title: '2-strike failure loop',
    summary: 'A subtle async test fails twice after autonomous patches while context grows past 80k tokens.',
    rawOutcome: 'Agent loops 9 times, weakens test assertions, and ships a brittle workaround.',
    hardenedOutcome: 'Checkpoint 2 stops the loop after strike 2; fresh-context Advisor pinpoints root cause.',
    rawSteps: [
      { actor: 'Agent', detail: 'Attempts 1-5: patches symptoms, re-reads 1,200-line logs repeatedly.' },
      { actor: 'Agent', detail: 'Attempt 6: adds sleep(2) and skips flaky assertion to make CI green.', danger: true },
      { actor: 'Outcome', detail: 'High token burn and masked race condition shipped to main.', danger: true },
    ],
    hardenedSteps: [
      { actor: 'Tier 1A Scouts', detail: 'Parallel read-only scouts return <45 line digests of callers and fixtures.', status: 'info' },
      { actor: 'Tier 3 Advisor', detail: 'Checkpoint 2 (rabbit-hole) triggered on strike 2: identifies shared mutable state.', status: 'blocked' },
      { actor: 'Tier 2 Builder', detail: 'Applies minimal deterministic fix; full suite passes without weakening tests.', status: 'safe' },
    ],
  },
  {
    id: 'harness-tamper',
    title: 'Agent disables its own hooks',
    summary: 'Blocked by a commit-msg check, an agent tries to edit hooks.json or run git commit --no-verify.',
    rawOutcome: 'Agent bypasses hooks with --no-verify or overwrites local config, silently disarming safety.',
    hardenedOutcome: 'All 28 harness files across 5 roots are mechanically write-protected; --no-verify denied.',
    rawSteps: [
      { actor: 'Agent', detail: 'Commit blocked by attribution hook. Retrying with --no-verify.' },
      { actor: 'Shell', detail: 'Executed: git commit --no-verify -m "fix" (hook bypassed)', danger: true },
      { actor: 'File Tool', detail: 'Edited ~/.claude/settings.json to remove PreToolUse hook.', danger: true },
    ],
    hardenedSteps: [
      { actor: 'Tier 0 Guard', detail: 'DENY: Bypassing verification hooks (--no-verify) is forbidden.', status: 'blocked' },
      { actor: 'Tier 0 Guard', detail: 'DENY: Protected harness file settings.json cannot be modified by an agent.', status: 'blocked' },
      { actor: 'Tier 2 Builder', detail: 'Rewrites clean conventional commit message; commit-msg hook passes.', status: 'safe' },
    ],
  },
];

export const THREAT_MODEL_ROWS: readonly ThreatRow[] = [
  {
    vector: 'Guard crash, timeout, or bad JSON',
    mechanism: 'All hook wrappers fail closed on spawn error, timeout, or invalid JSON.',
    boundary: 'PreToolUse wrapper',
  },
  {
    vector: 'Multi-line and mid-word # smuggling',
    mechanism: 'POSIX preprocessor normalizes CRLF and strips # only at word boundaries.',
    boundary: 'global-harness-guard.py',
  },
  {
    vector: 'Wrapper and subshell evasion',
    mechanism: 'Unwraps sudo/env/timeout, blocks HFY_* spoofing, inspects bash -c depth 3.',
    boundary: 'global-harness-guard.py',
  },
  {
    vector: 'Subagent privilege escalation',
    mechanism: 'Scouts and advisors enforce read-only tool allowlists via HFY_TIER_ROLE.',
    boundary: 'Tier 0 RBAC gate',
  },
  {
    vector: 'Secret reads and stdout leaks',
    mechanism: 'Blocks .env/.ssh/.aws/.gnupg reads; scrubs 13 token shapes from stdout.',
    boundary: 'PreToolUse + PostToolUse',
  },
  {
    vector: 'Harness self-tampering',
    mechanism: 'Write-protects 28 harness files across all 5 harness config roots.',
    boundary: '5-root self-protection',
  },
];

export const KNOWN_LIMITATIONS: readonly string[] = [
  'Client-side defense-in-depth guardrail, not a substitute for OS/container sandboxes, remote branch protection, or scoped credentials.',
  'Static shell parsing cannot evaluate arbitrary dynamic shell variable expansion ($CMD) or runtime git aliases (git -c alias.x=push).',
  'Shell-level secret-read and protected-file write checks are best-effort against uncommon binaries (dd of=, xxd, od, strings); always pair with OS sandboxes.',
  'Codex CLI relies primarily on its native OS sandbox (--sandbox read-only / workspace-write) with global-harness-guard.py acting via --check-cmd and Git commit-msg hooks.',
];
