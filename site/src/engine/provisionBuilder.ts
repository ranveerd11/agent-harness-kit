/**
 * Safe command & models.env generator for the Interactive Provisioning Builder.
 * Validates user-supplied paths and values to prevent shell metacharacter injection.
 */
import { MODELS_BY_TARGET } from '../data/generatedRepoData';

export type HarnessTarget =
  | 'claude-code'
  | 'antigravity'
  | 'codex'
  | 'opencode'
  | 'grok-build'
  | 'copilot'
  | 't3code';
export type CrossVendorPreset = 'none' | 'codex' | 'claude' | 'opencode';

export interface InstallOptions {
  targets: HarnessTarget[];
  dryRun: boolean;
  installMcp: boolean;
  installContextMode: boolean;
}

export interface VerifyOptions {
  targets: HarnessTarget[];
  skipLive: boolean;
  skipTests: boolean;
}

const SAFE_PATH_RE = /^[A-Za-z0-9._/~ -]{1,180}$/;

export function sanitizeShellValue(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_PATH_RE.test(trimmed)) return null;
  if (trimmed.includes('..') && trimmed.includes(';')) return null;
  return trimmed;
}

function posixSingleQuote(val: string): string {
  return `'${val.replace(/'/g, `'\\''`)}'`;
}

export function buildInstallCommand(opts: InstallOptions): string {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const parts = ['./install.sh', '--target', targetArg];
  if (opts.dryRun) parts.push('--dry-run');
  if (opts.installMcp) parts.push('--install-mcp');
  if (opts.installContextMode) parts.push('--install-context-mode');
  return parts.join(' ');
}

export function buildZeroCloneCommand(opts: InstallOptions): string {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const flags = ['--target', targetArg];
  if (opts.dryRun) flags.push('--dry-run');
  if (opts.installMcp) flags.push('--install-mcp');
  if (opts.installContextMode) flags.push('--install-context-mode');
  return [
    `uvx agent-harness-kit install ${flags.join(' ')}`,
    `uvx agent-harness-kit doctor --target ${targetArg}`,
  ].join('\n');
}

export function buildVerifyCommand(opts: VerifyOptions): string {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const parts = ['./verify-machine.sh', '--target', targetArg];
  if (opts.skipLive) parts.push('--skip-live');
  if (opts.skipTests) parts.push('--skip-tests');
  return parts.join(' ');
}

export function buildSetupProjectCommand(
  target: 'universal' | HarnessTarget,
  projectPath: string,
  dryRun: boolean
): string {
  const safePath = sanitizeShellValue(projectPath) ?? '/path/to/repo';
  const parts = ['harness-kit', 'init-repo', '--target', target];
  if (dryRun) parts.push('--dry-run');
  parts.push(posixSingleQuote(safePath));
  return parts.join(' ');
}

const CROSS_VENDOR_CMDS: Record<CrossVendorPreset, string> = {
  none: '',
  codex: 'codex exec --sandbox read-only',
  claude: 'claude -p --permission-mode plan',
  opencode: 'opencode run --model anthropic/claude-opus-4-5',
};

export function buildModelsEnvSnippet(
  target: 'claude-code' | 'antigravity' | 'codex' | 'opencode',
  crossVendor: CrossVendorPreset
): string {
  const defaults = MODELS_BY_TARGET[target] ?? {};
  const lines: string[] = [
    `# Generated from core/harness/models.${target === 'antigravity' ? 'agy' : target === 'claude-code' ? 'claude' : target}.env`,
  ];
  for (const [key, val] of Object.entries(defaults)) {
    if (key === 'CROSS_VENDOR_ADVISOR_CMD') continue;
    lines.push(`${key}="${val}"`);
  }
  if (target !== 'antigravity') {
    lines.push(`CROSS_VENDOR_ADVISOR_CMD="${CROSS_VENDOR_CMDS[crossVendor]}"`);
  }
  return lines.join('\n');
}
