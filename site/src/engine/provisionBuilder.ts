/**
 * Safe command & models.env generator for the ShearPin Provisioning Builder.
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
  withSandbox?: boolean;
  withWorkflowSkills?: boolean;
}

export interface VerifyOptions {
  targets: HarnessTarget[];
  skipLive: boolean;
  skipTests: boolean;
  withSandbox?: boolean;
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

function collectInstallFlags(opts: InstallOptions): string[] {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const flags = ['--target', targetArg];
  if (opts.dryRun) flags.push('--dry-run');
  if (opts.installMcp) flags.push('--install-mcp');
  if (opts.installContextMode) flags.push('--install-context-mode');
  if (opts.withSandbox) flags.push('--with-sandbox');
  if (opts.withWorkflowSkills) flags.push('--with-workflow-skills');
  return flags;
}

export function buildInstallCommand(opts: InstallOptions): string {
  return ['./install.sh', ...collectInstallFlags(opts)].join(' ');
}

export function buildZeroCloneCommand(opts: InstallOptions): string {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const flags = collectInstallFlags(opts);
  return [
    `# Zero-clone via uvx (or pipx install shearpin):`,
    `uvx shearpin install ${flags.join(' ')}`,
    `uvx shearpin doctor --target ${targetArg}`,
    ``,
    `# Or Homebrew / npx / Claude Code native plugin:`,
    `brew install ranveerd11/tap/shearpin`,
    `npx shearpin install ${flags.join(' ')}`,
    `# In Claude Code: /plugin marketplace add ranveerd11/shearpin && /plugin install shearpin@shearpin`,
  ].join('\n');
}

export function buildVerifyCommand(opts: VerifyOptions): string {
  const targetArg = opts.targets.length > 0 ? opts.targets.join(',') : 'auto';
  const parts = ['./verify-machine.sh', '--target', targetArg];
  if (opts.skipLive) parts.push('--skip-live');
  if (opts.skipTests) parts.push('--skip-tests');
  if (opts.withSandbox) parts.push('--with-sandbox');
  return parts.join(' ');
}

export function buildSetupProjectCommand(
  target: 'universal' | HarnessTarget,
  projectPath: string,
  dryRun: boolean
): string {
  const safePath = sanitizeShellValue(projectPath) ?? '/path/to/repo';
  const parts = ['shearpin', 'init-repo', '--target', target];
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
