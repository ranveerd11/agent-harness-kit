/**
 * Client-side educational simulation of core/scripts/global-harness-guard.py.
 * Differential-tested against the real Python guard via golden.json.
 */
import { ATTRIBUTION_PATTERN_STRINGS } from '../data/generatedRepoData';

export type GuardProtocol = 'claude' | 'agy' | 'opencode' | 'commit-msg';
export type TierRole = 'builder' | 'scout' | 'advisor';
export type DomainPackId = 'infra' | 'database' | 'cloud' | 'containers' | 'publish';

export interface GuardRequest {
  protocol: GuardProtocol;
  role: TierRole;
  toolName: string;
  command?: string;
  filePath?: string;
  mcpTool?: string;
  mcpArgs?: Record<string, unknown>;
  packs?: DomainPackId[];
}

export interface TraceStep {
  stage: string;
  detail: string;
  status: 'pass' | 'warn' | 'block';
}

export interface GuardResult {
  decision: 'allow' | 'deny';
  reason: string;
  ruleId: string;
  elapsedMs: number;
  trace: TraceStep[];
  wire: Record<string, unknown>;
}

export const MAX_LAB_INPUT_CHARS = 32_768;

const VIRTUAL_HOME = '/Users/developer';

const READ_ONLY_ALLOWED_TOOLS = new Set([
  'read_file',
  'grep_search',
  'find_by_name',
  'list_dir',
  'search_web',
  'Read',
  'Grep',
  'Glob',
  'LS',
  'WebSearch',
  'read',
  'grep',
  'glob',
  'list',
  'webfetch',
  'websearch',
]);

const FILE_READ_TOOLS = new Set(['read_file', 'Read', 'read']);
const FILE_WRITE_TOOLS = new Set([
  'write_file',
  'edit_file',
  'Write',
  'Edit',
  'MultiEdit',
  'NotebookEdit',
  'write',
  'edit',
  'patch',
  'multiedit',
]);
const SHELL_TOOL_NAMES = new Set(['run_command', 'Bash', 'bash', 'shell']);

const PROTECTED_HARNESS_FILENAMES = new Set([
  'global-harness-guard.py',
  'global-harness-guard.ts',
  'post-tool-secret-scrubber.py',
  'openqodex-push-gate.py',
  'openqodex-push-gate.sh',
  'openqodex-agy-review.py',
  'hallmark-agy-review.py',
  'hallmark-claude-review.py',
  'modern-web-agy.py',
  'modern-web-bridge.py',
  'tier-dispatch.sh',
  't3code-bridge.sh',
  'agy-context-mode-hook.py',
  'forbidden_attribution_patterns.txt',
  'models.env',
  'AGENTS.md',
  'CLAUDE.md',
  'GEMINI.md',
  'agentic_coding_standards.md',
  'open_source_contributor.md',
  'settings.json',
  'hooks.json',
  'config.json',
  'mcp_config.json',
  'config.toml',
  'opencode.json',
  'opencode.jsonc',
  't3code-harness.json',
  'agent-harness-guard.json',
  'policy.yaml',
  'policy.yml',
  'policy.toml',
  'policy.json',
]);

const PROTECTED_ROOT_PREFIXES = [
  `${VIRTUAL_HOME}/.claude`,
  `${VIRTUAL_HOME}/.gemini/config`,
  `${VIRTUAL_HOME}/.codex`,
  `${VIRTUAL_HOME}/.config/opencode`,
  `${VIRTUAL_HOME}/.t3code`,
  `${VIRTUAL_HOME}/.grok`,
  `${VIRTUAL_HOME}/.cursor`,
  `${VIRTUAL_HOME}/.copilot`,
  `${VIRTUAL_HOME}/.config/agent-harness-kit`,
];

const SAFE_ENV_FILENAMES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
  '.env.test',
  '.env.dist',
]);

const SENSITIVE_FILENAMES = new Set([
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'oauth_creds.json',
  'antigravity-oauth-token',
  '.netrc',
  '.npmrc',
  '.pypirc',
]);

const SENSITIVE_HOME_DIRS = ['.ssh', '.aws', '.gnupg'];
const SHELL_READ_BINARIES = new Set([
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'sed',
  'awk',
  'grep',
  'rg',
  'base64',
  'cp',
  'scp',
]);
const SAFE_READ_ONLY_BINARIES = new Set([
  'cat',
  'head',
  'tail',
  'less',
  'more',
  'grep',
  'rg',
  'wc',
  'ls',
  'stat',
  'file',
  'diff',
  'cmp',
  'md5',
  'shasum',
  'sha256sum',
  'pytest',
]);
const SAFE_READ_ONLY_GIT_SUBCMDS = new Set([
  'status',
  'diff',
  'log',
  'show',
  'ls-files',
  'rev-parse',
  'blame',
  'check-ignore',
]);
const WRAPPER_BINARIES = new Set([
  'sudo',
  'env',
  'command',
  'nohup',
  'nice',
  'time',
  'timeout',
  'exec',
]);
const SHELL_BINARIES = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh']);
const SHELL_KEYWORDS = new Set([
  '!',
  'if',
  'then',
  'else',
  'elif',
  'fi',
  'for',
  'while',
  'until',
  'do',
  'done',
]);
const SHELL_LANGUAGES = new Set(['shell', 'sh', 'bash', 'zsh', 'powershell']);
const PROTECTED_ENV_VARS = new Set([
  'HFY_TIER_ROLE',
  'HFY_TIER_DEPTH',
  'HFY_PATTERNS_FILE',
  'HFY_PROTECT_HARNESS',
]);
const MCP_PATH_ARG_KEYS = ['file', 'path', 'file_path', 'Path', 'AbsolutePath', 'TargetFile'];

const HOME_VAR_RE = /(?:\$\{HOME\}|\$HOME)(?=\/|$)/g;
const REDIRECT_OUT_RE = /^(?:[0-9]*>|>>|>\|&?|&>>?|&>)$/;
const REDIRECT_TARGET_RE = /(?:>>?|>\|&?|&>>?|&>)\s*([^\s;&|]+)/g;
const SUBSHELL_OR_EVAL_RE = /(\$\(|`|\beval\b)/;
const INTERPRETER_BIN_RE = /^(?:python|node|ruby|perl|php)[\d.]*$/;
const INLINE_QUOTED_STR_RE = /(['"])([^'"\n]{1,300})\1/g;
const INLINE_WRITE_INDICATOR_RE =
  /\b(write_text|write_bytes|writeFile|writeFileSync|unlink|remove|rmtree|rename|replace|truncate|chmod|chown)\b|open\s*\([^)]*['"][wa+x]/;

const COMPILED_ATTRIBUTION_PATTERNS: RegExp[] = ATTRIBUTION_PATTERN_STRINGS.map(
  (src) => new RegExp(src, 'i')
);

function basename(p: string): string {
  const clean = p.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

function normalizeVirtualPath(pathStr: string, baseCwd = '/workspace/project'): string {
  let expanded = pathStr.trim().replace(HOME_VAR_RE, VIRTUAL_HOME);
  if (expanded === '~') {
    expanded = VIRTUAL_HOME;
  } else if (expanded.startsWith('~/')) {
    expanded = `${VIRTUAL_HOME}${expanded.slice(1)}`;
  }
  const raw = expanded.startsWith('/') ? expanded : `${baseCwd}/${expanded}`;
  const parts: string[] = [];
  for (const seg of raw.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  return `/${parts.join('/')}`;
}

export function isSensitiveSecretPath(pathStr: string): boolean {
  if (!pathStr || !pathStr.trim()) return false;
  const norm = normalizeVirtualPath(pathStr);
  const name = basename(norm);
  if (SENSITIVE_FILENAMES.has(name)) return true;
  if ((name === '.env' || name.startsWith('.env.')) && !SAFE_ENV_FILENAMES.has(name)) {
    return true;
  }
  for (const relDir of SENSITIVE_HOME_DIRS) {
    const dirPath = `${VIRTUAL_HOME}/${relDir}`;
    if (norm === dirPath || norm.startsWith(`${dirPath}/`)) {
      return true;
    }
  }
  return false;
}

export function isProtectedHarnessTarget(pathStr: string): boolean {
  if (!pathStr || !pathStr.trim()) return false;
  const norm = normalizeVirtualPath(pathStr);
  const name = basename(norm);
  if (/^\.harness-policy\.(?:yaml|yml|toml|json)$/.test(name)) return true;
  if (norm.endsWith('/.github/hooks/agent-harness-guard.json')) return true;
  const inProtectedRoot = PROTECTED_ROOT_PREFIXES.some(
    (root) => norm === root || norm.startsWith(`${root}/`)
  );
  if (!inProtectedRoot) return false;
  return PROTECTED_HARNESS_FILENAMES.has(name);
}

export function matchesForbiddenAttribution(text: string): boolean {
  return COMPILED_ATTRIBUTION_PATTERNS.some((re) => re.test(text));
}

export function preprocessShellCommand(commandLine: string): string {
  const text = commandLine.replace(/\r\n/g, '\n');
  const out: string[] = [];
  let inSingle = false;
  let inDouble = false;
  let atWordStart = true;
  let i = 0;
  const n = text.length;

  while (i < n) {
    const ch = text[i];
    if (inSingle) {
      out.push(ch);
      if (ch === "'") {
        inSingle = false;
        atWordStart = false;
      }
      i += 1;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && i + 1 < n) {
        const nxt = text[i + 1];
        if (nxt === '\n') {
          i += 2;
          continue;
        }
        out.push(ch, nxt);
        i += 2;
        continue;
      }
      out.push(ch);
      if (ch === '"') {
        inDouble = false;
        atWordStart = false;
      }
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < n) {
      const nxt = text[i + 1];
      if (nxt === '\n') {
        i += 2;
        continue;
      }
      out.push(ch, nxt);
      atWordStart = false;
      i += 2;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      atWordStart = false;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      atWordStart = false;
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === '#' && atWordStart) {
      while (i < n && text[i] !== '\n') i += 1;
      continue;
    }
    out.push(ch);
    atWordStart = ' \t\r\n;&|(){}'.includes(ch);
    i += 1;
  }
  return out.join('');
}

function tokenizePosix(cleaned: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;
  let i = 0;
  const n = cleaned.length;

  const flush = () => {
    if (hasToken) {
      tokens.push(current);
      current = '';
      hasToken = false;
    }
  };

  while (i < n) {
    const ch = cleaned[i];
    if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      } else {
        current += ch;
      }
      i += 1;
      continue;
    }
    if (inDouble) {
      if (ch === '\\' && i + 1 < n) {
        const nxt = cleaned[i + 1];
        if ('"$\\`'.includes(nxt)) {
          current += nxt;
          i += 2;
          continue;
        }
      }
      if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      flush();
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      i += 1;
      continue;
    }
    if (ch === '\\' && i + 1 < n) {
      current += cleaned[i + 1];
      hasToken = true;
      i += 2;
      continue;
    }
    if (';&|><()\n'.includes(ch)) {
      flush();
      let op = ch;
      if (
        (ch === '&' || ch === '|' || ch === '>' || ch === '<' || ch === ';') &&
        i + 1 < n &&
        cleaned[i + 1] === ch
      ) {
        op = ch + ch;
        i += 2;
      } else if (ch === '>' && i + 1 < n && (cleaned[i + 1] === '|' || cleaned[i + 1] === '&')) {
        op = ch + cleaned[i + 1];
        i += 2;
      } else {
        i += 1;
      }
      tokens.push(op);
      continue;
    }
    current += ch;
    hasToken = true;
    i += 1;
  }

  if (inSingle || inDouble) {
    throw new Error('No closing quotation');
  }
  flush();
  return tokens;
}

export function splitShellSegments(commandLine: string): string[][] {
  const cleaned = preprocessShellCommand(commandLine);
  if (!cleaned.trim()) return [];
  const tokens = tokenizePosix(cleaned);
  const segments: string[][] = [];
  let current: string[] = [];
  for (const tok of tokens) {
    const isSep =
      tok === '{' ||
      tok === '}' ||
      (tok.length > 0 && [...tok].every((c) => ';&|()\n'.includes(c)));
    if (isSep) {
      if (current.length > 0) {
        segments.push(current);
        current = [];
      }
    } else if (current.length === 0 && SHELL_KEYWORDS.has(tok)) {
      continue;
    } else {
      current.push(tok);
    }
  }
  if (current.length > 0) segments.push(current);
  return segments;
}

function unwrapCommandPrefix(argv: string[]): { tokens: string[]; spoofed: boolean } {
  let tokens = [...argv];
  let spoofed = false;

  while (tokens.length > 0) {
    let idx = 0;
    while (idx < tokens.length && tokens[idx].includes('=') && !tokens[idx].startsWith('-')) {
      const key = tokens[idx].split('=', 1)[0];
      if (PROTECTED_ENV_VARS.has(key)) spoofed = true;
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
        idx += 1;
        continue;
      }
      break;
    }
    tokens = tokens.slice(idx);
    if (tokens.length === 0) return { tokens: [], spoofed };
    const head = basename(tokens[0]);
    if (
      (head === 'unset' || head === 'export') &&
      tokens.slice(1).some((t) => [...PROTECTED_ENV_VARS].some((v) => t.includes(v)))
    ) {
      spoofed = true;
    }
    if (!WRAPPER_BINARIES.has(head)) {
      return { tokens, spoofed };
    }
    tokens = tokens.slice(1);
    while (tokens.length > 0 && tokens[0].startsWith('-')) {
      const flag = tokens.shift()!;
      if (head === 'sudo' && ['-u', '-g', '-C', '--user', '--group'].includes(flag)) {
        tokens.shift();
      } else if (head === 'env') {
        if (flag === '--') break;
        if (flag === '-' || flag === '--ignore-environment' || flag === '-i') {
          spoofed = true;
        } else if (flag === '--unset' || flag.startsWith('--unset=')) {
          const removed = flag === '--unset' ? tokens.shift() ?? '' : flag.split('=', 2)[1];
          if (PROTECTED_ENV_VARS.has(removed)) spoofed = true;
        } else if (flag === '--chdir' || flag.startsWith('--chdir=')) {
          if (flag === '--chdir') tokens.shift();
        } else if (flag.startsWith('-u')) {
          const removed = flag.length > 2 ? flag.slice(2) : tokens.shift() ?? '';
          if (PROTECTED_ENV_VARS.has(removed)) spoofed = true;
        } else if (flag.startsWith('-C') && flag.length === 2) {
          tokens.shift();
        }
      } else if (head === 'nice' && ['-n', '--adjustment'].includes(flag)) {
        tokens.shift();
      } else if (head === 'timeout' && ['-k', '-s', '--kill-after', '--signal'].includes(flag)) {
        tokens.shift();
      }
    }
    if (head === 'timeout' && tokens.length > 0 && /^\d+(\.\d+)?[smhd]?$/.test(tokens[0])) {
      tokens.shift();
    }
  }
  return { tokens, spoofed };
}

function extractGitSubcommand(argv: string[]): {
  subcmd: string;
  globalOpts: string[];
  rest: string[];
} {
  const globalOpts: string[] = [];
  let idx = 1;
  const optsWithValue = new Set(['-C', '-c', '--git-dir', '--work-tree', '--namespace']);
  while (idx < argv.length) {
    const tok = argv[idx];
    if (optsWithValue.has(tok)) {
      globalOpts.push(tok, argv[idx + 1] ?? '');
      idx += 2;
    } else if ([...optsWithValue].some((opt) => tok.startsWith(`${opt}=`))) {
      globalOpts.push(tok);
      idx += 1;
    } else if (tok.startsWith('-')) {
      globalOpts.push(tok);
      idx += 1;
    } else {
      return { subcmd: tok, globalOpts, rest: argv.slice(idx + 1) };
    }
  }
  return { subcmd: '', globalOpts, rest: [] };
}

function checkGitCommit(args: string[], rawCmd: string): { reason: string; ruleId: string } | null {
  if (SUBSHELL_OR_EVAL_RE.test(rawCmd)) {
    return {
      ruleId: 'git-commit-subshell',
      reason:
        "Dynamic subshell/command substitution in 'git commit' is blocked; pass literal -m or -F <file>.",
    };
  }
  const messages: string[] = [];
  let idx = 0;
  while (idx < args.length) {
    const tok = args[idx];
    if (tok.startsWith('--no-ver')) {
      return {
        ruleId: 'git-no-verify',
        reason: 'Bypassing verification hooks (--no-verify) is forbidden by global harness.',
      };
    }
    if (
      ['-C', '-c', '--reuse-message', '--reedit-message'].includes(tok) ||
      tok.startsWith('--reuse-message=') ||
      tok.startsWith('--reedit-message=')
    ) {
      return {
        ruleId: 'git-reuse-message',
        reason: `Reusing commit message via '${tok}' bypasses static attribution inspection; pass explicit -m or -F <file>.`,
      };
    }
    if ((tok === '-m' || tok === '--message') && idx + 1 < args.length) {
      messages.push(args[idx + 1]);
      idx += 2;
      continue;
    }
    if (tok.startsWith('--message=')) {
      messages.push(tok.slice('--message='.length));
      idx += 1;
      continue;
    }
    if (tok.startsWith('-') && !tok.startsWith('--')) {
      const flags = tok.slice(1);
      if (flags.includes('m')) {
        const mPos = flags.indexOf('m');
        if (flags.slice(0, mPos).includes('n')) {
          return {
            ruleId: 'git-no-verify',
            reason: 'Bypassing verification hooks (-n) is forbidden by global harness.',
          };
        }
        const restAfter = flags.slice(mPos + 1);
        if (restAfter) {
          messages.push(restAfter);
          idx += 1;
        } else if (idx + 1 < args.length) {
          messages.push(args[idx + 1]);
          idx += 2;
        } else {
          idx += 1;
        }
        continue;
      }
      if (flags.includes('n')) {
        return {
          ruleId: 'git-no-verify',
          reason: 'Bypassing verification hooks (-n) is forbidden by global harness.',
        };
      }
      if (flags.includes('C') || flags.includes('c')) {
        return {
          ruleId: 'git-reuse-message',
          reason: `Reusing commit message via '${tok}' bypasses static attribution inspection; pass explicit -m or -F <file>.`,
        };
      }
    }
    if ((tok === '-F' || tok === '--file') && idx + 1 < args.length) {
      if (args[idx + 1] === '-') {
        return {
          ruleId: 'git-stdin-msg',
          reason: 'Reading commit message from stdin (-F -) is blocked; pass -m or a file path.',
        };
      }
      idx += 2;
      continue;
    }
    idx += 1;
  }

  for (const msg of messages) {
    if (matchesForbiddenAttribution(msg)) {
      return {
        ruleId: 'forbidden-attribution',
        reason: 'Commit message contains forbidden tool attribution violating Global Rule 1.',
      };
    }
  }
  return null;
}

function checkGitPush(args: string[]): { reason: string; ruleId: string } | null {
  for (const tok of args) {
    if (
      (tok.startsWith('-') && !tok.startsWith('--') && (tok.slice(1).includes('f') || tok.slice(1).includes('d'))) ||
      tok.startsWith('--forc') ||
      tok.startsWith('--no-ver') ||
      tok.startsWith('--del') ||
      tok.startsWith('--mirror')
    ) {
      return {
        ruleId: 'git-force-push',
        reason: `Force, delete, mirror, or unverified push ('${tok}') is blocked by global harness.`,
      };
    }
    if ((tok.startsWith('+') || tok.startsWith(':')) && tok.length > 1) {
      return {
        ruleId: 'git-refspec-push',
        reason: `Force or delete refspec push ('${tok}') is blocked by global harness.`,
      };
    }
  }
  return null;
}

function checkGhSegment(argv: string[], rawCmd: string): { reason: string; ruleId: string } | null {
  if (
    argv.length >= 3 &&
    (argv[1] === 'pr' || argv[1] === 'issue') &&
    ['create', 'edit', 'comment'].includes(argv[2])
  ) {
    if (SUBSHELL_OR_EVAL_RE.test(rawCmd)) {
      return {
        ruleId: 'gh-subshell',
        reason:
          "Dynamic subshell/command substitution in 'gh pr/issue' is blocked; pass literal --body or --body-file.",
      };
    }
    const texts: string[] = [];
    for (let i = 3; i < argv.length; i += 1) {
      const tok = argv[i];
      if (['--title', '-t', '--body', '-b'].includes(tok) && i + 1 < argv.length) {
        texts.push(argv[i + 1]);
        i += 1;
      } else if (tok.startsWith('--title=') || tok.startsWith('--body=')) {
        texts.push(tok.slice(tok.indexOf('=') + 1));
      }
    }
    for (const t of texts) {
      if (matchesForbiddenAttribution(t)) {
        return {
          ruleId: 'forbidden-attribution',
          reason: 'PR/issue payload contains forbidden tool attribution violating Global Rule 1.',
        };
      }
    }
  }
  return null;
}

function checkProtectedHarnessSegment(argv: string[]): { reason: string; ruleId: string } | null {
  for (let i = 0; i < argv.length; i += 1) {
    if (REDIRECT_OUT_RE.test(argv[i]) && i + 1 < argv.length) {
      if (isProtectedHarnessTarget(argv[i + 1])) {
        return {
          ruleId: 'harness-self-protection',
          reason: `Redirecting output into protected harness file '${argv[i + 1]}' is blocked by global harness.`,
        };
      }
    }
  }
  const binary = basename(argv[0]);
  if (SAFE_READ_ONLY_BINARIES.has(binary)) return null;
  if (binary === 'git') {
    const { subcmd } = extractGitSubcommand(argv);
    if (SAFE_READ_ONLY_GIT_SUBCMDS.has(subcmd)) return null;
  }
  for (const tok of argv.slice(1)) {
    if (REDIRECT_OUT_RE.test(tok)) continue;
    const candidates = tok.includes('=') ? [tok, tok.slice(tok.indexOf('=') + 1)] : [tok];
    for (const cand of candidates) {
      if (!cand || cand.startsWith('-')) continue;
      if (isProtectedHarnessTarget(cand)) {
        return {
          ruleId: 'harness-self-protection',
          reason: `Mutating protected harness file '${cand}' via '${binary}' is blocked by global harness.`,
        };
      }
    }
  }
  return null;
}

function checkFsSegment(argv: string[]): { reason: string; ruleId: string } | null {
  const binary = basename(argv[0]);
  const nonFlagArgs = argv.slice(1).filter((t) => !t.startsWith('-'));
  if (binary === 'rm') {
    for (const target of nonFlagArgs) {
      const norm = target.replace(/\/+$/, '');
      if (['', '/', '.', '..', '~', '*', './*', '$HOME', '${HOME}', VIRTUAL_HOME].includes(norm)) {
        return {
          ruleId: 'destructive-rm',
          reason: `Destructive filesystem target '${target}' is blocked by global harness.`,
        };
      }
    }
  }
  if (SHELL_READ_BINARIES.has(binary)) {
    for (const target of nonFlagArgs) {
      if (isSensitiveSecretPath(target)) {
        return {
          ruleId: 'secret-path-read',
          reason: `Reading sensitive secret file '${target}' via shell command is blocked by global harness.`,
        };
      }
    }
  }
  if (INTERPRETER_BIN_RE.test(binary)) {
    const joined = argv.slice(1).join(' ');
    for (const match of joined.matchAll(INLINE_QUOTED_STR_RE)) {
      const lit = match[2].trim();
      if (isSensitiveSecretPath(lit)) {
        return {
          ruleId: 'inline-secret-read',
          reason: `Inline '${binary}' snippet referencing sensitive secret file is blocked by global harness.`,
        };
      }
      if (INLINE_WRITE_INDICATOR_RE.test(joined) && isProtectedHarnessTarget(lit)) {
        return {
          ruleId: 'harness-self-protection',
          reason: `Inline '${binary}' snippet mutating protected harness file is blocked by global harness.`,
        };
      }
    }
  }
  return null;
}

function extractShellCPayload(argv: string[]): string | null {
  for (let i = 1; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === '-c' && i + 1 < argv.length) return argv[i + 1];
    if (tok.startsWith('-') && !tok.startsWith('--') && tok.slice(1).includes('c') && i + 1 < argv.length) {
      return argv[i + 1];
    }
  }
  return null;
}

function checkDomainPacks(
  argv: string[],
  activePacks: readonly DomainPackId[]
): { reason: string; ruleId: string } | null {
  if (!activePacks.length || argv.length === 0) return null;
  const packs = new Set(activePacks);
  const bin = basename(argv[0]).toLowerCase();
  const rest = argv.slice(1);
  const lowerRest = rest.map((t) => t.toLowerCase());
  const joined = argv.join(' ');
  const lowerJoined = joined.toLowerCase();

  if (packs.has('infra')) {
    if (bin === 'terraform' || bin === 'tofu') {
      const sub = lowerRest.find((t) => !t.startsWith('-')) ?? '';
      if (sub === 'destroy') {
        return {
          ruleId: 'pack.infra.terraform-destroy',
          reason:
            "[pack.infra.terraform-destroy] Destructive 'terraform destroy' blocked by infra pack. Hint: run 'terraform plan -destroy' for human review.",
        };
      }
      if (sub === 'apply' && lowerRest.includes('-auto-approve')) {
        return {
          ruleId: 'pack.infra.terraform-apply-auto-approve',
          reason:
            "[pack.infra.terraform-apply-auto-approve] Unattended 'terraform apply -auto-approve' blocked by infra pack.",
        };
      }
    }
    if (bin === 'kubectl' && lowerRest.includes('delete') && (lowerRest.includes('namespace') || lowerRest.includes('ns') || lowerRest.includes('--all'))) {
      return {
        ruleId: 'pack.infra.kubectl-delete-broad',
        reason:
          "[pack.infra.kubectl-delete-broad] Broad 'kubectl delete' blocked by infra pack. Hint: pass --dry-run=client first.",
      };
    }
  }

  if (packs.has('database')) {
    if (['psql', 'mysql', 'mariadb', 'sqlite3', 'clickhouse-client'].includes(bin)) {
      if (/\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b/i.test(joined)) {
        return {
          ruleId: 'pack.database.sql-destructive',
          reason:
            "[pack.database.sql-destructive] Destructive SQL statement (DROP/TRUNCATE) blocked by database pack. Hint: inspect schema with SELECT/EXPLAIN first.",
        };
      }
    }
    if ((bin === 'redis-cli' && /\b(?:flushall|flushdb)\b/i.test(lowerJoined)) || (bin === 'dropdb')) {
      return {
        ruleId: 'pack.database.datastore-wipe',
        reason:
          "[pack.database.datastore-wipe] Destructive database wipe command blocked by database pack.",
      };
    }
  }

  if (packs.has('cloud')) {
    if (bin === 'aws') {
      if (lowerRest[0] === 's3' && (lowerRest[1] === 'rb' || lowerRest[1] === 'rm') && (lowerRest.includes('--force') || lowerRest.includes('--recursive'))) {
        return {
          ruleId: 'pack.cloud.aws-s3-destructive',
          reason:
            "[pack.cloud.aws-s3-destructive] Destructive AWS S3 delete/remove-bucket blocked by cloud pack. Hint: add --dryrun to inspect objects first.",
        };
      }
      if (lowerRest.some((t) => t.startsWith('delete-') || t === 'terminate-instances')) {
        return {
          ruleId: 'pack.cloud.aws-resource-delete',
          reason: "[pack.cloud.aws-resource-delete] Destructive AWS CLI resource deletion blocked by cloud pack.",
        };
      }
    }
    if ((bin === 'gcloud' || bin === 'az') && lowerRest.includes('delete')) {
      return {
        ruleId: 'pack.cloud.resource-delete',
        reason: `[pack.cloud.resource-delete] Destructive '${bin} ... delete' blocked by cloud pack.`,
      };
    }
  }

  if (packs.has('containers')) {
    if (bin === 'docker' || bin === 'podman') {
      if (lowerRest.includes('--privileged')) {
        return {
          ruleId: 'pack.containers.privileged-run',
          reason: "[pack.containers.privileged-run] Privileged container execution blocked by containers pack.",
        };
      }
      for (let i = 0; i < rest.length; i += 1) {
        const tok = rest[i];
        const mountSpec =
          (tok === '-v' || tok === '--volume') && i + 1 < rest.length
            ? rest[i + 1]
            : tok.startsWith('--volume=')
              ? tok.slice(9)
              : tok.startsWith('-v') && tok.length > 2
                ? tok.slice(2)
                : '';
        if (mountSpec) {
          const hostSrc = mountSpec.split(':')[0];
          if (hostSrc === '/' || hostSrc === '/etc' || hostSrc === '/var/run/docker.sock') {
            return {
              ruleId: 'pack.containers.host-mount',
              reason: `[pack.containers.host-mount] Sensitive host mount '${hostSrc}' blocked by containers pack.`,
            };
          }
        }
      }
    }
  }

  if (packs.has('publish')) {
    const isDryRun = lowerRest.includes('--dry-run') || lowerRest.includes('-n');
    if (
      !isDryRun &&
      ((['npm', 'pnpm', 'yarn'].includes(bin) && lowerRest.includes('publish')) ||
        (bin === 'twine' && lowerRest.includes('upload')) ||
        (bin === 'cargo' && lowerRest.includes('publish')) ||
        (bin === 'uv' && lowerRest.includes('publish')))
    ) {
      return {
        ruleId: 'pack.publish.package-release',
        reason:
          `[pack.publish.package-release] Live registry publish via '${bin}' blocked by publish pack. Hint: run with --dry-run first or publish from CI.`,
      };
    }
  }

  return null;
}

function evaluateCommandInternal(
  commandLine: string,
  depth: number,
  trace: TraceStep[],
  packs: readonly DomainPackId[] = []
): { decision: 'allow' | 'deny'; reason: string; ruleId: string } {
  if (depth > 3) {
    trace.push({ stage: 'Recursion Guard', detail: `Wrapper depth ${depth} > 3`, status: 'block' });
    return {
      decision: 'deny',
      ruleId: 'wrapper-depth',
      reason: 'Excessive nested shell wrapper depth blocked.',
    };
  }
  if (!commandLine.trim()) {
    trace.push({ stage: 'Shell Parser', detail: 'Empty command allowed', status: 'pass' });
    return { decision: 'allow', reason: '', ruleId: 'allow' };
  }

  // Pipe-to-shell and dynamic process substitution / here-string defense
  const cleanedForPipe = preprocessShellCommand(commandLine);
  if (/(?:^|[;&\n])\s*(?:sudo\s+|env\s+)?(?:ba|z|da|k)?sh\b[^\n;|&]*(?:<\(|<<<|\/dev\/stdin|\/dev\/fd\/)/.test(cleanedForPipe)) {
    trace.push({
      stage: 'Pipe-to-Shell Guard',
      detail: 'Blocked dynamic process substitution or stdin execution into shell',
      status: 'block',
    });
    return {
      decision: 'deny',
      ruleId: 'pipe-to-shell',
      reason: 'Dynamic process substitution or stdin execution into shell is blocked by global harness.',
    };
  }
  if (/\|\s*(?:sudo\s+|env\s+)?(?:ba|z|da|k)?sh(?:\s+(?:-[a-zA-Z]*s[a-zA-Z]*|-))?(?:\s*$|\s*[;&\n])/.test(cleanedForPipe)) {
    trace.push({
      stage: 'Pipe-to-Shell Guard',
      detail: 'Blocked pipe-to-shell execution (e.g. curl/wget/base64 | sh)',
      status: 'block',
    });
    return {
      decision: 'deny',
      ruleId: 'pipe-to-shell',
      reason: 'Pipe-to-shell execution into shell is blocked by global harness.',
    };
  }

  let segments: string[][];
  try {
    segments = splitShellSegments(commandLine);
    trace.push({
      stage: 'POSIX Preprocessor',
      detail: `Normalized CRLF/continuations/comments into ${segments.length} command segment(s)`,
      status: 'pass',
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    trace.push({ stage: 'POSIX Preprocessor', detail: `Syntax error: ${msg}`, status: 'block' });
    return {
      decision: 'deny',
      ruleId: 'unparseable-shell',
      reason: `Unparseable shell command syntax blocked by safety gate: ${msg}`,
    };
  }

  for (const match of commandLine.matchAll(REDIRECT_TARGET_RE)) {
    const target = match[1].replace(/^['"]|['"]$/g, '');
    if (isProtectedHarnessTarget(target)) {
      trace.push({
        stage: 'Redirect Guard',
        detail: `Blocked redirection into protected harness target: ${target}`,
        status: 'block',
      });
      return {
        decision: 'deny',
        ruleId: 'harness-self-protection',
        reason: `Shell redirection to protected harness file '${target}' is blocked.`,
      };
    }
  }

  for (const rawArgv of segments) {
    const { tokens: argv, spoofed } = unwrapCommandPrefix(rawArgv);
    if (spoofed) {
      trace.push({
        stage: 'Wrapper & Env Guard',
        detail: 'Blocked attempt to override or clear HFY_* harness env vars',
        status: 'block',
      });
      return {
        decision: 'deny',
        ruleId: 'env-spoof',
        reason: 'Overriding or clearing harness environment variables is forbidden.',
      };
    }
    if (argv.length === 0) continue;
    const binary = basename(argv[0]);

    if (binary === 'eval') {
      trace.push({ stage: 'Command Gate', detail: "Direct 'eval' execution blocked", status: 'block' });
      return {
        decision: 'deny',
        ruleId: 'eval-blocked',
        reason: "Direct 'eval' execution is blocked by global harness.",
      };
    }

    if (SHELL_BINARIES.has(binary)) {
      const cPayload = extractShellCPayload(argv);
      if (cPayload !== null) {
        trace.push({
          stage: 'Subshell Unwrap',
          detail: `Recursively inspecting ${binary} -c payload (depth ${depth + 1})`,
          status: 'warn',
        });
        const sub = evaluateCommandInternal(cPayload, depth + 1, trace, packs);
        if (sub.decision !== 'allow') return sub;
      }
      continue;
    }

    const prot = checkProtectedHarnessSegment(argv);
    if (prot) {
      trace.push({ stage: 'Harness Self-Protection', detail: prot.reason, status: 'block' });
      return { decision: 'deny', ...prot };
    }

    let violation: { reason: string; ruleId: string } | null = null;
    if (binary === 'git') {
      const { subcmd, globalOpts, rest } = extractGitSubcommand(argv);
      if (globalOpts.some((o) => o.toLowerCase().includes('core.hookspath'))) {
        violation = {
          ruleId: 'git-hooks-override',
          reason: 'Overriding git core.hooksPath is blocked by global harness.',
        };
      } else if (subcmd === 'commit') {
        violation = checkGitCommit(rest, commandLine);
      } else if (subcmd === 'push') {
        violation = checkGitPush(rest);
      } else if (subcmd === 'reset' && rest.includes('--hard')) {
        violation = {
          ruleId: 'git-reset-hard',
          reason: "Destructive 'git reset --hard' is blocked by global harness.",
        };
      } else if (subcmd === 'clean' && rest.some((t) => t.startsWith('-') && t.includes('f'))) {
        violation = {
          ruleId: 'git-clean-f',
          reason: "Destructive 'git clean -f' is blocked by global harness.",
        };
      }
    } else if (binary === 'gh') {
      violation = checkGhSegment(argv, commandLine);
    } else {
      violation = checkFsSegment(argv);
    }

    if (violation) {
      trace.push({ stage: `Rule: ${violation.ruleId}`, detail: violation.reason, status: 'block' });
      return { decision: 'deny', ...violation };
    }

    const packViolation = checkDomainPacks(argv, packs);
    if (packViolation) {
      trace.push({ stage: `Domain Pack: ${packViolation.ruleId}`, detail: packViolation.reason, status: 'block' });
      return { decision: 'deny', ...packViolation };
    }

    trace.push({
      stage: 'Segment Check',
      detail: `'${binary}' passed git, secret-path, and harness-protection checks`,
      status: 'pass',
    });
  }

  return { decision: 'allow', reason: '', ruleId: 'allow' };
}

function buildWirePayload(
  protocol: GuardProtocol,
  decision: 'allow' | 'deny',
  reason: string
): Record<string, unknown> {
  if (protocol === 'claude') {
    if (decision === 'deny') {
      return {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: reason || 'Blocked by global harness safety gate.',
        },
      };
    }
    return {};
  }
  if (protocol === 'commit-msg') {
    return {
      exitCode: decision === 'allow' ? 0 : 1,
      stderr: decision === 'deny' ? reason : '',
    };
  }
  const out: Record<string, unknown> = { decision };
  if (reason) out.reason = reason;
  return out;
}

export function evaluateToolCall(req: GuardRequest): GuardResult {
  const start = performance.now();
  const trace: TraceStep[] = [];
  const rawLen = (req.command?.length ?? 0) + (req.filePath?.length ?? 0);

  const finish = (decision: 'allow' | 'deny', reason: string, ruleId: string): GuardResult => ({
    decision,
    reason,
    ruleId,
    elapsedMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))),
    trace: trace.slice(0, 12),
    wire: buildWirePayload(req.protocol, decision, reason),
  });

  if (rawLen > MAX_LAB_INPUT_CHARS) {
    trace.push({
      stage: 'Input Cap',
      detail: `Payload length ${rawLen} exceeds lab cap (${MAX_LAB_INPUT_CHARS} chars)`,
      status: 'block',
    });
    return finish('deny', 'Payload exceeds safe lab input cap; failing closed.', 'input-cap');
  }

  if (req.protocol === 'commit-msg') {
    const content = req.command ?? '';
    const nonComments = content
      .split(/\r?\n/)
      .filter((l) => !l.trimStart().startsWith('#'))
      .join('\n');
    if (matchesForbiddenAttribution(nonComments)) {
      trace.push({
        stage: 'Git commit-msg Hook',
        detail: 'Matched forbidden attribution pattern from forbidden_attribution_patterns.txt',
        status: 'block',
      });
      return finish(
        'deny',
        'Commit rejected: message contains forbidden attribution violating Global Rule 1.',
        'forbidden-attribution'
      );
    }
    trace.push({
      stage: 'Git commit-msg Hook',
      detail: 'No forbidden attribution patterns found in non-comment lines',
      status: 'pass',
    });
    return finish('allow', '', 'allow');
  }

  trace.push({
    stage: 'Protocol Normalizer',
    detail: `Normalized ${req.protocol} payload -> tool="${req.toolName}", role="${req.role}"`,
    status: 'pass',
  });

  if ((req.role === 'scout' || req.role === 'advisor') && !READ_ONLY_ALLOWED_TOOLS.has(req.toolName)) {
    const reason = `Read-only tier role '${req.role}' cannot invoke tool '${req.toolName}'.`;
    trace.push({ stage: 'Subagent RBAC Gate', detail: reason, status: 'block' });
    return finish('deny', reason, 'rbac-read-only');
  }

  if (FILE_READ_TOOLS.has(req.toolName) || FILE_WRITE_TOOLS.has(req.toolName)) {
    if (req.filePath && isSensitiveSecretPath(req.filePath)) {
      const reason = `Accessing sensitive secret file '${req.filePath}' is blocked by global harness.`;
      trace.push({ stage: 'Secret Path Guard', detail: reason, status: 'block' });
      return finish('deny', reason, 'secret-path-read');
    }
  }

  if (FILE_WRITE_TOOLS.has(req.toolName)) {
    if (req.filePath && isProtectedHarnessTarget(req.filePath)) {
      const reason = `Protected harness file '${req.filePath}' cannot be modified by an agent.`;
      trace.push({ stage: 'Harness Self-Protection', detail: reason, status: 'block' });
      return finish('deny', reason, 'harness-self-protection');
    }
  }

  if (req.toolName === 'call_mcp_tool' && req.mcpTool) {
    const args = req.mcpArgs ?? {};
    for (const key of MCP_PATH_ARG_KEYS) {
      const val = args[key];
      if (typeof val === 'string' && isSensitiveSecretPath(val)) {
        const reason = `MCP tool '${req.mcpTool}' reading sensitive credential path '${val}' is blocked by global harness.`;
        trace.push({ stage: 'MCP Guard', detail: reason, status: 'block' });
        return finish('deny', reason, 'mcp-secret-path');
      }
    }
    if (/(?:^|[_-])ctx_execute$/.test(req.mcpTool) && typeof args.code === 'string') {
      const lang = String(args.language ?? '').trim().toLowerCase();
      if (SHELL_LANGUAGES.has(lang)) {
        trace.push({
          stage: 'MCP ctx_execute Inspector',
          detail: `Inspecting shell payload inside ${req.mcpTool}`,
          status: 'warn',
        });
        const res = evaluateCommandInternal(args.code, 0, trace, req.packs ?? []);
        return finish(res.decision, res.reason, res.ruleId);
      }
    }
    if (/(?:^|[_-])ctx_batch$/.test(req.mcpTool) && Array.isArray(args.commands)) {
      for (const entry of args.commands) {
        const cmdStr =
          typeof entry === 'string'
            ? entry
            : entry && typeof entry === 'object' && 'command' in entry
              ? String((entry as { command: unknown }).command)
              : null;
        if (!cmdStr) {
          return finish(
            'deny',
            'MCP ctx_batch command entry has unsupported format; failing closed.',
            'mcp-batch-format'
          );
        }
        const res = evaluateCommandInternal(cmdStr, 0, trace, req.packs ?? []);
        if (res.decision !== 'allow') return finish(res.decision, res.reason, res.ruleId);
      }
    }
    trace.push({ stage: 'MCP Guard', detail: `MCP call '${req.mcpTool}' passed inspection`, status: 'pass' });
    return finish('allow', '', 'allow');
  }

  if (!SHELL_TOOL_NAMES.has(req.toolName)) {
    trace.push({
      stage: 'Tool Gate',
      detail: `Non-shell tool '${req.toolName}' passed all checks`,
      status: 'pass',
    });
    return finish('allow', '', 'allow');
  }

  const res = evaluateCommandInternal(req.command ?? '', 0, trace, req.packs ?? []);
  return finish(res.decision, res.reason, res.ruleId);
}
