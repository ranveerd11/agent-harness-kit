/**
 * Client-side educational simulation of core/scripts/post-tool-secret-scrubber.py.
 * Preserves the O(N) linear PEM block scanner, 19 provider/token regexes,
 * .env secret line scrubber, cross-harness wire formats (agy/claude/grok),
 * and fail-open contract.
 */

export const MAX_SCRUB_INPUT_CHARS = 32_768;

export type ScrubberProtocol = 'agy' | 'claude' | 'grok';

export interface ScrubMatch {
  label: string;
  count: number;
}

export interface ScrubResult {
  changed: boolean;
  redacted: string;
  matches: ScrubMatch[];
  elapsedMs: number;
  failOpenReason: string | null;
  wire: Record<string, unknown>;
}

const PEM_BEGIN_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const PEM_END_RE = /-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----(?:\\n)?/g;
const PEM_MAX_BLOCK_CHARS = 16384;

const SECRET_PATTERNS: ReadonlyArray<{
  label: string;
  regex: RegExp;
  replacement: string;
}> = [
  {
    label: 'ANTHROPIC_KEY',
    regex: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:ANTHROPIC_KEY]',
  },
  {
    label: 'OPENAI_KEY',
    regex: /(?<![A-Za-z0-9_-])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,256}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:OPENAI_KEY]',
  },
  {
    label: 'STRIPE_KEY',
    regex: /(?<![A-Za-z0-9_-])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,128}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:STRIPE_KEY]',
  },
  {
    label: 'API_KEY',
    regex: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{32,128}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:API_KEY]',
  },
  {
    label: 'AWS_ACCESS_KEY',
    regex: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/g,
    replacement: '[REDACTED:AWS_ACCESS_KEY]',
  },
  {
    label: 'GITHUB_TOKEN',
    regex:
      /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{30,255})(?![A-Za-z0-9_])/g,
    replacement: '[REDACTED:GITHUB_TOKEN]',
  },
  {
    label: 'GOOGLE_API_KEY',
    regex: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:GOOGLE_API_KEY]',
  },
  {
    label: 'GOOGLE_OAUTH_TOKEN',
    regex: /(?<![A-Za-z0-9._-])ya29\.[0-9A-Za-z._-]{30,256}(?![A-Za-z0-9._-])/g,
    replacement: '[REDACTED:GOOGLE_OAUTH_TOKEN]',
  },
  {
    label: 'SLACK_TOKEN',
    regex: /(?<![A-Za-z0-9-])xox[baprs]-[0-9A-Za-z-]{10,200}(?![A-Za-z0-9-])/g,
    replacement: '[REDACTED:SLACK_TOKEN]',
  },
  {
    label: 'SENDGRID_KEY',
    regex: /(?<![A-Za-z0-9_-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:SENDGRID_KEY]',
  },
  {
    label: 'NPM_TOKEN',
    regex: /(?<![A-Za-z0-9_-])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:NPM_TOKEN]',
  },
  {
    label: 'PYPI_TOKEN',
    regex: /(?<![A-Za-z0-9_-])pypi-AgEI[A-Za-z0-9_-]{30,256}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:PYPI_TOKEN]',
  },
  {
    label: 'HF_TOKEN',
    regex: /(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{34,128}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:HF_TOKEN]',
  },
  {
    label: 'GITLAB_TOKEN',
    regex: /(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,64}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:GITLAB_TOKEN]',
  },
  {
    label: 'DO_TOKEN',
    regex: /(?<![A-Za-z0-9_-])dop_v1_[a-f0-9]{64}(?![A-Za-z0-9_-])/g,
    replacement: '[REDACTED:DO_TOKEN]',
  },
  {
    label: 'AZURE_KEY',
    regex: /\b(AccountKey|SharedAccessKey)=([A-Za-z0-9+/=]{32,128})/g,
    replacement: '$1=[REDACTED:AZURE_KEY]',
  },
  {
    label: 'AZURE_SAS',
    regex: /([?&]sv=[^&\s]{4,32}[^\s]{0,256}[?&]sig=)([A-Za-z0-9%+/=]{32,128})/g,
    replacement: '$1[REDACTED:AZURE_SAS]',
  },
  {
    label: 'JWT',
    regex:
      /(Authorization\s*:\s*Bearer\s+)eyJ[A-Za-z0-9_-]{10,512}\.eyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,1024}(?![A-Za-z0-9_-])/gi,
    replacement: '$1[REDACTED:JWT]',
  },
  {
    label: 'URL_PASSWORD',
    regex:
      /((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:@/\s]{1,64}:)[^@/\s]{4,128}(@)/g,
    replacement: '$1[REDACTED:URL_PASSWORD]$2',
  },
];

const ENV_SECRET_LINE_RE =
  /^([ \t]*(?:export[ \t]+)?[A-Z][A-Z0-9_]{0,60}_(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY)[ \t]*=[ \t]*)("?'?)([^\s"'#\r\n]{8,256})(\2)[ \t]*$/gm;
const ENV_SECRET_EXACT_KEY_RE =
  /^([ \t]*(?:export[ \t]+)?(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH_KEY|CLIENT_SECRET|SIGNING_KEY)[ \t]*=[ \t]*)("?'?)([^\s"'#\r\n]{8,256})(\2)[ \t]*$/gm;
const ENV_SAFE_PLACEHOLDER_RE =
  /^(?:changeme|example|placeholder|your[_-].*|xxx+|000+|\*+|true|false|null|none|\$\{.*|\$\(.*|<.*>|\[REDACTED:[A-Z0-9_]+\])$/i;

function scrubPemBlocks(text: string): { text: string; count: number } {
  if (!text.includes('PRIVATE KEY-----')) return { text, count: 0 };
  const parts: string[] = [];
  let pos = 0;
  let count = 0;
  const n = text.length;
  while (pos < n) {
    PEM_BEGIN_RE.lastIndex = pos;
    const mBegin = PEM_BEGIN_RE.exec(text);
    if (!mBegin) {
      parts.push(text.slice(pos));
      break;
    }
    parts.push(text.slice(pos, mBegin.index));
    parts.push('[REDACTED:PRIVATE_KEY]');
    count += 1;
    const searchStart = mBegin.index + mBegin[0].length;
    const searchSlice = text.slice(searchStart, Math.min(n, searchStart + PEM_MAX_BLOCK_CHARS));
    PEM_END_RE.lastIndex = 0;
    const mEnd = PEM_END_RE.exec(searchSlice);
    if (!mEnd) {
      break;
    }
    pos = searchStart + mEnd.index + mEnd[0].length;
  }
  return { text: parts.join(''), count };
}

function buildWire(protocol: ScrubberProtocol, redacted: string, changed: boolean): Record<string, unknown> {
  if (!changed) return {};
  if (protocol === 'claude') {
    return {
      hookSpecificOutput: {
        hookEventName: 'PostToolUse',
        updatedToolOutput: redacted,
      },
    };
  }
  if (protocol === 'grok') {
    return { updatedToolOutput: redacted };
  }
  return { overwriteResult: redacted };
}

export function scrubToolOutput(input: string, protocol: ScrubberProtocol = 'agy'): ScrubResult {
  const start = performance.now();
  if (!input) {
    return {
      changed: false,
      redacted: '',
      matches: [],
      elapsedMs: 0.1,
      failOpenReason: null,
      wire: {},
    };
  }
  if (input.length > MAX_SCRUB_INPUT_CHARS) {
    return {
      changed: false,
      redacted: input,
      matches: [],
      elapsedMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))),
      failOpenReason: `Oversized payload (${input.length} > ${MAX_SCRUB_INPUT_CHARS} chars): PostToolUse scrubber fails open and returns {} without blocking workflow.`,
      wire: {},
    };
  }

  const counts = new Map<string, number>();
  const pemRes = scrubPemBlocks(input);
  let redacted = pemRes.text;
  if (pemRes.count > 0) {
    counts.set('PRIVATE_KEY', pemRes.count);
  }

  for (const { label, regex, replacement } of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    const found = redacted.match(regex);
    if (found && found.length > 0) {
      counts.set(label, (counts.get(label) ?? 0) + found.length);
      redacted = redacted.replace(regex, replacement);
    }
  }

  const replaceEnv = (
    full: string,
    prefix: string,
    quote: string,
    val: string,
    endQuote: string
  ): string => {
    if (ENV_SAFE_PLACEHOLDER_RE.test(val)) return full;
    counts.set('ENV_SECRET', (counts.get('ENV_SECRET') ?? 0) + 1);
    return `${prefix}${quote}[REDACTED:ENV_SECRET]${endQuote}`;
  };

  redacted = redacted.replace(ENV_SECRET_LINE_RE, replaceEnv);
  redacted = redacted.replace(ENV_SECRET_EXACT_KEY_RE, replaceEnv);

  const changed = redacted !== input;
  const matches: ScrubMatch[] = [...counts.entries()].map(([label, count]) => ({ label, count }));
  return {
    changed,
    redacted,
    matches,
    elapsedMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))),
    failOpenReason: null,
    wire: buildWire(protocol, redacted, changed),
  };
}
