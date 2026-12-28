/**
 * Client-side educational simulation of core/scripts/post-tool-secret-scrubber.py.
 * Preserves the exact 13 bounded-quantifier ReDoS-safe patterns and fail-open contract.
 */

export const MAX_SCRUB_INPUT_CHARS = 32_768;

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
  wire: Record<string, string>;
}

const SECRET_PATTERNS: ReadonlyArray<{
  label: string;
  regex: RegExp;
  replacement: string;
}> = [
  {
    label: 'PRIVATE_KEY',
    regex:
      /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    label: 'PRIVATE_KEY',
    regex: /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]*$/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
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

export function scrubToolOutput(input: string): ScrubResult {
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

  let redacted = input;
  const counts = new Map<string, number>();

  for (const { label, regex, replacement } of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    const found = redacted.match(regex);
    if (found && found.length > 0) {
      counts.set(label, (counts.get(label) ?? 0) + found.length);
      redacted = redacted.replace(regex, replacement);
    }
  }

  const changed = redacted !== input;
  const matches: ScrubMatch[] = [...counts.entries()].map(([label, count]) => ({ label, count }));
  return {
    changed,
    redacted,
    matches,
    elapsedMs: Math.max(0.1, Number((performance.now() - start).toFixed(2))),
    failOpenReason: null,
    wire: changed ? { overwriteResult: redacted } : {},
  };
}
