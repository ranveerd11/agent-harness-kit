#!/usr/bin/env node
/**
 * Site hygiene check (Checkpoint 1 Blocker B1 & B4).
 * Scans site/src for em-dashes, unsafe DOM/eval APIs, personal paths,
 * and raw secret-shaped literals.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(__dirname, '..', 'src');

const CHECKS = [
  { name: 'em-dash', regex: /\u2014/ },
  { name: 'dangerouslySetInnerHTML', regex: /\bdangerouslySetInnerHTML\b/ },
  { name: 'eval-call', regex: /\beval\s*\(/ },
  { name: 'new-function', regex: /\bnew\s+Function\s*\(/ },
  { name: 'personal-home-path', regex: /\/Users\/[a-zA-Z0-9._-]+\// },
  { name: 'raw-aws-key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'raw-github-token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b/ },
  { name: 'raw-anthropic-key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'raw-stripe-key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
];

const IGNORE_FILES = new Set(['generatedRepoData.ts', 'golden.json']);

function walk(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walk(full));
    } else if (/\.(ts|tsx|css|html)$/.test(entry.name) && !IGNORE_FILES.has(entry.name)) {
      results.push(full);
    }
  }
  return results;
}

const failures = [];
for (const file of walk(srcDir)) {
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const check of CHECKS) {
      if (check.regex.test(line)) {
        failures.push(`${path.relative(srcDir, file)}:${idx + 1} [${check.name}]`);
      }
    }
  });
}

if (failures.length > 0) {
  console.error('Site hygiene check failed:');
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

console.log('Site hygiene check passed (0 issues).');
