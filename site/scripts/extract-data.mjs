#!/usr/bin/env node
/**
 * Zero-drift data extractor for agent-harness-kit showcase.
 * Reads versions.lock, forbidden_attribution_patterns.txt, models.*.env,
 * core/skills, core/rules, and targets/ directly from the repository root
 * and writes site/src/data/generatedRepoData.ts.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteDir, '..');
const outPath = path.join(siteDir, 'src', 'data', 'generatedRepoData.ts');

function readText(relPath) {
  return fs.readFileSync(path.join(repoRoot, relPath), 'utf8');
}

function sanitizeCopy(text) {
  return text.replace(/\u2014/g, ' - ').replace(/\s+/g, ' ').trim();
}

function parseVersionsLock() {
  const raw = readText('versions.lock');
  const versions = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Z0-9_]+)="([^"]+)"$/);
    if (match) {
      versions[match[1]] = match[2];
    }
  }
  const required = ['CONTEXT_MODE_VERSION', 'OPENQODEX_VERSION', 'REA_AGENTS_VERSION'];
  for (const key of required) {
    if (!versions[key]) {
      throw new Error(`Missing required key ${key} in versions.lock`);
    }
  }
  return versions;
}

function parseAttributionPatterns() {
  const raw = readText('core/harness/forbidden_attribution_patterns.txt');
  const patterns = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    patterns.push(trimmed);
  }
  if (patterns.length === 0) {
    throw new Error('No patterns found in core/harness/forbidden_attribution_patterns.txt');
  }
  return patterns;
}

function parseModelsEnv(relPath) {
  const raw = readText(relPath);
  const env = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Z0-9_]+)="([^"]*)"$/);
    if (match) {
      env[match[1]] = match[2];
    }
  }
  return env;
}

function parseFrontmatter(raw) {
  const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return { name: '', description: '' };
  const block = match[1];
  const lines = block.split(/\r?\n/);
  let name = '';
  let description = '';
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith('name:')) {
      name = line.slice(5).trim().replace(/^["']|["']$/g, '');
    } else if (line.startsWith('description:')) {
      const rest = line.slice(12).trim();
      if (rest === '>' || rest === '>-' || rest === '|' || rest === '|-') {
        const collected = [];
        for (let j = i + 1; j < lines.length; j += 1) {
          if (/^\s+/.test(lines[j])) {
            collected.push(lines[j].trim());
          } else {
            break;
          }
        }
        description = collected.join(' ');
      } else {
        description = rest.replace(/^["']|["']$/g, '');
      }
    }
  }
  return { name, description };
}

function categorizeSkill(slug) {
  const workflowSlugs = new Set([
    'tiered-workflow',
    'openqodex',
    'pr-preparer',
    'staff-engineer-plan-reviewer',
    'code-reviewer',
    'security-reviewer',
  ]);
  const frontendSlugs = new Set([
    'frontend-ui-builder',
    'frontend-ux-architect',
    'ui-ux-engineer',
    'ux-research-investigator',
    'playwright-frontend-qa',
  ]);
  const qualitySlugs = new Set([
    'tdd-guide',
    'test-automation-specialist',
    'qa-bug-hunter',
    'build-error-resolver',
  ]);
  if (workflowSlugs.has(slug)) return 'Workflow & Audit';
  if (frontendSlugs.has(slug)) return 'Frontend & UX';
  if (qualitySlugs.has(slug)) return 'Testing & QA';
  return 'Architecture & Systems';
}

function extractSkills() {
  const skillsRoot = path.join(repoRoot, 'core', 'skills');
  const dirs = fs
    .readdirSync(skillsRoot, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  const skills = dirs.map((slug) => {
    const raw = fs.readFileSync(path.join(skillsRoot, slug, 'SKILL.md'), 'utf8');
    const fm = parseFrontmatter(raw);
    let summary = sanitizeCopy(fm.description);
    const exIdx = summary.indexOf('Examples:');
    if (exIdx > 0) summary = summary.slice(0, exIdx).trim();
    if (summary.length > 200) {
      summary = `${summary.slice(0, 197).trimEnd()}...`;
    }
    return {
      slug,
      name: fm.name || slug,
      category: categorizeSkill(slug),
      summary,
    };
  });

  if (skills.length < 15) {
    throw new Error(`Expected >=15 skills in core/skills, found ${skills.length}`);
  }
  return skills;
}

function extractRules() {
  const rulesRoot = path.join(repoRoot, 'core', 'rules');
  const files = fs
    .readdirSync(rulesRoot)
    .filter((f) => f.endsWith('.md'))
    .sort();
  return files.map((file) => {
    const raw = fs.readFileSync(path.join(rulesRoot, file), 'utf8');
    const triggerMatch = raw.match(/^trigger:\s*(.+)$/m);
    const descMatch = raw.match(/^description:\s*(.+)$/m);
    return {
      file,
      trigger: triggerMatch ? triggerMatch[1].trim() : 'always_on',
      description: descMatch
        ? sanitizeCopy(descMatch[1].replace(/^["']|["']$/g, ''))
        : file,
    };
  });
}

function countTests() {
  const testsRoot = path.join(repoRoot, 'core', 'scripts', 'tests');
  const files = fs.readdirSync(testsRoot).filter((f) => f.startsWith('test_') && f.endsWith('.py'));
  let testCount = 0;
  for (const f of files) {
    const raw = fs.readFileSync(path.join(testsRoot, f), 'utf8');
    const matches = raw.match(/^\s*def test_/gm);
    testCount += matches ? matches.length : 0;
  }
  return { suites: files.length, tests: testCount };
}

function countTargetsFromInstaller() {
  const raw = readText('install.sh');
  const m = raw.match(/VALID_TARGETS\s*=\s*\(([^)]+)\)/);
  if (!m) throw new Error('Could not find VALID_TARGETS in install.sh');
  const items = m[1].match(/"[^"]+"/g) || [];
  if (items.length === 0) throw new Error('Empty VALID_TARGETS in install.sh');
  return items.length;
}

function countScrubberPatterns() {
  const raw = readText('core/scripts/post-tool-secret-scrubber.py');
  const blockMatch = raw.match(/SECRET_PATTERNS[^=]*=\s*\(([\s\S]*?)\n\)/);
  if (!blockMatch) throw new Error('Could not find SECRET_PATTERNS in post-tool-secret-scrubber.py');
  const matches = blockMatch[1].match(/re\.compile\(/g) || [];
  // +1 for linear PEM block scanner + 1 for .env secret line scrubber
  return matches.length + 2;
}

const versions = parseVersionsLock();
const attributionPatterns = parseAttributionPatterns();
const skills = extractSkills();
const rules = extractRules();
const testStats = countTests();
const targetCount = countTargetsFromInstaller();
const scrubberPatternCount = countScrubberPatterns();
const modelsByTarget = {
  'claude-code': parseModelsEnv('core/harness/models.claude.env'),
  antigravity: parseModelsEnv('core/harness/models.agy.env'),
  codex: parseModelsEnv('core/harness/models.codex.env'),
  opencode: parseModelsEnv('core/harness/models.opencode.env'),
};

const output = `// AUTO-GENERATED by site/scripts/extract-data.mjs from repository sources.
// Do not edit manually; run "npm run extract" to regenerate.

export interface SkillEntry {
  slug: string;
  name: string;
  category: 'Workflow & Audit' | 'Frontend & UX' | 'Testing & QA' | 'Architecture & Systems';
  summary: string;
}

export interface RuleEntry {
  file: string;
  trigger: string;
  description: string;
}

export const PINNED_VERSIONS = ${JSON.stringify(versions, null, 2)} as const;

export const REPO_STATS = ${JSON.stringify(
  {
    skillCount: skills.length,
    ruleCount: rules.length,
    testSuites: testStats.suites,
    testCases: testStats.tests,
    attributionPatternCount: attributionPatterns.length,
    scrubberPatternCount,
    targetCount,
  },
  null,
  2
)} as const;

export const ATTRIBUTION_PATTERN_STRINGS: readonly string[] = ${JSON.stringify(
  attributionPatterns,
  null,
  2
)};

export const MODELS_BY_TARGET: Record<string, Record<string, string>> = ${JSON.stringify(
  modelsByTarget,
  null,
  2
)};

export const CORE_SKILLS: readonly SkillEntry[] = ${JSON.stringify(skills, null, 2)};

export const CORE_RULES: readonly RuleEntry[] = ${JSON.stringify(rules, null, 2)};
`;

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, output, 'utf8');
console.log(
  `Extracted ${skills.length} skills, ${rules.length} rules, ${attributionPatterns.length} attribution patterns, ${testStats.tests} python tests -> ${path.relative(repoRoot, outPath)}`
);
