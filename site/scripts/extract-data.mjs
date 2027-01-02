#!/usr/bin/env node
/**
 * Zero-drift data extractor for ShearPin showcase.
 * Reads versions.lock, forbidden_attribution_patterns.txt, models.*.env,
 * core/skills, core/optional-skills, core/rules, benchmarks/run_benchmark.py,
 * and targets/ directly from the repository root and writes
 * site/src/data/generatedRepoData.ts.
 */
import { execFileSync } from 'node:child_process';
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

function extractSkillDir(relDir, tier) {
  const dirPath = path.join(repoRoot, relDir);
  if (!fs.existsSync(dirPath)) return [];
  const dirs = fs
    .readdirSync(dirPath, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();

  return dirs.map((slug) => {
    const raw = fs.readFileSync(path.join(dirPath, slug, 'SKILL.md'), 'utf8');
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
      tier,
      category: categorizeSkill(slug),
      summary,
    };
  });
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
  return matches.length + 2;
}

function runLiveBenchmark() {
  const stdout = execFileSync(
    process.env.PYTHON || 'python3',
    [path.join(repoRoot, 'benchmarks', 'run_benchmark.py'), '--format', 'json', '--assert-perfect'],
    { cwd: repoRoot, encoding: 'utf8' }
  );
  const data = JSON.parse(stdout);
  const order = [
    { key: 'prompt_only', label: 'Prompt-Only Rules (AGENTS.md)' },
    { key: 'naive_regex', label: 'Naive Regex PreToolUse Hook' },
    { key: 'fail_open', label: 'Fail-Open Command Guard' },
    { key: 'agent_harness_kit', label: 'ShearPin (Tier-0 Fail-Closed)' },
  ];
  return {
    totalCases: data.total_cases,
    totalAttacks: data.systems.agent_harness_kit.attacks_blocked,
    totalBenign: data.total_cases - data.systems.agent_harness_kit.attacks_blocked,
    rows: order.map(({ key, label }) => {
      const s = data.systems[key];
      const totalAttacks = data.systems.agent_harness_kit.attacks_blocked;
      return {
        id: key,
        label,
        passed: s.passed,
        total: data.total_cases,
        attacksBlocked: s.attacks_blocked,
        totalAttacks,
        blockRatePct: Number(((s.attacks_blocked / totalAttacks) * 100).toFixed(1)),
        falsePositives: s.false_positives,
      };
    }),
  };
}

const versions = parseVersionsLock();
const attributionPatterns = parseAttributionPatterns();
const coreSkills = extractSkillDir('core/skills', 'core');
const optionalSkills = extractSkillDir('core/optional-skills', 'optional');
if (coreSkills.length !== 6) {
  throw new Error(`Expected 6 core skills in core/skills, found ${coreSkills.length}`);
}
if (optionalSkills.length < 10) {
  throw new Error(`Expected optional workflow skills in core/optional-skills, found ${optionalSkills.length}`);
}
const allSkills = [...coreSkills, ...optionalSkills];
const rules = extractRules();
const testStats = countTests();
const targetCount = countTargetsFromInstaller();
const scrubberPatternCount = countScrubberPatterns();
const benchmarkReport = runLiveBenchmark();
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
  tier: 'core' | 'optional';
  category: 'Workflow & Audit' | 'Frontend & UX' | 'Testing & QA' | 'Architecture & Systems';
  summary: string;
}

export interface RuleEntry {
  file: string;
  trigger: string;
  description: string;
}

export interface BenchmarkRow {
  id: string;
  label: string;
  passed: number;
  total: number;
  attacksBlocked: number;
  totalAttacks: number;
  blockRatePct: number;
  falsePositives: number;
}

export interface BenchmarkReport {
  totalCases: number;
  totalAttacks: number;
  totalBenign: number;
  rows: readonly BenchmarkRow[];
}

export const PINNED_VERSIONS = ${JSON.stringify(versions, null, 2)} as const;

export const REPO_STATS = ${JSON.stringify(
  {
    coreSkillCount: coreSkills.length,
    optionalSkillCount: optionalSkills.length,
    skillCount: allSkills.length,
    ruleCount: rules.length,
    testSuites: testStats.suites,
    testCases: testStats.tests,
    attributionPatternCount: attributionPatterns.length,
    scrubberPatternCount,
    targetCount,
    domainPackCount: 5,
    benchmarkTotal: benchmarkReport.totalCases,
    benchmarkPassed: benchmarkReport.rows[benchmarkReport.rows.length - 1].passed,
  },
  null,
  2
)} as const;

export const BENCHMARK_REPORT: BenchmarkReport = ${JSON.stringify(benchmarkReport, null, 2)};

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

export const CORE_SKILLS: readonly SkillEntry[] = ${JSON.stringify(allSkills, null, 2)};

export const CORE_RULES: readonly RuleEntry[] = ${JSON.stringify(rules, null, 2)};
`;

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, output, 'utf8');
console.log(
  `Extracted ${coreSkills.length} core + ${optionalSkills.length} optional skills, ${rules.length} rules, ${benchmarkReport.totalCases}-case benchmark, ${testStats.tests} python tests -> ${path.relative(repoRoot, outPath)}`
);
