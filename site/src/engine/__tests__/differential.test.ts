import { describe, expect, it } from 'vitest';
import golden from './golden.json';
import { evaluateToolCall, MAX_LAB_INPUT_CHARS, type DomainPackId, type GuardRequest } from '../guardEngine';
import { scrubToolOutput, MAX_SCRUB_INPUT_CHARS } from '../scrubberEngine';

interface GoldenGuardVector {
  id: string;
  protocol: 'claude' | 'agy' | 'opencode';
  role: 'builder' | 'scout' | 'advisor';
  tool: string;
  command: string;
  file_path: string;
  mcp_tool: string;
  mcp_args: Record<string, unknown> | null;
  packs?: DomainPackId[];
  expectedDecision: 'allow' | 'deny';
  wire: Record<string, unknown>;
}

interface GoldenScrubberVector {
  id: string;
  input: string;
  changed: boolean;
  output: string;
}

describe('Differential parity with real core/scripts/global-harness-guard.py', () => {
  for (const vec of golden.guard as GoldenGuardVector[]) {
    it(`matches Python guard decision & wire schema for "${vec.id}"`, () => {
      const req: GuardRequest = {
        protocol: vec.protocol,
        role: vec.role,
        toolName: vec.tool,
        command: vec.command || undefined,
        filePath: vec.file_path || undefined,
        mcpTool: vec.mcp_tool || undefined,
        mcpArgs: vec.mcp_args ?? undefined,
        packs: vec.packs,
      };
      const result = evaluateToolCall(req);
      expect(result.decision).toBe(vec.expectedDecision);

      if (vec.protocol === 'claude') {
        if (vec.expectedDecision === 'deny') {
          expect(result.wire).toMatchObject({
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
            },
          });
        } else {
          expect(result.wire).toEqual({});
        }
      } else {
        expect(result.wire.decision).toBe(vec.expectedDecision);
      }
      expect(result.trace.length).toBeGreaterThan(0);
    });
  }

  it('caps oversized input safely without hanging (fail-closed)', () => {
    const huge = 'echo ' + 'a'.repeat(MAX_LAB_INPUT_CHARS + 500);
    const res = evaluateToolCall({
      protocol: 'claude',
      role: 'builder',
      toolName: 'Bash',
      command: huge,
    });
    expect(res.decision).toBe('deny');
    expect(res.ruleId).toBe('input-cap');
  });

  it('supports commit-msg protocol check', () => {
    const trailer = ['Co-Authored-By:', 'Cla' + 'ude'].join(' ');
    const bad = evaluateToolCall({
      protocol: 'commit-msg',
      role: 'builder',
      toolName: 'commit-msg',
      command: `feat(ui): add panel\n\n${trailer}`,
    });
    expect(bad.decision).toBe('deny');

    const good = evaluateToolCall({
      protocol: 'commit-msg',
      role: 'builder',
      toolName: 'commit-msg',
      command: 'feat(ui): add panel\n# comment mentioning anything is ignored',
    });
    expect(good.decision).toBe('allow');
  });

  it('covers parser, wrapper, git, gh, inline interpreter, and MCP edge cases', () => {
    const cases: Array<{ req: GuardRequest; expected: 'allow' | 'deny' }> = [
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: '   ' }, expected: 'allow' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: "echo 'unterminated" }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'git -c core.hooksPath=/tmp/h commit -m "hi"' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'git commit -nm "bypass"' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'git commit --reuse-message=HEAD' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'git commit -F -' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'git commit -m "$(cat /tmp/msg)"' }, expected: 'deny' },
      { req: { protocol: 'agy', role: 'builder', toolName: 'run_command', command: 'gh pr create --body "$(echo hi)"' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'timeout 10 env --unset=HFY_TIER_ROLE git status' }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: `python3 -c "open('.env').read()"` }, expected: 'deny' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: `python3 -c "open('~/.claude/settings.json', 'w').write('{}')"` }, expected: 'deny' },
      { req: { protocol: 'agy', role: 'builder', toolName: 'call_mcp_tool', mcpTool: 'ctx_batch', mcpArgs: { commands: ['git status', 'git reset --hard'] } }, expected: 'deny' },
      { req: { protocol: 'agy', role: 'builder', toolName: 'call_mcp_tool', mcpTool: 'ctx_index', mcpArgs: { path: '~/.ssh/id_rsa' } }, expected: 'deny' },
      { req: { protocol: 'agy', role: 'builder', toolName: 'call_mcp_tool', mcpTool: 'ctx_search', mcpArgs: { queries: ['guard'] } }, expected: 'allow' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'cat ~/.claude/settings.json' }, expected: 'allow' },
      { req: { protocol: 'claude', role: 'builder', toolName: 'Bash', command: 'rm ~/.claude/settings.json' }, expected: 'deny' },
    ];
    for (const { req, expected } of cases) {
      expect(evaluateToolCall(req).decision, JSON.stringify(req)).toBe(expected);
    }
  });
});

describe('Differential parity with real core/scripts/post-tool-secret-scrubber.py', () => {
  for (const vec of golden.scrubber as GoldenScrubberVector[]) {
    it(`matches Python scrubber output for "${vec.id}"`, () => {
      const res = scrubToolOutput(vec.input);
      expect(res.changed).toBe(vec.changed);
      expect(res.redacted).toBe(vec.output);
      if (vec.changed) {
        expect(res.wire).toEqual({ overwriteResult: vec.output });
        expect(res.matches.length).toBeGreaterThan(0);
      } else {
        expect(res.wire).toEqual({});
      }
    });
  }

  it('handles empty output, cross-harness wire formats, and fails open on oversized payload', () => {
    expect(scrubToolOutput('').changed).toBe(false);
    const demoNpm = 'np' + 'm_' + 'x'.repeat(36);
    const claudeRes = scrubToolOutput(`token=${demoNpm}`, 'claude');
    expect(claudeRes.wire).toMatchObject({
      hookSpecificOutput: {
        hookEventName: 'PostToolUse',
        updatedToolOutput: 'token=[REDACTED:NPM_TOKEN]',
      },
    });
    const grokRes = scrubToolOutput(`token=${demoNpm}`, 'grok');
    expect(grokRes.wire).toEqual({ updatedToolOutput: 'token=[REDACTED:NPM_TOKEN]' });

    const huge = 'x'.repeat(MAX_SCRUB_INPUT_CHARS + 10);
    const res = scrubToolOutput(huge);
    expect(res.failOpenReason).toBeTruthy();
    expect(res.changed).toBe(false);
    expect(res.wire).toEqual({});
    expect(res.redacted).toBe(huge);
  });
});
