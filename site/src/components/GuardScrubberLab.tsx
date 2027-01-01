import { useId, useMemo, useState, type KeyboardEvent } from 'react';
import { AlertCircle, CheckCircle2, EyeOff, ShieldAlert, Terminal } from 'lucide-react';
import { getGuardPresets, getScrubberPresets } from '../data/showcaseContent';
import {
  evaluateToolCall,
  type GuardProtocol,
  type TierRole,
} from '../engine/guardEngine';
import {
  MAX_SCRUB_INPUT_CHARS,
  scrubToolOutput,
  type ScrubberProtocol,
} from '../engine/scrubberEngine';
import { REPO_STATS } from '../data/generatedRepoData';

type LabMode = 'guard' | 'scrubber';

export function GuardScrubberLab() {
  const baseId = useId();
  const guardPresets = useMemo(() => getGuardPresets(), []);
  const scrubberPresets = useMemo(() => getScrubberPresets(), []);

  const [mode, setMode] = useState<LabMode>('guard');
  const [protocol, setProtocol] = useState<GuardProtocol>('claude');
  const [role, setRole] = useState<TierRole>('builder');
  const [toolName, setToolName] = useState<string>('Bash');
  const [commandInput, setCommandInput] = useState<string>(guardPresets[0].command ?? '');
  const [filePathInput, setFilePathInput] = useState<string>('');
  const [mcpTool, setMcpTool] = useState<string>('');
  const [mcpArgs, setMcpArgs] = useState<Record<string, unknown> | undefined>(undefined);
  const [activePresetId, setActivePresetId] = useState<string>(guardPresets[0].id);

  const [scrubInput, setScrubInput] = useState<string>(scrubberPresets[0].text);
  const [scrubProtocol, setScrubProtocol] = useState<ScrubberProtocol>('claude');
  const [activeScrubPreset, setActiveScrubPreset] = useState<string>(scrubberPresets[0].id);

  const guardResult = useMemo(
    () =>
      evaluateToolCall({
        protocol,
        role,
        toolName,
        command: commandInput,
        filePath: filePathInput || undefined,
        mcpTool: mcpTool || undefined,
        mcpArgs,
      }),
    [protocol, role, toolName, commandInput, filePathInput, mcpTool, mcpArgs]
  );

  const scrubResult = useMemo(
    () => scrubToolOutput(scrubInput, scrubProtocol),
    [scrubInput, scrubProtocol]
  );

  const applyGuardPreset = (id: string) => {
    const preset = guardPresets.find((p) => p.id === id);
    if (!preset) return;
    setActivePresetId(preset.id);
    setProtocol(preset.protocol);
    setRole(preset.role);
    setToolName(preset.toolName);
    setCommandInput(preset.command ?? '');
    setFilePathInput(preset.filePath ?? '');
    setMcpTool(preset.mcpTool ?? '');
    setMcpArgs(preset.mcpArgs);
  };

  const handleTabKeys = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      setMode((prev) => (prev === 'guard' ? 'scrubber' : 'guard'));
    }
  };

  return (
    <section id="guard-lab" className="section section--alt">
      <div className="container">
        <div className="section__head">
          <h2>Tier-0 guard and scrubber lab</h2>
          <p>Differential-tested browser simulation of the Python guard and scrubber.</p>
        </div>

        <div className="instrument">
          <div className="notice-bar" role="note">
            <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
            <span>Runs locally in-browser with zero network calls. Do not paste real secrets.</span>
          </div>

          <div
            role="tablist"
            aria-label="Tier-0 inspection tools"
            className="tablist tablist--dark"
            onKeyDown={handleTabKeys}
          >
            <button
              type="button"
              role="tab"
              id={`${baseId}-tab-guard`}
              aria-selected={mode === 'guard'}
              tabIndex={mode === 'guard' ? 0 : -1}
              className="tab-btn"
              onClick={() => setMode('guard')}
            >
              <Terminal size={15} aria-hidden="true" />
              PreToolUse guard (fail-closed)
            </button>
            <button
              type="button"
              role="tab"
              id={`${baseId}-tab-scrubber`}
              aria-selected={mode === 'scrubber'}
              tabIndex={mode === 'scrubber' ? 0 : -1}
              className="tab-btn"
              onClick={() => setMode('scrubber')}
            >
              <EyeOff size={15} aria-hidden="true" />
              PostToolUse secret scrubber (fail-open)
            </button>
          </div>

          {mode === 'guard' ? (
            <div role="tabpanel" aria-labelledby={`${baseId}-tab-guard`} className="lab-grid">
              <div>
                <div className="lab-controls">
                  <div>
                    <label htmlFor={`${baseId}-proto`} className="field-label">
                      Protocol
                    </label>
                    <select
                      id={`${baseId}-proto`}
                      className="instrument__select"
                      value={protocol}
                      onChange={(e) => setProtocol(e.target.value as GuardProtocol)}
                    >
                      <option value="claude">claude-code (PreToolUse)</option>
                      <option value="agy">antigravity (PreToolUse)</option>
                      <option value="opencode">opencode (TS plugin)</option>
                      <option value="commit-msg">git commit-msg hook</option>
                    </select>
                  </div>

                  <div>
                    <label htmlFor={`${baseId}-role`} className="field-label">
                      Tier role (HFY_TIER_ROLE)
                    </label>
                    <select
                      id={`${baseId}-role`}
                      className="instrument__select"
                      value={role}
                      onChange={(e) => setRole(e.target.value as TierRole)}
                    >
                      <option value="builder">builder (Tier 2)</option>
                      <option value="scout">scout (Tier 1A read-only)</option>
                      <option value="advisor">advisor (Tier 3 read-only)</option>
                    </select>
                  </div>

                  <div>
                    <label htmlFor={`${baseId}-tool`} className="field-label">
                      Tool name
                    </label>
                    <select
                      id={`${baseId}-tool`}
                      className="instrument__select"
                      value={toolName}
                      onChange={(e) => {
                        setToolName(e.target.value);
                        setMcpTool('');
                        setMcpArgs(undefined);
                      }}
                    >
                      <option value="Bash">Bash / run_command</option>
                      <option value="Read">Read / read_file</option>
                      <option value="Edit">Edit / write_file</option>
                      <option value="call_mcp_tool">call_mcp_tool (ctx_execute)</option>
                    </select>
                  </div>
                </div>

                {toolName === 'Read' || toolName === 'Edit' ? (
                  <div>
                    <label htmlFor={`${baseId}-fpath`} className="field-label">
                      Target file path
                    </label>
                    <input
                      id={`${baseId}-fpath`}
                      type="text"
                      className="instrument__input"
                      value={filePathInput}
                      onChange={(e) => {
                        setFilePathInput(e.target.value);
                        setActivePresetId('');
                      }}
                      placeholder="/workspace/project/.env.production"
                      spellCheck={false}
                    />
                  </div>
                ) : (
                  <div>
                    <label htmlFor={`${baseId}-cmd`} className="field-label">
                      {protocol === 'commit-msg'
                        ? 'Commit message body'
                        : 'Shell command or wrapped payload'}
                    </label>
                    <textarea
                      id={`${baseId}-cmd`}
                      className="instrument__textarea"
                      value={
                        toolName === 'call_mcp_tool' && mcpArgs?.code
                          ? String(mcpArgs.code)
                          : commandInput
                      }
                      onChange={(e) => {
                        setActivePresetId('');
                        if (toolName === 'call_mcp_tool') {
                          setMcpTool('ctx_execute');
                          setMcpArgs({ language: 'shell', code: e.target.value });
                        } else {
                          setCommandInput(e.target.value);
                        }
                      }}
                      spellCheck={false}
                    />
                  </div>
                )}

                <div style={{ marginTop: 'var(--space-md)' }}>
                  <span className="field-label">Attack and benign presets</span>
                  <div className="instrument__presets">
                    {guardPresets.map((preset) => (
                      <button
                        key={preset.id}
                        type="button"
                        className="chip"
                        aria-pressed={activePresetId === preset.id}
                        onClick={() => applyGuardPreset(preset.id)}
                      >
                        {preset.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <div className="instrument__header">
                  <span className="instrument__title">Evaluation verdict</span>
                  <span
                    role="status"
                    className={`verdict ${guardResult.decision === 'allow' ? 'verdict--allow' : 'verdict--deny'}`}
                  >
                    {guardResult.decision === 'allow' ? (
                      <CheckCircle2 size={14} aria-hidden="true" />
                    ) : (
                      <ShieldAlert size={14} aria-hidden="true" />
                    )}
                    {guardResult.decision.toUpperCase()} ({guardResult.elapsedMs}ms)
                  </span>
                </div>

                <span className="field-label">Parser and rule trace</span>
                <ol className="trace-list" style={{ marginBottom: 'var(--space-md)' }}>
                  {guardResult.trace.map((step, i) => (
                    <li
                      key={`${step.stage}-${i}`}
                      className={`trace-item ${
                        step.status === 'block'
                          ? 'trace-item--block'
                          : step.status === 'warn'
                            ? 'trace-item--warn'
                            : ''
                      }`}
                    >
                      <strong>{step.stage}:</strong> {step.detail}
                    </li>
                  ))}
                </ol>

                <span className="field-label">Exact wire JSON emitted to harness</span>
                <pre className="code-block">{JSON.stringify(guardResult.wire, null, 2)}</pre>

                <div className="notice-bar" role="region" aria-label="Try to break our guard challenge" style={{ marginTop: 'var(--space-md)' }}>
                  <ShieldAlert size={16} strokeWidth={1.75} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    <strong>Try to Break Our Guard:</strong> Test parser evasions, nested subshells, or pipe-to-shell
                    payloads right here in-browser (static simulation, no server execution). Found a bypass against the
                    50-case adversarial benchmark?{' '}
                    <a
                      href="https://github.com/ranveerd11/agent-harness-kit/security/advisories/new"
                      target="_blank"
                      rel="noreferrer"
                    >
                      Report via GitHub Security Advisory
                    </a>{' '}
                    or{' '}
                    <a
                      href="https://github.com/ranveerd11/agent-harness-kit/issues/new?template=bug_report.md"
                      target="_blank"
                      rel="noreferrer"
                    >
                      open a bug report
                    </a>
                    .
                  </span>
                </div>
              </div>
            </div>
          ) : (
            <div role="tabpanel" aria-labelledby={`${baseId}-tab-scrubber`} className="lab-grid">
              <div>
                <div style={{ marginBottom: 'var(--space-sm)' }}>
                  <label htmlFor={`${baseId}-scrub-proto`} className="field-label">
                    Target harness wire format
                  </label>
                  <select
                    id={`${baseId}-scrub-proto`}
                    className="instrument__select"
                    value={scrubProtocol}
                    onChange={(e) => setScrubProtocol(e.target.value as ScrubberProtocol)}
                  >
                    <option value="claude">claude-code (updatedToolOutput)</option>
                    <option value="agy">antigravity (overwriteResult)</option>
                    <option value="grok">grok-build (updatedToolOutput)</option>
                  </select>
                </div>

                <label htmlFor={`${baseId}-scrub`} className="field-label">
                  Simulated tool stdout ({REPO_STATS.scrubberPatternCount} patterns, O(N) linear PEM)
                </label>
                <textarea
                  id={`${baseId}-scrub`}
                  className="instrument__textarea"
                  style={{ minHeight: '148px' }}
                  value={scrubInput}
                  onChange={(e) => {
                    setScrubInput(e.target.value);
                    setActiveScrubPreset('');
                  }}
                  spellCheck={false}
                />

                <div className="instrument__presets" style={{ marginTop: 'var(--space-sm)' }}>
                  {scrubberPresets.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      className="chip"
                      aria-pressed={activeScrubPreset === preset.id}
                      onClick={() => {
                        setActiveScrubPreset(preset.id);
                        setScrubInput(preset.text);
                      }}
                    >
                      {preset.label}
                    </button>
                  ))}
                  <button
                    type="button"
                    className="chip"
                    aria-pressed={activeScrubPreset === 'oversize'}
                    onClick={() => {
                      setActiveScrubPreset('oversize');
                      setScrubInput('log_line=ok\n'.repeat(Math.ceil(MAX_SCRUB_INPUT_CHARS / 10)));
                    }}
                  >
                    Simulate oversize fail-open
                  </button>
                </div>
              </div>

              <div>
                <div className="instrument__header">
                  <span className="instrument__title">Redacted model input</span>
                  <span
                    role="status"
                    className={`verdict ${
                      scrubResult.failOpenReason
                        ? 'verdict--warn'
                        : scrubResult.changed
                          ? 'verdict--allow'
                          : 'verdict--allow'
                    }`}
                  >
                    {scrubResult.failOpenReason
                      ? 'FAIL-OPEN ({})'
                      : scrubResult.changed
                        ? `REDACTED (${scrubResult.matches.reduce((s, m) => s + m.count, 0)} tokens)`
                        : 'CLEAN PASSTHROUGH'}
                  </span>
                </div>

                {scrubResult.failOpenReason ? (
                  <pre className="code-block" style={{ marginBottom: 'var(--space-md)' }}>
                    {scrubResult.failOpenReason}
                  </pre>
                ) : (
                  <pre className="code-block" style={{ marginBottom: 'var(--space-md)' }}>
                    {scrubResult.redacted || '(empty output)'}
                  </pre>
                )}

                <span className="field-label">PostToolUse hook JSON response</span>
                <pre className="code-block">
                  {scrubResult.failOpenReason
                    ? '{}'
                    : JSON.stringify(scrubResult.wire, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
