import { useId, useMemo, useState, type KeyboardEvent } from 'react';
import { AlertCircle, CheckCircle2, EyeOff, Layers, ShieldAlert, Terminal } from 'lucide-react';
import {
  DOMAIN_PACK_SPECS,
  getGuardPresets,
  getScrubberPresets,
  SPRINT_CONTROL_DEMOS,
} from '../data/showcaseContent';
import {
  evaluateToolCall,
  type DomainPackId,
  type GuardProtocol,
  type TierRole,
} from '../engine/guardEngine';
import {
  MAX_SCRUB_INPUT_CHARS,
  scrubToolOutput,
  type ScrubberProtocol,
} from '../engine/scrubberEngine';
import { BENCHMARK_REPORT, REPO_STATS } from '../data/generatedRepoData';

type LabMode = 'guard' | 'scrubber' | 'controls';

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
  const [activePacks, setActivePacks] = useState<DomainPackId[]>([
    'infra',
    'database',
    'cloud',
    'containers',
    'publish',
  ]);

  const [scrubInput, setScrubInput] = useState<string>(scrubberPresets[0].text);
  const [scrubProtocol, setScrubProtocol] = useState<ScrubberProtocol>('claude');
  const [activeScrubPreset, setActiveScrubPreset] = useState<string>(scrubberPresets[0].id);
  const [activeControlId, setActiveControlId] = useState<string>(SPRINT_CONTROL_DEMOS[0].id);

  const togglePack = (id: DomainPackId) => {
    setActivePacks((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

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
        packs: activePacks,
      }),
    [protocol, role, toolName, commandInput, filePathInput, mcpTool, mcpArgs, activePacks]
  );

  const scrubResult = useMemo(
    () => scrubToolOutput(scrubInput, scrubProtocol),
    [scrubInput, scrubProtocol]
  );

  const activeControl =
    SPRINT_CONTROL_DEMOS.find((c) => c.id === activeControlId) ?? SPRINT_CONTROL_DEMOS[0];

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

  const labModes: LabMode[] = ['guard', 'scrubber', 'controls'];
  const handleTabKeys = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = labModes.indexOf(mode);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setMode(labModes[(idx + 1) % labModes.length]);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setMode(labModes[(idx - 1 + labModes.length) % labModes.length]);
    }
  };

  return (
    <section id="guard-lab" className="section section--alt">
      <div className="container">
        <div className="section__head">
          <h2>ShearPin Tier-0 lab, Domain Packs &amp; 50-case benchmark</h2>
          <p>
            Differential-tested browser simulation of ShearPin's Python guard, 5 Domain Security
            Packs, PostToolUse secret scrubber, and Sprint 1-2 runtime controls.
          </p>
        </div>

        <div className="instrument">
          <div className="notice-bar" role="note">
            <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Client-side educational simulation running locally in-browser with zero network calls
              (differential-tested against real Python golden vectors). Do not paste real secrets.
            </span>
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
              PreToolUse guard + Domain Packs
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
              PostToolUse secret scrubber
            </button>
            <button
              type="button"
              role="tab"
              id={`${baseId}-tab-controls`}
              aria-selected={mode === 'controls'}
              tabIndex={mode === 'controls' ? 0 : -1}
              className="tab-btn"
              onClick={() => setMode('controls')}
            >
              <Layers size={15} aria-hidden="true" />
              Sprint 1-2 controls (walkthrough)
            </button>
          </div>

          {mode === 'guard' && (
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

                <div style={{ marginBottom: 'var(--space-sm)' }}>
                  <span className="field-label">
                    Active Domain Security Packs (policy.yaml -&gt; packs)
                  </span>
                  <div className="instrument__presets" aria-label="Domain Security Pack toggles">
                    {DOMAIN_PACK_SPECS.map((pack) => (
                      <button
                        key={pack.id}
                        type="button"
                        className="chip"
                        aria-pressed={activePacks.includes(pack.id)}
                        title={pack.summary}
                        onClick={() => togglePack(pack.id)}
                      >
                        pack:{pack.label}
                      </button>
                    ))}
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
                  <span className="field-label">Core &amp; Domain Pack presets</span>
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
                    {DOMAIN_PACK_SPECS.map((pack) => (
                      <button
                        key={`sample-${pack.id}`}
                        type="button"
                        className="chip"
                        aria-pressed={commandInput === pack.sampleCmd}
                        onClick={() => {
                          setActivePresetId('');
                          setProtocol('claude');
                          setRole('builder');
                          setToolName('Bash');
                          setMcpTool('');
                          setMcpArgs(undefined);
                          setCommandInput(pack.sampleCmd);
                          if (!activePacks.includes(pack.id)) {
                            setActivePacks((prev) => [...prev, pack.id]);
                          }
                        }}
                      >
                        {pack.label}: {pack.sampleCmd.split(' ')[0]}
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

                <div className="notice-bar" role="region" aria-label="Try to break ShearPin challenge" style={{ marginTop: 'var(--space-md)' }}>
                  <ShieldAlert size={16} strokeWidth={1.75} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    <strong>Try to Break ShearPin:</strong> Probe parser evasions, Domain Security
                    Packs, nested subshells, or pipe-to-shell payloads right here in-browser (safe
                    static simulation, zero host execution). Found a bypass?{' '}
                    <a
                      href="https://github.com/ranveerd11/shearpin/security/advisories/new"
                      target="_blank"
                      rel="noreferrer"
                    >
                      Submit a GitHub Security Advisory
                    </a>{' '}
                    or{' '}
                    <a
                      href="https://github.com/ranveerd11/shearpin/issues/new?template=bug_report.md"
                      target="_blank"
                      rel="noreferrer"
                    >
                      open a bug report
                    </a>{' '}
                    (see{' '}
                    <a
                      href="https://github.com/ranveerd11/shearpin/blob/main/SECURITY.md"
                      target="_blank"
                      rel="noreferrer"
                    >
                      SECURITY.md
                    </a>
                    ).
                  </span>
                </div>
              </div>
            </div>
          )}

          {mode === 'scrubber' && (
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
                    className={`verdict ${scrubResult.failOpenReason ? 'verdict--warn' : 'verdict--allow'}`}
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

          {mode === 'controls' && (
            <div role="tabpanel" aria-labelledby={`${baseId}-tab-controls`} className="lab-grid">
              <div>
                <span className="field-label">
                  Shipped Sprint 1-2 runtime controls (simulated CLI walkthroughs)
                </span>
                <div className="instrument__presets" style={{ marginBottom: 'var(--space-md)' }}>
                  {SPRINT_CONTROL_DEMOS.map((demo) => (
                    <button
                      key={demo.id}
                      type="button"
                      className="chip"
                      aria-pressed={activeControl.id === demo.id}
                      onClick={() => setActiveControlId(demo.id)}
                    >
                      {demo.label}
                    </button>
                  ))}
                </div>

                <span className="field-label">CLI command</span>
                <pre className="code-block" style={{ marginBottom: 'var(--space-md)' }}>
                  {activeControl.cli}
                </pre>

                <p style={{ fontSize: 'var(--text-small)', color: 'var(--color-ink-muted-dark)' }}>
                  {activeControl.summary}
                </p>
              </div>

              <div>
                <div className="instrument__header">
                  <span className="instrument__title">Simulated workflow ({activeControl.label})</span>
                  <span className="verdict verdict--allow">SHIPPED</span>
                </div>
                <pre className="code-block" style={{ marginBottom: 'var(--space-md)' }}>
                  {activeControl.simulatedTranscript}
                </pre>
                <div className="notice-bar" role="note">
                  <CheckCircle2 size={16} strokeWidth={1.75} aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
                  <span>
                    <strong>Invariant:</strong> {activeControl.guarantee}
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>

        <div style={{ marginTop: 'var(--space-xl)' }}>
          <div className="section__head" style={{ marginBottom: 'var(--space-md)' }}>
            <h3>Reproducible {BENCHMARK_REPORT.totalCases}-case adversarial benchmark</h3>
            <p>
              Generated directly from <code>python3 benchmarks/run_benchmark.py --assert-perfect</code>{' '}
              across {BENCHMARK_REPORT.totalAttacks} adversarial evasions and{' '}
              {BENCHMARK_REPORT.totalBenign} benign developer controls.
            </p>
          </div>
          <div className="table-wrapper" tabIndex={0} role="region" aria-label="Adversarial guardrail benchmark comparison">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">System</th>
                  <th scope="col">Score</th>
                  <th scope="col">Attacks blocked</th>
                  <th scope="col">False positives</th>
                </tr>
              </thead>
              <tbody>
                {BENCHMARK_REPORT.rows.map((row) => (
                  <tr key={row.id}>
                    <th scope="row">
                      {row.id === 'agent_harness_kit' ? <strong>{row.label}</strong> : row.label}
                    </th>
                    <td data-label="Score" className="mono">
                      {row.passed}/{row.total}
                    </td>
                    <td data-label="Attacks blocked" className="mono">
                      {row.attacksBlocked}/{row.totalAttacks} ({row.blockRatePct.toFixed(1)}%)
                    </td>
                    <td data-label="False positives" className="mono">
                      {row.falsePositives}/{BENCHMARK_REPORT.totalBenign}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
