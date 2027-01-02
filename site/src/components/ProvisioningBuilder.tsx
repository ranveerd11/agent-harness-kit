import { useId, useMemo, useState } from 'react';
import { Check, Copy, Wrench } from 'lucide-react';
import { PINNED_VERSIONS } from '../data/generatedRepoData';
import {
  buildInstallCommand,
  buildModelsEnvSnippet,
  buildSetupProjectCommand,
  buildVerifyCommand,
  buildZeroCloneCommand,
  sanitizeShellValue,
  type CrossVendorPreset,
  type HarnessTarget,
} from '../engine/provisionBuilder';

const ALL_TARGETS: ReadonlyArray<{ id: HarnessTarget; label: string }> = [
  { id: 'claude-code', label: 'Claude Code' },
  { id: 'antigravity', label: 'Antigravity CLI' },
  { id: 'codex', label: 'Codex CLI' },
  { id: 'opencode', label: 'OpenCode' },
  { id: 'grok-build', label: 'Grok Build' },
  { id: 'copilot', label: 'GitHub Copilot' },
  { id: 't3code', label: 'T3 Code' },
];

export function ProvisioningBuilder() {
  const baseId = useId();
  const [selectedTargets, setSelectedTargets] = useState<HarnessTarget[]>([
    'claude-code',
    'antigravity',
  ]);
  const [dryRun, setDryRun] = useState<boolean>(true);
  const [installMcp, setInstallMcp] = useState<boolean>(true);
  const [installContextMode, setInstallContextMode] = useState<boolean>(false);
  const [withSandbox, setWithSandbox] = useState<boolean>(true);
  const [withWorkflowSkills, setWithWorkflowSkills] = useState<boolean>(false);
  const [modelsTarget, setModelsTarget] =
    useState<'claude-code' | 'antigravity' | 'codex' | 'opencode'>('claude-code');
  const [crossVendor, setCrossVendor] = useState<CrossVendorPreset>('codex');
  const [projectPath, setProjectPath] = useState<string>('/path/to/your-repo');
  const [copiedKey, setCopiedKey] = useState<string>('');
  const [outputTab, setOutputTab] = useState<'uvx' | 'quickstart' | 'setup' | 'models'>('uvx');

  const toggleTarget = (id: HarnessTarget) => {
    setSelectedTargets((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const pathValid = sanitizeShellValue(projectPath) !== null;

  const zeroCloneCmd = useMemo(
    () =>
      buildZeroCloneCommand({
        targets: selectedTargets,
        dryRun,
        installMcp,
        installContextMode,
        withSandbox,
        withWorkflowSkills,
      }),
    [selectedTargets, dryRun, installMcp, installContextMode, withSandbox, withWorkflowSkills]
  );

  const installCmd = useMemo(
    () =>
      buildInstallCommand({
        targets: selectedTargets,
        dryRun,
        installMcp,
        installContextMode,
        withSandbox,
        withWorkflowSkills,
      }),
    [selectedTargets, dryRun, installMcp, installContextMode, withSandbox, withWorkflowSkills]
  );

  const verifyCmd = useMemo(
    () =>
      buildVerifyCommand({
        targets: selectedTargets,
        skipLive: true,
        skipTests: false,
        withSandbox,
      }),
    [selectedTargets, withSandbox]
  );

  const setupCmd = useMemo(
    () => buildSetupProjectCommand('universal', projectPath, true),
    [projectPath]
  );

  const modelsSnippet = useMemo(
    () => buildModelsEnvSnippet(modelsTarget, crossVendor),
    [modelsTarget, crossVendor]
  );

  const fullQuickstart = [
    'git clone https://github.com/ranveerd11/shearpin.git ~/.shearpin',
    'cd ~/.shearpin',
    installCmd,
    verifyCmd,
  ].join('\n');

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(''), 1800);
    } catch {
      setCopiedKey('');
    }
  };

  return (
    <section id="provision" className="section">
      <div className="container">
        <div className="section__head">
          <h2>Provision in under two minutes</h2>
          <p>
            Select your local harnesses to generate idempotent install, verify, and models.env
            snippets.
          </p>
        </div>

        <div className="builder-grid">
          <div className="builder-panel">
            <div>
              <span className="field-label field-label--paper">1. Targets</span>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-xs)', marginTop: 'var(--space-xs)' }}>
                {ALL_TARGETS.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    className="chip chip--light"
                    aria-pressed={selectedTargets.includes(t.id)}
                    onClick={() => toggleTarget(t.id)}
                  >
                    {t.label}
                  </button>
                ))}
              </div>
            </div>

            <div style={{ display: 'grid', gap: 'var(--space-xs)' }}>
              <span className="field-label field-label--paper">2. Flags</span>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                />
                <span>--dry-run preview</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={installMcp}
                  onChange={(e) => setInstallMcp(e.target.checked)}
                />
                <span>
                  --install-mcp (openqodex@{PINNED_VERSIONS.OPENQODEX_VERSION}, rea-agents@
                  {PINNED_VERSIONS.REA_AGENTS_VERSION})
                </span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={installContextMode}
                  onChange={(e) => setInstallContextMode(e.target.checked)}
                />
                <span>--install-context-mode (v{PINNED_VERSIONS.CONTEXT_MODE_VERSION})</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={withSandbox}
                  onChange={(e) => setWithSandbox(e.target.checked)}
                />
                <span>--with-sandbox (OS Seatbelt / bwrap / srt profile &amp; probe)</span>
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={withWorkflowSkills}
                  onChange={(e) => setWithWorkflowSkills(e.target.checked)}
                />
                <span>--with-workflow-skills (add 13 opt-in role/persona skills)</span>
              </label>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 'var(--space-sm)' }}>
              <div>
                <label htmlFor={`${baseId}-models-target`} className="field-label field-label--paper">
                  3. models.env target
                </label>
                <select
                  id={`${baseId}-models-target`}
                  className="paper-input"
                  value={modelsTarget}
                  onChange={(e) =>
                    setModelsTarget(
                      e.target.value as 'claude-code' | 'antigravity' | 'codex' | 'opencode'
                    )
                  }
                >
                  <option value="claude-code">claude-code</option>
                  <option value="antigravity">antigravity</option>
                  <option value="codex">codex</option>
                  <option value="opencode">opencode</option>
                </select>
              </div>

              <div>
                <label htmlFor={`${baseId}-xvendor`} className="field-label field-label--paper">
                  Cross-vendor --deep advisor
                </label>
                <select
                  id={`${baseId}-xvendor`}
                  className="paper-input"
                  value={crossVendor}
                  disabled={modelsTarget === 'antigravity'}
                  onChange={(e) => setCrossVendor(e.target.value as CrossVendorPreset)}
                >
                  <option value="none">None (native model only)</option>
                  <option value="codex">Codex CLI (read-only)</option>
                  <option value="claude">Claude Code (plan mode)</option>
                  <option value="opencode">OpenCode (Opus)</option>
                </select>
              </div>
            </div>

            <div>
              <label htmlFor={`${baseId}-repo-path`} className="field-label field-label--paper">
                4. Repo path
              </label>
              <input
                id={`${baseId}-repo-path`}
                type="text"
                className="paper-input"
                value={projectPath}
                onChange={(e) => setProjectPath(e.target.value)}
                spellCheck={false}
              />
              {!pathValid && (
                <p style={{ color: 'var(--color-deny)', fontSize: 'var(--text-caption)', marginTop: 'var(--space-2xs)' }}>
                  Path contains shell metacharacters; falling back to safe placeholder in snippet.
                </p>
              )}
            </div>
          </div>

          <div className="instrument">
            <div className="instrument__header">
              <span className="instrument__title">
                <Wrench size={16} strokeWidth={1.75} aria-hidden="true" />
                Generated output
              </span>
              <button
                type="button"
                className="chip"
                onClick={() =>
                  copyText(
                    outputTab,
                    outputTab === 'uvx'
                      ? zeroCloneCmd
                      : outputTab === 'quickstart'
                        ? fullQuickstart
                        : outputTab === 'setup'
                          ? setupCmd
                          : modelsSnippet
                  )
                }
              >
                {copiedKey === outputTab ? (
                  <Check size={14} aria-hidden="true" />
                ) : (
                  <Copy size={14} aria-hidden="true" />
                )}
                {copiedKey === outputTab ? 'Copied' : 'Copy snippet'}
              </button>
            </div>

            <div role="tablist" aria-label="Generated configuration snippets" className="tablist tablist--dark">
              <button
                type="button"
                role="tab"
                aria-selected={outputTab === 'uvx'}
                className="tab-btn"
                onClick={() => setOutputTab('uvx')}
              >
                shearpin CLI
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={outputTab === 'quickstart'}
                className="tab-btn"
                onClick={() => setOutputTab('quickstart')}
              >
                git clone
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={outputTab === 'setup'}
                className="tab-btn"
                onClick={() => setOutputTab('setup')}
              >
                init-repo
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={outputTab === 'models'}
                className="tab-btn"
                onClick={() => setOutputTab('models')}
              >
                models.env
              </button>
            </div>

            {outputTab === 'uvx' && (
              <div role="tabpanel">
                <span className="field-label">
                  Zero-clone CLI via uvx, pipx, Homebrew, npx, or Claude Code /plugin
                </span>
                <pre className="code-block">{zeroCloneCmd}</pre>
              </div>
            )}

            {outputTab === 'quickstart' && (
              <div role="tabpanel">
                <span className="field-label">Clone, install, and verify (no curl | sh)</span>
                <pre className="code-block">{fullQuickstart}</pre>
              </div>
            )}

            {outputTab === 'setup' && (
              <div role="tabpanel">
                <span className="field-label">
                  Bootstrap a repo (AGENTS.md + worktree-aware commit-msg hook)
                </span>
                <pre className="code-block">{setupCmd}</pre>
              </div>
            )}

            {outputTab === 'models' && (
              <div role="tabpanel">
                <span className="field-label">models.env ({modelsTarget})</span>
                <pre className="code-block">{modelsSnippet}</pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
