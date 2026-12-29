import { useId, useState, type KeyboardEvent } from 'react';
import { ChevronRight, Layers } from 'lucide-react';
import { HARNESS_SPECS, TIER_SPECS } from '../data/showcaseContent';

export function ArchitectureExplorer() {
  const baseId = useId();
  const [activeTierId, setActiveTierId] = useState<string>(TIER_SPECS[0].id);
  const [activeHarnessId, setActiveHarnessId] = useState<string>(HARNESS_SPECS[0].id);
  const [showParityTable, setShowParityTable] = useState<boolean>(false);

  const activeTier = TIER_SPECS.find((t) => t.id === activeTierId) ?? TIER_SPECS[0];
  const activeHarness = HARNESS_SPECS.find((h) => h.id === activeHarnessId) ?? HARNESS_SPECS[0];

  const handleHarnessKeys = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = HARNESS_SPECS.findIndex((h) => h.id === activeHarnessId);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setActiveHarnessId(HARNESS_SPECS[(idx + 1) % HARNESS_SPECS.length].id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setActiveHarnessId(HARNESS_SPECS[(idx - 1 + HARNESS_SPECS.length) % HARNESS_SPECS.length].id);
    }
  };

  return (
    <section id="architecture" className="section">
      <div className="container">
        <div className="section__head">
          <h2>4-tier execution across 7 harnesses</h2>
          <p>
            One tested core under core/ powers thin adapters under targets/. Inspect each tier and
            target below.
          </p>
        </div>

        <div className="arch-grid" style={{ marginBottom: 'var(--space-2xl)' }}>
          <div className="tier-stack" role="group" aria-label="Execution tiers">
            {TIER_SPECS.map((tier) => (
              <button
                key={tier.id}
                type="button"
                className="tier-btn"
                aria-pressed={tier.id === activeTier.id}
                onClick={() => setActiveTierId(tier.id)}
              >
                <span>
                  <strong>{tier.tier}</strong>: {tier.name}
                </span>
                <ChevronRight size={18} strokeWidth={1.75} aria-hidden="true" />
              </button>
            ))}
          </div>

          <div className="instrument">
            <div className="instrument__header">
              <span className="instrument__title">
                <Layers size={16} strokeWidth={1.75} aria-hidden="true" />
                {activeTier.tier}: {activeTier.name}
              </span>
              <span className="verdict verdict--allow">{activeTier.budget}</span>
            </div>
            <p style={{ marginBottom: 'var(--space-md)' }}>{activeTier.summary}</p>
            <div style={{ marginBottom: 'var(--space-md)' }}>
              <span className="field-label">Execution constraint</span>
              <pre className="code-block">{activeTier.constraint}</pre>
            </div>
            <span className="field-label">Repository components</span>
            <ul className="trace-list">
              {activeTier.components.map((comp) => (
                <li key={comp} className="trace-item">
                  <code>{comp}</code>
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 'var(--space-sm)',
              marginBottom: 'var(--space-sm)',
            }}
          >
            <h3>Per-harness integration adapters</h3>
            <button
              type="button"
              className="chip chip--light"
              aria-pressed={showParityTable}
              onClick={() => setShowParityTable((prev) => !prev)}
            >
              {showParityTable ? 'Show adapter inspector' : 'Compare all 7 in parity matrix'}
            </button>
          </div>

          {!showParityTable ? (
            <>
              <div
                role="tablist"
                aria-label="Supported coding agent harnesses"
                className="tablist"
                onKeyDown={handleHarnessKeys}
              >
                {HARNESS_SPECS.map((h) => {
                  const selected = h.id === activeHarness.id;
                  return (
                    <button
                      key={h.id}
                      type="button"
                      role="tab"
                      id={`${baseId}-harness-${h.id}`}
                      aria-selected={selected}
                      tabIndex={selected ? 0 : -1}
                      className="tab-btn"
                      onClick={() => setActiveHarnessId(h.id)}
                    >
                      {h.name} ({h.status})
                    </button>
                  );
                })}
              </div>

              <div
                role="tabpanel"
                aria-labelledby={`${baseId}-harness-${activeHarness.id}`}
                className="arch-grid"
              >
                <div className="builder-panel">
                  <div>
                    <span className="field-label field-label--paper">Config root and file</span>
                    <div className="mono">
                      {activeHarness.configRoot}
                      {activeHarness.configFile}
                    </div>
                  </div>
                  <div>
                    <span className="field-label field-label--paper">Primary safety boundary</span>
                    <div>{activeHarness.guardMechanism}</div>
                  </div>
                  <div>
                    <span className="field-label field-label--paper">Config merge strategy</span>
                    <div>{activeHarness.mergeStrategy}</div>
                  </div>
                  <div>
                    <span className="field-label field-label--paper">PostToolUse secret scrubber</span>
                    <div>{activeHarness.postToolScrubber}</div>
                  </div>
                  <div>
                    <span className="field-label field-label--paper">
                      Subagents and cross-vendor --deep
                    </span>
                    <div>
                      {activeHarness.subagents}. {activeHarness.crossVendorDeep}.
                    </div>
                  </div>
                </div>

                <div className="instrument">
                  <div className="instrument__header">
                    <span className="instrument__title">
                      {activeHarness.name} hook / config wiring
                    </span>
                    <span className="verdict verdict--allow">{activeHarness.status}</span>
                  </div>
                  <pre className="code-block">{activeHarness.snippet}</pre>
                </div>
              </div>
            </>
          ) : (
            <div
              tabIndex={0}
              role="region"
              aria-labelledby={`${baseId}-parity-caption`}
              className="table-wrapper"
            >
              <table className="data-table">
                <caption id={`${baseId}-parity-caption`}>
                  7-harness control-plane adapter matrix (from docs/harnesses.md)
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Target</th>
                    <th scope="col">Config root</th>
                    <th scope="col">PreToolUse boundary</th>
                    <th scope="col">PostToolUse scrubber</th>
                    <th scope="col">Cross-vendor --deep</th>
                  </tr>
                </thead>
                <tbody>
                  {HARNESS_SPECS.map((h) => (
                    <tr key={h.id}>
                      <th scope="row">
                        {h.name} ({h.status})
                      </th>
                      <td data-label="Config root" className="mono">
                        {h.configRoot}
                      </td>
                      <td data-label="PreToolUse boundary">{h.guardMechanism}</td>
                      <td data-label="PostToolUse scrubber">{h.postToolScrubber}</td>
                      <td data-label="Cross-vendor --deep">{h.crossVendorDeep}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
