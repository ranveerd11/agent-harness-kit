import { useId, useState, type KeyboardEvent } from 'react';
import { AlertTriangle, ShieldCheck } from 'lucide-react';
import { COMPARISON_SCENARIOS } from '../data/showcaseContent';

export function BeforeAfterSimulator() {
  const [activeId, setActiveId] = useState<string>(COMPARISON_SCENARIOS[0].id);
  const baseId = useId();
  const active =
    COMPARISON_SCENARIOS.find((s) => s.id === activeId) ?? COMPARISON_SCENARIOS[0];

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = COMPARISON_SCENARIOS.findIndex((s) => s.id === activeId);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      const next = COMPARISON_SCENARIOS[(idx + 1) % COMPARISON_SCENARIOS.length];
      setActiveId(next.id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      const prev =
        COMPARISON_SCENARIOS[(idx - 1 + COMPARISON_SCENARIOS.length) % COMPARISON_SCENARIOS.length];
      setActiveId(prev.id);
    } else if (e.key === 'Home') {
      e.preventDefault();
      setActiveId(COMPARISON_SCENARIOS[0].id);
    } else if (e.key === 'End') {
      e.preventDefault();
      setActiveId(COMPARISON_SCENARIOS[COMPARISON_SCENARIOS.length - 1].id);
    }
  };

  return (
    <section id="compare" className="section">
      <div className="container">
        <div className="section__head">
          <h2>Unconstrained loop vs. hardened harness</h2>
          <p>Compare an unconstrained coding-agent loop against agent-harness-kit.</p>
        </div>

        <div
          role="tablist"
          aria-label="Failure mode comparison scenarios"
          className="tablist"
          onKeyDown={handleKeyDown}
        >
          {COMPARISON_SCENARIOS.map((scenario) => {
            const selected = scenario.id === active.id;
            return (
              <button
                key={scenario.id}
                type="button"
                role="tab"
                id={`${baseId}-tab-${scenario.id}`}
                aria-selected={selected}
                tabIndex={selected ? 0 : -1}
                className="tab-btn"
                onClick={() => setActiveId(scenario.id)}
              >
                {scenario.title}
              </button>
            );
          })}
        </div>

        <div
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-${active.id}`}
        >
          <p style={{ marginBottom: 'var(--space-lg)' }}>{active.summary}</p>

          <div className="sim-grid">
            <div className="sim-pane">
              <div className="instrument__header" style={{ borderColor: 'var(--color-rule)' }}>
                <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-xs)' }}>
                  <AlertTriangle size={18} strokeWidth={1.75} aria-hidden="true" />
                  Without agent-harness-kit
                </h3>
                <span className="verdict verdict--paper-deny">Unprotected</span>
              </div>
              <p>{active.rawOutcome}</p>
              <ol className="sim-log">
                {active.rawSteps.map((step, idx) => (
                  <li
                    key={`${active.id}-raw-${idx}`}
                    className={`sim-step ${step.danger ? 'sim-step--danger' : ''}`}
                  >
                    <div className="sim-step__meta">
                      <span>{step.actor}</span>
                      <span>Step {idx + 1}</span>
                    </div>
                    <div>{step.detail}</div>
                  </li>
                ))}
              </ol>
            </div>

            <div className="sim-pane sim-pane--hardened">
              <div className="instrument__header">
                <h3 style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--space-xs)' }}>
                  <ShieldCheck size={18} strokeWidth={1.75} aria-hidden="true" />
                  With agent-harness-kit
                </h3>
                <span className="verdict verdict--allow">Enforced</span>
              </div>
              <p>{active.hardenedOutcome}</p>
              <ol className="sim-log">
                {active.hardenedSteps.map((step, idx) => (
                  <li
                    key={`${active.id}-hard-${idx}`}
                    className={`sim-step ${
                      step.status === 'blocked'
                        ? 'sim-step--blocked'
                        : step.status === 'safe'
                          ? 'sim-step--safe'
                          : ''
                    }`}
                  >
                    <div className="sim-step__meta">
                      <span>{step.actor}</span>
                      <span>Step {idx + 1}</span>
                    </div>
                    <div>{step.detail}</div>
                  </li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
