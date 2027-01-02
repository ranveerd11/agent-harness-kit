import { useId, useMemo, useState, type KeyboardEvent } from 'react';
import { BookOpen, Shield, ShieldAlert } from 'lucide-react';
import { CORE_RULES, CORE_SKILLS, REPO_STATS } from '../data/generatedRepoData';
import { KNOWN_LIMITATIONS, THREAT_MODEL_ROWS } from '../data/showcaseContent';

type ReferenceTab = 'threats' | 'limitations' | 'skills';

const CATEGORIES = [
  'Core (default)',
  'Optional (--with-workflow-skills)',
  'Workflow & Audit',
  'Architecture & Systems',
  'Testing & QA',
  'Frontend & UX',
  'All',
] as const;

export function ThreatAndSkillsSection() {
  const baseId = useId();
  const [activeTab, setActiveTab] = useState<ReferenceTab>('threats');
  const [category, setCategory] = useState<(typeof CATEGORIES)[number]>('Core (default)');
  const [query, setQuery] = useState<string>('');

  const filteredSkills = useMemo(() => {
    const q = query.trim().toLowerCase();
    return CORE_SKILLS.filter((skill) => {
      if (category === 'Core (default)' && skill.tier !== 'core') return false;
      if (category === 'Optional (--with-workflow-skills)' && skill.tier !== 'optional') return false;
      if (
        category !== 'All' &&
        category !== 'Core (default)' &&
        category !== 'Optional (--with-workflow-skills)' &&
        skill.category !== category
      ) {
        return false;
      }
      if (!q) return true;
      return (
        skill.slug.toLowerCase().includes(q) ||
        skill.summary.toLowerCase().includes(q) ||
        skill.category.toLowerCase().includes(q) ||
        skill.tier.toLowerCase().includes(q)
      );
    });
  }, [category, query]);

  const tabOrder: ReferenceTab[] = ['threats', 'limitations', 'skills'];
  const handleTabKeys = (e: KeyboardEvent<HTMLDivElement>) => {
    const idx = tabOrder.indexOf(activeTab);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setActiveTab(tabOrder[(idx + 1) % tabOrder.length]);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setActiveTab(tabOrder[(idx - 1 + tabOrder.length) % tabOrder.length]);
    }
  };

  return (
    <section id="threat-skills" className="section section--alt">
      <div className="container">
        <div className="section__head">
          <h2>
            Threat model, {REPO_STATS.coreSkillCount} core security skills &amp;{' '}
            {REPO_STATS.optionalSkillCount} optional workflow skills
          </h2>
          <p>
            Defense-in-depth names both what is mechanically blocked and what remains the job of OS
            sandboxes and remote branch protection.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Security reference and skill catalog"
          className="tablist"
          onKeyDown={handleTabKeys}
        >
          <button
            type="button"
            role="tab"
            id={`${baseId}-tab-threats`}
            aria-selected={activeTab === 'threats'}
            tabIndex={activeTab === 'threats' ? 0 : -1}
            className="tab-btn"
            onClick={() => setActiveTab('threats')}
          >
            <ShieldAlert size={15} aria-hidden="true" />
            Covered threat vectors
          </button>
          <button
            type="button"
            role="tab"
            id={`${baseId}-tab-limitations`}
            aria-selected={activeTab === 'limitations'}
            tabIndex={activeTab === 'limitations' ? 0 : -1}
            className="tab-btn"
            onClick={() => setActiveTab('limitations')}
          >
            <Shield size={15} aria-hidden="true" />
            Honest limitations
          </button>
          <button
            type="button"
            role="tab"
            id={`${baseId}-tab-skills`}
            aria-selected={activeTab === 'skills'}
            tabIndex={activeTab === 'skills' ? 0 : -1}
            className="tab-btn"
            onClick={() => setActiveTab('skills')}
          >
            <BookOpen size={15} aria-hidden="true" />
            Skills ({CORE_SKILLS.length}) and rules ({CORE_RULES.length})
          </button>
        </div>

        {activeTab === 'threats' && (
          <div role="tabpanel" aria-labelledby={`${baseId}-tab-threats`}>
            <div
              tabIndex={0}
              role="region"
              aria-labelledby={`${baseId}-threat-caption`}
              className="table-wrapper"
            >
              <table className="data-table">
                <caption id={`${baseId}-threat-caption`}>
                  Covered threat vectors (from docs/threat-model.md)
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Threat vector</th>
                    <th scope="col">Enforcement mechanism</th>
                    <th scope="col">Boundary</th>
                  </tr>
                </thead>
                <tbody>
                  {THREAT_MODEL_ROWS.map((row) => (
                    <tr key={row.vector}>
                      <th scope="row">{row.vector}</th>
                      <td data-label="Enforcement mechanism">{row.mechanism}</td>
                      <td data-label="Boundary" className="mono">
                        {row.boundary}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'limitations' && (
          <div role="tabpanel" aria-labelledby={`${baseId}-tab-limitations`} className="builder-panel">
            <h3>Known boundaries (pair with OS sandboxes and remote branch protection)</h3>
            <ul style={{ margin: 0, paddingLeft: '1.2rem', display: 'grid', gap: 'var(--space-sm)' }}>
              {KNOWN_LIMITATIONS.map((lim) => (
                <li key={lim}>{lim}</li>
              ))}
            </ul>
          </div>
        )}

        {activeTab === 'skills' && (
          <div role="tabpanel" aria-labelledby={`${baseId}-tab-skills`}>
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: 'var(--space-md)',
                marginBottom: 'var(--space-md)',
              }}
            >
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-xs)' }}>
                {CATEGORIES.map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    className="chip chip--light"
                    aria-pressed={category === cat}
                    onClick={() => setCategory(cat)}
                  >
                    {cat}
                  </button>
                ))}
              </div>
              <div style={{ minWidth: '220px' }}>
                <label htmlFor={`${baseId}-skill-search`} className="field-label field-label--paper">
                  Filter skills
                </label>
                <input
                  id={`${baseId}-skill-search`}
                  type="search"
                  className="paper-input"
                  placeholder="Search slug or topic..."
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
            </div>

            <div className="skills-grid" style={{ marginBottom: 'var(--space-lg)' }}>
              {filteredSkills.map((skill) => (
                <article key={skill.slug} className="skill-item">
                  <div className="skill-item__head">
                    <strong className="mono">{skill.slug}</strong>
                    <span className="skill-item__cat">
                      {skill.tier === 'core' ? 'Core' : 'Optional'} | {skill.category}
                    </span>
                  </div>
                  <p style={{ fontSize: 'var(--text-small)' }}>
                    {skill.summary.length > 96
                      ? `${skill.summary.slice(0, 93).trimEnd()}...`
                      : skill.summary}
                  </p>
                </article>
              ))}
            </div>

            <div className="builder-panel">
              <strong>Core portable rules</strong>
              <div style={{ display: 'grid', gap: 'var(--space-xs)' }}>
                {CORE_RULES.map((rule) => (
                  <div key={rule.file} style={{ fontSize: 'var(--text-small)' }}>
                    <code style={{ fontWeight: 500 }}>{rule.file}</code> ({rule.trigger}):{' '}
                    {rule.description}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
