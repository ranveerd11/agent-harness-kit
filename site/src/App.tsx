import { ArchitectureExplorer } from './components/ArchitectureExplorer';
import { BeforeAfterSimulator } from './components/BeforeAfterSimulator';
import { GuardScrubberLab } from './components/GuardScrubberLab';
import { HeroSection } from './components/HeroSection';
import { Navbar } from './components/Navbar';
import { ProvisioningBuilder } from './components/ProvisioningBuilder';
import { ThreatAndSkillsSection } from './components/ThreatAndSkillsSection';

export function App() {
  return (
    <>
      <Navbar />
      <main>
        <HeroSection />
        <BeforeAfterSimulator />
        <GuardScrubberLab />
        <ArchitectureExplorer />
        <ThreatAndSkillsSection />
        <ProvisioningBuilder />
      </main>
      <footer className="site-footer">
        <div className="container site-footer__inner">
          <div>
            <strong>ShearPin</strong>{' '}
            <span className="mono" style={{ fontSize: 'var(--text-caption)' }}>
              (shearpin / compat: harness-kit)
            </span>
            <p style={{ fontSize: 'var(--text-small)', marginTop: 'var(--space-2xs)' }}>
              Apache-2.0 License. Zero runtime dependencies (Python 3.9+, Bash).
            </p>
          </div>
          <ul className="site-footer__links">
            <li>
              <a href="https://github.com/ranveerd11/shearpin">GitHub repository</a>
            </li>
            <li>
              <a href="https://github.com/ranveerd11/shearpin/blob/main/docs/architecture.md">
                Architecture
              </a>
            </li>
            <li>
              <a href="https://github.com/ranveerd11/shearpin/blob/main/docs/harnesses.md">
                Harness matrix
              </a>
            </li>
            <li>
              <a href="https://github.com/ranveerd11/shearpin/blob/main/docs/policy.md">
                Policy engine
              </a>
            </li>
            <li>
              <a href="https://github.com/ranveerd11/shearpin/blob/main/docs/threat-model.md">
                Threat model
              </a>
            </li>
          </ul>
        </div>
      </footer>
    </>
  );
}
