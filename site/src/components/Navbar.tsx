import { useEffect, useState } from 'react';
import { Moon, ShieldCheck, Sun } from 'lucide-react';

const STORAGE_KEY = 'color-scheme';

function getSystemDark(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

function readStoredScheme(): 'light' | 'dark' | null {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY);
    return val === 'light' || val === 'dark' ? val : null;
  } catch {
    return null;
  }
}

function applyMetaScheme(scheme: 'light' | 'dark' | null) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (meta) {
    meta.content = scheme ?? 'light dark';
  }
}

export function Navbar() {
  const [stored, setStored] = useState<'light' | 'dark' | null>(() => readStoredScheme());
  const [systemDark, setSystemDark] = useState<boolean>(() => getSystemDark());

  const resolvedDark = stored ? stored === 'dark' : systemDark;

  useEffect(() => {
    applyMetaScheme(stored);
  }, [stored]);

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e: MediaQueryListEvent) => setSystemDark(e.matches);
    mq.addEventListener('change', onChange);

    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        setStored(readStoredScheme());
      }
    };
    window.addEventListener('storage', onStorage);

    return () => {
      mq.removeEventListener('change', onChange);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const handleToggle = () => {
    const target: 'light' | 'dark' = resolvedDark ? 'light' : 'dark';
    const currentSys: 'light' | 'dark' = getSystemDark() ? 'dark' : 'light';
    if (target === currentSys) {
      try {
        window.localStorage.removeItem(STORAGE_KEY);
      } catch {
        // Ignore storage errors; still update meta.
      }
      setStored(null);
    } else {
      try {
        window.localStorage.setItem(STORAGE_KEY, target);
      } catch {
        // Ignore storage errors; still update meta.
      }
      setStored(target);
    }
  };

  return (
    <header className="site-nav">
      <div className="container site-nav__inner">
        <a href="#top" className="site-nav__brand">
          <ShieldCheck size={20} strokeWidth={1.75} aria-hidden="true" />
          <span>agent-harness-kit</span>
        </a>

        <nav aria-label="Primary sections">
          <ul className="site-nav__links">
            <li>
              <a href="#compare">Before and after</a>
            </li>
            <li>
              <a href="#guard-lab">Guard lab</a>
            </li>
            <li>
              <a href="#architecture">Architecture</a>
            </li>
            <li>
              <a href="#threat-skills">Threat model</a>
            </li>
            <li>
              <a href="#provision">Provision</a>
            </li>
          </ul>
        </nav>

        <div className="site-nav__actions">
          <button
            type="button"
            className="btn btn--icon"
            onClick={handleToggle}
            aria-label={resolvedDark ? 'Switch to light theme' : 'Switch to dark theme'}
            title={resolvedDark ? 'Switch to light theme' : 'Switch to dark theme'}
          >
            {resolvedDark ? (
              <Sun size={17} strokeWidth={1.75} aria-hidden="true" />
            ) : (
              <Moon size={17} strokeWidth={1.75} aria-hidden="true" />
            )}
          </button>
          <a href="#provision" className="btn btn--primary btn--compact">
            Install kit
          </a>
        </div>
      </div>
    </header>
  );
}
