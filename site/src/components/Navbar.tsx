import { useEffect, useState } from 'react';
import { Moon, Sun } from 'lucide-react';

function ShearPinMark() {
  return (
    <svg
      width="22"
      height="22"
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
    >
      <rect x="2" y="2" width="60" height="60" rx="14" fill="#201d1b" stroke="#443d38" strokeWidth="2.4" />
      <path
        d="M14 28V20C14 16.686 16.686 14 20 14H36L28.5 21.5H21.5V28.5L14 36V28Z"
        fill="#f5f3ef"
      />
      <path
        d="M50 36V44C50 47.314 47.314 50 44 50H28L35.5 42.5H42.5V35.5L50 28V36Z"
        fill="#f5f3ef"
      />
      <g transform="rotate(-45 32 32)">
        <path
          d="M47.8 25H51.4C53.057 25 54.4 26.343 54.4 28V36C54.4 37.657 53.057 39 51.4 39H47.8V25Z"
          fill="#e27152"
        />
        <rect x="35.8" y="27.6" width="10.2" height="8.8" rx="1.2" fill="#e27152" />
        <path
          d="M15.9 27.6H27.2C27.863 27.6 28.4 28.137 28.4 28.8V35.2C28.4 35.863 27.863 36.4 27.2 36.4H15.9C13.47 36.4 11.5 34.43 11.5 32C11.5 29.57 13.47 27.6 15.9 27.6Z"
          fill="#e27152"
        />
      </g>
      <circle cx="32" cy="32" r="2.2" fill="#f5f3ef" />
    </svg>
  );
}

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
          <ShearPinMark />
          <span>ShearPin</span>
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
            Install ShearPin
          </a>
        </div>
      </div>
    </header>
  );
}
