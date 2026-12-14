import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';

const THEME_STORAGE_KEY = 'securex_theme_preference';
const VALID_THEMES = new Set(['light', 'dark', 'system']);

const ThemeContext = createContext(null);

function getSystemPrefersDark() {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

export function ThemeProvider({ children }) {
  const [theme, setThemeState] = useState(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      return VALID_THEMES.has(saved) ? saved : 'light';
    } catch {
      return 'light';
    }
  });

  const [systemDark, setSystemDark] = useState(() => getSystemPrefersDark());

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return undefined;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = (e) => setSystemDark(e.matches);
    setSystemDark(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const resolvedTheme = theme === 'system' ? (systemDark ? 'dark' : 'light') : theme;

  useEffect(() => {
    const root = document.documentElement;
    if (resolvedTheme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [resolvedTheme]);

  function setTheme(next) {
    const normalized = VALID_THEMES.has(next) ? next : 'light';
    setThemeState(normalized);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, normalized);
    } catch {
      // Ignore storage errors in restricted environments
    }
  }

  const chartPalette = useMemo(
    () =>
      resolvedTheme === 'dark'
        ? {
            grid: '#1e293b',
            axis: '#94a3b8',
            categoryTick: '#cbd5e1',
            track: '#1e293b',
            refLine: '#475569',
            tooltip: {
              backgroundColor: '#0f172a',
              borderColor: '#334155',
              borderRadius: '0.5rem',
              fontSize: '12px',
              color: '#f1f5f9',
              boxShadow: '0 8px 24px rgba(0, 0, 0, 0.35)',
            },
          }
        : {
            grid: '#e2e8f0',
            axis: '#64748b',
            categoryTick: '#334155',
            track: '#e2e8f0',
            refLine: '#cbd5e1',
            tooltip: {
              backgroundColor: '#ffffff',
              borderColor: '#e2e8f0',
              borderRadius: '0.5rem',
              fontSize: '12px',
              color: '#0f172a',
              boxShadow: '0 4px 12px rgba(15, 23, 42, 0.08)',
            },
          },
    [resolvedTheme]
  );

  return (
    <ThemeContext.Provider value={{ theme, resolvedTheme, setTheme, chartPalette }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  return useContext(ThemeContext);
}
