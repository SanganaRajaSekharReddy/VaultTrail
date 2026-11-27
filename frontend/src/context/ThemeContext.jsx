import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

const STORAGE_KEY = 'vaulttrail.appearance.v1';

export const DEFAULT_APPEARANCE = {
  themeId: 'dropbox-light',
  customAccent: '',
};

export const THEME_PRESETS = [
  {
    id: 'dropbox-light',
    name: 'Dropbox Light',
    description: 'Crisp white workspace with clean neutral borders.',
    mode: 'light',
    glass: false,
    defaultAccent: '#0061FF',
    tokens: {
      bg: '#FFFFFF',
      sidebar: '#F7F8FA',
      surface: '#FFFFFF',
      surfaceMuted: '#F7F8FA',
      surfaceHover: '#F1F3F5',
      text: '#1E1919',
      muted: '#637381',
      border: '#E5E7EB',
      borderStrong: '#D1D5DB',
      shadowSm: '0 1px 2px rgba(30, 25, 25, 0.04)',
      shadowMd: '0 8px 24px rgba(30, 25, 25, 0.08)',
      modalBackdrop: 'rgba(30, 25, 25, 0.4)',
    },
  },
  {
    id: 'midnight-blue',
    name: 'Midnight Blue',
    description: 'Deep navy surfaces tuned for low-light focus.',
    mode: 'dark',
    glass: false,
    defaultAccent: '#3B82F6',
    tokens: {
      bg: '#0B1220',
      sidebar: '#0F172A',
      surface: '#111C33',
      surfaceMuted: '#16233F',
      surfaceHover: '#1D2D4E',
      text: '#F1F5F9',
      muted: '#94A3B8',
      border: '#233252',
      borderStrong: '#33466E',
      shadowSm: '0 1px 2px rgba(0, 0, 0, 0.35)',
      shadowMd: '0 12px 28px rgba(0, 0, 0, 0.5)',
      modalBackdrop: 'rgba(2, 6, 23, 0.72)',
    },
  },
  {
    id: 'glass-dark',
    name: 'Glass Dark',
    description: 'Subtle dark frosted layers over charcoal canvas.',
    mode: 'dark',
    glass: true,
    defaultAccent: '#38BDF8',
    tokens: {
      bg: '#0D1117',
      sidebar: 'rgba(22, 27, 34, 0.86)',
      surface: 'rgba(22, 27, 34, 0.76)',
      surfaceMuted: 'rgba(33, 38, 45, 0.72)',
      surfaceHover: 'rgba(48, 54, 61, 0.8)',
      text: '#F0F6FC',
      muted: '#9BA3AE',
      border: 'rgba(240, 246, 252, 0.14)',
      borderStrong: 'rgba(240, 246, 252, 0.24)',
      shadowSm: '0 2px 6px rgba(0, 0, 0, 0.35)',
      shadowMd: '0 14px 32px rgba(0, 0, 0, 0.55)',
      modalBackdrop: 'rgba(1, 4, 9, 0.72)',
    },
  },
  {
    id: 'emerald-green',
    name: 'Emerald Green',
    description: 'Refined dark forest palette with emerald accents.',
    mode: 'dark',
    glass: false,
    defaultAccent: '#10B981',
    tokens: {
      bg: '#071510',
      sidebar: '#0B1F18',
      surface: '#0E261E',
      surfaceMuted: '#133127',
      surfaceHover: '#193E31',
      text: '#ECFDF5',
      muted: '#9BC0B0',
      border: '#1D4436',
      borderStrong: '#2A5B49',
      shadowSm: '0 1px 2px rgba(0, 0, 0, 0.35)',
      shadowMd: '0 12px 28px rgba(0, 0, 0, 0.5)',
      modalBackdrop: 'rgba(3, 14, 10, 0.72)',
    },
  },
  {
    id: 'warm-beige',
    name: 'Warm Beige',
    description: 'Soft paper-inspired canvas with warm ink tones.',
    mode: 'light',
    glass: false,
    defaultAccent: '#0061FF',
    tokens: {
      bg: '#F7F3EB',
      sidebar: '#EFE9DD',
      surface: '#FCFBF8',
      surfaceMuted: '#F3EDE2',
      surfaceHover: '#EAE2D4',
      text: '#26211B',
      muted: '#6B6257',
      border: '#E0D7C7',
      borderStrong: '#CEC3B0',
      shadowSm: '0 1px 2px rgba(38, 33, 27, 0.05)',
      shadowMd: '0 8px 24px rgba(38, 33, 27, 0.09)',
      modalBackdrop: 'rgba(38, 33, 27, 0.42)',
    },
  },
  {
    id: 'pure-black',
    name: 'Pure Black',
    description: 'True OLED black surfaces with crisp neutral lines.',
    mode: 'dark',
    glass: false,
    defaultAccent: '#3B82F6',
    tokens: {
      bg: '#000000',
      sidebar: '#080808',
      surface: '#0C0C0C',
      surfaceMuted: '#151515',
      surfaceHover: '#1F1F1F',
      text: '#FAFAFA',
      muted: '#A1A1AA',
      border: '#262626',
      borderStrong: '#383838',
      shadowSm: '0 1px 2px rgba(0, 0, 0, 0.5)',
      shadowMd: '0 12px 30px rgba(0, 0, 0, 0.75)',
      modalBackdrop: 'rgba(0, 0, 0, 0.8)',
    },
  },
  {
    id: 'system',
    name: 'System Default',
    description: 'Automatically matches your OS light or dark mode.',
    mode: 'system',
    glass: false,
    defaultAccent: '#0061FF',
    tokens: null, // Dynamically resolves to dropbox-light or midnight-blue
  },
];

const LIGHT_STATUS_TOKENS = {
  successBg: '#F0FDF4',
  successBorder: '#BBF7D0',
  successText: '#166534',
  errorBg: '#FEF2F2',
  errorBorder: '#FECACA',
  errorText: '#991B1B',
  warningBg: '#FFFBEB',
  warningBorder: '#FDE68A',
  warningText: '#92400E',
  dbOfflineBg: '#FFF7ED',
  dbOfflineBorder: '#FED7AA',
  dbOfflineText: '#9A3412',
  infoBg: '#EFF6FF',
  infoBorder: '#BFDBFE',
  infoText: '#1E40AF',
  dotSuccess: '#16A34A',
  dotWarning: '#D97706',
  dotError: '#DC2626',
};

const DARK_STATUS_TOKENS = {
  successBg: 'rgba(22, 163, 74, 0.16)',
  successBorder: 'rgba(74, 222, 128, 0.32)',
  successText: '#86EFAC',
  errorBg: 'rgba(220, 38, 38, 0.16)',
  errorBorder: 'rgba(248, 113, 113, 0.34)',
  errorText: '#FCA5A5',
  warningBg: 'rgba(217, 119, 6, 0.16)',
  warningBorder: 'rgba(251, 191, 36, 0.32)',
  warningText: '#FDE68A',
  dbOfflineBg: 'rgba(234, 88, 12, 0.16)',
  dbOfflineBorder: 'rgba(251, 146, 60, 0.34)',
  dbOfflineText: '#FDBA74',
  infoBg: 'rgba(59, 130, 246, 0.16)',
  infoBorder: 'rgba(96, 165, 250, 0.34)',
  infoText: '#93C5FD',
  dotSuccess: '#4ADE80',
  dotWarning: '#FBBF24',
  dotError: '#F87171',
};

function isValidHexColor(value) {
  return typeof value === 'string' && /^#[0-9a-fA-F]{6}$/.test(value.trim());
}

function hexToRgb(hex) {
  const clean = hex.replace('#', '');
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return { r, g, b };
}

function darkenHex(hex, amount = 0.14) {
  const { r, g, b } = hexToRgb(hex);
  const clamp = (n) => Math.max(0, Math.min(255, Math.round(n * (1 - amount))));
  const toHex = (n) => n.toString(16).padStart(2, '0');
  return `#${toHex(clamp(r))}${toHex(clamp(g))}${toHex(clamp(b))}`;
}

function getContrastTextForHex(hex) {
  const { r, g, b } = hexToRgb(hex);
  const toLinear = (c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  const lum = 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
  return lum > 0.42 ? '#1E1919' : '#FFFFFF';
}

function getSystemPrefersDark() {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
    return false;
  }
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

/**
 * Reads only non-sensitive UI appearance settings from localStorage.
 * Authentication credentials and tokens are never stored here.
 */
function readSavedAppearance() {
  if (typeof window === 'undefined' || !window.localStorage) {
    return DEFAULT_APPEARANCE;
  }
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_APPEARANCE;
    const parsed = JSON.parse(raw);
    const validTheme = THEME_PRESETS.some((t) => t.id === parsed?.themeId)
      ? parsed.themeId
      : DEFAULT_APPEARANCE.themeId;
    const validAccent = isValidHexColor(parsed?.customAccent)
      ? parsed.customAccent.trim()
      : '';
    return { themeId: validTheme, customAccent: validAccent };
  } catch {
    return DEFAULT_APPEARANCE;
  }
}

function writeSavedAppearance(appearance) {
  if (typeof window === 'undefined' || !window.localStorage) return;
  try {
    window.localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        themeId: appearance.themeId,
        customAccent: appearance.customAccent || '',
      })
    );
  } catch {
    // Ignore storage quota / private mode failures cleanly
  }
}

export function resolveThemePreset(themeId, systemDark) {
  if (themeId === 'system') {
    return (
      THEME_PRESETS.find((t) => t.id === (systemDark ? 'midnight-blue' : 'dropbox-light')) ||
      THEME_PRESETS[0]
    );
  }
  return THEME_PRESETS.find((t) => t.id === themeId) || THEME_PRESETS[0];
}

function applyThemeToDocument(resolvedPreset, customAccent) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  const isDark = resolvedPreset.mode === 'dark';
  const tokens = resolvedPreset.tokens;
  const status = isDark ? DARK_STATUS_TOKENS : LIGHT_STATUS_TOKENS;

  const accent = isValidHexColor(customAccent) ? customAccent : resolvedPreset.defaultAccent;
  const { r, g, b } = hexToRgb(accent);
  const accentHover = darkenHex(accent, 0.14);
  const accentContrast = getContrastTextForHex(accent);

  root.dataset.theme = resolvedPreset.id;
  root.dataset.colorMode = resolvedPreset.mode;
  root.style.colorScheme = isDark ? 'dark' : 'light';

  const vars = {
    '--vt-bg': tokens.bg,
    '--vt-sidebar': tokens.sidebar,
    '--vt-surface': tokens.surface,
    '--vt-surface-muted': tokens.surfaceMuted,
    '--vt-surface-hover': tokens.surfaceHover,
    '--vt-text': tokens.text,
    '--vt-muted': tokens.muted,
    '--vt-border': tokens.border,
    '--vt-border-strong': tokens.borderStrong,
    '--vt-shadow-sm': tokens.shadowSm,
    '--vt-shadow-md': tokens.shadowMd,
    '--vt-modal-backdrop': tokens.modalBackdrop,
    '--vt-backdrop-blur': resolvedPreset.glass ? '12px' : '0px',

    '--vt-primary': accent,
    '--vt-primary-hover': accentHover,
    '--vt-primary-contrast': accentContrast,
    '--vt-primary-soft': `rgba(${r}, ${g}, ${b}, ${isDark ? 0.18 : 0.1})`,
    '--vt-primary-border': `rgba(${r}, ${g}, ${b}, ${isDark ? 0.42 : 0.28})`,
    '--vt-primary-ring': `rgba(${r}, ${g}, ${b}, 0.2)`,

    '--vt-success-bg': status.successBg,
    '--vt-success-border': status.successBorder,
    '--vt-success-text': status.successText,
    '--vt-error-bg': status.errorBg,
    '--vt-error-border': status.errorBorder,
    '--vt-error-text': status.errorText,
    '--vt-warning-bg': status.warningBg,
    '--vt-warning-border': status.warningBorder,
    '--vt-warning-text': status.warningText,
    '--vt-db-offline-bg': status.dbOfflineBg,
    '--vt-db-offline-border': status.dbOfflineBorder,
    '--vt-db-offline-text': status.dbOfflineText,
    '--vt-info-bg': status.infoBg,
    '--vt-info-border': status.infoBorder,
    '--vt-info-text': status.infoText,
    '--vt-dot-success': status.dotSuccess,
    '--vt-dot-warning': status.dotWarning,
    '--vt-dot-error': status.dotError,
  };

  for (const [key, val] of Object.entries(vars)) {
    root.style.setProperty(key, val);
  }
}

const ThemeContext = createContext(null);

export function ThemeProvider({ children }) {
  const [appearance, setAppearance] = useState(() => readSavedAppearance());
  const [systemDark, setSystemDark] = useState(() => getSystemPrefersDark());

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const handler = (event) => setSystemDark(event.matches);
    mq.addEventListener?.('change', handler);
    return () => mq.removeEventListener?.('change', handler);
  }, []);

  const resolvedTheme = useMemo(
    () => resolveThemePreset(appearance.themeId, systemDark),
    [appearance.themeId, systemDark]
  );

  const effectiveAccent = useMemo(
    () =>
      isValidHexColor(appearance.customAccent)
        ? appearance.customAccent
        : resolvedTheme.defaultAccent,
    [appearance.customAccent, resolvedTheme.defaultAccent]
  );

  useEffect(() => {
    applyThemeToDocument(resolvedTheme, appearance.customAccent);
    writeSavedAppearance(appearance);
  }, [resolvedTheme, appearance]);

  const setThemeId = useCallback((themeId) => {
    setAppearance((prev) => ({ ...prev, themeId }));
  }, []);

  const setCustomAccent = useCallback((hex) => {
    setAppearance((prev) => ({
      ...prev,
      customAccent: isValidHexColor(hex) ? hex.trim() : '',
    }));
  }, []);

  const setColorModePreference = useCallback((mode) => {
    setAppearance((prev) => {
      if (mode === 'system') {
        return { ...prev, themeId: 'system' };
      }
      const current = resolveThemePreset(prev.themeId, getSystemPrefersDark());
      if (mode === 'light') {
        const nextId =
          prev.themeId !== 'system' && current.mode === 'light'
            ? prev.themeId
            : 'dropbox-light';
        return { ...prev, themeId: nextId };
      }
      const nextId =
        prev.themeId !== 'system' && current.mode === 'dark' ? prev.themeId : 'midnight-blue';
      return { ...prev, themeId: nextId };
    });
  }, []);

  const resetAppearance = useCallback(() => {
    setAppearance(DEFAULT_APPEARANCE);
  }, []);

  const value = useMemo(
    () => ({
      themeId: appearance.themeId,
      customAccent: appearance.customAccent,
      effectiveAccent,
      resolvedTheme,
      colorModePreference:
        appearance.themeId === 'system' ? 'system' : resolvedTheme.mode,
      presets: THEME_PRESETS,
      systemDark,
      setThemeId,
      setCustomAccent,
      setColorModePreference,
      resetAppearance,
    }),
    [
      appearance.themeId,
      appearance.customAccent,
      effectiveAccent,
      resolvedTheme,
      systemDark,
      setThemeId,
      setCustomAccent,
      setColorModePreference,
      resetAppearance,
    ]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error('useTheme must be used inside ThemeProvider');
  }
  return ctx;
}
