import { Check, Monitor, Moon, Palette, RotateCcw, Sun, X } from 'lucide-react';
import { resolveThemePreset, THEME_PRESETS, useTheme } from '../context/ThemeContext.jsx';

const ACCENT_SWATCHES = [
  { label: 'Dropbox Blue', hex: '#0061FF' },
  { label: 'Cobalt', hex: '#2563EB' },
  { label: 'Emerald', hex: '#10B981' },
  { label: 'Violet', hex: '#7C3AED' },
  { label: 'Amber', hex: '#D97706' },
  { label: 'Crimson', hex: '#DC2626' },
];

/**
 * Trigger button rendered in top navigation bars.
 */
export function ThemeTriggerButton({ onClick }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label="Open appearance settings"
      title="Appearance settings"
      className="h-9 w-9 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] hover:bg-[var(--vt-surface-hover)] inline-flex items-center justify-center text-[var(--vt-muted)] hover:text-[var(--vt-text)] transition-colors"
    >
      <Palette className="w-4 h-4" strokeWidth={1.75} />
    </button>
  );
}

/**
 * Miniature preview card showing sidebar, header, primary button, and card contrast.
 */
function ThemePreviewThumbnail({ preset, systemDark, effectiveAccent }) {
  const resolved = preset.id === 'system' ? resolveThemePreset('system', systemDark) : preset;
  const tokens = resolved.tokens;
  const previewAccent = effectiveAccent || preset.defaultAccent;

  return (
    <div
      className="h-20 w-full rounded-[4px] border overflow-hidden flex"
      style={{
        backgroundColor: tokens.bg,
        borderColor: tokens.borderStrong,
      }}
    >
      {/* Mini sidebar */}
      <div
        className="w-8 h-full border-r p-1.5 flex flex-col gap-1.5"
        style={{
          backgroundColor: tokens.sidebar,
          borderColor: tokens.border,
        }}
      >
        <div className="h-2.5 w-2.5 rounded-[2px]" style={{ backgroundColor: previewAccent }} />
        <div
          className="h-1.5 w-full rounded-[2px]"
          style={{ backgroundColor: tokens.borderStrong }}
        />
        <div
          className="h-1.5 w-4/5 rounded-[2px]"
          style={{ backgroundColor: tokens.border }}
        />
      </div>

      {/* Mini content area */}
      <div className="flex-1 p-2 flex flex-col justify-between">
        <div
          className="h-2 w-1/2 rounded-[2px]"
          style={{ backgroundColor: tokens.text, opacity: 0.78 }}
        />
        <div
          className="rounded-[3px] border p-1.5 flex items-center justify-between gap-2"
          style={{
            backgroundColor: tokens.surface,
            borderColor: tokens.border,
          }}
        >
          <div className="space-y-1 flex-1">
            <div
              className="h-1.5 w-3/4 rounded-[2px]"
              style={{ backgroundColor: tokens.text, opacity: 0.6 }}
            />
            <div
              className="h-1.5 w-1/2 rounded-[2px]"
              style={{ backgroundColor: tokens.muted, opacity: 0.55 }}
            />
          </div>
          <div
            className="h-3 w-7 rounded-[2px] shrink-0"
            style={{ backgroundColor: previewAccent }}
          />
        </div>
      </div>
    </div>
  );
}

/**
 * Full Appearance Settings modal for choosing themes, light/dark/system preference,
 * custom accent colors, and resetting to Dropbox Light defaults.
 */
export default function AppearanceSettingsModal({ open, onClose }) {
  const {
    themeId,
    customAccent,
    effectiveAccent,
    colorModePreference,
    systemDark,
    setThemeId,
    setCustomAccent,
    setColorModePreference,
    resetAppearance,
  } = useTheme();

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Appearance settings"
      onClick={onClose}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ backgroundColor: 'var(--vt-modal-backdrop)' }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="vt-card max-w-2xl w-full overflow-hidden"
        style={{ boxShadow: 'var(--vt-shadow-md)' }}
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 px-6 py-4 bg-[var(--vt-surface-muted)] border-b border-[var(--vt-border)]">
          <div className="flex items-start gap-2.5">
            <div className="h-8 w-8 rounded-[6px] bg-[var(--vt-primary-soft)] border border-[var(--vt-primary-border)] flex items-center justify-center text-[var(--vt-primary)] shrink-0">
              <Palette className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-[var(--vt-text)]">
                Appearance settings
              </h2>
              <p className="text-xs text-[var(--vt-muted)] mt-0.5">
                Customize workspace theme and accent color. Preferences are saved locally in your
                browser.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close appearance settings"
            className="h-8 w-8 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] hover:bg-[var(--vt-surface-hover)] inline-flex items-center justify-center text-[var(--vt-muted)] hover:text-[var(--vt-text)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 space-y-6 max-h-[78vh] overflow-y-auto bg-[var(--vt-surface)]">
          {/* Light / Dark / System Mode Preference */}
          <div className="space-y-2">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
              Color mode preference
            </div>
            <div className="grid grid-cols-3 gap-2">
              {[
                { id: 'light', label: 'Light', icon: Sun },
                { id: 'dark', label: 'Dark', icon: Moon },
                { id: 'system', label: 'System', icon: Monitor },
              ].map((item) => {
                const Icon = item.icon;
                const active = colorModePreference === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setColorModePreference(item.id)}
                    aria-pressed={active}
                    className={`flex items-center justify-center gap-2 px-3 py-2 rounded-[6px] border text-xs font-medium transition-colors ${
                      active
                        ? 'bg-[var(--vt-primary-soft)] border-[var(--vt-primary)] text-[var(--vt-primary)]'
                        : 'bg-[var(--vt-surface-muted)] border-[var(--vt-border)] text-[var(--vt-muted)] hover:text-[var(--vt-text)]'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 7 Selectable Theme Cards */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
                Workspace themes ({THEME_PRESETS.length})
              </div>
              <span className="text-[11px] text-[var(--vt-muted)]">
                Active:{' '}
                <strong className="text-[var(--vt-text)]">
                  {THEME_PRESETS.find((t) => t.id === themeId)?.name}
                </strong>
              </span>
            </div>

            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
              {THEME_PRESETS.map((preset) => {
                const selected = themeId === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => setThemeId(preset.id)}
                    aria-pressed={selected}
                    className={`rounded-[6px] border p-2.5 text-left transition-colors space-y-2 ${
                      selected
                        ? 'border-[var(--vt-primary)] bg-[var(--vt-primary-soft)]'
                        : 'border-[var(--vt-border)] bg-[var(--vt-surface)] hover:border-[var(--vt-border-strong)]'
                    }`}
                  >
                    <ThemePreviewThumbnail
                      preset={preset}
                      systemDark={systemDark}
                      effectiveAccent={customAccent || preset.defaultAccent}
                    />
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-[var(--vt-text)] truncate">
                          {preset.name}
                        </div>
                        <div className="text-[11px] text-[var(--vt-muted)] leading-snug mt-0.5">
                          {preset.description}
                        </div>
                      </div>
                      {selected && (
                        <span className="h-4 w-4 rounded-full bg-[var(--vt-primary)] text-[var(--vt-primary-contrast)] inline-flex items-center justify-center shrink-0 mt-0.5">
                          <Check className="w-2.5 h-2.5" strokeWidth={3} />
                        </span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Custom Accent Colour Picker */}
          <div className="space-y-3 pt-4 border-t border-[var(--vt-border)]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
                  Accent color
                </div>
                <p className="text-xs text-[var(--vt-muted)] mt-0.5">
                  Applied to primary actions, active navigation highlights, and focus rings.
                </p>
              </div>
              {customAccent && (
                <button
                  type="button"
                  onClick={() => setCustomAccent('')}
                  className="text-xs font-medium text-[var(--vt-primary)] hover:underline"
                >
                  Use preset accent
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {ACCENT_SWATCHES.map((swatch) => {
                const isActive = effectiveAccent.toLowerCase() === swatch.hex.toLowerCase();
                return (
                  <button
                    key={swatch.hex}
                    type="button"
                    title={swatch.label}
                    aria-label={`Select ${swatch.label} accent`}
                    onClick={() => setCustomAccent(swatch.hex)}
                    className="h-7 w-7 rounded-[6px] border border-[var(--vt-border-strong)] inline-flex items-center justify-center transition-transform"
                    style={{
                      backgroundColor: swatch.hex,
                      outline: isActive ? '2px solid var(--vt-text)' : 'none',
                      outlineOffset: '2px',
                    }}
                  >
                    {isActive && <Check className="w-3.5 h-3.5 text-white" strokeWidth={2.5} />}
                  </button>
                );
              })}

              <label className="ml-auto inline-flex items-center gap-2 px-2.5 py-1 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface-muted)] text-xs text-[var(--vt-text)] cursor-pointer">
                <span>Custom</span>
                <input
                  type="color"
                  aria-label="Custom accent color picker"
                  value={effectiveAccent}
                  onChange={(e) => setCustomAccent(e.target.value)}
                  className="h-5 w-7 rounded border-0 bg-transparent p-0 cursor-pointer"
                />
                <span className="font-mono text-[11px] uppercase text-[var(--vt-muted)]">
                  {effectiveAccent}
                </span>
              </label>
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-3.5 bg-[var(--vt-surface-muted)] border-t border-[var(--vt-border)] flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={resetAppearance}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset to default</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            className="vt-btn-primary px-4 py-1.5 text-xs"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
