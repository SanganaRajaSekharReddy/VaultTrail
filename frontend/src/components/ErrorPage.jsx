import { AlertCircle, ArrowLeft, Database, ShieldAlert } from 'lucide-react';

/**
 * Theme-aware error view for route mismatches (404), permission errors (403),
 * or database-unavailable states.
 */
export default function ErrorPage({
  code = '404',
  title = 'Page not found',
  message = 'The requested VaultTrail page or resource could not be found.',
  primaryLabel = 'Return to workspace',
  onPrimaryAction,
  secondaryLabel,
  onSecondaryAction,
}) {
  const Icon =
    code === '403' ? ShieldAlert : code === '503' ? Database : AlertCircle;

  return (
    <div className="max-w-lg mx-auto my-8 vt-card p-8 space-y-5">
      <div className="flex items-start gap-3.5">
        <div className="h-10 w-10 rounded-[6px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] flex items-center justify-center text-[var(--vt-muted)] shrink-0">
          <Icon className="w-5 h-5" strokeWidth={1.75} />
        </div>
        <div className="space-y-1.5">
          <div className="text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
            Error {code}
          </div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">{title}</h1>
          <p className="text-sm text-[var(--vt-muted)] leading-relaxed">{message}</p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-[var(--vt-border)]">
        {onPrimaryAction && (
          <button
            type="button"
            onClick={onPrimaryAction}
            className="vt-btn-primary inline-flex items-center gap-1.5 px-4 py-2 text-sm"
          >
            <ArrowLeft className="w-4 h-4" />
            <span>{primaryLabel}</span>
          </button>
        )}
        {secondaryLabel && onSecondaryAction && (
          <button
            type="button"
            onClick={onSecondaryAction}
            className="vt-btn-secondary px-4 py-2 text-sm"
          >
            {secondaryLabel}
          </button>
        )}
      </div>
    </div>
  );
}
