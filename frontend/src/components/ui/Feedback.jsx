import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Database,
  Info,
  Loader2,
  RefreshCw,
} from 'lucide-react';

/**
 * Consistent feedback banner calibrated for light and dark themes via CSS variables.
 */
export function BannerAlert({
  variant = 'info',
  title,
  message,
  details = [],
  actionLabel,
  onAction,
  className = '',
}) {
  const styles = {
    success: {
      bg: 'var(--vt-success-bg)',
      border: 'var(--vt-success-border)',
      text: 'var(--vt-success-text)',
      icon: CheckCircle2,
    },
    error: {
      bg: 'var(--vt-error-bg)',
      border: 'var(--vt-error-border)',
      text: 'var(--vt-error-text)',
      icon: AlertCircle,
    },
    warning: {
      bg: 'var(--vt-warning-bg)',
      border: 'var(--vt-warning-border)',
      text: 'var(--vt-warning-text)',
      icon: AlertTriangle,
    },
    dbOffline: {
      bg: 'var(--vt-db-offline-bg)',
      border: 'var(--vt-db-offline-border)',
      text: 'var(--vt-db-offline-text)',
      icon: Database,
    },
    info: {
      bg: 'var(--vt-info-bg)',
      border: 'var(--vt-info-border)',
      text: 'var(--vt-info-text)',
      icon: Info,
    },
  };

  const config = styles[variant] || styles.info;
  const Icon = config.icon;

  return (
    <div
      role={variant === 'error' ? 'alert' : 'status'}
      style={{
        backgroundColor: config.bg,
        borderColor: config.border,
        color: config.text,
      }}
      className={`rounded-[6px] border px-4 py-3 text-sm ${className}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <Icon className="w-4 h-4 mt-0.5 shrink-0" strokeWidth={2} />
          <div className="space-y-1 min-w-0">
            {title && <div className="font-semibold text-[13px] leading-5">{title}</div>}
            {message && <div className="text-[13px] leading-5 break-words">{message}</div>}
            {details.length > 0 && (
              <ul className="list-disc list-inside text-xs space-y-0.5 pt-0.5 opacity-90">
                {details.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
        {actionLabel && typeof onAction === 'function' && (
          <button
            type="button"
            onClick={onAction}
            className="shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-[var(--vt-border)] bg-[var(--vt-surface)] text-[var(--vt-text)] hover:bg-[var(--vt-surface-hover)] text-xs font-medium transition"
          >
            <RefreshCw className="w-3 h-3" />
            <span>{actionLabel}</span>
          </button>
        )}
      </div>
    </div>
  );
}

/**
 * Clean role badge with readable theme-aware tokens.
 */
export function RoleBadge({ role }) {
  const styles =
    role === 'Admin'
      ? {
          backgroundColor: 'var(--vt-primary-soft)',
          borderColor: 'var(--vt-primary-border)',
          color: 'var(--vt-primary)',
        }
      : role === 'Manager'
        ? {
            backgroundColor: 'var(--vt-info-bg)',
            borderColor: 'var(--vt-info-border)',
            color: 'var(--vt-info-text)',
          }
        : role === 'Auditor'
          ? {
              backgroundColor: 'var(--vt-warning-bg)',
              borderColor: 'var(--vt-warning-border)',
              color: 'var(--vt-warning-text)',
            }
          : {
              backgroundColor: 'var(--vt-surface-muted)',
              borderColor: 'var(--vt-border)',
              color: 'var(--vt-text)',
            };

  return (
    <span
      style={styles}
      className="inline-flex items-center px-2 py-0.5 rounded-[4px] border text-[11px] font-medium"
    >
      {role || 'Unknown'}
    </span>
  );
}

/**
 * Minimal operational dot pill for API/Database connectivity.
 */
export function StatusPill({ state, onlineLabel, checkingLabel, offlineLabel }) {
  const isOffline = state === 'offline';
  const dotColor =
    state === 'online'
      ? 'var(--vt-dot-success)'
      : state === 'checking'
        ? 'var(--vt-dot-warning)'
        : 'var(--vt-dot-error)';

  const boxStyle = isOffline
    ? {
        backgroundColor: 'var(--vt-error-bg)',
        borderColor: 'var(--vt-error-border)',
        color: 'var(--vt-error-text)',
      }
    : {
        backgroundColor: 'var(--vt-surface)',
        borderColor: 'var(--vt-border)',
        color: state === 'online' ? 'var(--vt-text)' : 'var(--vt-muted)',
      };

  const label =
    state === 'online' ? onlineLabel : state === 'checking' ? checkingLabel : offlineLabel;

  return (
    <span
      style={boxStyle}
      className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[6px] border text-xs font-medium"
    >
      <span className="h-2 w-2 rounded-full" style={{ backgroundColor: dotColor }} />
      <span>{label}</span>
    </span>
  );
}

/**
 * Standardized loading block for tables and detail sections.
 */
export function LoadingBlock({ label = 'Loading data...' }) {
  return (
    <div className="vt-card-muted p-8 flex flex-col items-center justify-center gap-2 text-center">
      <Loader2 className="w-5 h-5 text-[var(--vt-primary)] animate-spin" strokeWidth={2} />
      <p className="text-sm font-medium text-[var(--vt-text)]">{label}</p>
      <p className="text-xs text-[var(--vt-muted)]">Verifying server state...</p>
    </div>
  );
}

/**
 * Standardized empty state for lists and workspaces.
 */
export function EmptyState({ icon: Icon, title, description, actionLabel, onAction }) {
  return (
    <div className="rounded-[6px] border border-dashed border-[var(--vt-border-strong)] bg-[var(--vt-surface-muted)] p-10 flex flex-col items-center justify-center text-center gap-2.5">
      {Icon && (
        <div className="h-10 w-10 rounded-[6px] bg-[var(--vt-surface)] border border-[var(--vt-border)] flex items-center justify-center text-[var(--vt-muted)]">
          <Icon className="w-5 h-5" strokeWidth={1.75} />
        </div>
      )}
      <div className="space-y-1 max-w-sm">
        <h3 className="text-sm font-semibold text-[var(--vt-text)]">{title}</h3>
        {description && (
          <p className="text-xs text-[var(--vt-muted)] leading-relaxed">{description}</p>
        )}
      </div>
      {actionLabel && typeof onAction === 'function' && (
        <button
          type="button"
          onClick={onAction}
          className="mt-1 vt-btn-secondary px-3.5 py-1.5 text-xs"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}
