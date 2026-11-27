import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { BannerAlert, EmptyState, LoadingBlock } from './ui/Feedback.jsx';

export default function SecurityMonitor({
  apiBaseUrl = '',
  onSessionExpired,
  onOpenAuditLogs,
}) {
  const [monitoring, setMonitoring] = useState(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState('');

  const loadMonitoring = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${apiBaseUrl}/api/audit/monitoring`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to load security telemetry.');
        return;
      }

      setMonitoring(data);
    } catch {
      setError('Unable to reach security monitoring endpoint.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, onSessionExpired]);

  useEffect(() => {
    loadMonitoring();
  }, [loadMonitoring]);

  async function handleVerifyChain() {
    setVerifying(true);
    setError('');
    try {
      const res = await fetch(`${apiBaseUrl}/api/audit/verify`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Audit verification failed.');
        return;
      }
      setMonitoring((prev) => (prev ? { ...prev, chainVerification: data } : prev));
    } catch {
      setError('Unable to reach audit verification endpoint.');
    } finally {
      setVerifying(false);
    }
  }

  const chain = monitoring?.chainVerification;
  const metrics = monitoring?.metrics;
  const alerts = monitoring?.alerts || [];
  const recentEvents = monitoring?.recentEvents || [];

  const statusBreakdown = recentEvents.reduce(
    (acc, ev) => {
      if (ev.status === 'SUCCESS') acc.SUCCESS += 1;
      else if (ev.status === 'DENIED') acc.DENIED += 1;
      else acc.FAILURE += 1;
      return acc;
    },
    { SUCCESS: 0, DENIED: 0, FAILURE: 0 }
  );

  const chartSeries = metrics
    ? [
        {
          label: 'Audit entries',
          value: metrics.totalAuditEntries || 0,
          color: 'var(--vt-primary)',
        },
        {
          label: 'Failed logins (24h)',
          value: metrics.failedLoginCount24h || 0,
          color: 'var(--vt-dot-warning)',
        },
        {
          label: 'Account lockouts',
          value: metrics.lockoutCount || 0,
          color: 'var(--vt-dot-error)',
        },
        {
          label: 'Denied events (24h)',
          value: metrics.deniedCount24h || 0,
          color: 'var(--vt-dot-warning)',
        },
        {
          label: 'Hash failures',
          value: metrics.integrityMismatchCount || 0,
          color: 'var(--vt-dot-error)',
        },
      ]
    : [];

  const maxChartValue = Math.max(1, ...chartSeries.map((item) => item.value));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
            Security Monitoring
          </h1>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Live cryptographic ledger status, authentication telemetry, and anomaly detection.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={loadMonitoring}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            disabled={verifying}
            onClick={handleVerifyChain}
            className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{verifying ? 'Verifying...' : 'Verify hash chain'}</span>
          </button>
        </div>
      </div>

      {error && <BannerAlert variant="error" message={error} />}

      {loading && !monitoring ? (
        <LoadingBlock label="Loading security telemetry..." />
      ) : (
        <>
          {chain && (
            <div
              style={
                chain.valid === false
                  ? {
                      backgroundColor: 'var(--vt-error-bg)',
                      borderColor: 'var(--vt-error-border)',
                    }
                  : undefined
              }
              className="vt-card p-5 flex flex-wrap items-center justify-between gap-4"
            >
              <div className="flex items-start gap-3">
                <div
                  style={
                    chain.valid === false
                      ? {
                          backgroundColor: 'var(--vt-surface)',
                          borderColor: 'var(--vt-error-border)',
                          color: 'var(--vt-error-text)',
                        }
                      : {
                          backgroundColor: 'var(--vt-success-bg)',
                          borderColor: 'var(--vt-success-border)',
                          color: 'var(--vt-success-text)',
                        }
                  }
                  className="h-10 w-10 rounded-[6px] border flex items-center justify-center shrink-0"
                >
                  {chain.valid === false ? (
                    <ShieldAlert className="w-5 h-5" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5" />
                  )}
                </div>
                <div className="space-y-1">
                  <div className="text-xs font-medium text-[var(--vt-muted)]">
                    SHA-256 Hash-Chained Audit Ledger
                  </div>
                  <div className="text-base font-semibold text-[var(--vt-text)]">
                    Integrity status:{' '}
                    <span
                      style={{
                        color:
                          chain.valid === false
                            ? 'var(--vt-error-text)'
                            : 'var(--vt-success-text)',
                      }}
                    >
                      {chain.integrity.toUpperCase()}
                    </span>
                  </div>
                  <p className="text-xs text-[var(--vt-muted)]">
                    Verified {chain.verifiedCount} of {chain.totalEntries} entries
                    {chain.brokenAt
                      ? ` — Tampering detected at sequence #${chain.brokenAt.sequenceNo} (${chain.brokenAt.reason})`
                      : ' with continuous SHA-256 hash linkage.'}
                  </p>
                </div>
              </div>

              {typeof onOpenAuditLogs === 'function' && (
                <button
                  type="button"
                  onClick={onOpenAuditLogs}
                  className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
                >
                  <span>Inspect audit logs</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}

          {metrics && (
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              {[
                { label: 'Total audit entries', value: metrics.totalAuditEntries },
                { label: 'Failed logins (24h)', value: metrics.failedLoginCount24h },
                { label: 'Account lockouts', value: metrics.lockoutCount },
                { label: 'Denied events (24h)', value: metrics.deniedCount24h },
                { label: 'Hash mismatches', value: metrics.integrityMismatchCount },
                { label: 'Active alerts', value: metrics.alertCount },
              ].map((card) => (
                <div key={card.label} className="vt-card p-4">
                  <div className="text-[11px] text-[var(--vt-muted)]">{card.label}</div>
                  <div className="mt-1.5 text-xl font-semibold text-[var(--vt-text)] tabular-nums">
                    {card.value}
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="grid lg:grid-cols-12 gap-5">
            {/* Horizontal Bar Chart of Server Metrics */}
            <div className="lg:col-span-7 vt-card p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-[var(--vt-border)] pb-3">
                <div>
                  <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                    Security telemetry breakdown
                  </h2>
                  <p className="text-xs text-[var(--vt-muted)]">
                    Recorded server counters from `/api/audit/monitoring`
                  </p>
                </div>
                <Activity className="w-4 h-4 text-[var(--vt-muted)]" />
              </div>

              {chartSeries.length === 0 ? (
                <p className="text-xs text-[var(--vt-muted)]">No telemetry data loaded yet.</p>
              ) : (
                <div className="space-y-3">
                  {chartSeries.map((bar) => {
                    const widthPercent =
                      bar.value === 0
                        ? 0
                        : Math.max(4, Math.round((bar.value / maxChartValue) * 100));
                    return (
                      <div key={bar.label} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <span className="text-[var(--vt-text)] font-medium">{bar.label}</span>
                          <span className="font-mono text-[var(--vt-muted)] tabular-nums">
                            {bar.value}
                          </span>
                        </div>
                        <div className="h-2.5 w-full rounded-[4px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] overflow-hidden">
                          <div
                            className="h-full rounded-[3px] transition-all duration-200"
                            style={{ width: `${widthPercent}%`, backgroundColor: bar.color }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Recent Events Status Ratio */}
            <div className="lg:col-span-5 vt-card p-5 space-y-4">
              <div className="border-b border-[var(--vt-border)] pb-3">
                <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                  Recent events window ({recentEvents.length})
                </h2>
                <p className="text-xs text-[var(--vt-muted)]">
                  Outcome mix across the latest {recentEvents.length} recorded ledger entries
                </p>
              </div>

              {recentEvents.length === 0 ? (
                <EmptyState
                  icon={Activity}
                  title="No recent events"
                  description="Authentication, document, and sharing actions will populate here once recorded."
                />
              ) : (
                <div className="space-y-3">
                  {[
                    {
                      key: 'SUCCESS',
                      label: 'Succeeded',
                      count: statusBreakdown.SUCCESS,
                      color: 'var(--vt-dot-success)',
                    },
                    {
                      key: 'DENIED',
                      label: 'Denied / Blocked',
                      count: statusBreakdown.DENIED,
                      color: 'var(--vt-dot-warning)',
                    },
                    {
                      key: 'FAILURE',
                      label: 'Failed',
                      count: statusBreakdown.FAILURE,
                      color: 'var(--vt-dot-error)',
                    },
                  ].map((item) => {
                    const pct = Math.round((item.count / recentEvents.length) * 100);
                    return (
                      <div
                        key={item.key}
                        className="vt-card-muted p-3 flex items-center justify-between text-xs"
                      >
                        <div className="flex items-center gap-2.5">
                          <span
                            className="h-2.5 w-2.5 rounded-full"
                            style={{ backgroundColor: item.color }}
                          />
                          <span className="font-medium text-[var(--vt-text)]">{item.label}</span>
                        </div>
                        <span className="font-mono text-[var(--vt-muted)] tabular-nums">
                          {item.count} ({pct}%)
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* Suspicious Activity Alerts */}
          <div className="vt-card p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-[var(--vt-border)] pb-3">
              <div>
                <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                  Suspicious activity alerts
                </h2>
                <p className="text-xs text-[var(--vt-muted)]">
                  Automated rule evaluation across authentication bursts, RBAC probing, and file
                  hashes
                </p>
              </div>
              <AlertTriangle className="w-4 h-4 text-[var(--vt-muted)]" />
            </div>

            {alerts.length === 0 ? (
              <BannerAlert
                variant="success"
                message="No suspicious activity bursts or integrity anomalies detected."
              />
            ) : (
              <div className="space-y-2.5">
                {alerts.map((alert) => (
                  <div
                    key={alert.id}
                    style={{
                      backgroundColor: 'var(--vt-error-bg)',
                      borderColor: 'var(--vt-error-border)',
                      color: 'var(--vt-error-text)',
                    }}
                    className="rounded-[6px] border p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="px-1.5 py-0.5 rounded-[4px] bg-[var(--vt-surface)] border border-[var(--vt-error-border)] font-semibold text-[10px]">
                          {alert.severity}
                        </span>
                        <span className="font-semibold text-[var(--vt-text)]">{alert.type}</span>
                      </div>
                      <p>{alert.message}</p>
                    </div>
                    <span className="font-mono text-[11px] text-[var(--vt-muted)]">
                      {alert.timestamp}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
