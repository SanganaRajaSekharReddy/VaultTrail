import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  RefreshCw,
  ScrollText,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { BannerAlert, EmptyState, LoadingBlock } from './ui/Feedback.jsx';

export default function AuditLogsView({
  apiBaseUrl = '',
  globalSearch = '',
  onSessionExpired,
}) {
  const [logs, setLogs] = useState([]);
  const [chain, setChain] = useState(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [localSearch, setLocalSearch] = useState('');
  const [expandedId, setExpandedId] = useState('');
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState('');

  const loadLogsAndChain = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const qs = new URLSearchParams({ limit: '50' });
      if (statusFilter) qs.set('status', statusFilter);

      const [logsRes, verifyRes] = await Promise.all([
        fetch(`${apiBaseUrl}/api/audit/logs?${qs.toString()}`, {
          credentials: 'include',
          headers: { Accept: 'application/json' },
        }),
        fetch(`${apiBaseUrl}/api/audit/verify`, {
          credentials: 'include',
          headers: { Accept: 'application/json' },
        }),
      ]);

      if (logsRes.status === 401 || verifyRes.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const logsData = await logsRes.json().catch(() => ({}));
      const verifyData = await verifyRes.json().catch(() => ({}));

      if (!logsRes.ok) {
        setError(logsData.message || 'Unable to load audit logs.');
        return;
      }

      setLogs(Array.isArray(logsData.logs) ? logsData.logs : []);
      if (verifyRes.ok) {
        setChain(verifyData);
      }
    } catch {
      setError('Unable to reach audit log endpoints.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, onSessionExpired, statusFilter]);

  useEffect(() => {
    loadLogsAndChain();
  }, [loadLogsAndChain]);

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
      setChain(data);
    } catch {
      setError('Unable to reach audit verification endpoint.');
    } finally {
      setVerifying(false);
    }
  }

  const effectiveQuery = (localSearch || globalSearch).trim().toLowerCase();

  const filteredLogs = useMemo(() => {
    if (!effectiveQuery) return logs;
    return logs.filter(
      (entry) =>
        entry.action?.toLowerCase().includes(effectiveQuery) ||
        entry.actorRole?.toLowerCase().includes(effectiveQuery) ||
        entry.resourceType?.toLowerCase().includes(effectiveQuery) ||
        entry.resourceId?.toLowerCase().includes(effectiveQuery) ||
        entry.entryHash?.toLowerCase().includes(effectiveQuery)
    );
  }, [logs, effectiveQuery]);

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
            Audit Logs
          </h1>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Append-only activity ledger linked via SHA-256 hash chaining (`previous_hash` →
            `entry_hash`).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={loadLogsAndChain}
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

      {chain && (
        <BannerAlert
          variant={chain.valid === false ? 'error' : 'success'}
          title={`Hash chain status: ${chain.integrity?.toUpperCase()}`}
          message={
            chain.brokenAt
              ? `Tampering detected at sequence #${chain.brokenAt.sequenceNo} (${chain.brokenAt.reason}) across ${chain.totalEntries} entries.`
              : `Verified ${chain.verifiedCount} of ${chain.totalEntries} audit entries with unbroken SHA-256 hash linkage.`
          }
        />
      )}

      {error && <BannerAlert variant="error" message={error} />}

      <div className="vt-card overflow-hidden">
        <div className="px-4 py-3 bg-[var(--vt-surface-muted)] border-b border-[var(--vt-border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[200px]">
            <div className="relative flex-1 max-w-xs">
              <Search className="w-3.5 h-3.5 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={localSearch}
                onChange={(e) => setLocalSearch(e.target.value)}
                placeholder="Filter by action, role, or hash..."
                aria-label="Filter audit logs"
                className="vt-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>

            <select
              aria-label="Filter audit logs by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="vt-input px-2.5 py-1.5 text-xs"
            >
              <option value="">All statuses</option>
              <option value="SUCCESS">SUCCESS</option>
              <option value="DENIED">DENIED</option>
              <option value="FAILURE">FAILURE</option>
            </select>
          </div>
          <span className="text-xs text-[var(--vt-muted)]">{filteredLogs.length} entries shown</span>
        </div>

        <div className="p-4">
          {loading ? (
            <LoadingBlock label="Loading append-only audit ledger..." />
          ) : filteredLogs.length === 0 ? (
            <EmptyState
              icon={ScrollText}
              title="No audit entries found"
              description={
                logs.length === 0
                  ? 'No audit events have been recorded yet.'
                  : 'Adjust your status filter or search query to inspect entries.'
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-[var(--vt-border)] text-[var(--vt-muted)] font-medium">
                    <th className="py-2.5 pr-3 w-8" />
                    <th className="py-2.5 pr-4">Seq</th>
                    <th className="py-2.5 pr-4">Action</th>
                    <th className="py-2.5 pr-4">Actor role</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5 pr-4">Hash linkage</th>
                    <th className="py-2.5">Timestamp (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--vt-border)]">
                  {filteredLogs.map((entry) => {
                    const isExpanded = expandedId === entry.id;
                    const badgeStyle =
                      entry.status === 'SUCCESS'
                        ? {
                            backgroundColor: 'var(--vt-success-bg)',
                            borderColor: 'var(--vt-success-border)',
                            color: 'var(--vt-success-text)',
                          }
                        : entry.status === 'DENIED'
                          ? {
                              backgroundColor: 'var(--vt-warning-bg)',
                              borderColor: 'var(--vt-warning-border)',
                              color: 'var(--vt-warning-text)',
                            }
                          : {
                              backgroundColor: 'var(--vt-error-bg)',
                              borderColor: 'var(--vt-error-border)',
                              color: 'var(--vt-error-text)',
                            };

                    return (
                      <Fragment key={entry.id}>
                        <tr
                          onClick={() => setExpandedId(isExpanded ? '' : entry.id)}
                          className="hover:bg-[var(--vt-surface-hover)] cursor-pointer transition-colors"
                        >
                          <td className="py-3 pr-2 text-[var(--vt-muted)]">
                            {isExpanded ? (
                              <ChevronDown className="w-3.5 h-3.5" />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" />
                            )}
                          </td>
                          <td className="py-3 pr-4 font-mono text-[var(--vt-muted)]">
                            #{entry.sequenceNo}
                          </td>
                          <td className="py-3 pr-4 font-medium text-[var(--vt-text)]">
                            {entry.action}
                          </td>
                          <td className="py-3 pr-4 text-[var(--vt-muted)]">
                            {entry.actorRole || 'System'}
                          </td>
                          <td className="py-3 pr-4">
                            <span
                              style={badgeStyle}
                              className="inline-flex px-2 py-0.5 rounded-[4px] border text-[10px] font-medium"
                            >
                              {entry.status}
                            </span>
                          </td>
                          <td className="py-3 pr-4 font-mono text-[11px] text-[var(--vt-muted)]">
                            {entry.previousHash.slice(0, 8)}… → {entry.entryHash.slice(0, 8)}…
                          </td>
                          <td className="py-3 font-mono text-[11px] text-[var(--vt-muted)]">
                            {entry.createdAt}
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="bg-[var(--vt-surface-muted)]">
                            <td colSpan={7} className="p-4 border-t border-[var(--vt-border)]">
                              <div className="grid sm:grid-cols-2 gap-3 text-xs">
                                <div>
                                  <div className="text-[var(--vt-muted)]">Resource</div>
                                  <div className="font-mono text-[var(--vt-text)] mt-0.5">
                                    {entry.resourceType || 'n/a'} · {entry.resourceId || 'n/a'}
                                  </div>
                                </div>
                                <div>
                                  <div className="text-[var(--vt-muted)]">Actor ID / IP</div>
                                  <div className="font-mono text-[var(--vt-text)] mt-0.5">
                                    {entry.actorId || 'anonymous'} · {entry.ipAddress || 'n/a'}
                                  </div>
                                </div>
                                <div className="sm:col-span-2">
                                  <div className="text-[var(--vt-muted)]">
                                    Previous hash → Entry hash
                                  </div>
                                  <div className="font-mono text-[11px] text-[var(--vt-text)] break-all mt-0.5">
                                    {entry.previousHash} → {entry.entryHash}
                                  </div>
                                </div>
                                <div className="sm:col-span-2">
                                  <div className="text-[var(--vt-muted)]">Sanitized metadata</div>
                                  <pre className="mt-1 bg-[var(--vt-surface)] border border-[var(--vt-border)] rounded-[4px] p-2.5 text-[11px] font-mono text-[var(--vt-text)] overflow-x-auto">
                                    {JSON.stringify(entry.metadata || {}, null, 2)}
                                  </pre>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
