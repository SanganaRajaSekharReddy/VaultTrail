import { useCallback, useEffect, useState } from 'react';
import { Check, Copy, Link2, Trash2, UserPlus, Users, X } from 'lucide-react';
import { ensureCsrfToken } from '../utils/csrf.js';
import { BannerAlert, LoadingBlock } from './ui/Feedback.jsx';

export default function DocumentSharingModal({
  apiBaseUrl = '',
  document: doc,
  onClose,
  onSessionExpired,
  asModal = true,
}) {
  const [permissions, setPermissions] = useState([]);
  const [links, setLinks] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [copiedUrl, setCopiedUrl] = useState(false);

  const [targetEmail, setTargetEmail] = useState('');
  const [permissionLevel, setPermissionLevel] = useState('read');
  const [permExpiresMin, setPermExpiresMin] = useState('');

  const [linkLabel, setLinkLabel] = useState('');
  const [linkExpiresMin, setLinkExpiresMin] = useState(60);
  const [maxAccessCount, setMaxAccessCount] = useState('');
  const [createdRawToken, setCreatedRawToken] = useState('');

  const loadSharingData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [permRes, linksRes] = await Promise.all([
        fetch(`${apiBaseUrl}/api/documents/${doc.id}/permissions`, {
          credentials: 'include',
          headers: { Accept: 'application/json' },
        }),
        fetch(`${apiBaseUrl}/api/documents/${doc.id}/shares`, {
          credentials: 'include',
          headers: { Accept: 'application/json' },
        }),
      ]);

      if (permRes.status === 401 || linksRes.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const permData = await permRes.json().catch(() => ({}));
      const linksData = await linksRes.json().catch(() => ({}));

      if (!permRes.ok || !linksRes.ok) {
        setError(permData.message || linksData.message || 'Unable to load sharing controls.');
        return;
      }

      setPermissions(Array.isArray(permData.permissions) ? permData.permissions : []);
      setLinks(Array.isArray(linksData.links) ? linksData.links : []);
    } catch {
      setError('Unable to reach sharing management service.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, doc.id, onSessionExpired]);

  useEffect(() => {
    loadSharingData();
  }, [loadSharingData]);

  async function handleGrantPermission(event) {
    event.preventDefault();
    setError('');
    setNotice('');
    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const payload = {
        email: targetEmail.trim(),
        permissionLevel,
        ...(permExpiresMin ? { expiresInMinutes: Number(permExpiresMin) } : {}),
      };

      const res = await fetch(`${apiBaseUrl}/api/documents/${doc.id}/permissions`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify(payload),
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to grant permission.');
        return;
      }

      setTargetEmail('');
      setPermExpiresMin('');
      setNotice('User permission granted.');
      await loadSharingData();
    } catch {
      setError('Failed to grant document permission.');
    }
  }

  async function handleRevokePermission(targetUserId) {
    setError('');
    setNotice('');
    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const res = await fetch(
        `${apiBaseUrl}/api/documents/${doc.id}/permissions/${targetUserId}`,
        {
          method: 'DELETE',
          credentials: 'include',
          headers: {
            Accept: 'application/json',
            'X-CSRF-Token': csrfToken,
          },
        }
      );

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to revoke permission.');
        return;
      }

      setNotice('User permission revoked immediately.');
      await loadSharingData();
    } catch {
      setError('Failed to revoke permission.');
    }
  }

  async function handleCreateShareLink(event) {
    event.preventDefault();
    setError('');
    setNotice('');
    setCreatedRawToken('');
    setCopiedUrl(false);

    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const payload = {
        expiresInMinutes: Number(linkExpiresMin) || 60,
        ...(linkLabel.trim() ? { label: linkLabel.trim() } : {}),
        ...(maxAccessCount ? { maxAccessCount: Number(maxAccessCount) } : {}),
      };

      const res = await fetch(`${apiBaseUrl}/api/documents/${doc.id}/shares`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify(payload),
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to create sharing link.');
        return;
      }

      setLinkLabel('');
      setMaxAccessCount('');
      setCreatedRawToken(data.shareToken || '');
      setNotice('Expiring sharing link created. Copy it now—the raw token is not stored.');
      await loadSharingData();
    } catch {
      setError('Failed to create sharing link.');
    }
  }

  async function handleRevokeLink(linkId) {
    setError('');
    setNotice('');
    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const res = await fetch(`${apiBaseUrl}/api/documents/${doc.id}/shares/${linkId}/revoke`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to revoke sharing link.');
        return;
      }

      setNotice('Sharing link revoked immediately.');
      await loadSharingData();
    } catch {
      setError('Failed to revoke sharing link.');
    }
  }

  const shareUrl =
    createdRawToken && typeof window !== 'undefined'
      ? `${window.location.origin}/?share=${createdRawToken}`
      : '';

  async function handleCopyUrl() {
    if (!shareUrl || !navigator.clipboard) return;
    await navigator.clipboard.writeText(shareUrl);
    setCopiedUrl(true);
    setTimeout(() => setCopiedUrl(false), 2000);
  }

  const panel = (
    <div
      style={{ boxShadow: asModal ? 'var(--vt-shadow-md)' : 'var(--vt-shadow-sm)' }}
      className="vt-card w-full overflow-hidden"
    >
      <div className="flex items-start justify-between gap-4 px-6 py-4 bg-[var(--vt-surface-muted)] border-b border-[var(--vt-border)]">
        <div>
          <h3 className="text-base font-semibold text-[var(--vt-text)]">
            Share &ldquo;{doc.title}&rdquo;
          </h3>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Grant explicit team permissions or issue expiring, revocable share links.
          </p>
        </div>
        {typeof onClose === 'function' && (
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sharing modal"
            className="h-8 w-8 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] hover:bg-[var(--vt-surface-hover)] inline-flex items-center justify-center text-[var(--vt-muted)] hover:text-[var(--vt-text)]"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>

      <div className="p-6 space-y-5 max-h-[82vh] overflow-y-auto bg-[var(--vt-surface)]">
        {notice && <BannerAlert variant="success" message={notice} />}
        {error && <BannerAlert variant="error" message={error} />}

        {createdRawToken && (
          <div
            style={{
              backgroundColor: 'var(--vt-info-bg)',
              borderColor: 'var(--vt-info-border)',
              color: 'var(--vt-info-text)',
            }}
            className="rounded-[6px] border p-4 space-y-2.5 text-xs"
          >
            <div className="font-semibold">
              One-time share link generated (stored as SHA-256 hash only)
            </div>
            <div className="bg-[var(--vt-surface)] border border-[var(--vt-border)] rounded-[4px] px-3 py-2 font-mono text-[var(--vt-text)] break-all">
              {shareUrl}
            </div>
            <button
              type="button"
              onClick={handleCopyUrl}
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              {copiedUrl ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedUrl ? 'Copied' : 'Copy link'}</span>
            </button>
          </div>
        )}

        {loading ? (
          <LoadingBlock label="Loading document permissions and share links..." />
        ) : (
          <div className="grid lg:grid-cols-2 gap-6">
            {/* Team Permissions Column */}
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
                <Users className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                <span>Team member access</span>
              </div>

              <form onSubmit={handleGrantPermission} className="vt-card-muted p-3.5 space-y-2.5">
                <div className="grid sm:grid-cols-3 gap-2">
                  <input
                    type="email"
                    required
                    value={targetEmail}
                    onChange={(e) => setTargetEmail(e.target.value)}
                    placeholder="colleague@company.com"
                    className="vt-input sm:col-span-2 px-3 py-1.5 text-xs"
                  />
                  <select
                    value={permissionLevel}
                    onChange={(e) => setPermissionLevel(e.target.value)}
                    aria-label="Permission level"
                    className="vt-input px-2.5 py-1.5 text-xs"
                  >
                    <option value="read">Can view (read)</option>
                    <option value="write">Can edit (write)</option>
                    <option value="manage">Can manage</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={5}
                    max={43200}
                    value={permExpiresMin}
                    onChange={(e) => setPermExpiresMin(e.target.value)}
                    placeholder="Expiry mins (optional)"
                    className="vt-input flex-1 px-3 py-1.5 text-xs"
                  />
                  <button
                    type="submit"
                    className="vt-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs shrink-0"
                  >
                    <UserPlus className="w-3.5 h-3.5" />
                    <span>Grant</span>
                  </button>
                </div>
              </form>

              <div className="space-y-2">
                {permissions.length === 0 ? (
                  <p className="text-xs text-[var(--vt-muted)] py-2">
                    No explicit team member permissions granted yet.
                  </p>
                ) : (
                  permissions.map((perm) => (
                    <div
                      key={perm.id}
                      className="rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] p-3 flex items-center justify-between gap-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-medium text-[var(--vt-text)] truncate">
                          {perm.userEmail || perm.userId}{' '}
                          <span className="ml-1 px-1.5 py-0.5 rounded-[4px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] text-[var(--vt-primary)] font-mono text-[10px]">
                            {perm.permissionLevel}
                          </span>
                        </div>
                        <div className="text-[11px] text-[var(--vt-muted)] mt-0.5">
                          {perm.revokedAt
                            ? `Revoked: ${perm.revokedAt}`
                            : perm.expiresAt
                              ? `Expires: ${perm.expiresAt}`
                              : 'No expiration'}
                        </div>
                      </div>
                      {!perm.revokedAt && (
                        <button
                          type="button"
                          onClick={() => handleRevokePermission(perm.userId)}
                          style={{
                            backgroundColor: 'var(--vt-error-bg)',
                            borderColor: 'var(--vt-error-border)',
                            color: 'var(--vt-error-text)',
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] border text-[11px] font-medium shrink-0"
                        >
                          <Trash2 className="w-3 h-3" />
                          <span>Revoke</span>
                        </button>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Expiring Share Links Column */}
            <div className="space-y-4">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
                <Link2 className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                <span>Expiring share links</span>
              </div>

              <form onSubmit={handleCreateShareLink} className="vt-card-muted p-3.5 space-y-2.5">
                <div className="grid sm:grid-cols-3 gap-2">
                  <input
                    type="text"
                    maxLength={120}
                    value={linkLabel}
                    onChange={(e) => setLinkLabel(e.target.value)}
                    placeholder="Label (e.g. Vendor Review)"
                    className="vt-input sm:col-span-2 px-3 py-1.5 text-xs"
                  />
                  <select
                    value={linkExpiresMin}
                    onChange={(e) => setLinkExpiresMin(Number(e.target.value))}
                    aria-label="Link expiration"
                    className="vt-input px-2.5 py-1.5 text-xs"
                  >
                    <option value={15}>15 minutes</option>
                    <option value={60}>1 hour</option>
                    <option value={1440}>24 hours</option>
                    <option value={10080}>7 days</option>
                  </select>
                </div>
                <div className="flex gap-2">
                  <input
                    type="number"
                    min={1}
                    max={1000}
                    value={maxAccessCount}
                    onChange={(e) => setMaxAccessCount(e.target.value)}
                    placeholder="Max downloads (optional)"
                    className="vt-input flex-1 px-3 py-1.5 text-xs"
                  />
                  <button
                    type="submit"
                    className="vt-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs shrink-0"
                  >
                    <Link2 className="w-3.5 h-3.5" />
                    <span>Create link</span>
                  </button>
                </div>
              </form>

              <div className="space-y-2">
                {links.length === 0 ? (
                  <p className="text-xs text-[var(--vt-muted)] py-2">
                    No sharing links created yet.
                  </p>
                ) : (
                  links.map((link) => {
                    const expired = new Date(link.expiresAt) <= new Date();
                    const exhausted =
                      link.maxAccessCount !== null && link.accessCount >= link.maxAccessCount;
                    const active = !link.isRevoked && !expired && !exhausted;

                    return (
                      <div
                        key={link.id}
                        className="rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] p-3 flex items-center justify-between gap-2 text-xs"
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-medium text-[var(--vt-text)] flex items-center gap-1.5 flex-wrap">
                            <span>{link.label || 'Expiring Link'}</span>
                            <span
                              style={
                                active
                                  ? {
                                      backgroundColor: 'var(--vt-success-bg)',
                                      borderColor: 'var(--vt-success-border)',
                                      color: 'var(--vt-success-text)',
                                    }
                                  : {
                                      backgroundColor: 'var(--vt-error-bg)',
                                      borderColor: 'var(--vt-error-border)',
                                      color: 'var(--vt-error-text)',
                                    }
                              }
                              className="px-1.5 py-0.5 rounded-[4px] border text-[10px] font-medium"
                            >
                              {link.isRevoked
                                ? 'Revoked'
                                : expired
                                  ? 'Expired'
                                  : exhausted
                                    ? 'Limit Reached'
                                    : 'Active'}
                            </span>
                          </div>
                          <div className="text-[11px] text-[var(--vt-muted)]">
                            Uses: {link.accessCount}
                            {link.maxAccessCount ? `/${link.maxAccessCount}` : ''} · Expires:{' '}
                            {link.expiresAt}
                          </div>
                        </div>
                        {active && (
                          <button
                            type="button"
                            onClick={() => handleRevokeLink(link.id)}
                            style={{
                              backgroundColor: 'var(--vt-error-bg)',
                              borderColor: 'var(--vt-error-border)',
                              color: 'var(--vt-error-text)',
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-[4px] border text-[11px] font-medium shrink-0"
                          >
                            <Trash2 className="w-3 h-3" />
                            <span>Revoke</span>
                          </button>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );

  if (!asModal) {
    return panel;
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Share ${doc.title}`}
      style={{ backgroundColor: 'var(--vt-modal-backdrop)' }}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
    >
      <div className="max-w-4xl w-full">{panel}</div>
    </div>
  );
}
