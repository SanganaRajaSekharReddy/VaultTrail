import { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, Download, FileText, KeyRound, Link2, ShieldCheck } from 'lucide-react';
import { BannerAlert, EmptyState, LoadingBlock } from './ui/Feedback.jsx';

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function ShareAccessView({
  apiBaseUrl = '',
  initialToken = '',
  onBackHome,
  embedded = false,
}) {
  const [tokenInput, setTokenInput] = useState(initialToken);
  const [activeToken, setActiveToken] = useState(initialToken);
  const [loading, setLoading] = useState(Boolean(initialToken));
  const [downloading, setDownloading] = useState(false);
  const [shareData, setShareData] = useState(null);
  const [error, setError] = useState('');

  const fetchShareMetadata = useCallback(
    async (token) => {
      if (!token) return;
      setLoading(true);
      setError('');
      setShareData(null);

      try {
        const res = await fetch(`${apiBaseUrl}/api/shares/${encodeURIComponent(token.trim())}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          setError(data.message || 'Unable to access sharing link.');
          return;
        }
        setShareData(data.share);
      } catch {
        setError('Unable to reach sharing service.');
      } finally {
        setLoading(false);
      }
    },
    [apiBaseUrl]
  );

  useEffect(() => {
    if (activeToken) {
      fetchShareMetadata(activeToken);
    }
  }, [activeToken, fetchShareMetadata]);

  async function handleDownload() {
    if (!activeToken) return;
    setDownloading(true);
    setError('');

    try {
      const res = await fetch(
        `${apiBaseUrl}/api/shares/${encodeURIComponent(activeToken.trim())}/download`,
        { method: 'GET' }
      );

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setError(data.message || 'Unable to download shared document.');
        await fetchShareMetadata(activeToken);
        return;
      }

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = shareData?.document?.originalFilename || 'shared-document';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      await fetchShareMetadata(activeToken);
    } catch {
      setError('Failed to download shared document.');
    } finally {
      setDownloading(false);
    }
  }

  return (
    <section className={embedded ? 'space-y-4' : 'max-w-2xl mx-auto py-4 sm:py-8'}>
      <div className="vt-card p-6 sm:p-8 space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--vt-border)] pb-4">
          <div className="space-y-1">
            <div className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--vt-primary)]">
              <Link2 className="w-3.5 h-3.5" />
              <span>Expiring share link</span>
            </div>
            <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
              Access shared vault file
            </h1>
            <p className="text-xs text-[var(--vt-muted)]">
              Share tokens are hashed with SHA-256 on the server, time-bounded, revocable, and
              integrity-checked prior to download.
            </p>
          </div>
          {onBackHome && !embedded && (
            <button
              type="button"
              onClick={onBackHome}
              className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-xs"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back</span>
            </button>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setActiveToken(tokenInput.trim());
          }}
          className="flex flex-col sm:flex-row gap-2.5"
        >
          <div className="relative flex-1">
            <KeyRound className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste 64-character share token"
              aria-label="Share token"
              className="vt-input w-full pl-9 pr-3 py-2 text-xs font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={loading || !tokenInput.trim()}
            className="vt-btn-primary px-4 py-2 text-xs font-medium shrink-0"
          >
            {loading ? 'Checking...' : 'Verify token'}
          </button>
        </form>

        {error && <BannerAlert variant="error" message={error} />}

        {loading && <LoadingBlock label="Validating share link..." />}

        {!loading && !error && !shareData && (
          <EmptyState
            icon={Link2}
            title="No share link loaded"
            description="Open a VaultTrail ?share=<token> URL or paste a 64-character share token above to preview metadata and download securely."
          />
        )}

        {!loading && shareData && (
          <div className="vt-card-muted p-5 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-3">
                <div className="h-10 w-10 rounded-[6px] bg-[var(--vt-surface)] border border-[var(--vt-border)] flex items-center justify-center text-[var(--vt-primary)] shrink-0">
                  <FileText className="w-5 h-5" strokeWidth={1.75} />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                    {shareData.document.title}
                  </h2>
                  <p className="text-xs font-mono text-[var(--vt-muted)]">
                    {shareData.document.originalFilename}
                  </p>
                </div>
              </div>
              {shareData.label && (
                <span className="px-2 py-0.5 rounded-[4px] bg-[var(--vt-surface)] border border-[var(--vt-border)] text-[11px] font-medium text-[var(--vt-muted)]">
                  {shareData.label}
                </span>
              )}
            </div>

            <dl className="grid sm:grid-cols-2 gap-3 text-xs border-t border-[var(--vt-border)] pt-4">
              <div className="vt-card p-3">
                <dt className="text-[var(--vt-muted)]">File size &amp; type</dt>
                <dd className="mt-1 font-medium text-[var(--vt-text)]">
                  {formatBytes(shareData.document.sizeBytes)} · {shareData.document.mimeType}
                </dd>
              </div>
              <div className="vt-card p-3">
                <dt className="text-[var(--vt-muted)]">Expires (UTC)</dt>
                <dd className="mt-1 font-mono text-[var(--vt-text)]">{shareData.expiresAt}</dd>
              </div>
              <div className="vt-card p-3">
                <dt className="text-[var(--vt-muted)]">Downloads used</dt>
                <dd className="mt-1 font-mono text-[var(--vt-text)]">
                  {shareData.accessCount}
                  {shareData.maxAccessCount ? ` / ${shareData.maxAccessCount}` : ' (unlimited)'}
                </dd>
              </div>
              <div className="vt-card p-3">
                <dt className="text-[var(--vt-muted)] flex items-center gap-1">
                  <ShieldCheck
                    className="w-3.5 h-3.5"
                    style={{ color: 'var(--vt-dot-success)' }}
                  />
                  <span>Expected SHA-256</span>
                </dt>
                <dd className="mt-1 font-mono text-[11px] text-[var(--vt-text)] truncate">
                  {shareData.document.sha256Hash}
                </dd>
              </div>
            </dl>

            <button
              type="button"
              disabled={downloading}
              onClick={handleDownload}
              className="vt-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm"
            >
              <Download className="w-4 h-4" />
              <span>
                {downloading
                  ? 'Verifying SHA-256 & downloading...'
                  : 'Download verified file'}
              </span>
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
