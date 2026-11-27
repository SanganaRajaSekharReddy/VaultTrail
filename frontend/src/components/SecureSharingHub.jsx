import { useCallback, useEffect, useState } from 'react';
import { FileText, Link2, RefreshCw } from 'lucide-react';
import DocumentSharingModal from './DocumentSharingModal.jsx';
import ShareAccessView from './ShareAccessView.jsx';
import { BannerAlert, EmptyState, LoadingBlock } from './ui/Feedback.jsx';

export default function SecureSharingHub({
  apiBaseUrl = '',
  canShare = false,
  onSessionExpired,
}) {
  const [documents, setDocuments] = useState([]);
  const [selectedDocId, setSelectedDocId] = useState('');
  const [loading, setLoading] = useState(canShare);
  const [error, setError] = useState('');

  const loadShareableDocs = useCallback(async () => {
    if (!canShare) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${apiBaseUrl}/api/documents`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to load vault documents.');
        return;
      }
      const docs = Array.isArray(data.documents) ? data.documents : [];
      setDocuments(docs);
      setSelectedDocId((prev) => prev || docs[0]?.id || '');
    } catch {
      setError('Unable to reach documents service.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, canShare, onSessionExpired]);

  useEffect(() => {
    loadShareableDocs();
  }, [loadShareableDocs]);

  const selectedDoc = documents.find((d) => d.id === selectedDocId) || null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
            Secure Sharing
          </h1>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Manage per-user document permissions, create expiring links, or open a share token.
          </p>
        </div>
        {canShare && (
          <button
            type="button"
            onClick={loadShareableDocs}
            disabled={loading}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh documents</span>
          </button>
        )}
      </div>

      {error && <BannerAlert variant="error" message={error} />}

      {canShare && (
        <div className="space-y-4">
          {loading ? (
            <LoadingBlock label="Loading shareable vault files..." />
          ) : documents.length === 0 ? (
            <EmptyState
              icon={FileText}
              title="No documents available to share"
              description="Upload a file in Documents Vault first, then return here to assign team permissions or issue expiring links."
            />
          ) : (
            <>
              <div className="vt-card p-4 flex flex-wrap items-center justify-between gap-3">
                <label
                  htmlFor="shareDocSelect"
                  className="text-xs font-medium text-[var(--vt-text)] flex items-center gap-2"
                >
                  <Link2 className="w-4 h-4 text-[var(--vt-primary)]" />
                  <span>Select document to configure sharing:</span>
                </label>
                <select
                  id="shareDocSelect"
                  value={selectedDocId}
                  onChange={(e) => setSelectedDocId(e.target.value)}
                  className="vt-input px-3 py-1.5 text-xs min-w-[240px]"
                >
                  {documents.map((doc) => (
                    <option key={doc.id} value={doc.id}>
                      {doc.title} ({doc.originalFilename})
                    </option>
                  ))}
                </select>
              </div>

              {selectedDoc && (
                <DocumentSharingModal
                  key={selectedDoc.id}
                  apiBaseUrl={apiBaseUrl}
                  document={selectedDoc}
                  onSessionExpired={onSessionExpired}
                  asModal={false}
                />
              )}
            </>
          )}
        </div>
      )}

      <div className="space-y-2">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-[var(--vt-muted)]">
          Redeem or verify share token
        </h2>
        <ShareAccessView apiBaseUrl={apiBaseUrl} embedded={true} />
      </div>
    </div>
  );
}
