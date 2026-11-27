import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  File,
  FileImage,
  FileText,
  FolderLock,
  Info,
  LayoutGrid,
  LayoutList,
  RefreshCw,
  Search,
  Share2,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import { ensureCsrfToken } from '../utils/csrf.js';
import DocumentSharingModal from './DocumentSharingModal.jsx';
import { BannerAlert, EmptyState, LoadingBlock } from './ui/Feedback.jsx';

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;
const ALLOWED_EXTENSIONS_ACCEPT = '.pdf,.docx,.txt,.png,.jpg,.jpeg';

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getFileIcon(mimeType = '') {
  if (mimeType.startsWith('image/')) return FileImage;
  if (
    mimeType === 'application/pdf' ||
    mimeType === 'text/plain' ||
    mimeType.includes('wordprocessingml')
  ) {
    return FileText;
  }
  return File;
}

function shortTypeLabel(mimeType = '') {
  if (mimeType === 'application/pdf') return 'PDF';
  if (mimeType.includes('wordprocessingml')) return 'DOCX';
  if (mimeType === 'text/plain') return 'TXT';
  if (mimeType === 'image/png') return 'PNG';
  if (mimeType === 'image/jpeg') return 'JPEG';
  return mimeType || 'FILE';
}

export default function DocumentsVault({
  apiBaseUrl = '',
  canUpload = false,
  canShare = false,
  globalSearch = '',
  onSessionExpired,
}) {
  const [documents, setDocuments] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const [viewMode, setViewMode] = useState('list');
  const [localSearch, setLocalSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [showUploadBox, setShowUploadBox] = useState(false);

  const [title, setTitle] = useState('');
  const [selectedFile, setSelectedFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);

  const [selectedDoc, setSelectedDoc] = useState(null);
  const [sharingDoc, setSharingDoc] = useState(null);
  const [verifyResult, setVerifyResult] = useState(null);
  const [busyDocId, setBusyDocId] = useState('');

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${apiBaseUrl}/api/documents`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to load documents.');
        return;
      }

      setDocuments(Array.isArray(data.documents) ? data.documents : []);
    } catch {
      setError('Unable to reach documents service.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, onSessionExpired]);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const effectiveQuery = (localSearch || globalSearch).trim().toLowerCase();

  const filteredDocuments = useMemo(() => {
    return documents.filter((doc) => {
      const matchesType =
        typeFilter === 'ALL' ||
        (typeFilter === 'IMAGE'
          ? doc.mimeType?.startsWith('image/')
          : shortTypeLabel(doc.mimeType) === typeFilter);
      if (!matchesType) return false;
      if (!effectiveQuery) return true;
      return (
        doc.title?.toLowerCase().includes(effectiveQuery) ||
        doc.originalFilename?.toLowerCase().includes(effectiveQuery) ||
        doc.sha256Hash?.toLowerCase().includes(effectiveQuery)
      );
    });
  }, [documents, typeFilter, effectiveQuery]);

  async function handleUpload(event) {
    event.preventDefault();
    setError('');
    setNotice('');

    if (!selectedFile) {
      setError('Please select a file to upload.');
      return;
    }

    if (selectedFile.size === 0) {
      setError('Uploaded file cannot be empty.');
      return;
    }

    if (selectedFile.size > MAX_FILE_SIZE_BYTES) {
      setError('Selected file exceeds the 10 MB maximum size limit.');
      return;
    }

    setUploading(true);
    setUploadProgress(0);

    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const formData = new FormData();
      if (title.trim()) {
        formData.append('title', title.trim());
      }
      formData.append('file', selectedFile);

      const result = await new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', `${apiBaseUrl}/api/documents`, true);
        xhr.withCredentials = true;
        if (csrfToken) {
          xhr.setRequestHeader('X-CSRF-Token', csrfToken);
        }
        xhr.setRequestHeader('Accept', 'application/json');

        xhr.upload.onprogress = (progressEvent) => {
          if (progressEvent.lengthComputable && progressEvent.total > 0) {
            setUploadProgress(Math.round((progressEvent.loaded / progressEvent.total) * 100));
          }
        };

        xhr.onload = () => {
          let payload = {};
          try {
            payload = JSON.parse(xhr.responseText || '{}');
          } catch {
            payload = {};
          }
          resolve({ status: xhr.status, payload });
        };

        xhr.onerror = () => reject(new Error('Network error during document upload.'));
        xhr.send(formData);
      });

      if (result.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      if (result.status < 200 || result.status >= 300) {
        setError(result.payload?.message || 'Document upload failed.');
        return;
      }

      setUploadProgress(100);
      setTitle('');
      setSelectedFile(null);
      setNotice('File uploaded, SHA-256 hashed, and stored in the private vault.');
      setShowUploadBox(false);
      await loadDocuments();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Document upload failed.');
    } finally {
      setUploading(false);
    }
  }

  async function handleViewDetails(documentId) {
    setBusyDocId(documentId);
    setError('');
    setVerifyResult(null);

    try {
      const res = await fetch(`${apiBaseUrl}/api/documents/${documentId}`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to load document metadata.');
        return;
      }

      setSelectedDoc(data.document);
    } catch {
      setError('Unable to reach document metadata endpoint.');
    } finally {
      setBusyDocId('');
    }
  }

  async function handleVerifyIntegrity(documentId) {
    setBusyDocId(documentId);
    setError('');
    setNotice('');

    try {
      const res = await fetch(`${apiBaseUrl}/api/documents/${documentId}/verify`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Integrity verification failed.');
        return;
      }

      setVerifyResult(data);
    } catch {
      setError('Unable to verify document integrity.');
    } finally {
      setBusyDocId('');
    }
  }

  async function handleDownload(doc) {
    setBusyDocId(doc.id);
    setError('');

    try {
      const res = await fetch(`${apiBaseUrl}/api/documents/${doc.id}/download`, {
        method: 'GET',
        credentials: 'include',
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setError(data.message || 'Unable to download document.');
        return;
      }

      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = doc.originalFilename || 'document';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch {
      setError('Unable to download document from private vault.');
    } finally {
      setBusyDocId('');
    }
  }

  return (
    <div className="space-y-5">
      {/* Page Action Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
            Documents Vault
          </h1>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Private encrypted bucket storage with binary validation and SHA-256 download checks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadDocuments}
            disabled={loading}
            className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
          </button>

          {canUpload && (
            <button
              type="button"
              onClick={() => setShowUploadBox((prev) => !prev)}
              className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>{showUploadBox ? 'Close upload' : 'Upload file'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Upload Drawer / Card */}
      {canUpload && showUploadBox && (
        <div className="vt-card p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--vt-border)] pb-3">
            <div>
              <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                Upload to private vault
              </h2>
              <p className="text-xs text-[var(--vt-muted)]">
                Supported formats: PDF, DOCX, TXT, PNG, JPEG (max 10 MB). Server validates binary
                headers and computes SHA-256 digests.
              </p>
            </div>
            <span className="px-2 py-0.5 rounded-[4px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] text-[11px] font-mono text-[var(--vt-muted)]">
              vault-private
            </span>
          </div>

          <form onSubmit={handleUpload} className="grid sm:grid-cols-12 gap-3 items-end">
            <div className="sm:col-span-4 space-y-1">
              <label
                htmlFor="docTitle"
                className="block text-xs font-medium text-[var(--vt-text)]"
              >
                Title (optional)
              </label>
              <input
                id="docTitle"
                type="text"
                maxLength={255}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Q4 Security Policy"
                className="vt-input w-full px-3 py-2 text-xs"
              />
            </div>

            <div className="sm:col-span-5 space-y-1">
              <label
                htmlFor="docFile"
                className="block text-xs font-medium text-[var(--vt-text)]"
              >
                Choose file
              </label>
              <input
                id="docFile"
                type="file"
                accept={ALLOWED_EXTENSIONS_ACCEPT}
                onChange={(e) => {
                  const file = e.target.files?.[0] || null;
                  setSelectedFile(file);
                  setUploadProgress(0);
                }}
                className="vt-input w-full px-2.5 py-1.5 text-xs text-[var(--vt-muted)] file:mr-3 file:rounded-[4px] file:border file:border-[var(--vt-border)] file:bg-[var(--vt-surface-muted)] file:px-2.5 file:py-1 file:text-xs file:font-medium file:text-[var(--vt-text)] cursor-pointer"
              />
            </div>

            <div className="sm:col-span-3">
              <button
                type="submit"
                disabled={uploading}
                className="vt-btn-primary w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>{uploading ? `Uploading ${uploadProgress}%` : 'Start upload'}</span>
              </button>
            </div>
          </form>

          {selectedFile && (
            <div className="text-xs text-[var(--vt-muted)] flex flex-wrap items-center gap-3">
              <span>
                Selected: <strong className="text-[var(--vt-text)]">{selectedFile.name}</strong>
              </span>
              <span>Size: {formatBytes(selectedFile.size)}</span>
            </div>
          )}

          {(uploading || uploadProgress > 0) && (
            <div className="space-y-1">
              <div className="w-full h-1.5 rounded-full bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] overflow-hidden">
                <div
                  className="h-full bg-[var(--vt-primary)] transition-all duration-150"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
              <div className="text-[11px] text-[var(--vt-muted)] text-right font-mono">
                {uploadProgress}%
              </div>
            </div>
          )}
        </div>
      )}

      {notice && <BannerAlert variant="success" message={notice} />}
      {error && <BannerAlert variant="error" message={error} />}

      {verifyResult && (
        <BannerAlert
          variant={verifyResult.integrity === 'verified' ? 'success' : 'error'}
          title={`SHA-256 Integrity Status: ${verifyResult.integrity?.toUpperCase()}`}
          message={`Expected: ${verifyResult.expectedSha256} · Computed: ${verifyResult.actualSha256} (Verified ${verifyResult.verifiedAt})`}
        />
      )}

      {/* Filter & View Bar + File Browser */}
      <div className="vt-card overflow-hidden">
        <div className="px-4 py-3 bg-[var(--vt-surface-muted)] border-b border-[var(--vt-border)] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[200px]">
            <div className="relative flex-1 max-w-xs">
              <Search className="w-3.5 h-3.5 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={localSearch}
                onChange={(e) => setLocalSearch(e.target.value)}
                placeholder="Filter files by name or hash..."
                aria-label="Filter documents"
                className="vt-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>

            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              aria-label="Filter by file type"
              className="vt-input px-2.5 py-1.5 text-xs"
            >
              <option value="ALL">All types</option>
              <option value="PDF">PDF</option>
              <option value="DOCX">DOCX</option>
              <option value="TXT">TXT</option>
              <option value="IMAGE">Images (PNG/JPEG)</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-xs text-[var(--vt-muted)]">
              {filteredDocuments.length} of {documents.length} files
            </span>
            <div
              role="group"
              aria-label="View layout"
              className="inline-flex rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] p-0.5"
            >
              <button
                type="button"
                onClick={() => setViewMode('list')}
                aria-label="List view"
                aria-pressed={viewMode === 'list'}
                style={
                  viewMode === 'list'
                    ? {
                        backgroundColor: 'var(--vt-primary-soft)',
                        color: 'var(--vt-primary)',
                      }
                    : undefined
                }
                className={`p-1.5 rounded-[4px] ${
                  viewMode === 'list' ? '' : 'text-[var(--vt-muted)] hover:text-[var(--vt-text)]'
                }`}
              >
                <LayoutList className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => setViewMode('grid')}
                aria-label="Grid view"
                aria-pressed={viewMode === 'grid'}
                style={
                  viewMode === 'grid'
                    ? {
                        backgroundColor: 'var(--vt-primary-soft)',
                        color: 'var(--vt-primary)',
                      }
                    : undefined
                }
                className={`p-1.5 rounded-[4px] ${
                  viewMode === 'grid' ? '' : 'text-[var(--vt-muted)] hover:text-[var(--vt-text)]'
                }`}
              >
                <LayoutGrid className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        <div className="p-4">
          {loading ? (
            <LoadingBlock label="Loading authorized documents..." />
          ) : filteredDocuments.length === 0 ? (
            <EmptyState
              icon={FolderLock}
              title={
                documents.length === 0
                  ? 'Your private vault is empty'
                  : 'No files match the current filter'
              }
              description={
                documents.length === 0
                  ? canUpload
                    ? 'Upload a verified PDF, DOCX, TXT, PNG, or JPEG file to get started.'
                    : 'No authorized documents have been shared with your account yet.'
                  : 'Clear the search query or file type filter to see all authorized documents.'
              }
              actionLabel={
                documents.length === 0 && canUpload ? 'Upload first file' : undefined
              }
              onAction={
                documents.length === 0 && canUpload ? () => setShowUploadBox(true) : undefined
              }
            />
          ) : viewMode === 'list' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-[var(--vt-border)] text-[var(--vt-muted)] font-medium">
                    <th className="py-2.5 pr-4">Name</th>
                    <th className="py-2.5 pr-4">Type</th>
                    <th className="py-2.5 pr-4">Size</th>
                    <th className="py-2.5 pr-4">SHA-256</th>
                    <th className="py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--vt-border)]">
                  {filteredDocuments.map((doc) => {
                    const Icon = getFileIcon(doc.mimeType);
                    const isBusy = busyDocId === doc.id;
                    return (
                      <tr
                        key={doc.id}
                        className="hover:bg-[var(--vt-surface-hover)] transition-colors"
                      >
                        <td className="py-3 pr-4">
                          <div className="flex items-center gap-3">
                            <div className="h-8 w-8 rounded-[6px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] flex items-center justify-center text-[var(--vt-primary)] shrink-0">
                              <Icon className="w-4 h-4" strokeWidth={1.75} />
                            </div>
                            <div className="min-w-0">
                              <div className="font-medium text-[var(--vt-text)] flex items-center gap-2">
                                <span className="truncate">{doc.title}</span>
                                {doc.permissionLevel && (
                                  <span
                                    style={{
                                      backgroundColor: 'var(--vt-primary-soft)',
                                      borderColor: 'var(--vt-primary-border)',
                                      color: 'var(--vt-primary)',
                                    }}
                                    className="px-1.5 py-0.5 rounded-[4px] border text-[10px]"
                                  >
                                    {doc.permissionLevel}
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] font-mono text-[var(--vt-muted)] truncate">
                                {doc.originalFilename}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 pr-4 font-medium text-[var(--vt-muted)]">
                          {shortTypeLabel(doc.mimeType)}
                        </td>
                        <td className="py-3 pr-4 text-[var(--vt-muted)] tabular-nums">
                          {formatBytes(doc.sizeBytes)}
                        </td>
                        <td className="py-3 pr-4 font-mono text-[11px] text-[var(--vt-muted)]">
                          {doc.sha256Hash.slice(0, 14)}…
                        </td>
                        <td className="py-3 text-right">
                          <div className="inline-flex flex-wrap justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleViewDetails(doc.id)}
                              className="vt-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                            >
                              <Info className="w-3 h-3 text-[var(--vt-muted)]" />
                              <span>Details</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleVerifyIntegrity(doc.id)}
                              className="vt-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                            >
                              <ShieldCheck
                                className="w-3 h-3"
                                style={{ color: 'var(--vt-dot-success)' }}
                              />
                              <span>Verify</span>
                            </button>
                            {canShare && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setSharingDoc(doc)}
                                className="vt-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                              >
                                <Share2 className="w-3 h-3 text-[var(--vt-primary)]" />
                                <span>Share</span>
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleDownload(doc)}
                              className="vt-btn-primary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                            >
                              <Download className="w-3 h-3" />
                              <span>Download</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
              {filteredDocuments.map((doc) => {
                const Icon = getFileIcon(doc.mimeType);
                const isBusy = busyDocId === doc.id;
                return (
                  <article
                    key={doc.id}
                    className="vt-card hover:border-[var(--vt-border-strong)] p-4 flex flex-col justify-between gap-4 transition-colors"
                  >
                    <div className="space-y-3">
                      <div className="flex items-start justify-between gap-2">
                        <div className="h-9 w-9 rounded-[6px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] flex items-center justify-center text-[var(--vt-primary)]">
                          <Icon className="w-4 h-4" strokeWidth={1.75} />
                        </div>
                        <span className="px-2 py-0.5 rounded-[4px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] text-[10px] font-medium text-[var(--vt-muted)]">
                          {shortTypeLabel(doc.mimeType)} · {formatBytes(doc.sizeBytes)}
                        </span>
                      </div>
                      <div>
                        <h3 className="text-sm font-semibold text-[var(--vt-text)] truncate">
                          {doc.title}
                        </h3>
                        <p className="text-xs font-mono text-[var(--vt-muted)] truncate mt-0.5">
                          {doc.originalFilename}
                        </p>
                      </div>
                      <div className="text-[11px] font-mono text-[var(--vt-muted)] bg-[var(--vt-surface-muted)] rounded-[4px] px-2 py-1 truncate">
                        SHA-256: {doc.sha256Hash.slice(0, 20)}…
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pt-3 border-t border-[var(--vt-border)]">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleViewDetails(doc.id)}
                        className="vt-btn-secondary px-2 py-1 text-[11px]"
                      >
                        Details
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleVerifyIntegrity(doc.id)}
                        className="vt-btn-secondary px-2 py-1 text-[11px]"
                      >
                        Verify
                      </button>
                      {canShare && (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => setSharingDoc(doc)}
                          className="vt-btn-secondary px-2 py-1 text-[11px]"
                        >
                          Share
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleDownload(doc)}
                        className="vt-btn-primary ml-auto inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                      >
                        <Download className="w-3 h-3" />
                        <span>Download</span>
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Document Details Inspector */}
      {selectedDoc && (
        <div className="vt-card p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-[var(--vt-border)] pb-3">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-[var(--vt-primary)]" />
              <h3 className="text-sm font-semibold text-[var(--vt-text)]">Document details</h3>
            </div>
            <button
              type="button"
              onClick={() => setSelectedDoc(null)}
              aria-label="Close document details"
              className="text-xs text-[var(--vt-muted)] hover:text-[var(--vt-text)] inline-flex items-center gap-1"
            >
              <X className="w-3.5 h-3.5" />
              <span>Close</span>
            </button>
          </div>
          <dl className="grid sm:grid-cols-2 gap-3 text-xs">
            <div className="vt-card-muted p-3">
              <dt className="text-[var(--vt-muted)]">Title</dt>
              <dd className="mt-1 font-medium text-[var(--vt-text)]">{selectedDoc.title}</dd>
            </div>
            <div className="vt-card-muted p-3">
              <dt className="text-[var(--vt-muted)]">Owner</dt>
              <dd className="mt-1 text-[var(--vt-text)]">
                {selectedDoc.ownerName || 'Owner'} ({selectedDoc.ownerEmail || selectedDoc.ownerId})
              </dd>
            </div>
            <div className="vt-card-muted p-3">
              <dt className="text-[var(--vt-muted)]">Verified MIME &amp; size</dt>
              <dd className="mt-1 font-mono text-[var(--vt-text)]">
                {selectedDoc.mimeType} · {formatBytes(selectedDoc.sizeBytes)}
              </dd>
            </div>
            <div className="vt-card-muted p-3">
              <dt className="text-[var(--vt-muted)]">Uploaded (UTC)</dt>
              <dd className="mt-1 font-mono text-[var(--vt-text)]">{selectedDoc.createdAt}</dd>
            </div>
            <div className="sm:col-span-2 vt-card-muted p-3">
              <dt className="text-[var(--vt-muted)]">Stored SHA-256 digest</dt>
              <dd className="mt-1 font-mono text-[var(--vt-text)] break-all">
                {selectedDoc.sha256Hash}
              </dd>
            </div>
          </dl>
        </div>
      )}

      {sharingDoc && canShare && (
        <DocumentSharingModal
          apiBaseUrl={apiBaseUrl}
          document={sharingDoc}
          onClose={() => setSharingDoc(null)}
          onSessionExpired={onSessionExpired}
          asModal={true}
        />
      )}
    </div>
  );
}
