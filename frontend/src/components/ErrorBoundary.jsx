import { Component } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import BrandMark from './ui/BrandMark.jsx';

export default class ErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error instanceof Error ? error.message : '',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[var(--vt-bg)] text-[var(--vt-text)] flex flex-col items-center justify-center p-6">
          <div className="max-w-md w-full vt-card p-8 space-y-5">
            <BrandMark />
            <div className="flex items-start gap-3 pt-2">
              <div
                style={{
                  backgroundColor: 'var(--vt-error-bg)',
                  borderColor: 'var(--vt-error-border)',
                  color: 'var(--vt-error-text)',
                }}
                className="h-9 w-9 rounded-[6px] border flex items-center justify-center shrink-0"
              >
                <AlertTriangle className="w-4 h-4" strokeWidth={2} />
              </div>
              <div className="space-y-1">
                <h1 className="text-base font-semibold text-[var(--vt-text)]">
                  Unexpected interface error
                </h1>
                <p className="text-sm text-[var(--vt-muted)] leading-relaxed">
                  VaultTrail stopped rendering this view to protect your workspace state. Reload the
                  page to resume cleanly.
                </p>
                {this.state.errorMessage && (
                  <p
                    style={{
                      backgroundColor: 'var(--vt-error-bg)',
                      borderColor: 'var(--vt-error-border)',
                      color: 'var(--vt-error-text)',
                    }}
                    className="text-xs font-mono border rounded-[4px] px-2.5 py-1.5 mt-2 break-words"
                  >
                    {this.state.errorMessage}
                  </p>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="vt-btn-primary inline-flex items-center gap-2 px-4 py-2 text-sm"
              >
                <RefreshCw className="w-4 h-4" />
                <span>Reload application</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  window.location.href = '/';
                }}
                className="vt-btn-secondary px-4 py-2 text-sm"
              >
                Return home
              </button>
            </div>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
