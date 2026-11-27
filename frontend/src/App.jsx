import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Database,
  FolderLock,
  Link2,
  RefreshCw,
  Server,
  ShieldCheck,
} from 'lucide-react';
import AppearanceSettingsModal, { ThemeTriggerButton } from './components/AppearanceSettings.jsx';
import ErrorPage from './components/ErrorPage.jsx';
import LoginForm from './components/LoginForm.jsx';
import ProtectedDashboard from './components/ProtectedDashboard.jsx';
import RegisterForm from './components/RegisterForm.jsx';
import ShareAccessView from './components/ShareAccessView.jsx';
import BrandMark from './components/ui/BrandMark.jsx';
import { BannerAlert, RoleBadge, StatusPill } from './components/ui/Feedback.jsx';

const SECURITY_CAPABILITIES = [
  {
    icon: ShieldCheck,
    title: 'Deny-by-Default RBAC',
    description:
      'Every endpoint enforces server-verified permissions across Admin, Manager, Employee, and Auditor roles.',
  },
  {
    icon: FolderLock,
    title: 'Private Document Vault',
    description:
      'Validates file binary signatures, enforces 10 MB caps, and stores objects exclusively inside private storage.',
  },
  {
    icon: Link2,
    title: 'Expiring Share Links',
    description:
      'Issues time-bounded, max-download-capped links storing only SHA-256 token hashes with instant revocation.',
  },
  {
    icon: Activity,
    title: 'SHA-256 Audit Ledger',
    description:
      'Chains append-only security and file events with canonical hashing so silent tampering is immediately flagged.',
  },
];

const RBAC_ROLES = [
  {
    role: 'Admin',
    scope: 'User directory, role assignments, account activation, vault access, and full audit monitoring.',
  },
  {
    role: 'Manager',
    scope: 'Department governance controls, document oversight, team permission grants, and link management.',
  },
  {
    role: 'Employee',
    scope: 'Default registration role. Upload validated files, verify hashes, download, and share owned documents.',
  },
  {
    role: 'Auditor',
    scope: 'Dedicated read-only oversight of append-only audit logs, chain verification, and security alerts.',
  },
];

function getInitialRouteState() {
  if (typeof window === 'undefined') {
    return { view: 'overview', shareToken: '' };
  }
  const pathname = window.location.pathname || '/';
  const params = new URLSearchParams(window.location.search);
  const shareToken = params.get('share') || '';

  if (shareToken) {
    return { view: 'share', shareToken };
  }
  if (pathname !== '/' && pathname !== '') {
    return { view: 'notfound', shareToken: '' };
  }
  return { view: 'overview', shareToken: '' };
}

export default function App() {
  const initialRoute = getInitialRouteState();
  const [activeView, setActiveView] = useState(initialRoute.view);
  const [appearanceOpen, setAppearanceOpen] = useState(false);

  const [health, setHealth] = useState(null);
  const [status, setStatus] = useState('checking');
  const [errorMsg, setErrorMsg] = useState('');

  const [dbHealth, setDbHealth] = useState(null);
  const [dbStatus, setDbStatus] = useState('checking');
  const [dbErrorMsg, setDbErrorMsg] = useState('');

  const [authUser, setAuthUser] = useState(null);
  const [authPermissions, setAuthPermissions] = useState([]);
  const [sessionExpiresAt, setSessionExpiresAt] = useState('');
  const [sessionNotice, setSessionNotice] = useState('');

  const apiBaseUrl = import.meta.env.VITE_API_BASE_URL || '';

  const checkHealthAndSession = useCallback(async () => {
    setStatus('checking');
    setErrorMsg('');
    setDbStatus('checking');
    setDbErrorMsg('');

    const [apiResult, dbResult, meResult] = await Promise.allSettled([
      fetch(`${apiBaseUrl}/api/health`, { headers: { Accept: 'application/json' } }),
      fetch(`${apiBaseUrl}/api/health/db`, { headers: { Accept: 'application/json' } }),
      fetch(`${apiBaseUrl}/api/auth/me`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      }),
    ]);

    if (apiResult.status === 'fulfilled') {
      const response = apiResult.value;
      if (response.ok) {
        const data = await response.json();
        setHealth(data);
        setStatus('online');
      } else {
        setHealth(null);
        setStatus('offline');
        setErrorMsg(`HTTP ${response.status}`);
      }
    } else {
      setHealth(null);
      setStatus('offline');
      setErrorMsg(
        apiResult.reason instanceof Error ? apiResult.reason.message : 'Unable to reach backend API'
      );
    }

    if (dbResult.status === 'fulfilled') {
      const response = dbResult.value;
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }

      if (response.ok && data?.database === 'connected') {
        setDbHealth(data);
        setDbStatus('online');
      } else {
        setDbHealth(data);
        setDbStatus('offline');
        setDbErrorMsg(data?.message || `HTTP ${response.status}`);
      }
    } else {
      setDbHealth(null);
      setDbStatus('offline');
      setDbErrorMsg('Unable to reach database health endpoint');
    }

    if (meResult.status === 'fulfilled' && meResult.value.ok) {
      const meData = await meResult.value.json().catch(() => null);
      if (meData?.user) {
        setAuthUser(meData.user);
        setAuthPermissions(Array.isArray(meData.permissions) ? meData.permissions : []);
        setSessionExpiresAt(meData.session?.expiresAt || '');
        setActiveView((prev) => (prev === 'login' || prev === 'register' ? 'dashboard' : prev));
      }
    } else if (meResult.status === 'fulfilled' && meResult.value.status === 401) {
      setAuthUser(null);
      setAuthPermissions([]);
      setSessionExpiresAt('');
    }
  }, [apiBaseUrl]);

  useEffect(() => {
    checkHealthAndSession();
  }, [checkHealthAndSession]);

  async function handleLoginSuccess({ user, expiresAt }) {
    setAuthUser(user);
    setSessionExpiresAt(expiresAt || '');
    setSessionNotice('');
    setActiveView('dashboard');

    try {
      const permRes = await fetch(`${apiBaseUrl}/api/rbac/permissions`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (permRes.ok) {
        const permData = await permRes.json().catch(() => ({}));
        setAuthPermissions(Array.isArray(permData.permissions) ? permData.permissions : []);
      }
    } catch {
      setAuthPermissions([]);
    }
  }

  function handleSessionEnded(message) {
    setAuthUser(null);
    setAuthPermissions([]);
    setSessionExpiresAt('');
    setSessionNotice(message || '');
    setActiveView('login');
  }

  function navigateClean(nextView) {
    if (typeof window !== 'undefined' && window.location.pathname !== '/') {
      window.history.replaceState({}, '', '/');
    }
    setActiveView(nextView);
  }

  const currentView = activeView === 'dashboard' && !authUser ? 'login' : activeView;

  return (
    <>
      {currentView === 'dashboard' && authUser ? (
        <ProtectedDashboard
          apiBaseUrl={apiBaseUrl}
          user={authUser}
          permissions={authPermissions}
          sessionExpiresAt={sessionExpiresAt}
          dbStatus={dbStatus}
          dbErrorMsg={dbErrorMsg}
          onRefreshHealth={checkHealthAndSession}
          onOpenAppearance={() => setAppearanceOpen(true)}
          onLoggedOut={handleSessionEnded}
          onSessionExpired={handleSessionEnded}
          onUserRefreshed={({ user, permissions, expiresAt }) => {
            setAuthUser(user);
            if (Array.isArray(permissions)) setAuthPermissions(permissions);
            if (expiresAt) setSessionExpiresAt(expiresAt);
          }}
        />
      ) : (
        <div className="min-h-screen bg-[var(--vt-bg)] text-[var(--vt-text)] flex flex-col">
          {/* Public Top Navigation */}
          <header
            className="sticky top-0 z-20 h-16 border-b border-[var(--vt-border)]"
            style={{
              backgroundColor: 'var(--vt-surface)',
              backdropFilter: 'blur(var(--vt-backdrop-blur))',
              WebkitBackdropFilter: 'blur(var(--vt-backdrop-blur))',
            }}
          >
            <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 h-full flex items-center justify-between gap-4">
              <button
                type="button"
                onClick={() => navigateClean('overview')}
                className="text-left focus:outline-none"
              >
                <BrandMark />
              </button>

              <nav aria-label="Primary" className="flex items-center gap-1.5 sm:gap-2">
                <button
                  type="button"
                  onClick={() => navigateClean('overview')}
                  style={
                    currentView === 'overview'
                      ? {
                          backgroundColor: 'var(--vt-primary-soft)',
                          color: 'var(--vt-primary)',
                        }
                      : undefined
                  }
                  className={`px-3 py-1.5 rounded-[6px] text-xs font-medium transition-colors ${
                    currentView === 'overview'
                      ? ''
                      : 'text-[var(--vt-muted)] hover:text-[var(--vt-text)] hover:bg-[var(--vt-surface-hover)]'
                  }`}
                >
                  Overview
                </button>
                <button
                  type="button"
                  onClick={() => navigateClean('share')}
                  style={
                    currentView === 'share'
                      ? {
                          backgroundColor: 'var(--vt-primary-soft)',
                          color: 'var(--vt-primary)',
                        }
                      : undefined
                  }
                  className={`px-3 py-1.5 rounded-[6px] text-xs font-medium transition-colors ${
                    currentView === 'share'
                      ? ''
                      : 'text-[var(--vt-muted)] hover:text-[var(--vt-text)] hover:bg-[var(--vt-surface-hover)]'
                  }`}
                >
                  Share link
                </button>

                {authUser ? (
                  <button
                    type="button"
                    onClick={() => navigateClean('dashboard')}
                    className="vt-btn-primary px-3.5 py-1.5 text-xs"
                  >
                    Open workspace
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        setSessionNotice('');
                        navigateClean('login');
                      }}
                      style={
                        currentView === 'login'
                          ? {
                              backgroundColor: 'var(--vt-primary-soft)',
                              color: 'var(--vt-primary)',
                            }
                          : undefined
                      }
                      className={`px-3 py-1.5 rounded-[6px] text-xs font-medium transition-colors ${
                        currentView === 'login'
                          ? ''
                          : 'text-[var(--vt-muted)] hover:text-[var(--vt-text)] hover:bg-[var(--vt-surface-hover)]'
                      }`}
                    >
                      Sign in
                    </button>
                    <button
                      type="button"
                      onClick={() => navigateClean('register')}
                      className="vt-btn-primary px-3.5 py-1.5 text-xs"
                    >
                      Create account
                    </button>
                  </>
                )}
              </nav>

              <div className="flex items-center gap-2">
                <div className="hidden md:flex items-center gap-2">
                  <StatusPill
                    state={status}
                    onlineLabel="API Online"
                    checkingLabel="Checking API..."
                    offlineLabel="API Offline"
                  />
                  <StatusPill
                    state={dbStatus}
                    onlineLabel="DB Connected"
                    checkingLabel="Checking DB..."
                    offlineLabel="DB Unavailable"
                  />
                </div>
                <ThemeTriggerButton onClick={() => setAppearanceOpen(true)} />
              </div>
            </div>
          </header>

          {/* Main Content */}
          <main className="flex-1 bg-[var(--vt-sidebar)]">
            <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-8 sm:py-12">
              {currentView === 'notfound' ? (
                <ErrorPage
                  code="404"
                  title="Page not found"
                  message="The requested path does not exist in VaultTrail."
                  primaryLabel="Go to overview"
                  onPrimaryAction={() => navigateClean('overview')}
                  secondaryLabel={authUser ? 'Open workspace' : 'Sign in'}
                  onSecondaryAction={() => navigateClean(authUser ? 'dashboard' : 'login')}
                />
              ) : currentView === 'share' ? (
                <ShareAccessView
                  apiBaseUrl={apiBaseUrl}
                  initialToken={initialRoute.shareToken}
                  onBackHome={() => navigateClean('overview')}
                />
              ) : currentView === 'register' ? (
                <RegisterForm
                  apiBaseUrl={apiBaseUrl}
                  dbStatus={dbStatus}
                  dbErrorMsg={dbErrorMsg}
                  onSwitchToLogin={() => navigateClean('login')}
                  onBackHome={() => navigateClean('overview')}
                />
              ) : currentView === 'login' ? (
                <LoginForm
                  apiBaseUrl={apiBaseUrl}
                  dbStatus={dbStatus}
                  dbErrorMsg={dbErrorMsg}
                  sessionNotice={sessionNotice}
                  onLoginSuccess={handleLoginSuccess}
                  onSwitchToRegister={() => navigateClean('register')}
                  onBackHome={() => navigateClean('overview')}
                />
              ) : (
                <div className="space-y-12">
                  {dbStatus === 'offline' && (
                    <BannerAlert
                      variant="dbOffline"
                      title="Database connection unavailable"
                      message={
                        dbErrorMsg
                          ? `PostgreSQL health check reported: ${dbErrorMsg}. Static workspace and live storage endpoints remain online.`
                          : 'PostgreSQL is currently unreachable.'
                      }
                      actionLabel="Retry check"
                      onAction={checkHealthAndSession}
                    />
                  )}

                  {/* Hero + Live Diagnostics Card */}
                  <section className="grid lg:grid-cols-12 gap-8 items-start">
                    <div className="lg:col-span-7 space-y-5 pt-2">
                      <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[4px] bg-[var(--vt-surface)] border border-[var(--vt-border)] text-xs font-medium text-[var(--vt-muted)]">
                        <span>Zero-Trust Document Vault</span>
                        <span>·</span>
                        <span>SHA-256 Audit Chaining</span>
                      </div>

                      <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-[var(--vt-text)] leading-[1.15]">
                        Controlled file storage and{' '}
                        <span className="text-[var(--vt-primary)]">tamper-evident</span> audit
                        logs for security teams
                      </h1>

                      <p className="text-base text-[var(--vt-muted)] leading-relaxed max-w-2xl">
                        Store sensitive documents inside private storage buckets, share files
                        through hashed expiring links, and verify every workspace action with
                        cryptographic SHA-256 audit chaining.
                      </p>

                      <div className="flex flex-wrap items-center gap-3 pt-1">
                        {authUser ? (
                          <button
                            type="button"
                            onClick={() => navigateClean('dashboard')}
                            className="vt-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm"
                          >
                            <span>Open workspace</span>
                            <ArrowRight className="w-4 h-4" />
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => {
                                setSessionNotice('');
                                navigateClean('login');
                              }}
                              className="vt-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-sm"
                            >
                              <span>Sign in</span>
                              <ArrowRight className="w-4 h-4" />
                            </button>
                            <button
                              type="button"
                              onClick={() => navigateClean('register')}
                              className="vt-btn-secondary px-5 py-2.5 text-sm"
                            >
                              Create account
                            </button>
                          </>
                        )}
                        <button
                          type="button"
                          onClick={() => navigateClean('share')}
                          className="vt-btn-secondary inline-flex items-center gap-1.5 px-4 py-2.5 text-sm"
                        >
                          <Link2 className="w-4 h-4 text-[var(--vt-muted)]" />
                          <span>Open share link</span>
                        </button>
                      </div>
                    </div>

                    {/* Live System Status Card */}
                    <div className="lg:col-span-5 vt-card p-6 space-y-5">
                      <div className="flex items-center justify-between border-b border-[var(--vt-border)] pb-3.5">
                        <div className="flex items-center gap-2">
                          <Server className="w-4 h-4 text-[var(--vt-primary)]" />
                          <h2 className="text-sm font-semibold text-[var(--vt-text)]">
                            Live system diagnostics
                          </h2>
                        </div>
                        <button
                          type="button"
                          onClick={checkHealthAndSession}
                          className="vt-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-xs"
                        >
                          <RefreshCw className="w-3 h-3" />
                          <span>Refresh</span>
                        </button>
                      </div>

                      {/* Express API Health */}
                      <div className="space-y-2.5">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-[var(--vt-muted)]">
                            Backend API (`GET /api/health`)
                          </span>
                          <StatusPill
                            state={status}
                            onlineLabel="Online"
                            checkingLabel="Checking..."
                            offlineLabel="Offline"
                          />
                        </div>

                        {status === 'online' && health ? (
                          <dl className="grid grid-cols-2 gap-2.5 text-xs">
                            <div className="vt-card-muted p-3">
                              <dt className="text-[var(--vt-muted)]">Service</dt>
                              <dd className="mt-1 font-medium text-[var(--vt-text)] truncate">
                                {health.service}
                              </dd>
                            </div>
                            <div className="vt-card-muted p-3">
                              <dt className="text-[var(--vt-muted)]">Uptime</dt>
                              <dd className="mt-1 font-mono text-[var(--vt-text)]">
                                {health.uptimeSeconds}s
                              </dd>
                            </div>
                          </dl>
                        ) : (
                          <div className="vt-card-muted p-3 text-xs text-[var(--vt-muted)]">
                            {status === 'checking'
                              ? 'Contacting backend API...'
                              : `Backend unavailable${errorMsg ? ` (${errorMsg})` : ''}.`}
                          </div>
                        )}
                      </div>

                      {/* PostgreSQL Health */}
                      <div className="space-y-2.5 pt-3 border-t border-[var(--vt-border)]">
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-medium text-[var(--vt-muted)] inline-flex items-center gap-1.5">
                            <Database className="w-3.5 h-3.5" />
                            <span>PostgreSQL (`GET /api/health/db`)</span>
                          </span>
                          <StatusPill
                            state={dbStatus}
                            onlineLabel="Connected"
                            checkingLabel="Checking..."
                            offlineLabel="Unavailable"
                          />
                        </div>

                        {dbStatus === 'online' && dbHealth ? (
                          <dl className="grid grid-cols-2 gap-2.5 text-xs">
                            <div className="vt-card-muted p-3">
                              <dt className="text-[var(--vt-muted)]">State</dt>
                              <dd
                                style={{ color: 'var(--vt-dot-success)' }}
                                className="mt-1 font-medium uppercase"
                              >
                                {dbHealth.database}
                              </dd>
                            </div>
                            <div className="vt-card-muted p-3">
                              <dt className="text-[var(--vt-muted)]">Latency</dt>
                              <dd className="mt-1 font-mono text-[var(--vt-text)]">
                                {typeof dbHealth.latencyMs === 'number'
                                  ? `${dbHealth.latencyMs} ms`
                                  : 'OK'}
                              </dd>
                            </div>
                          </dl>
                        ) : (
                          <div className="vt-card-muted p-3 text-xs text-[var(--vt-muted)]">
                            {dbStatus === 'checking'
                              ? 'Checking PostgreSQL pool...'
                              : dbErrorMsg || 'Database health endpoint returned unavailable.'}
                          </div>
                        )}
                      </div>
                    </div>
                  </section>

                  {/* Architecture Capabilities */}
                  <section className="space-y-4">
                    <div>
                      <h2 className="text-lg font-semibold text-[var(--vt-text)] tracking-tight">
                        Security architecture
                      </h2>
                      <p className="text-xs text-[var(--vt-muted)] mt-0.5">
                        Practical document governance built for clear accountability.
                      </p>
                    </div>

                    <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
                      {SECURITY_CAPABILITIES.map((cap) => {
                        const Icon = cap.icon;
                        return (
                          <article key={cap.title} className="vt-card p-5 space-y-3">
                            <div
                              style={{
                                backgroundColor: 'var(--vt-primary-soft)',
                                borderColor: 'var(--vt-primary-border)',
                                color: 'var(--vt-primary)',
                              }}
                              className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                            >
                              <Icon className="w-4 h-4" strokeWidth={1.75} />
                            </div>
                            <div className="space-y-1">
                              <h3 className="text-sm font-semibold text-[var(--vt-text)]">
                                {cap.title}
                              </h3>
                              <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                                {cap.description}
                              </p>
                            </div>
                          </article>
                        );
                      })}
                    </div>
                  </section>

                  {/* RBAC Roles Matrix */}
                  <section className="vt-card p-6 space-y-4">
                    <div className="border-b border-[var(--vt-border)] pb-3">
                      <h2 className="text-base font-semibold text-[var(--vt-text)]">
                        Server-enforced role model
                      </h2>
                      <p className="text-xs text-[var(--vt-muted)] mt-0.5">
                        Authorization decisions are evaluated server-side before returning
                        documents, sharing controls, or audit records.
                      </p>
                    </div>
                    <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
                      {RBAC_ROLES.map((item) => (
                        <div key={item.role} className="vt-card-muted p-4 space-y-2">
                          <RoleBadge role={item.role} />
                          <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                            {item.scope}
                          </p>
                        </div>
                      ))}
                    </div>
                  </section>
                </div>
              )}
            </div>
          </main>

          {/* Clean Footer */}
          <footer className="bg-[var(--vt-surface)] border-t border-[var(--vt-border)] py-5 px-4 text-center text-xs text-[var(--vt-muted)]">
            VaultTrail · Secure Document Vault with Tamper-Evident Audit Trail
          </footer>
        </div>
      )}

      <AppearanceSettingsModal
        open={appearanceOpen}
        onClose={() => setAppearanceOpen(false)}
      />
    </>
  );
}
