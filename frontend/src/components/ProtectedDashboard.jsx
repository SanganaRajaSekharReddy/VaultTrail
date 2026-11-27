import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bell,
  Briefcase,
  CheckCircle2,
  FolderLock,
  Home,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Search,
  Share2,
  ShieldCheck,
  UserCheck,
  Users,
  X,
} from 'lucide-react';
import { ensureCsrfToken } from '../utils/csrf.js';
import AdminUserManagement from './AdminUserManagement.jsx';
import { ThemeTriggerButton } from './AppearanceSettings.jsx';
import AuditLogsView from './AuditLogsView.jsx';
import DocumentsVault from './DocumentsVault.jsx';
import ErrorPage from './ErrorPage.jsx';
import SecureSharingHub from './SecureSharingHub.jsx';
import SecurityMonitor from './SecurityMonitor.jsx';
import BrandMark from './ui/BrandMark.jsx';
import { BannerAlert, RoleBadge, StatusPill } from './ui/Feedback.jsx';

const VALID_TABS = new Set([
  'overview',
  'documents',
  'sharing',
  'audit',
  'security',
  'users',
  'profile',
]);

export default function ProtectedDashboard({
  apiBaseUrl = '',
  user,
  permissions = [],
  sessionExpiresAt,
  dbStatus = 'online',
  dbErrorMsg = '',
  onRefreshHealth,
  onOpenAppearance,
  onLoggedOut,
  onSessionExpired,
  onUserRefreshed,
}) {
  const [activeTab, setActiveTab] = useState('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState('');

  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [profileMenuOpen, setProfileMenuOpen] = useState(false);

  const [verifying, setVerifying] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [errorMessage, setErrorMessage] = useState('');
  const [governanceInfo, setGovernanceInfo] = useState(null);

  const canReadDocuments = permissions.includes('documents:read_own');
  const canUploadDocuments = permissions.includes('documents:upload');
  const canShareDocuments = permissions.includes('documents:share_manage');
  const canManageUsers = permissions.includes('users:list');
  const canManagerOverview = permissions.includes('documents:approve');
  const canAuditRead = permissions.includes('audit:read');
  const canSecurityMonitor = permissions.includes('security:monitor') || canAuditRead;

  const loadRoleOverview = useCallback(async () => {
    const endpoint = canManagerOverview
      ? '/api/rbac/manager/overview'
      : canAuditRead
        ? '/api/rbac/audit/overview'
        : null;
    if (!endpoint) {
      setGovernanceInfo(null);
      return;
    }

    try {
      const res = await fetch(`${apiBaseUrl}${endpoint}`, {
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });
      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }
      if (res.ok) {
        const data = await res.json().catch(() => null);
        setGovernanceInfo(data);
      }
    } catch {
      // Handled gracefully in UI
    }
  }, [apiBaseUrl, canAuditRead, canManagerOverview, onSessionExpired]);

  useEffect(() => {
    loadRoleOverview();
  }, [loadRoleOverview]);

  async function handleVerifySession() {
    setVerifying(true);
    setStatusMessage('');
    setErrorMessage('');

    try {
      const response = await fetch(`${apiBaseUrl}/api/auth/me`, {
        method: 'GET',
        credentials: 'include',
        headers: { Accept: 'application/json' },
      });

      if (response.status === 401) {
        onSessionExpired?.('Your session has expired or been invalidated. Please sign in again.');
        return;
      }

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setErrorMessage(data.message || 'Unable to verify active session.');
        return;
      }

      onUserRefreshed?.({
        user: data.user,
        permissions: data.permissions || [],
        expiresAt: data.session?.expiresAt,
      });
      setStatusMessage('Session token and RBAC permissions verified against server.');
    } catch {
      setErrorMessage('Unable to reach backend session endpoint.');
    } finally {
      setVerifying(false);
    }
  }

  async function handleLogout() {
    setLoggingOut(true);
    setStatusMessage('');
    setErrorMessage('');

    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const response = await fetch(`${apiBaseUrl}/api/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
      });

      if (response.status === 401) {
        onSessionExpired?.('Your session has already expired. Please sign in again.');
        return;
      }

      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        setErrorMessage(data.message || 'Logout failed. Please retry.');
        return;
      }

      onLoggedOut?.('You have been signed out and your server session was invalidated.');
    } catch {
      setErrorMessage('Unable to reach logout endpoint.');
    } finally {
      setLoggingOut(false);
    }
  }

  function selectTab(nextTab) {
    setActiveTab(nextTab);
    setMobileMenuOpen(false);
    setProfileMenuOpen(false);
  }

  const navItems = [
    { id: 'overview', label: `${user?.role || ''} Dashboard`.trim(), icon: Home, show: true },
    { id: 'documents', label: 'Documents Vault', icon: FolderLock, show: canReadDocuments },
    { id: 'sharing', label: 'Secure Sharing', icon: Share2, show: canShareDocuments },
    { id: 'audit', label: 'Audit Logs', icon: ScrollText, show: canAuditRead },
    { id: 'security', label: 'Security Monitor', icon: Activity, show: canSecurityMonitor },
    { id: 'users', label: 'User Management', icon: Users, show: canManageUsers },
    { id: 'profile', label: 'Session & Profile', icon: UserCheck, show: true },
  ].filter((item) => item.show);

  const initials = (user?.fullName || user?.email || 'VT')
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('');

  const liveNotifications = [
    ...(dbStatus === 'offline'
      ? [
          {
            id: 'db-offline',
            title: 'PostgreSQL unavailable',
            detail: dbErrorMsg || 'Database queries may fail until connectivity is restored.',
          },
        ]
      : [
          {
            id: 'db-online',
            title: 'PostgreSQL connected',
            detail: 'Row-Level Security and strict TLS verification active.',
          },
        ]),
    {
      id: 'session-active',
      title: `Signed in as ${user?.role}`,
      detail: sessionExpiresAt ? `Session expires ${sessionExpiresAt}` : 'HttpOnly session active.',
    },
  ];

  const currentNavAllowed = navItems.some((item) => item.id === activeTab);

  return (
    <div className="min-h-screen bg-[var(--vt-bg)] text-[var(--vt-text)] flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          onClick={() => setMobileMenuOpen(false)}
          style={{ backgroundColor: 'var(--vt-modal-backdrop)' }}
          className="fixed inset-0 z-30 lg:hidden"
        />
      )}

      {/* Collapsible Left Sidebar */}
      <aside
        aria-label="Workspace sidebar"
        style={{
          backgroundColor: 'var(--vt-sidebar)',
          backdropFilter: 'blur(var(--vt-backdrop-blur))',
          WebkitBackdropFilter: 'blur(var(--vt-backdrop-blur))',
        }}
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen border-r border-[var(--vt-border)] flex flex-col justify-between transition-all duration-150 ${
          sidebarCollapsed ? 'lg:w-[68px]' : 'lg:w-[240px]'
        } ${mobileMenuOpen ? 'translate-x-0 w-[240px]' : '-translate-x-full lg:translate-x-0'}`}
      >
        <div className="flex flex-col min-h-0">
          {/* Sidebar Header */}
          <div className="h-16 px-4 border-b border-[var(--vt-border)] flex items-center justify-between gap-2">
            <BrandMark compact={sidebarCollapsed} />
            <button
              type="button"
              onClick={() => setSidebarCollapsed((prev) => !prev)}
              aria-label={sidebarCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="hidden lg:inline-flex h-7 w-7 items-center justify-center rounded-[4px] text-[var(--vt-muted)] hover:text-[var(--vt-text)] hover:bg-[var(--vt-surface)] border border-transparent hover:border-[var(--vt-border)]"
            >
              {sidebarCollapsed ? (
                <PanelLeftOpen className="w-4 h-4" />
              ) : (
                <PanelLeftClose className="w-4 h-4" />
              )}
            </button>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label="Close navigation menu"
              className="lg:hidden h-7 w-7 inline-flex items-center justify-center rounded-[4px] text-[var(--vt-muted)] hover:text-[var(--vt-text)]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Primary Role Navigation */}
          <nav className="p-3 space-y-1 overflow-y-auto">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => selectTab(item.id)}
                  title={sidebarCollapsed ? item.label : undefined}
                  style={
                    isActive
                      ? {
                          backgroundColor: 'var(--vt-primary-soft)',
                          color: 'var(--vt-primary)',
                        }
                      : undefined
                  }
                  className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-[6px] text-xs font-medium transition-colors ${
                    isActive
                      ? ''
                      : 'text-[var(--vt-muted)] hover:bg-[var(--vt-surface)] hover:text-[var(--vt-text)]'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" strokeWidth={1.75} />
                  {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Sidebar Footer */}
        <div className="p-3 border-t border-[var(--vt-border)] space-y-2">
          {!sidebarCollapsed && (
            <div className="px-2.5 py-2 rounded-[6px] bg-[var(--vt-surface)] border border-[var(--vt-border)] text-[11px]">
              <div className="text-[var(--vt-muted)]">Role scope</div>
              <div className="mt-1 flex items-center justify-between">
                <RoleBadge role={user?.role} />
                <span className="font-mono text-[var(--vt-muted)]">
                  {permissions.length} perms
                </span>
              </div>
            </div>
          )}
          <button
            type="button"
            disabled={loggingOut}
            onClick={handleLogout}
            title={sidebarCollapsed ? 'Sign out' : undefined}
            className="w-full flex items-center gap-2.5 px-3 py-2 rounded-[6px] text-xs font-medium text-[var(--vt-muted)] hover:bg-[var(--vt-surface)] hover:text-[var(--vt-text)] transition-colors"
          >
            <LogOut className="w-4 h-4 shrink-0" strokeWidth={1.75} />
            {!sidebarCollapsed && <span>{loggingOut ? 'Signing out...' : 'Sign out'}</span>}
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Utility Bar */}
        <header
          style={{
            backgroundColor: 'var(--vt-surface)',
            backdropFilter: 'blur(var(--vt-backdrop-blur))',
            WebkitBackdropFilter: 'blur(var(--vt-backdrop-blur))',
          }}
          className="sticky top-0 z-20 h-16 border-b border-[var(--vt-border)] px-4 sm:px-6 flex items-center justify-between gap-3"
        >
          <div className="flex items-center gap-3 flex-1 max-w-xl">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden h-9 w-9 inline-flex items-center justify-center rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] text-[var(--vt-text)]"
            >
              <Menu className="w-4 h-4" />
            </button>

            <div className="relative flex-1">
              <Search className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={globalSearch}
                onChange={(e) => setGlobalSearch(e.target.value)}
                placeholder="Search current workspace..."
                aria-label="Search current workspace"
                className="vt-input w-full pl-9 pr-3 py-1.5 text-xs"
              />
            </div>
          </div>

          <div className="flex items-center gap-2 relative">
            <div className="hidden md:block">
              <StatusPill
                state={dbStatus}
                onlineLabel="DB Connected"
                checkingLabel="Checking DB..."
                offlineLabel="DB Unavailable"
              />
            </div>

            {/* Theme Customizer Palette Trigger */}
            {typeof onOpenAppearance === 'function' && (
              <ThemeTriggerButton onClick={onOpenAppearance} />
            )}

            {/* Notifications Popover */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setNotificationsOpen((prev) => !prev);
                  setProfileMenuOpen(false);
                }}
                aria-label="System notifications"
                className="h-9 w-9 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] hover:bg-[var(--vt-surface-hover)] inline-flex items-center justify-center text-[var(--vt-muted)] hover:text-[var(--vt-text)] relative"
              >
                <Bell className="w-4 h-4" strokeWidth={1.75} />
                {dbStatus === 'offline' && (
                  <span
                    style={{ backgroundColor: 'var(--vt-dot-warning)' }}
                    className="h-2 w-2 rounded-full absolute top-1.5 right-1.5"
                  />
                )}
              </button>

              {notificationsOpen && (
                <div
                  style={{ boxShadow: 'var(--vt-shadow-md)' }}
                  className="vt-card absolute right-0 mt-2 w-72 p-3 space-y-2.5 z-30"
                >
                  <div className="flex items-center justify-between border-b border-[var(--vt-border)] pb-2">
                    <span className="text-xs font-semibold text-[var(--vt-text)]">
                      System notifications
                    </span>
                    {typeof onRefreshHealth === 'function' && (
                      <button
                        type="button"
                        onClick={onRefreshHealth}
                        className="text-[11px] text-[var(--vt-primary)] hover:underline"
                      >
                        Re-check
                      </button>
                    )}
                  </div>
                  <div className="space-y-2">
                    {liveNotifications.map((n) => (
                      <div key={n.id} className="vt-card-muted p-2.5 text-xs space-y-0.5">
                        <div className="font-medium text-[var(--vt-text)]">{n.title}</div>
                        <div className="text-[11px] text-[var(--vt-muted)]">{n.detail}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Profile Dropdown */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setProfileMenuOpen((prev) => !prev);
                  setNotificationsOpen(false);
                }}
                className="inline-flex items-center gap-2 pl-1.5 pr-2.5 py-1 rounded-[6px] border border-[var(--vt-border)] bg-[var(--vt-surface)] hover:bg-[var(--vt-surface-hover)]"
              >
                <span className="h-7 w-7 rounded-full bg-[var(--vt-primary)] text-[var(--vt-primary-contrast)] text-xs font-semibold inline-flex items-center justify-center">
                  {initials}
                </span>
                <span className="hidden sm:inline text-xs font-medium text-[var(--vt-text)] max-w-[120px] truncate">
                  {user?.fullName}
                </span>
              </button>

              {profileMenuOpen && (
                <div
                  style={{ boxShadow: 'var(--vt-shadow-md)' }}
                  className="vt-card absolute right-0 mt-2 w-60 p-2 space-y-1 z-30 text-xs"
                >
                  <div className="px-2.5 py-2 border-b border-[var(--vt-border)] space-y-1">
                    <div className="font-semibold text-[var(--vt-text)] truncate">
                      {user?.fullName}
                    </div>
                    <div className="font-mono text-[11px] text-[var(--vt-muted)] truncate">
                      {user?.email}
                    </div>
                    <RoleBadge role={user?.role} />
                  </div>
                  <button
                    type="button"
                    onClick={() => selectTab('profile')}
                    className="w-full text-left px-2.5 py-1.5 rounded-[4px] hover:bg-[var(--vt-surface-hover)] text-[var(--vt-text)]"
                  >
                    Session &amp; permissions
                  </button>
                  {typeof onOpenAppearance === 'function' && (
                    <button
                      type="button"
                      onClick={() => {
                        setProfileMenuOpen(false);
                        onOpenAppearance();
                      }}
                      className="w-full text-left px-2.5 py-1.5 rounded-[4px] hover:bg-[var(--vt-surface-hover)] text-[var(--vt-text)]"
                    >
                      Appearance settings
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handleVerifySession}
                    disabled={verifying}
                    className="w-full text-left px-2.5 py-1.5 rounded-[4px] hover:bg-[var(--vt-surface-hover)] text-[var(--vt-text)]"
                  >
                    {verifying ? 'Verifying session...' : 'Verify session with server'}
                  </button>
                  <button
                    type="button"
                    onClick={handleLogout}
                    disabled={loggingOut}
                    style={{ color: 'var(--vt-error-text)' }}
                    className="w-full text-left px-2.5 py-1.5 rounded-[4px] hover:bg-[var(--vt-surface-hover)] font-medium"
                  >
                    {loggingOut ? 'Signing out...' : 'Sign out'}
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className="flex-1 bg-[var(--vt-bg)] p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-5">
          {dbStatus === 'offline' && (
            <BannerAlert
              variant="dbOffline"
              title="Database connectivity unavailable"
              message={
                dbErrorMsg
                  ? `PostgreSQL health check failed (${dbErrorMsg}). Vault, Audit, and Admin queries require an active database connection.`
                  : 'PostgreSQL is unreachable.'
              }
              actionLabel={onRefreshHealth ? 'Retry check' : undefined}
              onAction={onRefreshHealth}
            />
          )}

          {statusMessage && <BannerAlert variant="success" message={statusMessage} />}
          {errorMessage && <BannerAlert variant="error" message={errorMessage} />}

          {!VALID_TABS.has(activeTab) || !currentNavAllowed ? (
            <ErrorPage
              code={VALID_TABS.has(activeTab) ? '403' : '404'}
              title={
                VALID_TABS.has(activeTab)
                  ? 'Role permission required'
                  : 'Workspace page not found'
              }
              message={
                VALID_TABS.has(activeTab)
                  ? `Your current role (${user?.role}) does not include permissions for this section.`
                  : 'The selected workspace section does not exist.'
              }
              primaryLabel="Back to dashboard"
              onPrimaryAction={() => selectTab('overview')}
            />
          ) : activeTab === 'documents' ? (
            <DocumentsVault
              apiBaseUrl={apiBaseUrl}
              canUpload={canUploadDocuments}
              canShare={canShareDocuments}
              globalSearch={globalSearch}
              onSessionExpired={onSessionExpired}
            />
          ) : activeTab === 'sharing' ? (
            <SecureSharingHub
              apiBaseUrl={apiBaseUrl}
              canShare={canShareDocuments}
              onSessionExpired={onSessionExpired}
            />
          ) : activeTab === 'audit' ? (
            <AuditLogsView
              apiBaseUrl={apiBaseUrl}
              globalSearch={globalSearch}
              onSessionExpired={onSessionExpired}
            />
          ) : activeTab === 'security' ? (
            <SecurityMonitor
              apiBaseUrl={apiBaseUrl}
              onSessionExpired={onSessionExpired}
              onOpenAuditLogs={canAuditRead ? () => selectTab('audit') : undefined}
            />
          ) : activeTab === 'users' ? (
            <AdminUserManagement
              apiBaseUrl={apiBaseUrl}
              currentUserId={user?.id}
              globalSearch={globalSearch}
              onSessionExpired={onSessionExpired}
            />
          ) : activeTab === 'profile' ? (
            <div className="space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
                    Session &amp; Permissions
                  </h1>
                  <p className="text-xs text-[var(--vt-muted)] mt-0.5">
                    Server-verified session attributes and granted RBAC capability tokens.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleVerifySession}
                  disabled={verifying}
                  className="vt-btn-primary px-3.5 py-2 text-xs"
                >
                  {verifying ? 'Verifying...' : 'Verify session now'}
                </button>
              </div>

              <div className="vt-card p-5 space-y-5">
                <dl className="grid sm:grid-cols-3 gap-4 text-xs">
                  <div className="vt-card-muted p-3.5">
                    <dt className="text-[var(--vt-muted)]">Full name</dt>
                    <dd className="mt-1 text-sm font-semibold text-[var(--vt-text)]">
                      {user?.fullName}
                    </dd>
                  </div>
                  <div className="vt-card-muted p-3.5">
                    <dt className="text-[var(--vt-muted)]">Email address</dt>
                    <dd className="mt-1 font-mono text-[var(--vt-text)] break-all">
                      {user?.email}
                    </dd>
                  </div>
                  <div className="vt-card-muted p-3.5">
                    <dt className="text-[var(--vt-muted)]">Assigned role</dt>
                    <dd className="mt-1">
                      <RoleBadge role={user?.role} />
                    </dd>
                  </div>
                </dl>

                <div className="space-y-2 border-t border-[var(--vt-border)] pt-4">
                  <div className="text-xs font-semibold text-[var(--vt-text)]">
                    Server-granted permissions ({permissions.length})
                  </div>
                  {permissions.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {permissions.map((perm) => (
                        <span
                          key={perm}
                          className="px-2 py-1 rounded-[4px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] text-[11px] font-mono text-[var(--vt-text)]"
                        >
                          {perm}
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-[var(--vt-muted)]">No permissions returned.</p>
                  )}
                </div>

                <div className="grid sm:grid-cols-3 gap-3 text-xs border-t border-[var(--vt-border)] pt-4">
                  <div className="vt-card-muted p-3">
                    <div className="text-[var(--vt-muted)]">Cookie transport</div>
                    <div className="mt-1 font-medium text-[var(--vt-text)]">
                      HttpOnly + SameSite=Strict
                    </div>
                  </div>
                  <div className="vt-card-muted p-3">
                    <div className="text-[var(--vt-muted)]">CSRF protection</div>
                    <div
                      style={{ color: 'var(--vt-dot-success)' }}
                      className="mt-1 font-medium"
                    >
                      Double-Submit header active
                    </div>
                  </div>
                  <div className="vt-card-muted p-3">
                    <div className="text-[var(--vt-muted)]">Session expires (UTC)</div>
                    <div className="mt-1 font-mono text-[var(--vt-text)] break-all">
                      {sessionExpiresAt || 'Active'}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            /* Role-Tailored Home Dashboard (Admin / Manager / Employee / Auditor) */
            <div className="space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[var(--vt-border)] pb-5">
                <div>
                  <div className="flex items-center gap-2">
                    <h1 className="text-2xl font-semibold text-[var(--vt-text)] tracking-tight">
                      {user?.role} Dashboard
                    </h1>
                    <RoleBadge role={user?.role} />
                  </div>
                  <p className="text-sm text-[var(--vt-muted)] mt-1">
                    Signed in as {user?.fullName}. All workspaces enforce server-side
                    deny-by-default RBAC.
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {canReadDocuments && (
                    <button
                      type="button"
                      onClick={() => selectTab('documents')}
                      className="vt-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
                    >
                      <FolderLock className="w-3.5 h-3.5" />
                      <span>Open Vault</span>
                    </button>
                  )}
                  {canSecurityMonitor && (
                    <button
                      type="button"
                      onClick={() => selectTab('security')}
                      className="vt-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-2 text-xs"
                    >
                      <Activity className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                      <span>Security Monitor</span>
                    </button>
                  )}
                </div>
              </div>

              {governanceInfo && (
                <div className="vt-card-muted p-4 flex items-start gap-3 text-xs">
                  <Briefcase className="w-4 h-4 text-[var(--vt-primary)] mt-0.5 shrink-0" />
                  <div>
                    <div className="font-semibold text-[var(--vt-text)]">
                      {governanceInfo.workspace}
                    </div>
                    <div className="text-[var(--vt-muted)] mt-0.5">{governanceInfo.message}</div>
                  </div>
                </div>
              )}

              {user?.role === 'Auditor' && (
                <div className="vt-card-muted p-4 flex items-start gap-3 text-xs">
                  <ShieldCheck className="w-4 h-4 text-[var(--vt-primary)] mt-0.5 shrink-0" />
                  <div>
                    <div className="font-semibold text-[var(--vt-text)]">
                      Read-only Auditor isolation
                    </div>
                    <div className="text-[var(--vt-muted)] mt-0.5">
                      Auditors have dedicated visibility into tamper-evident Audit Logs and Security
                      Monitoring, and cannot upload, modify, or receive shared documents.
                    </div>
                  </div>
                </div>
              )}

              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
                {canReadDocuments && (
                  <button
                    type="button"
                    onClick={() => selectTab('documents')}
                    className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                  >
                    <div
                      style={{
                        backgroundColor: 'var(--vt-primary-soft)',
                        borderColor: 'var(--vt-primary-border)',
                        color: 'var(--vt-primary)',
                      }}
                      className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                    >
                      <FolderLock className="w-4 h-4" />
                    </div>
                    <div className="text-sm font-semibold text-[var(--vt-text)]">
                      Documents Vault
                    </div>
                    <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                      {canUploadDocuments
                        ? 'Upload verified files, inspect SHA-256 digests, and download via private storage.'
                        : 'Browse and verify authorized documents.'}
                    </p>
                  </button>
                )}

                {canShareDocuments && (
                  <button
                    type="button"
                    onClick={() => selectTab('sharing')}
                    className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                  >
                    <div
                      style={{
                        backgroundColor: 'var(--vt-primary-soft)',
                        borderColor: 'var(--vt-primary-border)',
                        color: 'var(--vt-primary)',
                      }}
                      className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                    >
                      <Share2 className="w-4 h-4" />
                    </div>
                    <div className="text-sm font-semibold text-[var(--vt-text)]">
                      Secure Sharing
                    </div>
                    <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                      Assign read/write/manage permissions or create expiring, max-use share links.
                    </p>
                  </button>
                )}

                {canAuditRead && (
                  <button
                    type="button"
                    onClick={() => selectTab('audit')}
                    className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                  >
                    <div
                      style={{
                        backgroundColor: 'var(--vt-primary-soft)',
                        borderColor: 'var(--vt-primary-border)',
                        color: 'var(--vt-primary)',
                      }}
                      className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                    >
                      <ScrollText className="w-4 h-4" />
                    </div>
                    <div className="text-sm font-semibold text-[var(--vt-text)]">Audit Logs</div>
                    <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                      Inspect append-only SHA-256 hash-chained records and run chain verification.
                    </p>
                  </button>
                )}

                {canSecurityMonitor && (
                  <button
                    type="button"
                    onClick={() => selectTab('security')}
                    className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                  >
                    <div
                      style={{
                        backgroundColor: 'var(--vt-primary-soft)',
                        borderColor: 'var(--vt-primary-border)',
                        color: 'var(--vt-primary)',
                      }}
                      className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                    >
                      <Activity className="w-4 h-4" />
                    </div>
                    <div className="text-sm font-semibold text-[var(--vt-text)]">
                      Security Monitoring
                    </div>
                    <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                      Track failed logins, lockouts, integrity alerts, and telemetry charts.
                    </p>
                  </button>
                )}

                {canManageUsers && (
                  <button
                    type="button"
                    onClick={() => selectTab('users')}
                    className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                  >
                    <div
                      style={{
                        backgroundColor: 'var(--vt-primary-soft)',
                        borderColor: 'var(--vt-primary-border)',
                        color: 'var(--vt-primary)',
                      }}
                      className="h-9 w-9 rounded-[6px] border flex items-center justify-center"
                    >
                      <Users className="w-4 h-4" />
                    </div>
                    <div className="text-sm font-semibold text-[var(--vt-text)]">
                      User Management
                    </div>
                    <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                      Assign RBAC roles and activate or deactivate accounts with immediate session
                      revocation.
                    </p>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => selectTab('profile')}
                  className="vt-card p-5 text-left hover:border-[var(--vt-primary)] transition-colors space-y-2.5"
                >
                  <div className="h-9 w-9 rounded-[6px] bg-[var(--vt-surface-muted)] border border-[var(--vt-border)] flex items-center justify-center">
                    <CheckCircle2
                      className="w-4 h-4"
                      style={{ color: 'var(--vt-dot-success)' }}
                    />
                  </div>
                  <div className="text-sm font-semibold text-[var(--vt-text)]">
                    Session &amp; Security
                  </div>
                  <p className="text-xs text-[var(--vt-muted)] leading-relaxed">
                    Inspect {permissions.length} server-granted permissions and verify session state.
                  </p>
                </button>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
