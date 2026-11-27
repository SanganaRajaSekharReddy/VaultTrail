import { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw, Search, Shield, Users } from 'lucide-react';
import { ensureCsrfToken } from '../utils/csrf.js';
import { BannerAlert, EmptyState, LoadingBlock, RoleBadge } from './ui/Feedback.jsx';

const ROLES = ['Admin', 'Manager', 'Employee', 'Auditor'];

export default function AdminUserManagement({
  apiBaseUrl = '',
  currentUserId,
  globalSearch = '',
  onSessionExpired,
}) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busyUserId, setBusyUserId] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [localSearch, setLocalSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('ALL');

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${apiBaseUrl}/api/admin/users`, {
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
        setError(data.message || 'Unable to load user directory.');
        return;
      }

      setUsers(Array.isArray(data.users) ? data.users : []);
    } catch {
      setError('Unable to reach user management service.');
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, onSessionExpired]);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const effectiveQuery = (localSearch || globalSearch).trim().toLowerCase();

  const filteredUsers = useMemo(() => {
    return users.filter((u) => {
      if (roleFilter !== 'ALL' && u.role !== roleFilter) return false;
      if (!effectiveQuery) return true;
      return (
        u.fullName?.toLowerCase().includes(effectiveQuery) ||
        u.email?.toLowerCase().includes(effectiveQuery) ||
        u.role?.toLowerCase().includes(effectiveQuery)
      );
    });
  }, [users, roleFilter, effectiveQuery]);

  async function handleRoleChange(userId, nextRole) {
    setBusyUserId(userId);
    setNotice('');
    setError('');
    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const res = await fetch(`${apiBaseUrl}/api/admin/users/${userId}/role`, {
        method: 'PATCH',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({ role: nextRole }),
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to update user role.');
        return;
      }

      setUsers((prev) => prev.map((u) => (u.id === userId ? data.user : u)));
      setNotice(`Updated role for ${data.user.email} to ${data.user.role}.`);
    } catch {
      setError('Failed to contact role update endpoint.');
    } finally {
      setBusyUserId('');
    }
  }

  async function handleStatusToggle(userId, nextActive) {
    setBusyUserId(userId);
    setNotice('');
    setError('');
    try {
      const csrfToken = await ensureCsrfToken(apiBaseUrl);
      const res = await fetch(`${apiBaseUrl}/api/admin/users/${userId}/status`, {
        method: 'PATCH',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({ isActive: nextActive }),
      });

      if (res.status === 401) {
        onSessionExpired?.('Your session has expired. Please sign in again.');
        return;
      }

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.message || 'Unable to update account status.');
        return;
      }

      setUsers((prev) => prev.map((u) => (u.id === userId ? data.user : u)));
      setNotice(
        `${data.user.email} is now ${data.user.isActive ? 'active' : 'deactivated (sessions revoked)'}.`
      );
    } catch {
      setError('Failed to contact account status endpoint.');
    } finally {
      setBusyUserId('');
    }
  }

  const activeCount = users.filter((u) => u.isActive).length;
  const disabledCount = users.length - activeCount;
  const adminCount = users.filter((u) => u.role === 'Admin').length;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
            User Management
          </h1>
          <p className="text-xs text-[var(--vt-muted)] mt-0.5">
            Manage RBAC roles and account status. Self-role and self-deactivation edits are blocked
            on the server.
          </p>
        </div>
        <button
          type="button"
          onClick={loadUsers}
          disabled={loading}
          className="vt-btn-secondary inline-flex items-center gap-1.5 px-3 py-2 text-xs"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{loading ? 'Refreshing...' : 'Refresh directory'}</span>
        </button>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        {[
          { label: 'Total users', value: users.length },
          { label: 'Active accounts', value: activeCount },
          { label: 'Disabled accounts', value: disabledCount },
          { label: 'Admin accounts', value: adminCount },
        ].map((stat) => (
          <div key={stat.label} className="vt-card p-4">
            <div className="text-xs text-[var(--vt-muted)]">{stat.label}</div>
            <div className="mt-1 text-xl font-semibold text-[var(--vt-text)] tabular-nums">
              {loading ? '—' : stat.value}
            </div>
          </div>
        ))}
      </div>

      {notice && <BannerAlert variant="success" message={notice} />}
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
                placeholder="Search by name, email, or role..."
                aria-label="Search users"
                className="vt-input w-full pl-8 pr-3 py-1.5 text-xs"
              />
            </div>

            <select
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
              aria-label="Filter users by role"
              className="vt-input px-2.5 py-1.5 text-xs"
            >
              <option value="ALL">All roles</option>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <span className="text-xs text-[var(--vt-muted)]">
            {filteredUsers.length} of {users.length} users
          </span>
        </div>

        <div className="p-4">
          {loading ? (
            <LoadingBlock label="Loading user accounts..." />
          ) : filteredUsers.length === 0 ? (
            <EmptyState
              icon={Users}
              title="No matching user accounts"
              description="Adjust your search term or role filter to view team members."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-[var(--vt-border)] text-[var(--vt-muted)] font-medium">
                    <th className="py-2.5 pr-4">Member</th>
                    <th className="py-2.5 pr-4">Role</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5 text-right">Access control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--vt-border)]">
                  {filteredUsers.map((u) => {
                    const isSelf = u.id === currentUserId;
                    const isBusy = busyUserId === u.id;
                    const initials = (u.fullName || u.email || 'U')
                      .split(/\s+/)
                      .slice(0, 2)
                      .map((part) => part[0]?.toUpperCase() || '')
                      .join('');
                    return (
                      <tr
                        key={u.id}
                        className="hover:bg-[var(--vt-surface-hover)] transition-colors"
                      >
                        <td className="py-3 pr-4">
                          <div className="flex items-center gap-3">
                            <div
                              style={{
                                backgroundColor: 'var(--vt-primary-soft)',
                                borderColor: 'var(--vt-primary-border)',
                                color: 'var(--vt-primary)',
                              }}
                              className="h-8 w-8 rounded-full border font-semibold text-xs flex items-center justify-center shrink-0"
                            >
                              {initials}
                            </div>
                            <div>
                              <div className="font-medium text-[var(--vt-text)] flex items-center gap-1.5">
                                <span>{u.fullName}</span>
                                {isSelf && (
                                  <span className="text-[10px] px-1.5 py-0.5 rounded-[4px] bg-[var(--vt-surface-muted)] text-[var(--vt-muted)] border border-[var(--vt-border)]">
                                    You
                                  </span>
                                )}
                              </div>
                              <div className="font-mono text-[11px] text-[var(--vt-muted)]">
                                {u.email}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="py-3 pr-4">
                          {isSelf ? (
                            <RoleBadge role={u.role} />
                          ) : (
                            <select
                              aria-label={`Role for ${u.email}`}
                              value={u.role}
                              disabled={isBusy}
                              onChange={(e) => handleRoleChange(u.id, e.target.value)}
                              className="vt-input px-2.5 py-1 text-xs"
                            >
                              {ROLES.map((roleOption) => (
                                <option key={roleOption} value={roleOption}>
                                  {roleOption}
                                </option>
                              ))}
                            </select>
                          )}
                        </td>
                        <td className="py-3 pr-4">
                          <span
                            style={
                              u.isActive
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
                            className="inline-flex px-2 py-0.5 rounded-[4px] border text-[11px] font-medium"
                          >
                            {u.isActive ? 'Active' : 'Disabled'}
                          </span>
                        </td>
                        <td className="py-3 text-right">
                          {isSelf ? (
                            <span className="inline-flex items-center gap-1 text-[11px] text-[var(--vt-muted)]">
                              <Shield className="w-3 h-3" />
                              <span>Self-edit blocked</span>
                            </span>
                          ) : (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleStatusToggle(u.id, !u.isActive)}
                              style={
                                u.isActive
                                  ? {
                                      backgroundColor: 'var(--vt-error-bg)',
                                      borderColor: 'var(--vt-error-border)',
                                      color: 'var(--vt-error-text)',
                                    }
                                  : {
                                      backgroundColor: 'var(--vt-success-bg)',
                                      borderColor: 'var(--vt-success-border)',
                                      color: 'var(--vt-success-text)',
                                    }
                              }
                              className="px-2.5 py-1 rounded-[4px] border text-[11px] font-medium transition"
                            >
                              {u.isActive ? 'Deactivate' : 'Activate'}
                            </button>
                          )}
                        </td>
                      </tr>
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
