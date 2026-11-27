import { useState } from 'react';
import { ArrowRight, Eye, EyeOff, Lock, Mail, ShieldCheck } from 'lucide-react';
import BrandMark from './ui/BrandMark.jsx';
import { BannerAlert } from './ui/Feedback.jsx';

export default function LoginForm({
  apiBaseUrl = '',
  dbStatus = 'online',
  dbErrorMsg = '',
  sessionNotice = '',
  onLoginSuccess,
  onSwitchToRegister,
  onBackHome,
}) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');

  async function handleSubmit(event) {
    event.preventDefault();
    setErrorMessage('');

    if (!email.trim() || !password) {
      setErrorMessage('Please enter your email address and password.');
      return;
    }

    setSubmitting(true);
    try {
      const response = await fetch(`${apiBaseUrl}/api/auth/login`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          email: email.trim(),
          password,
        }),
      });

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        setErrorMessage(data.message || 'Unable to sign in. Please try again.');
        return;
      }

      setPassword('');
      if (typeof onLoginSuccess === 'function') {
        onLoginSuccess({
          user: data.user,
          expiresAt: data.expiresAt,
        });
      }
    } catch {
      setErrorMessage('Unable to reach authentication service. Please ensure the API is online.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="max-w-4xl mx-auto py-4 sm:py-8">
      <div className="vt-card overflow-hidden grid md:grid-cols-12">
        {/* Left Context Column */}
        <div className="md:col-span-5 bg-[var(--vt-sidebar)] border-b md:border-b-0 md:border-r border-[var(--vt-border)] p-6 sm:p-8 flex flex-col justify-between gap-6">
          <div className="space-y-5">
            <BrandMark />
            <div className="space-y-2">
              <h2 className="text-lg font-semibold text-[var(--vt-text)] tracking-tight">
                Sign in to your workspace
              </h2>
              <p className="text-sm text-[var(--vt-muted)] leading-relaxed">
                Access private files, expiring links, and tamper-evident audit records protected by
                server-side RBAC.
              </p>
            </div>

            <div className="space-y-3 pt-2 border-t border-[var(--vt-border)] text-xs text-[var(--vt-muted)]">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="w-4 h-4 text-[var(--vt-primary)] mt-0.5 shrink-0" />
                <span>HttpOnly + SameSite=Strict session cookies with server revocation</span>
              </div>
              <div className="flex items-start gap-2.5">
                <Lock className="w-4 h-4 text-[var(--vt-primary)] mt-0.5 shrink-0" />
                <span>Double-submit CSRF protection and atomic account lockout controls</span>
              </div>
            </div>
          </div>

          {typeof onBackHome === 'function' && (
            <button
              type="button"
              onClick={onBackHome}
              className="text-left text-xs font-medium text-[var(--vt-muted)] hover:text-[var(--vt-text)] transition"
            >
              ← Return to overview
            </button>
          )}
        </div>

        {/* Right Form Column */}
        <div className="md:col-span-7 p-6 sm:p-8 space-y-5 bg-[var(--vt-surface)]">
          <div>
            <h1 className="text-xl font-semibold text-[var(--vt-text)] tracking-tight">
              Sign in
            </h1>
            <p className="text-xs text-[var(--vt-muted)] mt-1">
              Enter your VaultTrail account credentials to continue.
            </p>
          </div>

          {dbStatus === 'offline' && (
            <BannerAlert
              variant="dbOffline"
              title="Database currently unavailable"
              message={
                dbErrorMsg
                  ? `Sign-in requires PostgreSQL connectivity (${dbErrorMsg}).`
                  : 'PostgreSQL is unreachable. Sign-in attempts cannot be verified until the database reconnects.'
              }
            />
          )}

          {sessionNotice && <BannerAlert variant="warning" message={sessionNotice} />}
          {errorMessage && <BannerAlert variant="error" message={errorMessage} />}

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="loginEmail"
                className="block text-xs font-medium text-[var(--vt-text)]"
              >
                Work email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="loginEmail"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  maxLength={254}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="loginPassword"
                  className="block text-xs font-medium text-[var(--vt-text)]"
                >
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[var(--vt-primary)] hover:underline"
                >
                  {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  <span>{showPassword ? 'Hide' : 'Show'}</span>
                </button>
              </div>
              <div className="relative">
                <Lock className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="loginPassword"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="vt-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm"
            >
              <span>{submitting ? 'Signing in...' : 'Continue'}</span>
              {!submitting && <ArrowRight className="w-4 h-4" />}
            </button>
          </form>

          {typeof onSwitchToRegister === 'function' && (
            <div className="pt-4 border-t border-[var(--vt-border)] flex items-center justify-between text-xs text-[var(--vt-muted)]">
              <span>New to VaultTrail?</span>
              <button
                type="button"
                onClick={onSwitchToRegister}
                className="font-medium text-[var(--vt-primary)] hover:underline"
              >
                Create an account
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
