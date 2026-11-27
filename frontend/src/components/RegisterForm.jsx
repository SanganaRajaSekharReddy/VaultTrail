import { useMemo, useState } from 'react';
import { ArrowRight, Check, Circle, Eye, EyeOff, Lock, Mail, User } from 'lucide-react';
import BrandMark from './ui/BrandMark.jsx';
import { BannerAlert } from './ui/Feedback.jsx';

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_BYTES = 72;

export default function RegisterForm({
  apiBaseUrl = '',
  dbStatus = 'online',
  dbErrorMsg = '',
  onSwitchToLogin,
  onBackHome,
}) {
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [fieldErrors, setFieldErrors] = useState([]);
  const [registeredUser, setRegisteredUser] = useState(null);

  const passwordBytes = useMemo(() => new TextEncoder().encode(password).length, [password]);
  const lengthValid = password.length >= MIN_PASSWORD_LENGTH;
  const bytesValid = passwordBytes <= MAX_PASSWORD_BYTES;
  const matchesConfirm = confirmPassword.length === 0 || password === confirmPassword;

  async function handleSubmit(event) {
    event.preventDefault();
    setErrorMessage('');
    setFieldErrors([]);
    setRegisteredUser(null);

    const localErrors = [];
    if (!fullName.trim()) {
      localErrors.push('Full name is required.');
    }
    if (!email.trim()) {
      localErrors.push('Email address is required.');
    }
    if (!lengthValid) {
      localErrors.push(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
    }
    if (!bytesValid) {
      localErrors.push(`Password must not exceed ${MAX_PASSWORD_BYTES} bytes.`);
    }
    if (password !== confirmPassword) {
      localErrors.push('Passwords do not match.');
    }

    if (localErrors.length > 0) {
      setErrorMessage(localErrors[0]);
      setFieldErrors(localErrors);
      return;
    }

    setSubmitting(true);
    try {
      const response = await fetch(`${apiBaseUrl}/api/auth/register`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          fullName: fullName.trim(),
          email: email.trim(),
          password,
        }),
      });

      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        const apiDetails = Array.isArray(data.errors)
          ? data.errors.map((item) => item.message).filter(Boolean)
          : [];
        setErrorMessage(data.message || 'Unable to complete registration.');
        setFieldErrors(apiDetails);
        return;
      }

      setRegisteredUser(data.user || null);
      setFullName('');
      setEmail('');
      setPassword('');
      setConfirmPassword('');
    } catch {
      setErrorMessage('Unable to reach the registration service. Please ensure the API is online.');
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
                Create your account
              </h2>
              <p className="text-sm text-[var(--vt-muted)] leading-relaxed">
                New accounts default to the least-privilege{' '}
                <strong className="font-medium text-[var(--vt-text)]">Employee</strong> role. Role
                changes require Admin authorization.
              </p>
            </div>

            <div className="space-y-2.5 pt-3 border-t border-[var(--vt-border)] text-xs text-[var(--vt-muted)]">
              <div className="font-medium text-[var(--vt-text)]">Account security defaults</div>
              <ul className="space-y-1.5">
                <li className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                  <span>bcrypt hashing with cost factor &gt;= 12</span>
                </li>
                <li className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                  <span>Minimum 12 characters, max 72 UTF-8 bytes</span>
                </li>
                <li className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[var(--vt-primary)]" />
                  <span>Server-enforced RBAC &amp; audit logging</span>
                </li>
              </ul>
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
              Create account
            </h1>
            <p className="text-xs text-[var(--vt-muted)] mt-1">
              Register to store, verify, and share authorized documents.
            </p>
          </div>

          {dbStatus === 'offline' && (
            <BannerAlert
              variant="dbOffline"
              title="Database currently unavailable"
              message={
                dbErrorMsg
                  ? `Registration requires PostgreSQL connectivity (${dbErrorMsg}).`
                  : 'PostgreSQL is unreachable. Registration cannot complete until database connectivity is restored.'
              }
            />
          )}

          {registeredUser && (
            <BannerAlert
              variant="success"
              title="Account registered successfully"
              message={`${registeredUser.fullName} (${registeredUser.email}) provisioned with role: ${registeredUser.role}.`}
              actionLabel={onSwitchToLogin ? 'Sign in' : undefined}
              onAction={onSwitchToLogin}
            />
          )}

          {errorMessage && (
            <BannerAlert
              variant="error"
              message={errorMessage}
              details={fieldErrors.length > 1 ? fieldErrors : []}
            />
          )}

          <form onSubmit={handleSubmit} noValidate className="space-y-4">
            <div className="space-y-1.5">
              <label
                htmlFor="fullName"
                className="block text-xs font-medium text-[var(--vt-text)]"
              >
                Full name
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="fullName"
                  name="fullName"
                  type="text"
                  autoComplete="name"
                  required
                  maxLength={150}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Jordan Rivera"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="email" className="block text-xs font-medium text-[var(--vt-text)]">
                Work email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  maxLength={254}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="jordan.rivera@company.com"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label
                  htmlFor="password"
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
                  id="password"
                  name="password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="At least 12 characters"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs pt-1">
                <span
                  style={{ color: lengthValid ? 'var(--vt-dot-success)' : 'var(--vt-muted)' }}
                  className={`inline-flex items-center gap-1 ${lengthValid ? 'font-medium' : ''}`}
                >
                  {lengthValid ? <Check className="w-3.5 h-3.5" /> : <Circle className="w-3 h-3" />}
                  <span>
                    {MIN_PASSWORD_LENGTH}+ characters ({password.length})
                  </span>
                </span>
                <span
                  style={{ color: bytesValid ? 'var(--vt-muted)' : 'var(--vt-dot-error)' }}
                  className={bytesValid ? '' : 'font-medium'}
                >
                  {passwordBytes}/{MAX_PASSWORD_BYTES} UTF-8 bytes
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="confirmPassword"
                className="block text-xs font-medium text-[var(--vt-text)]"
              >
                Confirm password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-[var(--vt-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  id="confirmPassword"
                  name="confirmPassword"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete="new-password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter your password"
                  className="vt-input w-full pl-9 pr-3.5 py-2 text-sm"
                />
              </div>
              {!matchesConfirm && (
                <p className="text-xs" style={{ color: 'var(--vt-dot-error)' }}>
                  Passwords do not match.
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="vt-btn-primary w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm"
            >
              <span>{submitting ? 'Creating account...' : 'Create account'}</span>
              {!submitting && <ArrowRight className="w-4 h-4" />}
            </button>
          </form>

          {typeof onSwitchToLogin === 'function' && (
            <div className="pt-4 border-t border-[var(--vt-border)] flex items-center justify-between text-xs text-[var(--vt-muted)]">
              <span>Already have an account?</span>
              <button
                type="button"
                onClick={onSwitchToLogin}
                className="font-medium text-[var(--vt-primary)] hover:underline"
              >
                Sign in
              </button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
