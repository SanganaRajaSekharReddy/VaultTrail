const CSRF_COOKIE_NAME = 'vaulttrail_csrf_token';

/**
 * Reads the non-HttpOnly CSRF double-submit cookie from document.cookie.
 */
export function getCsrfTokenFromCookie() {
  if (typeof document === 'undefined' || !document.cookie) {
    return '';
  }

  const parts = document.cookie.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(`${CSRF_COOKIE_NAME}=`)) {
      return decodeURIComponent(trimmed.slice(CSRF_COOKIE_NAME.length + 1));
    }
  }

  return '';
}

/**
 * Ensures a valid CSRF token is available for state-changing requests.
 */
export async function ensureCsrfToken(apiBaseUrl = '') {
  const existing = getCsrfTokenFromCookie();
  if (existing) {
    return existing;
  }

  const res = await fetch(`${apiBaseUrl}/api/auth/csrf`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
  });

  if (!res.ok) {
    return '';
  }

  const data = await res.json().catch(() => ({}));
  return data.csrfToken || getCsrfTokenFromCookie();
}
