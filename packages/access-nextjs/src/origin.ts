import { normalizeOrigin, validateOrigin } from '@verifik/access';
import type { VerifikNextJsConfig } from './types.js';

const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const SAFE_RELATIVE_PATH_RE = /^\/(?!\/|\\)/;

export function isSafeRelativePath(candidate: string | null | undefined): boolean {
  if (typeof candidate !== 'string') return false;
  const trimmed = candidate.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) return false;
  return SAFE_RELATIVE_PATH_RE.test(trimmed);
}

export function getTrustedAppOrigins(
  config: Pick<VerifikNextJsConfig, 'redirectUri' | 'allowedOrigins'>,
  request?: Request
): string[] {
  const origins = new Set<string>();
  const candidates: Array<string | undefined> = [
    config.redirectUri,
    ...(config.allowedOrigins ?? []),
  ];
  if (request) {
    const reqOrigin = normalizeOrigin(request.url);
    if (reqOrigin) {
      candidates.push(reqOrigin);
    }
  }
  for (const item of candidates) {
    const normalized = normalizeOrigin(item);
    if (normalized) {
      origins.add(normalized);
    }
  }
  return Array.from(origins);
}

/**
 * Sanitizes a `returnTo` / `redirect` URL to prevent open-redirect vulnerabilities.
 * Only permits safe relative `/` paths (not `//` or `/\`) or URLs whose origin
 * strictly matches `redirectUri` or `allowedOrigins`.
 */
export function sanitizeReturnTo(
  candidate: string | null | undefined,
  config: Pick<VerifikNextJsConfig, 'redirectUri' | 'allowedOrigins'>,
  request?: Request,
  fallback = '/'
): string {
  if (typeof candidate !== 'string') return fallback;
  const trimmed = candidate.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) return fallback;

  if (isSafeRelativePath(trimmed)) {
    return trimmed;
  }

  const trustedOrigins = getTrustedAppOrigins(config, request);
  if (trustedOrigins.length === 0) return fallback;

  if (!validateOrigin(trimmed, trustedOrigins)) {
    return fallback;
  }

  try {
    const parsed = new URL(trimmed);
    const primaryOrigin = normalizeOrigin(config.redirectUri) ?? normalizeOrigin(request?.url);
    if (primaryOrigin && parsed.origin === primaryOrigin) {
      return `${parsed.pathname}${parsed.search}${parsed.hash}` || '/';
    }
    return parsed.href;
  } catch {
    return fallback;
  }
}

/**
 * Verifies same-origin CSRF protection for state-changing BFF POST requests
 * using `Sec-Fetch-Site`, `Origin`, and `Referer` via strict `validateOrigin()`.
 */
export function verifyCsrfOrigin(
  request: Request,
  config: Pick<VerifikNextJsConfig, 'redirectUri' | 'allowedOrigins'>
): boolean {
  const secFetchSite = request.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite === 'cross-site') {
    return false;
  }

  const trustedOrigins = getTrustedAppOrigins(config, request);
  if (trustedOrigins.length === 0) {
    return false;
  }

  const originHeader = request.headers.get('origin');
  if (originHeader !== null) {
    return validateOrigin(originHeader, trustedOrigins);
  }

  const refererHeader = request.headers.get('referer');
  if (refererHeader !== null) {
    return validateOrigin(refererHeader, trustedOrigins);
  }

  return true;
}
