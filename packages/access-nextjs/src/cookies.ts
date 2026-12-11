import type { CookieStoreLike, CookiesOrHeadersInput, VerifikNextJsConfig } from './types.js';

export interface ResolvedCookieNames {
  sessionCookieName: string;
  transactionCookieName: string;
  secure: boolean;
}

export function isHttpsContext(
  config: Pick<VerifikNextJsConfig, 'redirectUri' | 'secureCookies'>,
  request?: Request
): boolean {
  if (typeof config.secureCookies === 'boolean') {
    return config.secureCookies;
  }
  if (request) {
    const forwardedProto = request.headers.get('x-forwarded-proto');
    if (forwardedProto) {
      const firstProto = forwardedProto.split(',')[0]?.trim().toLowerCase();
      if (firstProto === 'https') return true;
      if (firstProto === 'http') return false;
    }
    try {
      const reqUrl = new URL(request.url);
      if (reqUrl.protocol === 'https:') return true;
      if (reqUrl.protocol === 'http:') return false;
    } catch {
      // fall back to redirectUri
    }
  }
  try {
    return new URL(config.redirectUri).protocol === 'https:';
  } catch {
    return false;
  }
}

export function resolveCookieNames(
  config: Pick<
    VerifikNextJsConfig,
    'redirectUri' | 'secureCookies' | 'cookieName' | 'transactionCookieName'
  >,
  request?: Request
): ResolvedCookieNames {
  const secure = isHttpsContext(config, request);
  const rawSession = config.cookieName?.trim() || 'verifik_session';
  const rawTx = config.transactionCookieName?.trim() || 'verifik_tx';

  const applyHostPrefix = (name: string): string => {
    if (!secure) {
      return name.replace(/^(__Host-|__Secure-)/, '');
    }
    if (name.startsWith('__Host-') || name.startsWith('__Secure-')) {
      return name;
    }
    return `__Host-${name}`;
  };

  return {
    sessionCookieName: applyHostPrefix(rawSession),
    transactionCookieName: applyHostPrefix(rawTx),
    secure,
  };
}

export interface CookieSerializeOptions {
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: 'Lax' | 'Strict' | 'None';
  path?: string;
  maxAge?: number;
}

export function serializeCookie(
  name: string,
  value: string,
  options: CookieSerializeOptions = {}
): string {
  const path = options.path ?? '/';
  const secure = options.secure ?? name.startsWith('__Host-');
  const httpOnly = options.httpOnly ?? true;
  const sameSite = options.sameSite ?? 'Lax';

  const parts = [`${name}=${encodeURIComponent(value)}`, `Path=${path}`, `SameSite=${sameSite}`];
  if (httpOnly) {
    parts.push('HttpOnly');
  }
  if (secure) {
    parts.push('Secure');
  }
  if (typeof options.maxAge === 'number') {
    parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  }
  // Never emit Domain on __Host- cookies (RFC 6265bis requirement)
  return parts.join('; ');
}

export function parseCookieHeader(headerValue: string | null | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!headerValue || typeof headerValue !== 'string') {
    return result;
  }
  for (const segment of headerValue.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex <= 0) continue;
    const name = trimmed.slice(0, eqIndex).trim();
    const rawVal = trimmed.slice(eqIndex + 1).trim();
    try {
      result[name] = decodeURIComponent(rawVal);
    } catch {
      result[name] = rawVal;
    }
  }
  return result;
}

export async function readCookieValue(
  input: CookiesOrHeadersInput,
  candidateNames: string[]
): Promise<string | undefined> {
  const resolved = await Promise.resolve(input);
  if (!resolved) {
    return undefined;
  }

  if (typeof resolved === 'string') {
    const parsed = parseCookieHeader(resolved);
    for (const name of candidateNames) {
      if (parsed[name]) return parsed[name];
    }
    return undefined;
  }

  // Next.js ReadonlyRequestCookies or compatible store
  if (typeof (resolved as CookieStoreLike).get === 'function' && !(resolved instanceof Headers)) {
    const store = resolved as CookieStoreLike;
    for (const name of candidateNames) {
      const entry = store.get(name);
      if (entry?.value) return entry.value;
    }
    return undefined;
  }

  let cookieHeader: string | null = null;
  if (resolved instanceof Headers) {
    cookieHeader = resolved.get('cookie');
  } else if (typeof Request !== 'undefined' && resolved instanceof Request) {
    cookieHeader = resolved.headers.get('cookie');
  } else if (typeof resolved === 'object') {
    const obj = resolved as { headers?: Headers; cookies?: CookieStoreLike };
    if (obj.cookies && typeof obj.cookies.get === 'function') {
      for (const name of candidateNames) {
        const entry = obj.cookies.get(name);
        if (entry?.value) return entry.value;
      }
    }
    if (obj.headers && typeof obj.headers.get === 'function') {
      cookieHeader = obj.headers.get('cookie');
    }
  }

  if (cookieHeader) {
    const parsed = parseCookieHeader(cookieHeader);
    for (const name of candidateNames) {
      if (parsed[name]) return parsed[name];
    }
  }
  return undefined;
}
