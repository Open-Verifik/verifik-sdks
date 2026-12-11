export type OriginCandidate =
  | string
  | URL
  | MessageEvent
  | { origin?: string; href?: string }
  | null
  | undefined;

interface OriginApiCtor {
  from(value: unknown): {
    opaque?: boolean;
    isSameOrigin(other: unknown): boolean;
    isSameSite(other: unknown): boolean;
  };
}

function getOriginApi(): OriginApiCtor | null {
  const api = (globalThis as { Origin?: OriginApiCtor }).Origin;
  return api && typeof api.from === 'function' ? api : null;
}

function extractCandidateUrlString(candidate: OriginCandidate): string {
  if (candidate == null) return '';
  if (typeof candidate === 'string') return candidate.trim();
  if (candidate instanceof URL) return candidate.href;
  if (typeof MessageEvent !== 'undefined' && candidate instanceof MessageEvent) {
    return typeof candidate.origin === 'string' ? candidate.origin.trim() : '';
  }
  if (typeof candidate === 'object') {
    if ('href' in candidate && typeof candidate.href === 'string' && candidate.href.trim()) {
      return candidate.href.trim();
    }
    if ('origin' in candidate && typeof candidate.origin === 'string' && candidate.origin.trim()) {
      return candidate.origin.trim();
    }
  }
  return '';
}

function parseTupleOriginUrl(raw: string): URL | null {
  if (!raw || raw === 'null') return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.origin || parsed.origin === 'null') {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Extracts and normalizes an `http:` / `https:` tuple origin string (`scheme://host[:port]`).
 * Returns `null` for invalid URLs, non-HTTP(S) schemes, wildcards, or opaque `"null"` origins.
 */
export function normalizeOrigin(input: OriginCandidate): string | null {
  const url = parseTupleOriginUrl(extractCandidateUrlString(input));
  return url ? url.origin : null;
}

function extractOriginObject(candidate: OriginCandidate, OriginApi: OriginApiCtor) {
  try {
    return OriginApi.from(candidate);
  } catch (err) {
    if (typeof MessageEvent !== 'undefined' && candidate instanceof MessageEvent) {
      return OriginApi.from(candidate.origin);
    }
    throw err;
  }
}

/**
 * Strictly compares a candidate URL, `URL`, or `MessageEvent` origin against one or more trusted origins.
 * Uses the platform `Origin` API when available with spec-compliant `new URL()` fallback,
 * rejecting opaque `"null"` origins, scheme downgrades, port mismatches, and prefix spoofing.
 */
export function validateOrigin(
  candidate: OriginCandidate,
  allowedOrigins: string | URL | ReadonlyArray<string | URL>
): boolean {
  const allowList = Array.isArray(allowedOrigins) ? allowedOrigins : [allowedOrigins];
  if (allowList.length === 0) return false;

  const candidateUrlStr = extractCandidateUrlString(candidate);
  const isBrowserMessageEvent =
    typeof MessageEvent !== 'undefined' && candidate instanceof MessageEvent;

  // Reject wildcard or non-HTTP(S) tuple origins upfront.
  if (!isBrowserMessageEvent && !parseTupleOriginUrl(candidateUrlStr)) {
    return false;
  }

  const OriginApi = getOriginApi();
  if (OriginApi) {
    try {
      const candidateOrigin = extractOriginObject(candidate, OriginApi);
      if (candidateOrigin.opaque) return false;
      for (const allowed of allowList) {
        const trustedNormalized = normalizeOrigin(allowed);
        if (!trustedNormalized) continue;
        if (candidateOrigin.isSameOrigin(OriginApi.from(trustedNormalized))) {
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }

  const candidateUrl = parseTupleOriginUrl(candidateUrlStr);
  if (!candidateUrl) return false;

  for (const allowed of allowList) {
    const trustedNormalized = normalizeOrigin(allowed);
    if (trustedNormalized && candidateUrl.origin === trustedNormalized) {
      return true;
    }
  }
  return false;
}

/**
 * Validates that a redirect target is either a safe relative path (starting with `/` but not `//` or `/\`)
 * or an `http:`/`https:` URL whose origin strictly matches `allowedOrigins`.
 */
export function isSafeRedirectUrl(
  candidate: string,
  allowedOrigins?: string | URL | ReadonlyArray<string | URL>
): boolean {
  if (typeof candidate !== 'string') return false;
  const trimmed = candidate.trim();
  if (!trimmed) return false;

  if (trimmed.startsWith('/') && !trimmed.startsWith('//') && !trimmed.startsWith('/\\')) {
    return true;
  }

  if (!allowedOrigins || (Array.isArray(allowedOrigins) && allowedOrigins.length === 0)) {
    return false;
  }
  return validateOrigin(trimmed, allowedOrigins);
}
