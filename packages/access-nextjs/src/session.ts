import { VerifikAccessClient, VerifikAccessError } from '@verifik/access';
import { readCookieValue, resolveCookieNames, serializeCookie } from './cookies.js';
import { sealCookiePayload, unsealCookiePayload } from './crypto.js';
import type {
  CookiesOrHeadersInput,
  RequireStepUpOptions,
  StepUpAuthorizedResult,
  VerifikNextJsConfig,
  VerifikPublicSession,
  VerifikSession,
  VerifikStepUpGrant,
} from './types.js';

export function createClientFromConfig(config: VerifikNextJsConfig): VerifikAccessClient {
  return new VerifikAccessClient({
    baseUrl: config.baseUrl,
    accessAppUrl: config.accessAppUrl,
    clientId: config.clientId,
    clientSecret: config.clientSecret,
    redirectUri: config.redirectUri,
    issuer: config.issuer,
    fetch: config.fetch,
  });
}

export function getCandidateCookieNames(
  baseName: string,
  config: Pick<VerifikNextJsConfig, 'redirectUri' | 'secureCookies' | 'cookieName' | 'transactionCookieName'>,
  request?: Request
): string[] {
  const { sessionCookieName, transactionCookieName } = resolveCookieNames(config, request);
  const rawSession = config.cookieName?.trim() || 'verifik_session';
  const rawTx = config.transactionCookieName?.trim() || 'verifik_tx';
  if (baseName === 'session') {
    return Array.from(new Set([sessionCookieName, `__Host-${rawSession}`, rawSession]));
  }
  return Array.from(new Set([transactionCookieName, `__Host-${rawTx}`, rawTx]));
}

export async function sealSessionCookie(
  session: VerifikSession,
  config: VerifikNextJsConfig,
  request?: Request
): Promise<string> {
  const { sessionCookieName, secure } = resolveCookieNames(config, request);
  const sealed = await sealCookiePayload(session, config.sessionSecret, 'session');
  const maxAgeSeconds =
    config.sessionMaxAgeSeconds ??
    Math.max(60, Math.floor((session.expiresAt - Date.now()) / 1000));
  return serializeCookie(sessionCookieName, sealed, {
    httpOnly: true,
    secure,
    sameSite: 'Lax',
    path: '/',
    maxAge: maxAgeSeconds,
  });
}

export function clearSessionCookiesHeaders(
  config: VerifikNextJsConfig,
  request?: Request
): string[] {
  const { sessionCookieName, transactionCookieName, secure } = resolveCookieNames(config, request);
  return [
    serializeCookie(sessionCookieName, '', {
      httpOnly: true,
      secure,
      sameSite: 'Lax',
      path: '/',
      maxAge: 0,
    }),
    serializeCookie(transactionCookieName, '', {
      httpOnly: true,
      secure,
      sameSite: 'Lax',
      path: '/',
      maxAge: 0,
    }),
  ];
}

export function hasValidStepUpGrant(
  session: VerifikSession,
  action: string,
  maxAgeSeconds?: number,
  allowSandbox = false
): VerifikStepUpGrant | null {
  const grant = session.stepUp?.[action];
  if (!grant) return null;
  if (grant.sandbox === true && allowSandbox !== true) return null;
  const now = Date.now();
  if (grant.expiresAt <= now) return null;
  if (typeof maxAgeSeconds === 'number' && maxAgeSeconds > 0) {
    if (now - grant.verifiedAt > maxAgeSeconds * 1000) {
      return null;
    }
  }
  return grant;
}

export function toPublicSession(session: VerifikSession | null): VerifikPublicSession {
  if (!session) {
    return {
      authenticated: false,
      user: null,
      expiresAt: null,
      stepUpActions: [],
    };
  }
  const now = Date.now();
  const activeActions = Object.values(session.stepUp ?? {})
    .filter((g) => g && g.expiresAt > now)
    .map((g) => g.action);

  return {
    authenticated: true,
    user: session.user,
    expiresAt: session.expiresAt,
    stepUpActions: activeActions,
  };
}

/**
 * Reads and decrypts the sealed `HttpOnly` Verifik session cookie from
 * Next.js `cookies()`, `headers()`, a `Request`, or a raw Cookie header string.
 */
export async function getServerSession(
  cookiesOrHeaders: CookiesOrHeadersInput,
  config: VerifikNextJsConfig
): Promise<VerifikSession | null> {
  const req = typeof Request !== 'undefined' && cookiesOrHeaders instanceof Request
    ? cookiesOrHeaders
    : undefined;
  const candidates = getCandidateCookieNames('session', config, req);
  const raw = await readCookieValue(cookiesOrHeaders, candidates);
  if (!raw) return null;
  const session = await unsealCookiePayload<VerifikSession>(raw, config.sessionSecret, 'session');
  if (!session || !session.user?.sub) return null;
  if (typeof session.expiresAt === 'number' && session.expiresAt <= Date.now()) {
    return null;
  }
  return session;
}

async function readStepUpHeader(input: CookiesOrHeadersInput): Promise<string | undefined> {
  const resolved = await Promise.resolve(input);
  if (!resolved) return undefined;
  const pick = (headers: Headers) =>
    headers.get('x-verifik-stepup-proof') ?? headers.get('x-step-up-proof') ?? undefined;
  if (resolved instanceof Headers) {
    return pick(resolved);
  }
  if (typeof Request !== 'undefined' && resolved instanceof Request) {
    return pick(resolved.headers);
  }
  if (typeof resolved === 'object' && 'headers' in resolved && resolved.headers instanceof Headers) {
    return pick(resolved.headers);
  }
  return undefined;
}

/**
 * Enforces that the active user session holds a valid, unexpired step-up verification
 * for `options.action` (either sealed inside the session cookie or passed via
 * `options.proofToken` / `X-Verifik-StepUp-Proof` / `x-step-up-proof` header and verified via ES256 JWKS).
 */
export async function requireStepUp(
  reqOrCookies: CookiesOrHeadersInput,
  options: RequireStepUpOptions
): Promise<StepUpAuthorizedResult> {
  const session = await getServerSession(reqOrCookies, options);
  if (!session) {
    throw new VerifikAccessError(401, 'UNAUTHENTICATED', 'Authentication is required.');
  }

  const headerProof = await readStepUpHeader(reqOrCookies);
  const proofToken = options.proofToken?.trim() || headerProof?.trim();
  const allowSandbox = options.allowSandbox === true;

  if (proofToken) {
    const client = createClientFromConfig(options);
    const claims = await client.verifyStepUpProofToken(proofToken, {
      expectedActionType: options.action,
      expectedSub: session.user.sub,
      allowSandbox,
      ...(options.issuer ? { issuer: options.issuer } : {}),
      ...(options.clockToleranceSeconds !== undefined
        ? { clockToleranceSeconds: options.clockToleranceSeconds }
        : {}),
    });
    const verifiedAt = typeof claims.iat === 'number' ? claims.iat * 1000 : Date.now();
    const expiresAt = typeof claims.exp === 'number' ? claims.exp * 1000 : Date.now() + 300_000;
    if (typeof options.maxAgeSeconds === 'number' && Date.now() - verifiedAt > options.maxAgeSeconds * 1000) {
      throw new VerifikAccessError(
        403,
        'STEP_UP_EXPIRED',
        `Step-Up proof for "${options.action}" has exceeded maxAgeSeconds.`,
        undefined,
        options.action
      );
    }
    const grant: VerifikStepUpGrant = {
      action: claims.action_type,
      amr: Array.isArray(claims.amr) ? claims.amr : [],
      jti: claims.jti,
      verifiedAt,
      expiresAt,
      ...(claims.sandbox === true ? { sandbox: true } : {}),
    };
    return { authorized: true, session, grant };
  }

  const rawGrant = session.stepUp?.[options.action];
  if (rawGrant?.sandbox === true && !allowSandbox) {
    throw new VerifikAccessError(
      403,
      'sandbox_proof_rejected',
      'Sandbox Step-Up proofs are rejected unless allowSandbox: true is explicitly passed.',
      undefined,
      options.action
    );
  }

  const grant = hasValidStepUpGrant(session, options.action, options.maxAgeSeconds, allowSandbox);
  if (!grant) {
    throw new VerifikAccessError(
      403,
      'STEP_UP_REQUIRED',
      `Step-Up verification required for action "${options.action}".`,
      undefined,
      options.action
    );
  }

  return { authorized: true, session, grant };
}
