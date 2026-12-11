import { VerifikAccessError } from '@verifik/access';
import { readCookieValue, resolveCookieNames, serializeCookie } from './cookies.js';
import { sealCookiePayload, timingSafeEqualStrings, unsealCookiePayload, fromBase64Url } from './crypto.js';
import { sanitizeReturnTo, verifyCsrfOrigin } from './origin.js';
import {
  clearSessionCookiesHeaders,
  createClientFromConfig,
  getCandidateCookieNames,
  getServerSession,
  sealSessionCookie,
  toPublicSession,
} from './session.js';
import type {
  VerifikAuthRouteHandlers,
  VerifikNextJsConfig,
  VerifikSession,
  VerifikTransactionState,
  VerifikUserClaims,
} from './types.js';

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Array<[string, string]>
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
  });
  if (extraHeaders) {
    for (const [k, v] of extraHeaders) {
      headers.append(k, v);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function redirectResponse(
  location: string,
  cookies: string[] = [],
  status = 302
): Response {
  const headers = new Headers({
    Location: location,
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
  });
  for (const cookie of cookies) {
    headers.append('Set-Cookie', cookie);
  }
  return new Response(null, { status, headers });
}

async function resolveRouteAction(request: Request, config: VerifikNextJsConfig, context?: unknown): Promise<string> {
  const ctx = context as { params?: Promise<{ verifik?: string[] }> | { verifik?: string[] } } | undefined;
  if (ctx?.params) {
    const resolved = await Promise.resolve(ctx.params);
    if (Array.isArray(resolved?.verifik) && resolved.verifik.length > 0) {
      return resolved.verifik.join('/').replace(/^\/+|\/+$/g, '');
    }
  }
  const basePath = (config.authBasePath || '/api/auth').replace(/\/+$/, '');
  const pathname = new URL(request.url).pathname;
  if (pathname.startsWith(`${basePath}/`)) {
    return pathname.slice(basePath.length + 1).replace(/\/+$/g, '');
  }
  return pathname.replace(/^\/+|\/+$/g, '');
}

async function handleLogin(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  const url = new URL(request.url);
  const rawReturnTo = url.searchParams.get('returnTo') ?? url.searchParams.get('redirect');
  const returnTo = sanitizeReturnTo(rawReturnTo, config, request, '/');

  const client = createClientFromConfig(config);
  const auth = await client.createAuthorizeUrl({
    saveTransaction: false,
    scope: url.searchParams.get('scope') ?? config.scope,
    prompt: url.searchParams.get('prompt') ?? undefined,
    loginHint: url.searchParams.get('login_hint') ?? undefined,
    acrValues: url.searchParams.get('acr_values') ?? undefined,
  });

  const txMaxAge = config.transactionMaxAgeSeconds ?? 600;
  const txPayload: VerifikTransactionState = {
    codeVerifier: auth.codeVerifier,
    state: auth.state,
    nonce: auth.nonce,
    returnTo,
    exp: Math.floor(Date.now() / 1000) + txMaxAge,
  };

  const { transactionCookieName, secure } = resolveCookieNames(config, request);
  const sealedTx = await sealCookiePayload(txPayload, config.sessionSecret, 'tx');
  const txCookie = serializeCookie(transactionCookieName, sealedTx, {
    httpOnly: true,
    secure,
    sameSite: 'Lax',
    path: '/',
    maxAge: txMaxAge,
  });

  return redirectResponse(auth.url, [txCookie]);
}

async function handleCallback(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  const url = new URL(request.url);
  const { transactionCookieName, secure } = resolveCookieNames(config, request);
  const clearTxCookie = serializeCookie(transactionCookieName, '', {
    httpOnly: true,
    secure,
    sameSite: 'Lax',
    path: '/',
    maxAge: 0,
  });

  const oauthError = url.searchParams.get('error');
  if (oauthError) {
    return jsonResponse(
      {
        error: oauthError,
        error_description: url.searchParams.get('error_description') || oauthError,
      },
      400,
      [['Set-Cookie', clearTxCookie]]
    );
  }

  const code = url.searchParams.get('code')?.trim() || '';
  const state = url.searchParams.get('state')?.trim() || '';
  if (!code || !state) {
    return jsonResponse(
      { error: 'invalid_callback', message: 'Missing code or state parameter.' },
      400,
      [['Set-Cookie', clearTxCookie]]
    );
  }

  const txCookieValue = await readCookieValue(request, getCandidateCookieNames('tx', config, request));
  const tx = await unsealCookiePayload<VerifikTransactionState>(txCookieValue, config.sessionSecret, 'tx');
  if (!tx || !timingSafeEqualStrings(state, tx.state)) {
    return jsonResponse(
      { error: 'state_mismatch', message: 'PKCE transaction cookie is missing, expired, or invalid.' },
      400,
      [['Set-Cookie', clearTxCookie]]
    );
  }

  const client = createClientFromConfig(config);
  const tokens = await client.exchangeCode({
    code,
    codeVerifier: tx.codeVerifier,
    redirectUri: config.redirectUri,
  });

  let user: VerifikUserClaims | null = null;
  if (tokens.id_token && !config.skipIdTokenVerification) {
    const claims = await client.verifyIdToken(tokens.id_token, {
      nonce: tx.nonce,
      audience: config.clientId,
      ...(config.issuer ? { issuer: config.issuer } : {}),
      ...(config.clockToleranceSeconds !== undefined
        ? { clockToleranceSeconds: config.clockToleranceSeconds }
        : {}),
    });
    user = { ...claims };
  }

  if (!user) {
    try {
      const info = await client.getUserInfo(tokens.access_token);
      user = { ...info };
    } catch (err) {
      if (tokens.id_token && config.skipIdTokenVerification) {
        const parts = tokens.id_token.split('.');
        if (parts.length === 3) {
          const decodedText = new TextDecoder().decode(fromBase64Url(parts[1]));
          const decoded = JSON.parse(decodedText) as VerifikUserClaims;
          user = decoded;
        }
      }
      if (!user) {
        throw err;
      }
    }
  }

  if (!user) {
    throw new VerifikAccessError(401, 'USER_INFO_UNAVAILABLE', 'Unable to resolve authenticated user claims.');
  }

  const now = Date.now();
  const lifetimeSec = tokens.expires_in ?? config.sessionMaxAgeSeconds ?? 3600;
  const session: VerifikSession = {
    user,
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token,
    idToken: tokens.id_token,
    tokenType: tokens.token_type || 'Bearer',
    scope: tokens.scope,
    issuedAt: now,
    expiresAt: now + lifetimeSec * 1000,
    stepUp: {},
  };

  const sessionCookie = await sealSessionCookie(session, config, request);
  const safeTarget = sanitizeReturnTo(tx.returnTo, config, request, '/');
  return redirectResponse(safeTarget, [clearTxCookie, sessionCookie]);
}

async function handleSession(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  const session = await getServerSession(request, config);
  return jsonResponse(toPublicSession(session), 200);
}

async function handleRefresh(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  if (!verifyCsrfOrigin(request, config)) {
    return jsonResponse({ error: 'csrf_origin_rejected', message: 'Invalid request origin.' }, 403);
  }

  const session = await getServerSession(request, config);
  if (!session) {
    return jsonResponse({ error: 'unauthenticated', message: 'No active session.' }, 401);
  }
  if (!session.refreshToken) {
    return jsonResponse({ error: 'missing_refresh_token', message: 'Session does not contain a refresh token.' }, 400);
  }

  const client = createClientFromConfig(config);
  const tokens = await client.refreshTokens(session.refreshToken, { persistTokens: false });

  let user = session.user;
  if (tokens.id_token && !config.skipIdTokenVerification) {
    const claims = await client.verifyIdToken(tokens.id_token, {
      audience: config.clientId,
      ...(config.issuer ? { issuer: config.issuer } : {}),
      ...(config.clockToleranceSeconds !== undefined
        ? { clockToleranceSeconds: config.clockToleranceSeconds }
        : {}),
    });
    user = { ...user, ...claims };
  }

  const now = Date.now();
  const lifetimeSec = tokens.expires_in ?? config.sessionMaxAgeSeconds ?? 3600;
  const updated: VerifikSession = {
    ...session,
    user,
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token ?? session.refreshToken,
    idToken: tokens.id_token ?? session.idToken,
    tokenType: tokens.token_type || session.tokenType,
    scope: tokens.scope ?? session.scope,
    expiresAt: now + lifetimeSec * 1000,
  };

  const sessionCookie = await sealSessionCookie(updated, config, request);
  return jsonResponse(toPublicSession(updated), 200, [['Set-Cookie', sessionCookie]]);
}

async function handleLogout(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  if (request.method === 'POST' && !verifyCsrfOrigin(request, config)) {
    return jsonResponse({ error: 'csrf_origin_rejected', message: 'Invalid request origin.' }, 403);
  }

  const session = await getServerSession(request, config);
  if (session) {
    const client = createClientFromConfig(config);
    const tokenToRevoke = session.refreshToken || session.accessToken;
    if (tokenToRevoke) {
      await client
        .revokeToken(tokenToRevoke, session.refreshToken ? 'refresh_token' : 'access_token')
        .catch(() => undefined);
    }
  }

  const clearHeaders = clearSessionCookiesHeaders(config, request);
  const url = new URL(request.url);
  const returnTo = sanitizeReturnTo(
    url.searchParams.get('returnTo') ?? config.postLogoutRedirectUri,
    config,
    request,
    '/'
  );

  if (request.method === 'GET') {
    return redirectResponse(returnTo, clearHeaders);
  }

  const headers: Array<[string, string]> = clearHeaders.map((c) => ['Set-Cookie', c]);
  headers.push(['Clear-Site-Data', '"cookies"']);
  return jsonResponse({ ok: true, loggedOut: true, returnTo }, 200, headers);
}

async function handleStepUpVerify(request: Request, config: VerifikNextJsConfig): Promise<Response> {
  if (!verifyCsrfOrigin(request, config)) {
    return jsonResponse({ error: 'csrf_origin_rejected', message: 'Invalid request origin.' }, 403);
  }

  const session = await getServerSession(request, config);
  if (!session) {
    return jsonResponse({ error: 'unauthenticated', message: 'Active session is required.' }, 401);
  }

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: 'invalid_json', message: 'Request body must be valid JSON.' }, 400);
  }

  const proofToken = typeof body.proofToken === 'string' ? body.proofToken.trim() : '';
  const action = typeof body.action === 'string' ? body.action.trim() : undefined;
  const actionMetadata =
    body.actionMetadata && typeof body.actionMetadata === 'object'
      ? (body.actionMetadata as Record<string, unknown>)
      : undefined;

  if (!proofToken) {
    return jsonResponse({ error: 'missing_proof_token', message: 'proofToken is required.' }, 400);
  }

  const client = createClientFromConfig(config);
  const claims = await client.verifyStepUpProofToken(proofToken, {
    expectedSub: session.user.sub,
    expectedActionType: action,
    expectedActionMetadata: actionMetadata,
    allowSandbox: config.allowSandbox === true,
    ...(config.issuer ? { issuer: config.issuer } : {}),
    ...(config.clockToleranceSeconds !== undefined
      ? { clockToleranceSeconds: config.clockToleranceSeconds }
      : {}),
  });

  const verifiedAt = typeof claims.iat === 'number' ? claims.iat * 1000 : Date.now();
  const expiresAt = typeof claims.exp === 'number' ? claims.exp * 1000 : Date.now() + 300_000;
  const updated: VerifikSession = {
    ...session,
    stepUp: {
      ...(session.stepUp ?? {}),
      [claims.action_type]: {
        action: claims.action_type,
        amr: Array.isArray(claims.amr) ? claims.amr : [],
        jti: claims.jti,
        verifiedAt,
        expiresAt,
        ...(claims.sandbox === true ? { sandbox: true } : {}),
      },
    },
  };

  const sessionCookie = await sealSessionCookie(updated, config, request);
  return jsonResponse(
    {
      verified: true,
      action: claims.action_type,
      amr: claims.amr,
      acr: claims.acr,
      sandbox: claims.sandbox === true,
      expiresAt,
      session: toPublicSession(updated),
    },
    200,
    [['Set-Cookie', sessionCookie]]
  );
}

function handleError(err: unknown): Response {
  if (err instanceof VerifikAccessError) {
    return jsonResponse(
      {
        error: err.code,
        message: err.message,
        ...(err.actionType ? { action_type: err.actionType } : {}),
        details: err.details,
      },
      err.status >= 400 && err.status < 600 ? err.status : 500
    );
  }
  const message = err instanceof Error ? err.message : 'Unexpected authentication error';
  return jsonResponse({ error: 'internal_error', message }, 500);
}

/**
 * Creates Next.js App Router Route Handlers (`GET`, `POST`, `handlers`) for
 * `/api/auth/[...verifik]` supporting `login`, `callback`, `session`, `refresh`,
 * `logout`, and `step-up/verify`.
 */
export function createVerifikAuthHandlers(config: VerifikNextJsConfig): VerifikAuthRouteHandlers {
  const GET = async (request: Request, context?: unknown): Promise<Response> => {
    try {
      const action = await resolveRouteAction(request, config, context);
      switch (action) {
        case 'login':
          return await handleLogin(request, config);
        case 'callback':
          return await handleCallback(request, config);
        case 'session':
          return await handleSession(request, config);
        case 'logout':
          return await handleLogout(request, config);
        default:
          return jsonResponse({ error: 'not_found', message: `Unknown auth route: ${action}` }, 404);
      }
    } catch (err) {
      return handleError(err);
    }
  };

  const POST = async (request: Request, context?: unknown): Promise<Response> => {
    try {
      const action = await resolveRouteAction(request, config, context);
      switch (action) {
        case 'refresh':
          return await handleRefresh(request, config);
        case 'logout':
          return await handleLogout(request, config);
        case 'step-up/verify':
          return await handleStepUpVerify(request, config);
        default:
          return jsonResponse({ error: 'not_found', message: `Unknown auth route: ${action}` }, 404);
      }
    } catch (err) {
      return handleError(err);
    }
  };

  return {
    GET,
    POST,
    handlers: { GET, POST },
  };
}
