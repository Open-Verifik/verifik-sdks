import { readCookieValue } from './cookies.js';
import { unsealCookiePayload } from './crypto.js';
import { sanitizeReturnTo } from './origin.js';
import {
  createClientFromConfig,
  getCandidateCookieNames,
  hasValidStepUpGrant,
  sealSessionCookie,
} from './session.js';
import type { RoutePattern, VerifikMiddlewareConfig, VerifikSession } from './types.js';

function matchRoutePattern(pathname: string, pattern: RoutePattern): boolean {
  if (pattern instanceof RegExp) {
    return pattern.test(pathname);
  }
  const trimmed = pattern.trim();
  if (!trimmed) return false;
  if (trimmed.endsWith('/*')) {
    const prefix = trimmed.slice(0, -1);
    return pathname === trimmed.slice(0, -2) || pathname.startsWith(prefix);
  }
  if (trimmed.endsWith('*')) {
    return pathname.startsWith(trimmed.slice(0, -1));
  }
  return pathname === trimmed;
}

function matchesAny(pathname: string, patterns?: RoutePattern[]): boolean {
  if (!patterns || patterns.length === 0) return false;
  return patterns.some((p) => matchRoutePattern(pathname, p));
}

function wantsJsonResponse(request: Request, pathname: string, mode: VerifikMiddlewareConfig['unauthorizedMode']): boolean {
  if (mode === 'json') return true;
  if (mode === 'redirect') return false;
  if (pathname.startsWith('/api/')) return true;
  const accept = request.headers.get('accept')?.toLowerCase() ?? '';
  return accept.includes('application/json') && !accept.includes('text/html');
}

function nextResponse(extraHeaders?: Record<string, string>): Response {
  const headers = new Headers({
    'x-middleware-next': '1',
    ...(extraHeaders ?? {}),
  });
  return new Response(null, { status: 200, headers });
}

function jsonErrorResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function redirectResponse(location: string): Response {
  return new Response(null, {
    status: 302,
    headers: {
      Location: location,
      'Cache-Control': 'no-store',
    },
  });
}

/**
 * Creates a Web Standard Edge Middleware function compatible with Next.js 14/15
 * (`export const middleware = createVerifikMiddleware(...)`).
 */
export function createVerifikMiddleware(
  config: VerifikMiddlewareConfig
): (request: Request) => Promise<Response> {
  const authBasePath = (config.authBasePath || '/api/auth').replace(/\/+$/, '');
  const loginPath = config.loginPath || `${authBasePath}/login`;

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const pathname = url.pathname;

    // Auth endpoints must always remain reachable to avoid redirect loops.
    if (pathname === authBasePath || pathname.startsWith(`${authBasePath}/`)) {
      return nextResponse();
    }

    if (matchesAny(pathname, config.publicRoutes)) {
      return nextResponse();
    }

    if (config.protectedRoutes && config.protectedRoutes.length > 0 && !matchesAny(pathname, config.protectedRoutes)) {
      return nextResponse();
    }

    const rawCookie = await readCookieValue(request, getCandidateCookieNames('session', config, request));
    let session = await unsealCookiePayload<VerifikSession>(rawCookie, config.sessionSecret, 'session');
    let refreshedSetCookie: string | undefined;

    if (session && typeof session.expiresAt === 'number' && session.expiresAt <= Date.now()) {
      if (config.autoRefresh && session.refreshToken) {
        try {
          const client = createClientFromConfig(config);
          const tokens = await client.refreshTokens(session.refreshToken, { persistTokens: false });
          const now = Date.now();
          session = {
            ...session,
            accessToken: tokens.access_token,
            refreshToken: tokens.refresh_token ?? session.refreshToken,
            idToken: tokens.id_token ?? session.idToken,
            expiresAt: now + (tokens.expires_in ?? config.sessionMaxAgeSeconds ?? 3600) * 1000,
          };
          refreshedSetCookie = await sealSessionCookie(session, config, request);
        } catch {
          session = null;
        }
      } else {
        session = null;
      }
    }

    const safeReturnPath = sanitizeReturnTo(`${pathname}${url.search}`, config, request, '/');
    const returnJson = wantsJsonResponse(request, pathname, config.unauthorizedMode ?? 'auto');

    if (!session || !session.user?.sub) {
      if (returnJson) {
        return jsonErrorResponse({ error: 'unauthenticated', message: 'Authentication required.' }, 401);
      }
      const loginTarget = new URL(loginPath, url.origin);
      loginTarget.searchParams.set('returnTo', safeReturnPath);
      const safeLocation =
        loginTarget.origin === url.origin
          ? `${loginTarget.pathname}${loginTarget.search}`
          : loginTarget.toString();
      return redirectResponse(safeLocation);
    }

    const requiredAction =
      typeof config.requireStepUpAction === 'function'
        ? config.requireStepUpAction(pathname, request)
        : config.requireStepUpAction;

    if (requiredAction) {
      const grant = hasValidStepUpGrant(
        session,
        requiredAction,
        config.stepUpMaxAgeSeconds,
        config.allowSandbox === true
      );
      if (!grant) {
        if (returnJson || !config.stepUpPath) {
          return jsonErrorResponse(
            {
              error: 'step_up_required',
              action: requiredAction,
              message: `Step-Up verification required for action "${requiredAction}".`,
            },
            403
          );
        }
        const stepUpTarget = new URL(config.stepUpPath, url.origin);
        stepUpTarget.searchParams.set('action', requiredAction);
        stepUpTarget.searchParams.set('returnTo', safeReturnPath);
        const safeStepUpLoc =
          stepUpTarget.origin === url.origin
            ? `${stepUpTarget.pathname}${stepUpTarget.search}`
            : stepUpTarget.toString();
        return redirectResponse(safeStepUpLoc);
      }
    }

    return nextResponse({
      'x-verifik-user-sub': session.user.sub,
      ...(refreshedSetCookie ? { 'set-cookie': refreshedSetCookie } : {}),
    });
  };
}
