import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createVerifikAuthHandlers,
  createVerifikMiddleware,
  getServerSession,
  requireStepUp,
  resolveCookieNames,
  sanitizeReturnTo,
  sealCookiePayload,
  serializeCookie,
  unsealCookiePayload,
  verifyCsrfOrigin,
} from '../dist/esm/index.js';

const encoder = new TextEncoder();

function toBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString('base64url');
}

async function createEs256KeyPair(kid = 'test-es256-kid') {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  return {
    privateKey: keyPair.privateKey,
    jwk: {
      kty: 'EC',
      crv: 'P-256',
      x: publicJwk.x,
      y: publicJwk.y,
      kid,
      use: 'sig',
      alg: 'ES256',
    },
  };
}

async function signEs256Jwt(privateKey, header, claims) {
  const encodedHeader = toBase64Url(encoder.encode(JSON.stringify(header)));
  const encodedClaims = toBase64Url(encoder.encode(JSON.stringify(claims)));
  const signingInput = encoder.encode(`${encodedHeader}.${encodedClaims}`);
  const sig = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    signingInput
  );
  return `${encodedHeader}.${encodedClaims}.${toBase64Url(sig)}`;
}

function extractCookiePairs(setCookieHeaders) {
  const map = new Map();
  for (const header of setCookieHeaders) {
    const firstPart = header.split(';')[0];
    const eq = firstPart.indexOf('=');
    if (eq > 0) {
      const name = firstPart.slice(0, eq).trim();
      const val = decodeURIComponent(firstPart.slice(eq + 1).trim());
      if (header.includes('Max-Age=0')) {
        map.delete(name);
      } else {
        map.set(name, val);
      }
    }
  }
  return map;
}

function toCookieHeader(cookieMap) {
  return Array.from(cookieMap.entries())
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('; ');
}

const TEST_SECRET = 'verifik-super-secret-nextjs-session-key-32bytes';

test('sealCookiePayload / unsealCookiePayload enforces AES-GCM integrity, purpose separation, and expiration', async () => {
  const sealed = await sealCookiePayload(
    { sub: 'u_1', exp: Math.floor(Date.now() / 1000) + 300 },
    TEST_SECRET,
    'session'
  );
  assert.match(sealed, /^v1\.[^.]+\.[^.]+$/);

  const unsealed = await unsealCookiePayload(sealed, TEST_SECRET, 'session');
  assert.equal(unsealed?.sub, 'u_1');

  // Wrong purpose rejected (AAD + HKDF domain separation)
  assert.equal(await unsealCookiePayload(sealed, TEST_SECRET, 'tx'), null);

  // Tampered payload rejected
  const parts = sealed.split('.');
  const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -2)}AA`;
  assert.equal(await unsealCookiePayload(tampered, TEST_SECRET, 'session'), null);

  // Expired payload rejected
  const expired = await sealCookiePayload(
    { sub: 'u_1', exp: Math.floor(Date.now() / 1000) - 10 },
    TEST_SECRET,
    'session'
  );
  assert.equal(await unsealCookiePayload(expired, TEST_SECRET, 'session'), null);

  // Weak secret rejected
  await assert.rejects(() => sealCookiePayload({ a: 1 }, 'short', 'session'), /at least 16/);
});

test('resolveCookieNames and serializeCookie enforce __Host- + Secure on HTTPS and safe localhost fallback on HTTP', () => {
  const httpsNames = resolveCookieNames({ redirectUri: 'https://app.example.com/api/auth/callback' });
  assert.equal(httpsNames.sessionCookieName, '__Host-verifik_session');
  assert.equal(httpsNames.transactionCookieName, '__Host-verifik_tx');
  assert.equal(httpsNames.secure, true);

  const httpsCookie = serializeCookie(httpsNames.sessionCookieName, 'sealed_val', {
    secure: httpsNames.secure,
    maxAge: 3600,
  });
  assert.match(httpsCookie, /^__Host-verifik_session=sealed_val;/);
  assert.match(httpsCookie, /\bHttpOnly\b/);
  assert.match(httpsCookie, /\bSecure\b/);
  assert.match(httpsCookie, /\bSameSite=Lax\b/);
  assert.match(httpsCookie, /\bPath=\/;/);
  assert.doesNotMatch(httpsCookie, /\bDomain=/i);

  const httpNames = resolveCookieNames({ redirectUri: 'http://localhost:3000/api/auth/callback' });
  assert.equal(httpNames.sessionCookieName, 'verifik_session');
  assert.equal(httpNames.secure, false);
  const httpCookie = serializeCookie(httpNames.sessionCookieName, 'sealed_val', {
    secure: httpNames.secure,
    maxAge: 3600,
  });
  assert.doesNotMatch(httpCookie, /\bSecure\b/);
  assert.match(httpCookie, /\bHttpOnly\b/);
});

test('sanitizeReturnTo and verifyCsrfOrigin prevent open redirects and cross-origin CSRF', () => {
  const cfg = {
    redirectUri: 'https://app.example.com/api/auth/callback',
    allowedOrigins: ['https://admin.example.com'],
  };
  assert.equal(sanitizeReturnTo('/dashboard?tab=security', cfg), '/dashboard?tab=security');
  assert.equal(sanitizeReturnTo('https://app.example.com/settings', cfg), '/settings');
  assert.equal(sanitizeReturnTo('https://admin.example.com/audit', cfg), 'https://admin.example.com/audit');

  assert.equal(sanitizeReturnTo('//evil.com/phish', cfg), '/');
  assert.equal(sanitizeReturnTo('/\\evil.com/phish', cfg), '/');
  assert.equal(sanitizeReturnTo('https://evil.com', cfg), '/');
  assert.equal(sanitizeReturnTo('https://app.example.com.evil.com', cfg), '/');
  assert.equal(sanitizeReturnTo('javascript:alert(1)', cfg), '/');

  const sameOriginReq = new Request('https://app.example.com/api/auth/logout', {
    method: 'POST',
    headers: { Origin: 'https://app.example.com' },
  });
  assert.equal(verifyCsrfOrigin(sameOriginReq, cfg), true);

  const evilOriginReq = new Request('https://app.example.com/api/auth/logout', {
    method: 'POST',
    headers: { Origin: 'https://evil.com' },
  });
  assert.equal(verifyCsrfOrigin(evilOriginReq, cfg), false);

  const opaqueOriginReq = new Request('https://app.example.com/api/auth/logout', {
    method: 'POST',
    headers: { Origin: 'null' },
  });
  assert.equal(verifyCsrfOrigin(opaqueOriginReq, cfg), false);

  const crossSiteFetchReq = new Request('https://app.example.com/api/auth/logout', {
    method: 'POST',
    headers: { 'Sec-Fetch-Site': 'cross-site' },
  });
  assert.equal(verifyCsrfOrigin(crossSiteFetchReq, cfg), false);
});

test('Full Next.js BFF + Edge Middleware flow: login -> callback -> session -> middleware -> step-up -> refresh -> logout', async () => {
  const { privateKey, jwk } = await createEs256KeyPair('verifik-k1');
  const issuer = 'https://api.verifik.co';
  const clientId = 'client_nextjs_123';

  let lastAuthNonce = '';
  let lastCodeVerifier = '';
  let revokedTokens = [];

  const mockFetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    if (url === `${issuer}/.well-known/jwks.json`) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
    }
    if (url === `${issuer}/oauth2/token`) {
      const params = new URLSearchParams(String(init?.body || ''));
      const grantType = params.get('grant_type');
      const nowSec = Math.floor(Date.now() / 1000);

      if (grantType === 'authorization_code') {
        lastCodeVerifier = params.get('code_verifier') || '';
        const idToken = await signEs256Jwt(
          privateKey,
          { alg: 'ES256', typ: 'JWT', kid: jwk.kid },
          {
            iss: issuer,
            sub: 'user_42',
            aud: clientId,
            nonce: lastAuthNonce,
            email: 'alex@example.com',
            name: 'Alex Example',
            iat: nowSec,
            exp: nowSec + 3600,
          }
        );
        return new Response(
          JSON.stringify({
            access_token: 'at_initial_1',
            refresh_token: 'rt_initial_1',
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 3600,
          }),
          { status: 200 }
        );
      }

      if (grantType === 'refresh_token') {
        assert.equal(params.get('refresh_token'), 'rt_initial_1');
        return new Response(
          JSON.stringify({
            access_token: 'at_refreshed_2',
            refresh_token: 'rt_refreshed_2',
            token_type: 'Bearer',
            expires_in: 7200,
          }),
          { status: 200 }
        );
      }
    }
    if (url === `${issuer}/oauth2/revoke`) {
      const params = new URLSearchParams(String(init?.body || ''));
      revokedTokens.push(params.get('token'));
      return new Response(JSON.stringify({ revoked: true }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const config = {
    baseUrl: issuer,
    clientId,
    redirectUri: 'https://app.example.com/api/auth/callback',
    sessionSecret: TEST_SECRET,
    fetch: mockFetch,
  };

  const { GET, POST } = createVerifikAuthHandlers(config);
  const middleware = createVerifikMiddleware({
    ...config,
    publicRoutes: ['/', '/pricing'],
    protectedRoutes: ['/dashboard', '/admin/*', '/api/private/*'],
    stepUpPath: '/step-up',
    requireStepUpAction: (pathname) => (pathname.startsWith('/admin/') ? 'wire_transfer' : undefined),
  });

  // 1. Public route allowed without session
  const pubRes = await middleware(new Request('https://app.example.com/pricing'));
  assert.equal(pubRes.status, 200);
  assert.equal(pubRes.headers.get('x-middleware-next'), '1');

  // 2. Protected route redirects unauthenticated user safely to login with returnTo
  const unauthRes = await middleware(new Request('https://app.example.com/dashboard?tab=keys'));
  assert.equal(unauthRes.status, 302);
  assert.equal(
    unauthRes.headers.get('location'),
    '/api/auth/login?returnTo=%2Fdashboard%3Ftab%3Dkeys'
  );

  // 3. Login route issues PKCE authorize redirect + sealed __Host-verifik_tx cookie
  const loginRes = await GET(
    new Request('https://app.example.com/api/auth/login?returnTo=%2Fdashboard%3Ftab%3Dkeys')
  );
  assert.equal(loginRes.status, 302);
  const authorizeUrl = new URL(loginRes.headers.get('location'));
  assert.equal(authorizeUrl.origin, issuer);
  assert.equal(authorizeUrl.pathname, '/oauth2/authorize');
  assert.equal(authorizeUrl.searchParams.get('code_challenge_method'), 'S256');
  const state = authorizeUrl.searchParams.get('state');
  lastAuthNonce = authorizeUrl.searchParams.get('nonce');
  assert.ok(state && lastAuthNonce);

  const jar = extractCookiePairs(loginRes.headers.getSetCookie());
  assert.ok(jar.has('__Host-verifik_tx'));

  // 4. Callback rejects tampered state
  const badStateRes = await GET(
    new Request(`https://app.example.com/api/auth/callback?code=c1&state=wrong`, {
      headers: { Cookie: toCookieHeader(jar) },
    })
  );
  assert.equal(badStateRes.status, 400);

  // 5. Valid callback exchanges PKCE code, verifies ES256 ID token, sets __Host-verifik_session, clears tx cookie
  const cbRes = await GET(
    new Request(`https://app.example.com/api/auth/callback?code=auth_code_1&state=${encodeURIComponent(state)}`, {
      headers: { Cookie: toCookieHeader(jar) },
    })
  );
  assert.equal(cbRes.status, 302);
  assert.equal(cbRes.headers.get('location'), '/dashboard?tab=keys');
  assert.ok(lastCodeVerifier.length >= 40);

  const cbSetCookies = cbRes.headers.getSetCookie();
  assert.ok(cbSetCookies.some((c) => c.startsWith('__Host-verifik_tx=;') && c.includes('Max-Age=0')));
  const sessionJar = extractCookiePairs(cbSetCookies);
  assert.ok(sessionJar.has('__Host-verifik_session'));

  // 6. GET /api/auth/session returns public user info without exposing raw tokens
  const sessionRes = await GET(
    new Request('https://app.example.com/api/auth/session', {
      headers: { Cookie: toCookieHeader(sessionJar) },
    })
  );
  assert.equal(sessionRes.status, 200);
  const sessionJson = await sessionRes.json();
  assert.equal(sessionJson.authenticated, true);
  assert.equal(sessionJson.user.sub, 'user_42');
  assert.equal(sessionJson.user.email, 'alex@example.com');
  assert.equal('accessToken' in sessionJson, false);
  assert.equal('refreshToken' in sessionJson, false);

  // 7. getServerSession works with Next 15 Promise<cookies()> store
  const serverSession = await getServerSession(
    Promise.resolve({
      get: (name) => (sessionJar.has(name) ? { name, value: sessionJar.get(name) } : undefined),
    }),
    config
  );
  assert.equal(serverSession?.user.sub, 'user_42');
  assert.equal(serverSession?.accessToken, 'at_initial_1');

  // 8. Middleware allows /dashboard for authenticated user, blocks /admin/transfer until step-up verified
  const dashRes = await middleware(
    new Request('https://app.example.com/dashboard', {
      headers: { Cookie: toCookieHeader(sessionJar) },
    })
  );
  assert.equal(dashRes.status, 200);
  assert.equal(dashRes.headers.get('x-verifik-user-sub'), 'user_42');

  const adminBlocked = await middleware(
    new Request('https://app.example.com/admin/transfer', {
      headers: { Cookie: toCookieHeader(sessionJar) },
    })
  );
  assert.equal(adminBlocked.status, 302);
  assert.equal(
    adminBlocked.headers.get('location'),
    '/step-up?action=wire_transfer&returnTo=%2Fadmin%2Ftransfer'
  );

  // 9. requireStepUp rejects before verification
  await assert.rejects(
    () =>
      requireStepUp(
        new Request('https://app.example.com/admin/transfer', {
          headers: { Cookie: toCookieHeader(sessionJar) },
        }),
        { ...config, action: 'wire_transfer' }
      ),
    (err) => err.code === 'STEP_UP_REQUIRED' && err.status === 403
  );

  // 10. POST /api/auth/step-up/verify rejects cross-origin CSRF, then accepts valid ES256 proof token
  const nowSec = Math.floor(Date.now() / 1000);
  const validProofToken = await signEs256Jwt(
    privateKey,
    { alg: 'ES256', typ: 'verifik.step_up+jwt', kid: jwk.kid },
    {
      iss: issuer,
      typ: 'verifik.step_up+jwt',
      sub: 'user_42',
      jti: 'jti_stepup_1',
      step_up_id: 'ch_123',
      action_type: 'wire_transfer',
      action_hash: 'hash_abc',
      amr: ['webauthn', 'hwk'],
      acr: 'urn:verifik:loa:high',
      iat: nowSec,
      exp: nowSec + 300,
    }
  );

  const csrfRejected = await POST(
    new Request('https://app.example.com/api/auth/step-up/verify', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(sessionJar),
        Origin: 'https://evil.example.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ proofToken: validProofToken, action: 'wire_transfer' }),
    })
  );
  assert.equal(csrfRejected.status, 403);

  // Header-based requireStepUp also verifies ES256 proof directly
  const directStepUp = await requireStepUp(
    new Request('https://app.example.com/api/transfer', {
      headers: {
        Cookie: toCookieHeader(sessionJar),
        'X-Verifik-StepUp-Proof': validProofToken,
      },
    }),
    { ...config, action: 'wire_transfer' }
  );
  assert.equal(directStepUp.authorized, true);
  assert.deepEqual(directStepUp.grant.amr, ['webauthn', 'hwk']);

  const verifyStepUpRes = await POST(
    new Request('https://app.example.com/api/auth/step-up/verify', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(sessionJar),
        Origin: 'https://app.example.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ proofToken: validProofToken, action: 'wire_transfer' }),
    })
  );
  assert.equal(verifyStepUpRes.status, 200);
  const stepUpJson = await verifyStepUpRes.json();
  assert.equal(stepUpJson.verified, true);
  assert.equal(stepUpJson.action, 'wire_transfer');

  const upgradedJar = extractCookiePairs(verifyStepUpRes.headers.getSetCookie());

  // 11. Middleware and requireStepUp now allow /admin/transfer
  const adminAllowed = await middleware(
    new Request('https://app.example.com/admin/transfer', {
      headers: { Cookie: toCookieHeader(upgradedJar) },
    })
  );
  assert.equal(adminAllowed.status, 200);
  assert.equal(adminAllowed.headers.get('x-middleware-next'), '1');

  const sealedStepUp = await requireStepUp(
    new Request('https://app.example.com/admin/transfer', {
      headers: { Cookie: toCookieHeader(upgradedJar) },
    }),
    { ...config, action: 'wire_transfer' }
  );
  assert.equal(sealedStepUp.authorized, true);
  assert.equal(sealedStepUp.grant.action, 'wire_transfer');

  // 12. POST /api/auth/refresh refreshes tokens and preserves stepUp grants
  const refreshRes = await POST(
    new Request('https://app.example.com/api/auth/refresh', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(upgradedJar),
        Origin: 'https://app.example.com',
      },
    })
  );
  assert.equal(refreshRes.status, 200);
  const refreshedJar = extractCookiePairs(refreshRes.headers.getSetCookie());
  const refreshedSession = await getServerSession(toCookieHeader(refreshedJar), config);
  assert.equal(refreshedSession?.accessToken, 'at_refreshed_2');
  assert.ok(refreshedSession?.stepUp?.wire_transfer);

  // 13. POST /api/auth/logout revokes token, clears cookie, and sets Clear-Site-Data
  const logoutRes = await POST(
    new Request('https://app.example.com/api/auth/logout', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(refreshedJar),
        Origin: 'https://app.example.com',
      },
    })
  );
  assert.equal(logoutRes.status, 200);
  assert.equal(logoutRes.headers.get('clear-site-data'), '"cookies"');
  assert.ok(revokedTokens.includes('rt_refreshed_2'));
  assert.ok(
    logoutRes.headers
      .getSetCookie()
      .some((c) => c.startsWith('__Host-verifik_session=;') && c.includes('Max-Age=0'))
  );

  // 14. Middleware returns 401 JSON for unauthenticated /api/private requests
  const apiUnauth = await middleware(new Request('https://app.example.com/api/private/balance'));
  assert.equal(apiUnauth.status, 401);
  assert.equal((await apiUnauth.json()).error, 'unauthenticated');

  // 15. Step-up verify rejects proof minted for a different subject (account-mixing protection)
  const foreignProof = await signEs256Jwt(
    privateKey,
    { alg: 'ES256', typ: 'verifik.step_up+jwt', kid: jwk.kid },
    {
      iss: issuer,
      typ: 'verifik.step_up+jwt',
      sub: 'user_attacker_999',
      jti: 'jti_foreign_1',
      step_up_id: 'ch_foreign',
      action_type: 'wire_transfer',
      action_hash: 'hash_abc',
      amr: ['otp'],
      acr: 'urn:verifik:loa:high',
      iat: nowSec,
      exp: nowSec + 300,
    }
  );
  const foreignRes = await POST(
    new Request('https://app.example.com/api/auth/step-up/verify', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(sessionJar),
        Origin: 'https://app.example.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ proofToken: foreignProof, action: 'wire_transfer' }),
    })
  );
  assert.equal(foreignRes.status, 403);

  // 16. Sandbox Step-Up proofs (sandbox: true) are rejected by default (403 sandbox_proof_rejected)
  //     and accepted only when allowSandbox: true is explicitly passed
  const sandboxProof = await signEs256Jwt(
    privateKey,
    { alg: 'ES256', typ: 'verifik.step_up+jwt', kid: jwk.kid },
    {
      iss: issuer,
      typ: 'verifik.step_up+jwt',
      sub: 'user_42',
      jti: 'jti_sandbox_1',
      step_up_id: 'ch_sandbox_1',
      action_type: 'wire_transfer',
      action_hash: 'hash_abc',
      amr: ['face_liveness'],
      acr: 'urn:verifik:loa:high',
      sandbox: true,
      iat: nowSec,
      exp: nowSec + 300,
    }
  );

  await assert.rejects(
    () =>
      requireStepUp(
        new Request('https://app.example.com/api/transfer', {
          headers: {
            Cookie: toCookieHeader(sessionJar),
            'x-step-up-proof': sandboxProof,
          },
        }),
        { ...config, action: 'wire_transfer' }
      ),
    (err) => err.status === 403 && err.code === 'sandbox_proof_rejected'
  );

  const allowedSandbox = await requireStepUp(
    new Request('https://app.example.com/api/transfer', {
      headers: {
        Cookie: toCookieHeader(sessionJar),
        'x-step-up-proof': sandboxProof,
      },
    }),
    { ...config, action: 'wire_transfer', allowSandbox: true }
  );
  assert.equal(allowedSandbox.authorized, true);
  assert.equal(allowedSandbox.grant.sandbox, true);

  const rejectedHandlerSandbox = await POST(
    new Request('https://app.example.com/api/auth/step-up/verify', {
      method: 'POST',
      headers: {
        Cookie: toCookieHeader(sessionJar),
        Origin: 'https://app.example.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ proofToken: sandboxProof, action: 'wire_transfer' }),
    })
  );
  assert.equal(rejectedHandlerSandbox.status, 403);
  assert.equal((await rejectedHandlerSandbox.json()).error, 'sandbox_proof_rejected');
});

test('CJS entrypoint exports all Next.js BFF and Middleware helpers', async () => {
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const cjs = req('../dist/cjs/index.js');
  assert.equal(typeof cjs.createVerifikAuthHandlers, 'function');
  assert.equal(typeof cjs.createVerifikMiddleware, 'function');
  assert.equal(typeof cjs.getServerSession, 'function');
  assert.equal(typeof cjs.requireStepUp, 'function');
});
