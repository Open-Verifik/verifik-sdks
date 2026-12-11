import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERIFIK_ACCESS_CONFIG,
  VerifikAccessService,
  isTrustedVerifikApiRequest,
  provideVerifikAccess,
  runInVerifikInjectionContext,
  verifikAuthGuard,
  verifikAuthInterceptor,
  verifikStepUpGuard,
} from '../dist/esm/node-entry.js';

const encoder = new TextEncoder();

function toBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString('base64url');
}

async function createEs256KeyPair(kid = 'ng-kid-1') {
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
  const h = toBase64Url(encoder.encode(JSON.stringify(header)));
  const c = toBase64Url(encoder.encode(JSON.stringify(claims)));
  const sig = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    encoder.encode(`${h}.${c}`)
  );
  return `${h}.${c}.${toBase64Url(sig)}`;
}

function makeMockRequest(url, initialHeaders = {}) {
  const map = new Map(Object.entries(initialHeaders).map(([k, v]) => [k.toLowerCase(), v]));
  const makeHeaders = (m) => ({
    has: (name) => m.has(name.toLowerCase()),
    get: (name) => m.get(name.toLowerCase()) ?? null,
    set: (name, value) => {
      const next = new Map(m);
      next.set(name.toLowerCase(), value);
      return makeHeaders(next);
    },
  });
  const createReq = (headersMap) => ({
    url,
    method: 'GET',
    headers: makeHeaders(headersMap),
    clone: (update) => {
      if (update?.headers) {
        return {
          url,
          method: 'GET',
          headers: update.headers,
          clone: (u) => createReq(headersMap).clone(u),
        };
      }
      return createReq(headersMap);
    },
  });
  return createReq(map);
}

test('isTrustedVerifikApiRequest enforces strict validateOrigin and rejects spoofing/downgrades', () => {
  const cfg = {
    baseUrl: 'https://api.verifik.co',
    apiOrigins: ['https://api.verifik.co', 'https://gateway.example.com:8443'],
  };

  assert.equal(isTrustedVerifikApiRequest('https://api.verifik.co/v3/auth/sessions', cfg), true);
  assert.equal(isTrustedVerifikApiRequest('https://gateway.example.com:8443/api/data', cfg), true);
  assert.equal(isTrustedVerifikApiRequest('/v3/auth/sessions', cfg), true);

  assert.equal(isTrustedVerifikApiRequest('https://api.verifik.co.evil.com/v3', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('http://api.verifik.co/v3/auth/sessions', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('https://gateway.example.com/api/data', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('https://third-party.example.com/collect', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('//evil.com/v3', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('/\\evil.com/v3', cfg), false);
  assert.equal(isTrustedVerifikApiRequest('javascript:alert(1)', cfg), false);
});

test('VerifikAccessService signals, guards, and verifikAuthInterceptor work end-to-end', async () => {
  const { privateKey, jwk } = await createEs256KeyPair();
  const baseUrl = 'https://api.verifik.co';
  const clientId = 'client_ng_1';
  let currentNonce = '';

  const mockFetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input.url;
    const method = (init?.method || 'GET').toUpperCase();

    if (url === `${baseUrl}/.well-known/jwks.json`) {
      return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
    }
    if (url === `${baseUrl}/oauth2/token`) {
      const nowSec = Math.floor(Date.now() / 1000);
      const idToken = await signEs256Jwt(
        privateKey,
        { alg: 'ES256', typ: 'JWT', kid: jwk.kid },
        {
          iss: baseUrl,
          sub: 'usr_ng_1',
          aud: clientId,
          nonce: currentNonce,
          email: 'pat@example.com',
          iat: nowSec,
          exp: nowSec + 3600,
        }
      );
      return new Response(
        JSON.stringify({
          access_token: 'at_ng_secret_token',
          refresh_token: 'rt_ng_1',
          id_token: idToken,
          token_type: 'Bearer',
          expires_in: 3600,
        }),
        { status: 200 }
      );
    }
    if (url === `${baseUrl}/oauth2/revoke`) {
      return new Response(JSON.stringify({ revoked: true }), { status: 200 });
    }
    if (url === `${baseUrl}/v3/auth/step-up/self` && method === 'POST') {
      const body = JSON.parse(String(init?.body || '{}'));
      return new Response(
        JSON.stringify({
          data: {
            challengeId: 'ch_self_ng',
            status: 'pending',
            projectId: 'proj_ng',
            actionType: body.action_type,
            actionHash: 'hash_self_ng',
            allowedMethods: body.methods || ['totp'],
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            challengeUrl: 'https://access.verifik.co/step-up/ch_self_ng',
          },
        }),
        { status: 201 }
      );
    }
    if (url === `${baseUrl}/v3/auth/step-up/ch_ng_1/complete` && method === 'POST') {
      return new Response(
        JSON.stringify({
          data: {
            completed: true,
            challengeId: 'ch_ng_1',
            verifiedMethod: 'totp',
            actionType: 'export_keys',
            actionHash: 'hash_exp',
            amr: ['otp'],
            acr: 'urn:verifik:loa:high',
            proofToken: 'proof_ng_jwt',
            returnUrl: '/keys',
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
          },
        }),
        { status: 200 }
      );
    }
    if (url.startsWith(`${baseUrl}/v3/auth/sessions`) && method === 'GET') {
      return new Response(
        JSON.stringify({
          data: [
            { _id: 's_ng_1', status: 'active', amr: ['pwd'], acr: '1', isCurrent: true },
            { _id: 's_ng_2', status: 'active', amr: ['pwd'], acr: '1', isCurrent: false },
          ],
          total: 2,
          limit: 20,
          page: 1,
          pages: 1,
        }),
        { status: 200 }
      );
    }
    if (url === `${baseUrl}/v3/auth/sessions/s_ng_2/revoke` && method === 'POST') {
      return new Response(JSON.stringify({ data: { _id: 's_ng_2', status: 'revoked' } }), { status: 200 });
    }
    if (url === `${baseUrl}/v3/auth/sessions/revoke-all` && method === 'POST') {
      const body = JSON.parse(String(init?.body || '{}'));
      assert.equal(init?.headers?.['x-step-up-proof'], 'proof_ng_revoke');
      assert.equal(body.stepUpProof, 'proof_ng_revoke');
      return new Response(JSON.stringify({ data: { revokedCount: 1 } }), { status: 200 });
    }
    if (url === `${baseUrl}/v3/auth/passkeys/pk_ng_1` && method === 'DELETE') {
      const body = JSON.parse(String(init?.body || '{}'));
      assert.equal(init?.headers?.['x-step-up-proof'], 'proof_ng_del');
      assert.equal(body.stepUpProof, 'proof_ng_del');
      return new Response(JSON.stringify({ data: { _id: 'pk_ng_1', status: 'revoked' } }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${method} ${url}`);
  };

  const config = {
    baseUrl,
    clientId,
    redirectUri: 'https://ng.example.com/callback',
    apiOrigins: ['https://api.verifik.co'],
    loginRedirectRoute: '/login',
    stepUpRedirectRoute: '/step-up',
    autoLoadSession: false,
    fetch: mockFetch,
  };

  const providers = provideVerifikAccess(config);
  assert.ok(providers.some((p) => 'useValue' in p && p.useValue === config));
  assert.ok(VERIFIK_ACCESS_CONFIG._desc.includes('VERIFIK_ACCESS_CONFIG'));

  const mockRouter = {
    createUrlTree(commands, extras) {
      const qp = extras?.queryParams
        ? `?${new URLSearchParams(extras.queryParams).toString()}`
        : '';
      return { toString: () => `${commands.join('/')}${qp}` };
    },
  };

  // Instantiate service via providers inside injection context
  const routerToken = Symbol.for('verifik.angular.router');
  const service = new VerifikAccessService(config);

  const contextProviders = [
    [VERIFIK_ACCESS_CONFIG, config],
    [VerifikAccessService, service],
    [routerToken, mockRouter],
  ];

  // 1. Unauthenticated guards redirect cleanly
  runInVerifikInjectionContext(contextProviders, () => {
    assert.equal(service.isAuthenticated(), false);
    const guardResult = verifikAuthGuard({}, { url: '/console' });
    assert.equal(guardResult.toString(), '/login?returnUrl=%2Fconsole');

    const stepUpGuardFn = verifikStepUpGuard('export_keys');
    const stepUpBeforeAuth = stepUpGuardFn({}, { url: '/keys' });
    assert.equal(stepUpBeforeAuth.toString(), '/login?returnUrl=%2Fkeys');
  });

  // 2. PKCE login + callback updates signals
  const authRes = await service.login();
  currentNonce = authRes.nonce;
  await service.handleCallback(
    `https://ng.example.com/callback?code=ng_code_1&state=${encodeURIComponent(authRes.state)}`
  );
  assert.equal(service.isAuthenticated(), true);
  assert.equal(service.user()?.sub, 'usr_ng_1');
  assert.equal(service.getAccessTokenSync(), 'at_ng_secret_token');

  // 3. verifikAuthGuard allows, verifikStepUpGuard redirects to /step-up until verified
  runInVerifikInjectionContext(contextProviders, () => {
    assert.equal(verifikAuthGuard({}, { url: '/console' }), true);
    const stepUpFn = verifikStepUpGuard('export_keys');
    assert.equal(stepUpFn({}, { url: '/keys' }).toString(), '/step-up?action=export_keys&returnUrl=%2Fkeys');
  });

  // 4. verifikAuthInterceptor attaches Bearer ONLY to allowed origins
  runInVerifikInjectionContext(contextProviders, () => {
    let seenHeaders = null;
    verifikAuthInterceptor(makeMockRequest('https://api.verifik.co/v3/auth/sessions'), (req) => {
      seenHeaders = req.headers;
    });
    assert.equal(seenHeaders.get('Authorization'), 'Bearer at_ng_secret_token');

    let untrustedHeaders = null;
    verifikAuthInterceptor(makeMockRequest('https://attacker.example.com/exfil'), (req) => {
      untrustedHeaders = req.headers;
    });
    assert.equal(untrustedHeaders.get('Authorization'), null);

    let spoofedHeaders = null;
    verifikAuthInterceptor(makeMockRequest('https://api.verifik.co.attacker.example/v3'), (req) => {
      spoofedHeaders = req.headers;
    });
    assert.equal(spoofedHeaders.get('Authorization'), null);

    let existingAuthHeaders = null;
    verifikAuthInterceptor(
      makeMockRequest('https://api.verifik.co/v3/auth/sessions', { Authorization: 'Bearer custom' }),
      (req) => {
        existingAuthHeaders = req.headers;
      }
    );
    assert.equal(existingAuthHeaders.get('Authorization'), 'Bearer custom');
  });

  // 5. triggerStepUp unlocks verifikStepUpGuard
  await service.triggerStepUp({
    challengeId: 'ch_ng_1',
    payload: { method: 'totp', code: '123456' },
  });
  assert.equal(service.hasVerifiedStepUp('export_keys'), true);

  runInVerifikInjectionContext(contextProviders, () => {
    assert.equal(verifikStepUpGuard('export_keys')({}, { url: '/keys' }), true);
  });

  // 6. Self-service challenge creation + Sessions/Passkeys stepUpProof forwarding
  const selfCh = await service.createSelfChallenge('account.sessions.revoke_all');
  assert.equal(selfCh.challengeId, 'ch_self_ng');
  assert.equal(selfCh.actionType, 'account.sessions.revoke_all');

  await service.listSessions();
  assert.equal(service.sessions().length, 2);
  await service.revokeSession('s_ng_2');
  assert.equal(service.sessions().length, 1);
  const revokeAllNg = await service.revokeAllSessions({
    excludeCurrent: true,
    stepUpProof: 'proof_ng_revoke',
  });
  assert.equal(revokeAllNg.revokedCount, 1);
  const deletedNgPk = await service.deletePasskey('pk_ng_1', { stepUpProof: 'proof_ng_del' });
  assert.equal(deletedNgPk.status, 'revoked');

  // 7. Logout clears signals & token
  await service.logout();
  assert.equal(service.isAuthenticated(), false);
  assert.equal(service.user(), null);
  assert.equal(service.getAccessTokenSync(), null);
  assert.equal(service.hasVerifiedStepUp('export_keys'), false);

  // 8. provideVerifikAccess factory resolves VerifikAccessService cleanly inside injection context
  runInVerifikInjectionContext(providers, () => {
    const resolved = verifikAuthGuard({}, { url: '/console' });
    assert.equal(resolved, false);
  });
});

test('CJS entrypoint exports all Angular providers, service, guards, and interceptor', async () => {
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const cjs = req('../dist/cjs/node-entry.js');
  assert.ok(cjs.VERIFIK_ACCESS_CONFIG);
  assert.equal(typeof cjs.provideVerifikAccess, 'function');
  assert.equal(typeof cjs.VerifikAccessService, 'function');
  assert.equal(typeof cjs.verifikAuthGuard, 'function');
  assert.equal(typeof cjs.verifikStepUpGuard, 'function');
  assert.equal(typeof cjs.verifikAuthInterceptor, 'function');
});
