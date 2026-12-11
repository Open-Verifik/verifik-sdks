import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  MemoryTokenStore,
  SessionStorageTokenStore,
  VerifikAccessClient,
  VerifikAccessError,
  isSafeRedirectUrl,
  normalizeOrigin,
  sha256Base64Url,
  toBase64Url,
  validateOrigin,
} from '../dist/esm/index.js';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function createEs256KeyPair(kid = 'key_1') {
  const { publicKey, privateKey } = await crypto.webcrypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const jwk = await crypto.webcrypto.subtle.exportKey('jwk', publicKey);
  return {
    kid,
    privateKey,
    publicJwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, kid, use: 'sig', alg: 'ES256' },
  };
}

async function signEs256Jwt(claims, keyPair, headerExtra = {}) {
  const header = toBase64Url(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: keyPair.kid, ...headerExtra }));
  const payload = toBase64Url(JSON.stringify(claims));
  const signingInput = new TextEncoder().encode(`${header}.${payload}`);
  const sig = await crypto.webcrypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keyPair.privateKey,
    signingInput
  );
  return `${header}.${payload}.${toBase64Url(sig)}`;
}

test('PKCE S256 authorize URL, handleCallback state/nonce/ID-token verification, refresh, userinfo, revoke, and logout', async () => {
  const kp = await createEs256KeyPair('oidc_k1');
  const calls = [];
  let capturedNonce = '';

  const mockFetch = async (url, init = {}) => {
    calls.push({ url, method: init.method, body: init.body, headers: init.headers });

    if (url === 'https://api.verifik.co/.well-known/jwks.json') {
      return new Response(JSON.stringify({ keys: [kp.publicJwk] }), { status: 200 });
    }
    if (url === 'https://api.verifik.co/oauth2/token') {
      const form = new URLSearchParams(String(init.body || ''));
      if (form.get('grant_type') === 'authorization_code') {
        assert.equal(form.get('code'), 'auth_code_123');
        assert.ok(form.get('code_verifier'));
        const now = Math.floor(Date.now() / 1000);
        const idToken = await signEs256Jwt(
          {
            iss: 'https://api.verifik.co',
            sub: 'usr_100',
            aud: 'sa_client_1',
            nonce: capturedNonce,
            iat: now,
            exp: now + 3600,
            email: 'alex@example.com',
          },
          kp
        );
        return new Response(
          JSON.stringify({
            access_token: 'at_initial',
            token_type: 'Bearer',
            expires_in: 900,
            scope: 'openid profile email offline_access',
            id_token: idToken,
            refresh_token: 'rt_1',
          }),
          { status: 200 }
        );
      }
      if (form.get('grant_type') === 'refresh_token') {
        assert.equal(form.get('refresh_token'), 'rt_1');
        return new Response(
          JSON.stringify({
            access_token: 'at_refreshed',
            token_type: 'Bearer',
            expires_in: 900,
            refresh_token: 'rt_2',
          }),
          { status: 200 }
        );
      }
    }
    if (url === 'https://api.verifik.co/oauth2/userinfo') {
      assert.equal(init.headers.Authorization, 'Bearer at_refreshed');
      return new Response(JSON.stringify({ sub: 'usr_100', email: 'alex@example.com' }), { status: 200 });
    }
    if (url === 'https://api.verifik.co/oauth2/revoke') {
      return new Response(JSON.stringify({ revoked: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ code: 'NOT_FOUND', message: 'unexpected url' }), { status: 404 });
  };

  const client = new VerifikAccessClient({
    clientId: 'sa_client_1',
    redirectUri: 'https://app.example.com/callback',
    fetch: mockFetch,
  });

  const authz = await client.createAuthorizeUrl({
    scope: 'openid profile email offline_access',
    prompt: 'login',
    loginHint: 'alex@example.com',
    acrValues: 'aal2',
  });
  capturedNonce = authz.nonce;

  const parsedAuthz = new URL(authz.url);
  assert.equal(parsedAuthz.origin + parsedAuthz.pathname, 'https://api.verifik.co/oauth2/authorize');
  assert.equal(parsedAuthz.searchParams.get('client_id'), 'sa_client_1');
  assert.equal(parsedAuthz.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(parsedAuthz.searchParams.get('code_challenge'), await sha256Base64Url(authz.codeVerifier));
  assert.equal(parsedAuthz.searchParams.get('prompt'), 'login');
  assert.equal(parsedAuthz.searchParams.get('login_hint'), 'alex@example.com');
  assert.equal(parsedAuthz.searchParams.get('acr_values'), 'aal2');

  // Strict OAuth error handling
  await assert.rejects(
    () => client.handleCallback('https://app.example.com/callback?error=access_denied&error_description=User+cancelled'),
    (err) => err instanceof VerifikAccessError && err.code === 'access_denied' && err.message === 'User cancelled'
  );

  // Strict state mismatch rejection
  await assert.rejects(
    () => client.handleCallback('https://app.example.com/callback?code=auth_code_123&state=wrong_state'),
    (err) => err instanceof VerifikAccessError && err.code === 'STATE_MISMATCH'
  );

  // Valid callback consumes stored transaction
  const cb = await client.handleCallback(
    `https://app.example.com/callback?code=auth_code_123&state=${encodeURIComponent(authz.state)}`
  );
  assert.equal(cb.tokens.access_token, 'at_initial');
  assert.equal(cb.idTokenClaims?.sub, 'usr_100');
  assert.equal(cb.idTokenClaims?.nonce, authz.nonce);

  // Replay of same state fails because transaction was deleted
  await assert.rejects(
    () => client.handleCallback(`https://app.example.com/callback?code=auth_code_123&state=${encodeURIComponent(authz.state)}`),
    (err) => err instanceof VerifikAccessError && err.code === 'STATE_MISMATCH'
  );

  const refreshed = await client.refreshTokens();
  assert.equal(refreshed.access_token, 'at_refreshed');

  const userInfo = await client.getUserInfo();
  assert.equal(userInfo.sub, 'usr_100');

  const logoutUrl = client.buildLogoutUrl({
    idTokenHint: cb.tokens.id_token,
    postLogoutRedirectUri: 'https://app.example.com/logged-out',
    state: 'bye',
  });
  const parsedLogout = new URL(logoutUrl);
  assert.equal(parsedLogout.pathname, '/oauth2/logout');
  assert.equal(parsedLogout.searchParams.get('post_logout_redirect_uri'), 'https://app.example.com/logged-out');
  assert.equal(parsedLogout.searchParams.get('state'), 'bye');

  const revoked = await client.revokeToken();
  assert.equal(revoked.revoked, true);
  assert.equal(await client.getTokens(), null);
});

test('validateOrigin and isSafeRedirectUrl reject spoofing, opaque null, scheme downgrades, and wildcards', () => {
  assert.equal(validateOrigin('https://access.verifik.co/step-up/123', 'https://access.verifik.co'), true);
  assert.equal(validateOrigin('https://access.verifik.co:443/path', 'https://access.verifik.co'), true);
  assert.equal(validateOrigin('http://localhost:4200/cb', ['http://localhost:4200']), true);

  // Spoofing / edge cases
  assert.equal(validateOrigin('https://access.verifik.co.attacker.example', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('http://access.verifik.co', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('https://access.verifik.co:8443', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('https://sub.access.verifik.co', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('null', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('data:text/html,<script>', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('javascript:alert(1)', 'https://access.verifik.co'), false);
  assert.equal(validateOrigin('https://access.verifik.co', '*'), false);
  assert.equal(normalizeOrigin('null'), null);

  // Synthetic MessageEvent
  assert.equal(
    validateOrigin(new MessageEvent('message', { origin: 'https://access.verifik.co' }), 'https://access.verifik.co'),
    true
  );
  assert.equal(
    validateOrigin(new MessageEvent('message', { origin: 'null' }), 'https://access.verifik.co'),
    false
  );

  // Safe redirects
  assert.equal(isSafeRedirectUrl('/dashboard?tab=1'), true);
  assert.equal(isSafeRedirectUrl('//evil.example/phish'), false);
  assert.equal(isSafeRedirectUrl('/\\evil.example'), false);
  assert.equal(isSafeRedirectUrl('javascript:alert(1)', 'https://app.example.com'), false);
  assert.equal(isSafeRedirectUrl('https://app.example.com/done', 'https://app.example.com'), true);
  assert.equal(isSafeRedirectUrl('https://evil.example/done', 'https://app.example.com'), false);
});

test('MemoryTokenStore and SSR-safe SessionStorageTokenStore work in Node and browser', () => {
  const mem = new MemoryTokenStore();
  mem.setItem('k', 'v');
  assert.equal(mem.getItem('k'), 'v');
  mem.removeItem('k');
  assert.equal(mem.getItem('k'), null);

  // SSR (no globalThis.sessionStorage) falls back cleanly to memory
  const ssStore = new SessionStorageTokenStore();
  ssStore.setItem('k2', 'v2');
  assert.equal(ssStore.getItem('k2'), 'v2');
  ssStore.removeItem('k2');
  assert.equal(ssStore.getItem('k2'), null);
});

test('CJS build exports work via require() and minified+gzipped bundle is strictly < 15 KB', () => {
  const cjs = require('../dist/cjs/index.js');
  assert.equal(typeof cjs.VerifikAccessClient, 'function');
  assert.equal(typeof cjs.validateOrigin, 'function');
  assert.equal(typeof cjs.verifyStepUpProofToken, 'function');

  const esmDist = path.resolve(__dirname, '../dist/esm/index.js');
  assert.ok(fs.existsSync(esmDist));
  const checkScript = path.resolve(__dirname, '../scripts/check-size.mjs');
  const out = execFileSync(process.execPath, [checkScript], { encoding: 'utf8' });
  const parsed = JSON.parse(out.trim());
  assert.equal(parsed.withinBudget, true);
  assert.ok(parsed.gzipBytes < 15360, `Expected < 15360 bytes, got ${parsed.gzipBytes}`);
});
