import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';

import {
  VerifikAccessClient,
  JwksClient,
  computeActionHash,
} from '../../packages/access/dist/esm/index.js';
import {
  createVerifikAuthHandlers,
  createVerifikMiddleware,
  getServerSession,
  requireStepUp,
} from '../../packages/access-nextjs/dist/esm/index.js';
import {
  VerifikAccessProvider,
  SignInButton,
  StepUpGuard,
  createHookTestHarness,
  useVerifikAuth,
  useStepUp,
  usePasskeys,
  useSessions,
} from '../../packages/access-react/dist/esm/node-entry.js';
import {
  VERIFIK_ACCESS_CONFIG,
  VerifikAccessService,
  provideVerifikAccess,
  runInVerifikInjectionContext,
  verifikAuthGuard,
  verifikStepUpGuard,
  verifikAuthInterceptor,
} from '../../packages/access-angular/dist/esm/node-entry.js';

const encoder = new TextEncoder();

function toBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString('base64url');
}

async function createEs256KeyPair(kid = 'e2e-es256-kid-1') {
  const keyPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const publicJwk = await globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey);
  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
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

function sha256Base64Url(str) {
  return crypto.createHash('sha256').update(str).digest('base64url');
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw) return {};
  const contentType = req.headers['content-type'] || '';
  if (contentType.includes('application/x-www-form-urlencoded')) {
    return Object.fromEntries(new URLSearchParams(raw).entries());
  }
  return JSON.parse(raw);
}

function extractSetCookiePairs(setCookieHeaders) {
  const map = new Map();
  for (const header of setCookieHeaders) {
    const first = header.split(';')[0];
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const val = decodeURIComponent(first.slice(eq + 1).trim());
    if (header.includes('Max-Age=0')) {
      map.delete(name);
    } else {
      map.set(name, val);
    }
  }
  return map;
}

function toCookieHeader(map) {
  return Array.from(map.entries())
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('; ');
}

function makeMockAngularHttpRequest(url, initialHeaders = {}) {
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

test('Test A (Live Staging/Sandbox Discovery & JWKS): fetch openid-configuration and jwks.json via JwksClient and import ES256 key with crypto.subtle', async () => {
  let stagingDnsFound = false;
  try {
    await dns.resolve('staging-api.verifik.co');
    stagingDnsFound = true;
  } catch {
    stagingDnsFound = false;
  }

  // staging-api.verifik.co is NXDOMAIN in DNS; live staging/sandbox API lives at sandbox-api.verifik.co.
  const targetBaseUrl =
    process.env.VERIFIK_STAGING_BASE_URL ||
    (stagingDnsFound ? 'https://staging-api.verifik.co' : 'https://sandbox-api.verifik.co');

  const client = new VerifikAccessClient({
    baseUrl: targetBaseUrl,
    clientId: 'e2e-discovery-check',
  });

  const discovery = await client.getDiscovery();
  assert.equal(discovery.issuer, targetBaseUrl);
  assert.ok(discovery.authorization_endpoint.startsWith(targetBaseUrl));
  assert.ok(discovery.token_endpoint.startsWith(targetBaseUrl));
  assert.ok(discovery.jwks_uri.endsWith('/jwks.json'));

  const jwksRes = await fetch(discovery.jwks_uri, {
    headers: { Accept: 'application/json' },
  });
  assert.equal(jwksRes.status, 200);
  const jwksJson = await jwksRes.json();
  assert.ok(Array.isArray(jwksJson.keys) && jwksJson.keys.length > 0, 'JWKS must contain at least one key');

  const es256Jwk = jwksJson.keys.find(
    (k) => k.kty === 'EC' && k.crv === 'P-256' && k.alg === 'ES256' && k.use === 'sig' && k.kid
  );
  assert.ok(es256Jwk, 'JWKS must expose a valid ES256 P-256 signing JWK');

  // Verify via @verifik/access JwksClient
  const jwksClient = new JwksClient({ jwksUri: discovery.jwks_uri });
  const importedViaClient = await jwksClient.getKey(es256Jwk.kid);
  assert.equal(importedViaClient.type, 'public');
  assert.equal(importedViaClient.algorithm.name, 'ECDSA');
  assert.equal(importedViaClient.algorithm.namedCurve, 'P-256');

  // Verify direct WebCrypto crypto.subtle import
  const importedDirect = await globalThis.crypto.subtle.importKey(
    'jwk',
    { kty: es256Jwk.kty, crv: es256Jwk.crv, x: es256Jwk.x, y: es256Jwk.y, ext: true },
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  assert.equal(importedDirect.type, 'public');
  assert.equal(importedDirect.usages.includes('verify'), true);
});

test('Test B (Full Cross-Package E2E): @verifik/access + access-nextjs + access-react + access-angular against local ES256 HTTP server', async () => {
  const { privateKey, jwk } = await createEs256KeyPair('e2e-kid-2026');
  const clientId = 'client_e2e_smart_access';
  const operatorToken = 'op_jwt_e2e_secret';
  const sub = 'auth_usr_e2e_01';

  // Stateful mock backend store
  const authCodes = new Map();
  const challenges = new Map();
  const proofs = new Map();
  const passkeys = [
    {
      _id: 'pk_existing_1',
      credentialId: 'Y3JlZF9leGlzdGluZ18x',
      deviceName: 'Initial Passkey',
      nickname: 'Initial Passkey',
      aaguid: '00000000-0000-0000-0000-000000000000',
      deviceType: 'multiDevice',
      backedUp: true,
      transports: ['internal'],
      rpId: 'localhost',
      status: 'active',
      createdAt: '2026-12-01T00:00:00.000Z',
      lastUsedAt: null,
    },
  ];
  const sessions = [
    {
      _id: 'sess_e2e_current',
      status: 'active',
      amr: ['pwd', 'otp'],
      acr: 'urn:verifik:loa:medium',
      ipAddress: '127.0.0.1',
      userAgent: 'E2E-Runner/1.0',
      isCurrent: true,
      lastActivityAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      createdAt: new Date().toISOString(),
    },
    {
      _id: 'sess_e2e_other',
      status: 'active',
      amr: ['passkey'],
      acr: 'urn:verifik:loa:high',
      ipAddress: '10.0.0.2',
      userAgent: 'Other-Device/2.0',
      isCurrent: false,
      lastActivityAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      createdAt: new Date().toISOString(),
    },
  ];
  let mfaEnabled = false;
  let recoveryCodes = ['REC1-AAAA', 'REC2-BBBB', 'REC3-CCCC'];
  let revokedTokens = [];
  let tokenIssueCounter = 0;

  let baseUrl = '';

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', baseUrl);
    const pathname = reqUrl.pathname;
    const method = (req.method || 'GET').toUpperCase();

    const sendJson = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(body));
    };

    try {
      // OIDC Discovery & JWKS
      if (pathname === '/.well-known/openid-configuration' && method === 'GET') {
        return sendJson(200, {
          issuer: baseUrl,
          authorization_endpoint: `${baseUrl}/oauth2/authorize`,
          token_endpoint: `${baseUrl}/oauth2/token`,
          userinfo_endpoint: `${baseUrl}/oauth2/userinfo`,
          revocation_endpoint: `${baseUrl}/oauth2/revoke`,
          introspection_endpoint: `${baseUrl}/oauth2/introspect`,
          end_session_endpoint: `${baseUrl}/oauth2/logout`,
          jwks_uri: `${baseUrl}/.well-known/jwks.json`,
        });
      }

      if (pathname === '/.well-known/jwks.json' && method === 'GET') {
        return sendJson(200, { keys: [jwk] });
      }

      // Mock Authorize endpoint (simulates user login & redirects with code + state)
      if (pathname === '/oauth2/authorize' && method === 'GET') {
        const code = `code_${++tokenIssueCounter}`;
        authCodes.set(code, {
          clientId: reqUrl.searchParams.get('client_id'),
          redirectUri: reqUrl.searchParams.get('redirect_uri'),
          codeChallenge: reqUrl.searchParams.get('code_challenge'),
          codeChallengeMethod: reqUrl.searchParams.get('code_challenge_method'),
          nonce: reqUrl.searchParams.get('nonce'),
          state: reqUrl.searchParams.get('state'),
        });
        const redirectTarget = new URL(reqUrl.searchParams.get('redirect_uri'));
        redirectTarget.searchParams.set('code', code);
        redirectTarget.searchParams.set('state', reqUrl.searchParams.get('state') || '');
        res.writeHead(302, { Location: redirectTarget.toString() });
        res.end();
        return;
      }

      // OAuth2 Token endpoint (supports authorization_code + PKCE S256 & refresh_token)
      if (pathname === '/oauth2/token' && method === 'POST') {
        const body = await readJsonBody(req);
        const nowSec = Math.floor(Date.now() / 1000);

        if (body.grant_type === 'authorization_code') {
          const record = authCodes.get(body.code);
          if (!record) {
            return sendJson(400, { error: 'invalid_grant', error_description: 'Unknown authorization code.' });
          }
          authCodes.delete(body.code);
          if (record.codeChallengeMethod !== 'S256' || sha256Base64Url(body.code_verifier) !== record.codeChallenge) {
            return sendJson(400, { error: 'invalid_grant', error_description: 'PKCE code_verifier mismatch.' });
          }
          const idToken = await signEs256Jwt(
            privateKey,
            { alg: 'ES256', typ: 'JWT', kid: jwk.kid },
            {
              iss: baseUrl,
              sub,
              aud: record.clientId || clientId,
              nonce: record.nonce,
              sid: 'sess_e2e_current',
              email: 'alex@example.com',
              name: 'Alex Verifik',
              email_verified: true,
              auth_time: nowSec,
              amr: ['pwd'],
              acr: 'urn:verifik:loa:low',
              iat: nowSec,
              exp: nowSec + 3600,
            }
          );
          return sendJson(200, {
            access_token: `at_e2e_${++tokenIssueCounter}`,
            refresh_token: `rt_e2e_${tokenIssueCounter}`,
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 3600,
            scope: 'openid profile email',
          });
        }

        if (body.grant_type === 'refresh_token') {
          const idToken = await signEs256Jwt(
            privateKey,
            { alg: 'ES256', typ: 'JWT', kid: jwk.kid },
            {
              iss: baseUrl,
              sub,
              aud: body.client_id || clientId,
              sid: 'sess_e2e_current',
              email: 'alex@example.com',
              name: 'Alex Verifik',
              iat: nowSec,
              exp: nowSec + 3600,
            }
          );
          return sendJson(200, {
            access_token: `at_e2e_refreshed_${++tokenIssueCounter}`,
            refresh_token: `rt_e2e_refreshed_${tokenIssueCounter}`,
            id_token: idToken,
            token_type: 'Bearer',
            expires_in: 3600,
            scope: 'openid profile email',
          });
        }

        return sendJson(400, { error: 'unsupported_grant_type' });
      }

      if (pathname === '/oauth2/userinfo' && method === 'GET') {
        return sendJson(200, {
          sub,
          email: 'alex@example.com',
          email_verified: true,
          name: 'Alex Verifik',
        });
      }

      if (pathname === '/oauth2/revoke' && method === 'POST') {
        const body = await readJsonBody(req);
        revokedTokens.push(body.token);
        return sendJson(200, { revoked: true });
      }

      // Step-Up endpoints
      if (pathname === '/v3/auth/step-up/self' && method === 'POST') {
        const body = await readJsonBody(req);
        const allowed = ['account.sessions.revoke_all', 'account.passkey.register', 'account.passkey.delete'];
        if (!allowed.includes(body.action_type)) {
          return sendJson(400, { code: 'invalid_account_action_type', message: 'invalid_account_action_type' });
        }
        const challengeId = `ch_self_e2e_${challenges.size + 1}`;
        const actionHash = await computeActionHash(body.action_type, {});
        const summary = {
          challengeId,
          status: 'pending',
          projectId: 'proj_e2e',
          projectFlowId: null,
          authUserId: sub,
          actionType: body.action_type,
          actionHash,
          actionMetadata: {},
          allowedMethods: body.methods || ['totp', 'passkey', 'face_liveness', 'human_id', 'kyc'],
          returnUrl: body.returnUrl || 'https://app.example.com/done',
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          challengeUrl: `https://access.verifik.co/step-up/${challengeId}`,
          sandbox: false,
        };
        challenges.set(challengeId, summary);
        return sendJson(201, { data: summary });
      }

      if (pathname === '/v3/auth/step-up' && method === 'POST') {
        if (req.headers.authorization !== `Bearer ${operatorToken}`) {
          return sendJson(401, { message: 'Unauthorized operator' });
        }
        const body = await readJsonBody(req);
        const challengeId = `ch_e2e_${challenges.size + 1}`;
        const actionHash = await computeActionHash(body.actionType, body.actionMetadata || {});
        const summary = {
          challengeId,
          status: 'pending',
          projectId: body.projectId,
          projectFlowId: body.projectFlowId || null,
          authUserId: sub,
          actionType: body.actionType,
          actionHash,
          actionMetadata: body.actionMetadata || {},
          allowedMethods: body.allowedMethods || ['totp', 'passkey', 'face_liveness', 'human_id', 'kyc'],
          returnUrl: body.returnUrl || 'https://app.example.com/done',
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          challengeUrl: `https://access.verifik.co/step-up/${challengeId}`,
          sandbox: body.actionType === 'sandbox_demo_action',
        };
        challenges.set(challengeId, summary);
        return sendJson(201, { data: summary });
      }

      const inspectMatch = pathname.match(/^\/v3\/auth\/step-up\/([^/]+)\/inspect$/);
      if (inspectMatch && method === 'GET') {
        const ch = challenges.get(inspectMatch[1]);
        if (!ch) return sendJson(404, { message: 'Challenge not found' });
        return sendJson(200, {
          data: {
            challengeId: ch.challengeId,
            status: ch.status,
            projectId: ch.projectId,
            projectFlowId: ch.projectFlowId,
            projectName: 'E2E SmartAccess Demo',
            branding: {},
            actionType: ch.actionType,
            actionHash: ch.actionHash,
            allowedMethods: ch.allowedMethods,
            returnUrl: ch.returnUrl,
            availableForUser: {
              totp: true,
              passkey: true,
              face_liveness: true,
              human_id: true,
              kyc: true,
            },
            expiresAt: ch.expiresAt,
          },
        });
      }

      const stepUpPkOptMatch = pathname.match(/^\/v3\/auth\/step-up\/([^/]+)\/passkey\/options$/);
      if (stepUpPkOptMatch && method === 'POST') {
        return sendJson(200, {
          data: {
            challengeId: stepUpPkOptMatch[1],
            options: {
              challenge: 'Y2hhbGxlbmdlX3N0ZXB1cA',
              rpId: 'localhost',
              allowCredentials: [{ id: 'Y3JlZF9leGlzdGluZ18x', type: 'public-key' }],
              userVerification: 'required',
            },
          },
        });
      }

      const completeMatch = pathname.match(/^\/v3\/auth\/step-up\/([^/]+)\/complete$/);
      if (completeMatch && method === 'POST') {
        const ch = challenges.get(completeMatch[1]);
        if (!ch) return sendJson(404, { message: 'Challenge not found' });
        const body = await readJsonBody(req);
        const amrByMethod = {
          totp: ['otp'],
          passkey: ['pop', 'hwk'],
          face_liveness: ['bio', 'face'],
          human_id: ['bio', 'zkp'],
          kyc: ['kyc', 'idv'],
        };
        const amr = amrByMethod[body.method];
        if (!amr) return sendJson(400, { message: `Unsupported method: ${body.method}` });

        const nowSec = Math.floor(Date.now() / 1000);
        const jti = `jti_stepup_${ch.challengeId}`;
        const isSandbox = Boolean(ch.sandbox);
        const proofToken = await signEs256Jwt(
          privateKey,
          { alg: 'ES256', typ: 'verifik.step_up+jwt', kid: jwk.kid },
          {
            iss: baseUrl,
            sub,
            typ: 'verifik.step_up+jwt',
            jti,
            step_up_id: ch.challengeId,
            action_type: ch.actionType,
            action_hash: ch.actionHash,
            amr,
            acr: 'urn:verifik:loa:high',
            sandbox: isSandbox,
            iat: nowSec,
            exp: nowSec + 300,
          }
        );

        ch.status = 'completed';
        ch.verifiedMethod = body.method;
        ch.verifiedAt = new Date().toISOString();
        ch.amr = amr;
        proofs.set(proofToken, {
          valid: true,
          challengeId: ch.challengeId,
          sub,
          actionType: ch.actionType,
          actionHash: ch.actionHash,
          verifiedMethod: body.method,
          amr,
          acr: 'urn:verifik:loa:high',
          sandbox: isSandbox,
          verifiedAt: ch.verifiedAt,
        });

        return sendJson(200, {
          data: {
            completed: true,
            challengeId: ch.challengeId,
            verifiedMethod: body.method,
            actionType: ch.actionType,
            actionHash: ch.actionHash,
            amr,
            acr: 'urn:verifik:loa:high',
            sandbox: isSandbox,
            proofToken,
            returnUrl: ch.returnUrl,
            expiresAt: new Date((nowSec + 300) * 1000).toISOString(),
          },
        });
      }

      if (pathname === '/v3/auth/step-up/verify' && method === 'POST') {
        if (req.headers.authorization !== `Bearer ${operatorToken}`) {
          return sendJson(401, { message: 'Unauthorized operator' });
        }
        const body = await readJsonBody(req);
        const proofRecord = proofs.get(body.proofToken);
        if (!proofRecord) {
          return sendJson(400, { valid: false, message: 'Unknown proof token' });
        }
        if (body.expectedActionType && proofRecord.actionType !== body.expectedActionType) {
          return sendJson(400, { valid: false, message: 'Action mismatch' });
        }
        return sendJson(200, { data: proofRecord });
      }

      // Passkeys endpoints
      if (pathname === '/v3/auth/passkeys/register/options' && method === 'POST') {
        const body = await readJsonBody(req);
        const proof = req.headers['x-step-up-proof'] || body.stepUpProof || '';
        if (!proof || body.stepUpProof !== req.headers['x-step-up-proof']) {
          return sendJson(403, { code: 'Forbidden', message: 'step_up_required', action_type: 'account.passkey.register' });
        }
        return sendJson(200, {
          data: {
            challengeId: 'pk_reg_ch_1',
            options: {
              challenge: 'cmVnX2NoYWxsZW5nZQ',
              rp: { name: 'Verifik E2E', id: 'localhost' },
              user: { id: 'YXV0aF91c3JfZTJlXzAx', name: 'alex@example.com', displayName: 'Alex' },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            },
          },
        });
      }

      if (pathname === '/v3/auth/passkeys/register/verify' && method === 'POST') {
        const body = await readJsonBody(req);
        const proof = req.headers['x-step-up-proof'] || body.stepUpProof || '';
        if (!proof || body.stepUpProof !== req.headers['x-step-up-proof']) {
          return sendJson(403, { code: 'Forbidden', message: 'step_up_required', action_type: 'account.passkey.register' });
        }
        const created = {
          _id: 'pk_new_2',
          credentialId: body.credential?.id || 'Y3JlZF9uZXdfMg',
          deviceName: body.deviceName || 'E2E Passkey',
          nickname: body.deviceName || 'E2E Passkey',
          aaguid: '00000000-0000-0000-0000-000000000000',
          deviceType: 'multiDevice',
          backedUp: true,
          transports: ['internal'],
          rpId: 'localhost',
          status: 'active',
          createdAt: new Date().toISOString(),
          lastUsedAt: null,
        };
        passkeys.push(created);
        return sendJson(200, { data: { registered: true, passkey: created } });
      }

      if (pathname === '/v3/passkeys/authenticate/options' && method === 'POST') {
        return sendJson(200, {
          data: {
            challengeId: 'pk_auth_ch_1',
            options: {
              challenge: 'YXV0aF9jaGFsbGVuZ2U',
              rpId: 'localhost',
              allowCredentials: passkeys.map((p) => ({ id: p.credentialId, type: 'public-key' })),
            },
          },
        });
      }

      if (pathname === '/v3/passkeys/authenticate/verify' && method === 'POST') {
        const body = await readJsonBody(req);
        if (body.credential?.id === 'dW5rbm93bl9jcmVk') {
          return sendJson(404, { code: 'PASSKEY_NOT_FOUND', message: 'Unknown passkey credential' });
        }
        return sendJson(200, {
          data: {
            verified: true,
            token: `at_passkey_${++tokenIssueCounter}`,
            authUser: { _id: sub, email: 'alex@example.com', fullName: 'Alex Verifik' },
          },
        });
      }

      if (pathname === '/v3/auth/passkeys' && method === 'GET') {
        const active = passkeys.filter((p) => p.status === 'active');
        return sendJson(200, {
          data: {
            rpId: 'localhost',
            userId: 'YXV0aF91c3JfZTJlXzAx',
            credentials: active,
            total: active.length,
            limit: 20,
            page: 1,
            pages: 1,
          },
        });
      }

      const pkItemMatch = pathname.match(/^\/v3\/auth\/passkeys\/([^/]+)$/);
      if (pkItemMatch && method === 'PATCH') {
        const body = await readJsonBody(req);
        const pk = passkeys.find((p) => p._id === pkItemMatch[1]);
        if (!pk) return sendJson(404, { message: 'Passkey not found' });
        pk.deviceName = body.deviceName || body.nickname;
        pk.nickname = pk.deviceName;
        return sendJson(200, { data: pk });
      }

      if (pkItemMatch && method === 'DELETE') {
        const body = await readJsonBody(req);
        const proof = req.headers['x-step-up-proof'] || body.stepUpProof || '';
        if (!proof || body.stepUpProof !== req.headers['x-step-up-proof']) {
          return sendJson(403, { code: 'Forbidden', message: 'step_up_required', action_type: 'account.passkey.delete' });
        }
        const pk = passkeys.find((p) => p._id === pkItemMatch[1]);
        if (!pk) return sendJson(404, { message: 'Passkey not found' });
        pk.status = 'revoked';
        return sendJson(200, { data: pk });
      }

      // Sessions endpoints
      if (pathname === '/v3/auth/sessions' && method === 'GET') {
        const active = sessions.filter((s) => s.status === 'active');
        return sendJson(200, {
          data: active,
          total: active.length,
          limit: 20,
          page: 1,
          pages: 1,
        });
      }

      const sessRevokeMatch = pathname.match(/^\/v3\/auth\/sessions\/([^/]+)\/revoke$/);
      if (sessRevokeMatch && method === 'POST') {
        const s = sessions.find((item) => item._id === sessRevokeMatch[1]);
        if (!s) return sendJson(404, { message: 'Session not found' });
        s.status = 'revoked';
        return sendJson(200, { data: s });
      }

      if (pathname === '/v3/auth/sessions/revoke-all' && method === 'POST') {
        const body = await readJsonBody(req);
        const proof = req.headers['x-step-up-proof'] || body.stepUpProof || '';
        if (!proof || body.stepUpProof !== req.headers['x-step-up-proof']) {
          return sendJson(403, { code: 'Forbidden', message: 'step_up_required', action_type: 'account.sessions.revoke_all' });
        }
        let revokedCount = 0;
        for (const s of sessions) {
          if (s.status === 'active' && !(body.excludeCurrent && s.isCurrent)) {
            s.status = 'revoked';
            revokedCount++;
          }
        }
        return sendJson(200, { data: { revokedCount } });
      }

      // TOTP MFA endpoints
      if (pathname === '/v3/auth/mfa/status' && method === 'GET') {
        return sendJson(200, {
          data: {
            mfaPolicy: 'optional',
            mfaEnabled,
            mfaVerifiedInSession: mfaEnabled,
            requiresEnrollment: false,
            requiresChallenge: false,
            canOptionalEnroll: !mfaEnabled,
            recoveryCodesRemaining: recoveryCodes.length,
            enrolledAt: mfaEnabled ? '2026-12-10T00:00:00.000Z' : null,
            lastUsedAt: null,
          },
        });
      }

      if (pathname === '/v3/auth/mfa/totp/enroll' && method === 'POST') {
        return sendJson(200, {
          data: {
            factorId: 'totp_e2e_1',
            secret: 'JBSWY3DPEHPK3PXP',
            otpauthUri: 'otpauth://totp/Verifik:alex@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Verifik',
            issuer: 'Verifik',
            accountName: 'alex@example.com',
          },
        });
      }

      if (pathname === '/v3/auth/mfa/totp/confirm' && method === 'POST') {
        mfaEnabled = true;
        return sendJson(200, {
          data: {
            enrolled: true,
            mfaVerified: true,
            token: 'at_mfa_confirmed',
            amr: ['pwd', 'otp'],
            acr: 'urn:verifik:loa:high',
            recoveryCodes,
            recoveryCodesRemaining: recoveryCodes.length,
          },
        });
      }

      if (pathname === '/v3/auth/mfa/totp/verify' && method === 'POST') {
        return sendJson(200, {
          data: {
            verified: true,
            usedRecoveryCode: false,
            recoveryCodesRemaining: recoveryCodes.length,
            token: 'at_mfa_verified',
            amr: ['pwd', 'otp'],
            acr: 'urn:verifik:loa:high',
          },
        });
      }

      if (pathname === '/v3/auth/mfa/recovery-codes/regenerate' && method === 'POST') {
        recoveryCodes = ['NEW1-1111', 'NEW2-2222'];
        return sendJson(200, {
          data: {
            recoveryCodes,
            recoveryCodesRemaining: recoveryCodes.length,
          },
        });
      }

      if (pathname === '/v3/auth/mfa/totp/disable' && method === 'POST') {
        mfaEnabled = false;
        return sendJson(200, { data: { disabled: true } });
      }

      return sendJson(404, { message: `Unhandled mock route: ${method} ${pathname}` });
    } catch (err) {
      return sendJson(500, { message: err?.message || 'Internal mock error' });
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  baseUrl = `http://127.0.0.1:${address.port}`;

  // Preserve original WebAuthn globals if any
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origPkcDesc = Object.getOwnPropertyDescriptor(globalThis, 'PublicKeyCredential');
  const signaledUnknown = [];

  try {
    // Install lightweight WebAuthn browser mock for Passkey registration & auth tests
    const mockCred = (idStr) => {
      const rawId = Buffer.from(idStr, 'utf8');
      return {
        id: toBase64Url(rawId),
        rawId: rawId.buffer.slice(rawId.byteOffset, rawId.byteOffset + rawId.byteLength),
        type: 'public-key',
        authenticatorAttachment: 'platform',
        getClientExtensionResults: () => ({}),
        response: {
          clientDataJSON: encoder.encode(JSON.stringify({ type: 'webauthn.get', challenge: 'x' })).buffer,
          attestationObject: new Uint8Array([1, 2, 3]).buffer,
          authenticatorData: new Uint8Array([4, 5, 6]).buffer,
          signature: new Uint8Array([7, 8, 9]).buffer,
          userHandle: encoder.encode(sub).buffer,
          getTransports: () => ['internal'],
        },
      };
    };

    let authCredId = 'cred_existing_1';
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      writable: true,
      value: {
        credentials: {
          create: async () => mockCred('cred_new_2'),
          get: async () => mockCred(authCredId),
        },
      },
    });
    Object.defineProperty(globalThis, 'PublicKeyCredential', {
      configurable: true,
      writable: true,
      value: {
        getClientCapabilities: async () => ({ conditionalGet: true }),
        signalUnknownCredential: async (opts) => {
          signaledUnknown.push(opts);
        },
        signalAllAcceptedCredentials: async () => {},
      },
    });

    // =========================================================================
    // 1. @verifik/access E2E: OIDC PKCE + ES256 ID Token + 5 Step-Up + Passkeys + Sessions + MFA
    // =========================================================================
    const coreClient = new VerifikAccessClient({
      baseUrl,
      clientId,
      redirectUri: 'http://localhost:3000/callback',
      apiKey: operatorToken,
    });

    const authz = await coreClient.createAuthorizeUrl({ scope: 'openid profile email' });
    const authzRes = await fetch(authz.url, { redirect: 'manual' });
    assert.equal(authzRes.status, 302);
    const callbackLocation = authzRes.headers.get('location');
    assert.ok(callbackLocation);

    const cbResult = await coreClient.handleCallback(callbackLocation);
    assert.equal(cbResult.idTokenClaims?.sub, sub);
    assert.equal(cbResult.idTokenClaims?.email, 'alex@example.com');
    assert.equal(cbResult.state, authz.state);

    // Exercise all 5 Step-Up methods + verifyProof
    const stepUpPayloads = [
      { method: 'totp', payload: { method: 'totp', code: '123456' }, expectedAmr: ['otp'] },
      {
        method: 'passkey',
        payload: {
          method: 'passkey',
          passkeyChallengeId: 'ch_pk',
          credential: { id: 'Y3JlZF9leGlzdGluZ18x', response: {} },
        },
        expectedAmr: ['pop', 'hwk'],
      },
      { method: 'face_liveness', payload: { method: 'face_liveness', image: 'data:image/jpeg;base64,AAAA' }, expectedAmr: ['bio', 'face'] },
      { method: 'human_id', payload: { method: 'human_id', biometricValidationId: 'bv_e2e_1' }, expectedAmr: ['bio', 'zkp'] },
      { method: 'kyc', payload: { method: 'kyc', appRegistrationId: 'appreg_e2e_1' }, expectedAmr: ['kyc', 'idv'] },
    ];

    for (const item of stepUpPayloads) {
      const challenge = await coreClient.createChallenge({
        projectId: 'proj_e2e',
        authUserId: sub,
        actionType: `action_${item.method}`,
        actionMetadata: { amount: 250, currency: 'USD' },
      });
      const inspected = await coreClient.inspectChallenge(challenge.challengeId);
      assert.equal(inspected.availableForUser[item.method], true);

      if (item.method === 'passkey') {
        const pkOpts = await coreClient.getPasskeyOptions(challenge.challengeId);
        assert.equal(pkOpts.options.rpId, 'localhost');
      }

      const completed = await coreClient.completeChallenge(challenge.challengeId, item.payload);
      assert.equal(completed.completed, true);
      assert.equal(completed.verifiedMethod, item.method);
      assert.deepEqual(completed.amr, item.expectedAmr);

      // Local ES256 JWT verification
      const localProof = await coreClient.verifyStepUpProofToken(completed.proofToken, {
        expectedSub: sub,
        expectedActionType: `action_${item.method}`,
        expectedActionMetadata: { amount: 250, currency: 'USD' },
        requiredAmr: item.expectedAmr,
      });
      assert.equal(localProof.step_up_id, challenge.challengeId);

      // Server-side operator proof verification
      const serverProof = await coreClient.verifyProof({
        proofToken: completed.proofToken,
        expectedActionType: `action_${item.method}`,
      });
      assert.equal(serverProof.valid, true);
      assert.equal(serverProof.verifiedMethod, item.method);
    }

    // Sandbox proof fail-closed check (403 sandbox_proof_rejected by default, allowed with allowSandbox: true)
    const sbCh = await coreClient.createChallenge({
      projectId: 'proj_e2e',
      authUserId: sub,
      actionType: 'sandbox_demo_action',
    });
    const sbComplete = await coreClient.completeChallenge(sbCh.challengeId, {
      method: 'face_liveness',
      image: 'data:image/jpeg;base64,AAAA',
    });
    assert.equal(sbComplete.sandbox, true);

    await assert.rejects(
      () => coreClient.verifyStepUpProofToken(sbComplete.proofToken, { expectedActionType: 'sandbox_demo_action' }),
      (err) => err.status === 403 && err.code === 'sandbox_proof_rejected'
    );
    await assert.rejects(
      () => coreClient.verifyProof({ proofToken: sbComplete.proofToken, expectedActionType: 'sandbox_demo_action' }),
      (err) => err.status === 403 && err.code === 'sandbox_proof_rejected'
    );
    const sbLocalAllowed = await coreClient.verifyStepUpProofToken(sbComplete.proofToken, {
      expectedActionType: 'sandbox_demo_action',
      allowSandbox: true,
    });
    assert.equal(sbLocalAllowed.sandbox, true);
    const sbServerAllowed = await coreClient.verifyProof({
      proofToken: sbComplete.proofToken,
      expectedActionType: 'sandbox_demo_action',
      allowSandbox: true,
    });
    assert.equal(sbServerAllowed.sandbox, true);

    // Self-service Step-Up + Passkeys: 403 step_up_required -> createSelfChallenge -> registerPasskey -> deletePasskey
    await assert.rejects(
      () => coreClient.registerPasskey({ deviceName: 'E2E Touch ID' }),
      (err) => err.status === 403 && err.message === 'step_up_required' && err.actionType === 'account.passkey.register'
    );
    const regSelfCh = await coreClient.createSelfChallenge('account.passkey.register');
    assert.equal(regSelfCh.actionType, 'account.passkey.register');
    const regSelfDone = await coreClient.completeChallenge(regSelfCh.challengeId, { method: 'totp', code: '123456' });

    const regPk = await coreClient.registerPasskey({ deviceName: 'E2E Touch ID', stepUpProof: regSelfDone.proofToken });
    assert.equal(regPk.registered, true);
    assert.equal(regPk.passkey.deviceName, 'E2E Touch ID');

    const listedPk = await coreClient.listPasskeys();
    assert.equal(listedPk.rpId, 'localhost');
    assert.equal(listedPk.credentials.length, 2);

    const renamedPk = await coreClient.renamePasskey(regPk.passkey._id, 'E2E Renamed Key');
    assert.equal(renamedPk.deviceName, 'E2E Renamed Key');

    const authedPk = await coreClient.authenticateWithPasskey({ projectId: 'proj_e2e' });
    assert.equal(authedPk.verified, true);
    assert.equal(authedPk.authUser._id, sub);

    // Trigger 404 unknown credential -> verify signalUnknownCredential fires with server rpId
    authCredId = 'unknown_cred';
    await assert.rejects(
      () => coreClient.authenticateWithPasskey({ projectId: 'proj_e2e' }),
      (err) => err.status === 404
    );
    assert.equal(signaledUnknown.length, 1);
    assert.equal(signaledUnknown[0].rpId, 'localhost');
    authCredId = 'cred_existing_1';

    const delSelfCh = await coreClient.createSelfChallenge('account.passkey.delete');
    const delSelfDone = await coreClient.completeChallenge(delSelfCh.challengeId, { method: 'totp', code: '123456' });
    const deletedPk = await coreClient.deletePasskey(regPk.passkey._id, { stepUpProof: delSelfDone.proofToken });
    assert.equal(deletedPk.status, 'revoked');

    // AuthSessions: list -> revoke -> revokeAll (guarded via self-service step-up proof)
    const sessList1 = await coreClient.listSessions();
    assert.equal(sessList1.data.length, 2);
    const revokedSingle = await coreClient.revokeSession('sess_e2e_other', 'User test');
    assert.equal(revokedSingle.status, 'revoked');
    const revSelfCh = await coreClient.createSelfChallenge('account.sessions.revoke_all');
    const revSelfDone = await coreClient.completeChallenge(revSelfCh.challengeId, { method: 'totp', code: '123456' });
    const revokeAllRes = await coreClient.revokeAllSessions({
      excludeCurrent: true,
      stepUpProof: revSelfDone.proofToken,
    });
    assert.equal(revokeAllRes.revokedCount, 0);

    // TOTP MFA: status -> enroll -> confirm -> verify -> regenerate -> disable
    const mfa0 = await coreClient.getMfaStatus();
    assert.equal(mfa0.mfaEnabled, false);
    const enrolled = await coreClient.enrollTotp();
    assert.equal(enrolled.issuer, 'Verifik');
    const confirmed = await coreClient.confirmTotp('123456');
    assert.equal(confirmed.enrolled, true);
    const verifiedTotp = await coreClient.verifyTotp('123456');
    assert.equal(verifiedTotp.verified, true);
    const regen = await coreClient.regenerateRecoveryCodes('123456');
    assert.deepEqual(regen.recoveryCodes, ['NEW1-1111', 'NEW2-2222']);
    const disabled = await coreClient.disableTotp('123456');
    assert.equal(disabled.disabled, true);

    // =========================================================================
    // 2. @verifik/access-nextjs E2E against the same HTTP mock server
    // =========================================================================
    const nextConfig = {
      baseUrl,
      clientId,
      redirectUri: 'https://app.example.com/api/auth/callback',
      sessionSecret: 'e2e-nextjs-super-secret-key-32-bytes!',
      publicRoutes: ['/', '/api/auth/*'],
      requireStepUpAction: (pathname) => (pathname.startsWith('/transfers') ? 'wire_transfer' : undefined),
    };
    const nextHandlers = createVerifikAuthHandlers(nextConfig);
    const nextMiddleware = createVerifikMiddleware(nextConfig);
    const cookieJar = new Map();

    // Login -> sealed PKCE HttpOnly cookie
    const loginRes = await nextHandlers.GET(
      new Request('https://app.example.com/api/auth/login?returnTo=/transfers')
    );
    assert.equal(loginRes.status, 302);
    const setCookiesLogin = loginRes.headers.getSetCookie();
    assert.ok(setCookiesLogin.some((c) => c.includes('__Host-verifik_tx=') && c.includes('HttpOnly') && c.includes('Secure')));
    for (const [k, v] of extractSetCookiePairs(setCookiesLogin)) cookieJar.set(k, v);

    // Follow mock OIDC authorize redirect
    const oidcAuthRes = await fetch(loginRes.headers.get('location'), { redirect: 'manual' });
    assert.equal(oidcAuthRes.status, 302);
    const appCallbackUrl = oidcAuthRes.headers.get('location');

    // Callback -> sealed HttpOnly session cookie
    const nextCbRes = await nextHandlers.GET(
      new Request(appCallbackUrl, {
        headers: { Cookie: toCookieHeader(cookieJar) },
      })
    );
    assert.equal(nextCbRes.status, 302);
    assert.equal(nextCbRes.headers.get('location'), '/transfers');
    const setCookiesCb = nextCbRes.headers.getSetCookie();
    assert.ok(setCookiesCb.some((c) => c.includes('__Host-verifik_session=') && c.includes('HttpOnly')));
    for (const [k, v] of extractSetCookiePairs(setCookiesCb)) cookieJar.set(k, v);

    // Middleware unauthenticated deny vs authenticated allow
    const unauthDash = await nextMiddleware(new Request('https://app.example.com/dashboard'));
    assert.equal(unauthDash.status, 302);
    assert.ok(unauthDash.headers.get('location')?.startsWith('/api/auth/login'));

    const authDash = await nextMiddleware(
      new Request('https://app.example.com/dashboard', {
        headers: { Cookie: toCookieHeader(cookieJar) },
      })
    );
    assert.equal(authDash.headers.get('x-middleware-next'), '1');
    assert.equal(authDash.headers.get('x-verifik-user-sub'), sub);

    // Step-Up required on /transfers: denied before proof, allowed after proof
    const deniedTransfer = await nextMiddleware(
      new Request('https://app.example.com/transfers', {
        headers: { Cookie: toCookieHeader(cookieJar), Accept: 'application/json' },
      })
    );
    assert.equal(deniedTransfer.status, 403);

    // Complete real Step-Up for 'wire_transfer' on mock server
    const wireCh = await coreClient.createChallenge({
      projectId: 'proj_e2e',
      authUserId: sub,
      actionType: 'wire_transfer',
      actionMetadata: { amount: 5000 },
    });
    const wireComplete = await coreClient.completeChallenge(wireCh.challengeId, {
      method: 'totp',
      code: '654321',
    });

    const stepUpVerifyRes = await nextHandlers.POST(
      new Request('https://app.example.com/api/auth/step-up/verify', {
        method: 'POST',
        headers: {
          Origin: 'https://app.example.com',
          Cookie: toCookieHeader(cookieJar),
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          proofToken: wireComplete.proofToken,
          action: 'wire_transfer',
          actionMetadata: { amount: 5000 },
        }),
      })
    );
    assert.equal(stepUpVerifyRes.status, 200);
    for (const [k, v] of extractSetCookiePairs(stepUpVerifyRes.headers.getSetCookie())) cookieJar.set(k, v);

    const allowedTransfer = await nextMiddleware(
      new Request('https://app.example.com/transfers', {
        headers: { Cookie: toCookieHeader(cookieJar) },
      })
    );
    assert.equal(allowedTransfer.headers.get('x-middleware-next'), '1');

    const serverSession = await getServerSession(
      new Request('https://app.example.com/transfers', {
        headers: { Cookie: toCookieHeader(cookieJar) },
      }),
      nextConfig
    );
    assert.equal(serverSession?.user.sub, sub);

    const stepUpGrant = await requireStepUp(
      new Request('https://app.example.com/transfers', {
        headers: { Cookie: toCookieHeader(cookieJar) },
      }),
      { ...nextConfig, action: 'wire_transfer' }
    );
    assert.equal(stepUpGrant.authorized, true);
    assert.equal(stepUpGrant.grant.action, 'wire_transfer');

    // Logout clears session & revokes token
    const logoutRes = await nextHandlers.POST(
      new Request('https://app.example.com/api/auth/logout', {
        method: 'POST',
        headers: {
          Origin: 'https://app.example.com',
          Cookie: toCookieHeader(cookieJar),
        },
      })
    );
    assert.equal(logoutRes.status, 200);
    assert.equal(logoutRes.headers.get('clear-site-data'), '"cookies"');
    assert.ok(revokedTokens.length >= 1);

    // =========================================================================
    // 3. @verifik/access-react & @verifik/access-angular integration
    // =========================================================================
    // React Provider + Hooks + SignInButton + StepUpGuard against mock HTTP server
    const reactClient = new VerifikAccessClient({
      baseUrl,
      clientId,
      redirectUri: 'http://localhost:3000/callback',
      apiKey: operatorToken,
    });
    const harness = createHookTestHarness();
    const renderReactTree = () =>
      harness.render(() => {
        VerifikAccessProvider({ client: reactClient, autoLoadSession: false });
        return {
          auth: useVerifikAuth(),
          stepUp: useStepUp(),
          pk: usePasskeys(),
          sess: useSessions(),
          signInEl: SignInButton({ label: 'Sign in with Verifik' }),
          guardEl: StepUpGuard({
            action: 'delete_account',
            children: { type: 'div', props: { 'data-testid': 'protected-account' }, key: null },
          }),
        };
      });

    let reactCtx = renderReactTree();
    assert.equal(reactCtx.auth.isAuthenticated, false);
    assert.equal(reactCtx.signInEl.type, 'button');

    const reactAuthz = await reactCtx.auth.login({ scope: 'openid profile' });
    const reactAuthzRes = await fetch(reactAuthz.url, { redirect: 'manual' });
    await reactCtx.auth.handleCallback(reactAuthzRes.headers.get('location'));
    reactCtx = renderReactTree();
    assert.equal(reactCtx.auth.isAuthenticated, true);
    assert.equal(reactCtx.auth.user?.sub, sub);

    const reactCh = await reactCtx.stepUp.createChallenge({
      projectId: 'proj_e2e',
      authUserId: sub,
      actionType: 'delete_account',
    });
    await reactCtx.stepUp.completeChallenge(reactCh.challengeId, { method: 'totp', code: '111222' });
    reactCtx = renderReactTree();
    assert.equal(reactCtx.stepUp.hasVerifiedAction('delete_account'), true);
    assert.equal(reactCtx.guardEl.props['data-testid'], 'protected-account');

    const reactPkRes = await reactCtx.pk.listPasskeys();
    assert.equal(reactPkRes.rpId, 'localhost');
    const reactSessRes = await reactCtx.sess.listSessions();
    assert.equal(reactSessRes.data.length, 1); // sess_e2e_other was revoked earlier
    harness.reset();

    // Angular Service + Signals + Guards + verifikAuthInterceptor origin enforcement
    const ngConfig = {
      baseUrl,
      clientId,
      redirectUri: 'http://localhost:4200/callback',
      apiKey: operatorToken,
      apiOrigins: [baseUrl, 'https://trusted-api.example.com'],
    };
    const providers = provideVerifikAccess(ngConfig);
    assert.ok(Array.isArray(providers) && providers.length >= 2);

    const ngService = new VerifikAccessService(ngConfig);
    const ngAuthz = await ngService.login({ scope: 'openid profile' });
    const ngAuthzRes = await fetch(ngAuthz.url, { redirect: 'manual' });
    await ngService.handleCallback(ngAuthzRes.headers.get('location'));

    assert.equal(ngService.isAuthenticated(), true);
    assert.equal(ngService.user()?.sub, sub);
    const ngToken = ngService.getAccessTokenSync();
    assert.ok(ngToken && ngToken.startsWith('at_e2e_'));

    const ngContextProviders = [
      [VERIFIK_ACCESS_CONFIG, ngConfig],
      [VerifikAccessService, ngService],
    ];

    runInVerifikInjectionContext(ngContextProviders, () => {
      // Auth guard allows authenticated user
      assert.equal(verifikAuthGuard({}, { url: '/account/security' }), true);

      // Step-Up guard denies before verification
      const stepUpGuard = verifikStepUpGuard('rotate_keys');
      assert.equal(stepUpGuard({}, { url: '/keys/rotate' }), false);
    });

    const ngCh = await ngService.createStepUpChallenge({
      projectId: 'proj_e2e',
      authUserId: sub,
      actionType: 'rotate_keys',
    });
    await ngService.completeStepUpChallenge(ngCh.challengeId, { method: 'kyc', appRegistrationId: 'appreg_ng_1' });
    assert.equal(ngService.hasVerifiedStepUp('rotate_keys'), true);

    await ngService.listSessions();
    assert.equal(ngService.sessions().length, 1);

    runInVerifikInjectionContext(ngContextProviders, () => {
      // Step-Up guard allows after verification
      assert.equal(verifikStepUpGuard('rotate_keys')({}, { url: '/keys/rotate' }), true);

      // Interceptor attaches Bearer token ONLY to allowed origins & relative paths
      let seenHeaders = null;
      const nextHandler = (req) => {
        seenHeaders = req.headers;
        return { status: 200 };
      };

      verifikAuthInterceptor(makeMockAngularHttpRequest(`${baseUrl}/v3/auth/sessions`), nextHandler);
      assert.equal(seenHeaders.get('authorization'), `Bearer ${ngToken}`);

      verifikAuthInterceptor(makeMockAngularHttpRequest('/api/profile'), nextHandler);
      assert.equal(seenHeaders.get('authorization'), `Bearer ${ngToken}`);

      // MUST NOT attach token to untrusted origins or spoofed prefix origins
      for (const untrustedUrl of [
        'https://evil.example.com/collect',
        `${baseUrl}.evil.com/v3/auth/sessions`,
        'https://trusted-api.example.com.attacker.net/data',
        'http://trusted-api.example.com/data',
      ]) {
        verifikAuthInterceptor(makeMockAngularHttpRequest(untrustedUrl), nextHandler);
        assert.equal(
          seenHeaders.get('authorization'),
          null,
          `verifikAuthInterceptor must NOT attach Authorization header to ${untrustedUrl}`
        );
      }
    });

    // Cleanly keep renderReactTree referenced
    assert.equal(typeof renderReactTree, 'function');
  } finally {
    if (origNavigatorDesc) {
      Object.defineProperty(globalThis, 'navigator', origNavigatorDesc);
    } else {
      delete globalThis.navigator;
    }
    if (origPkcDesc) {
      Object.defineProperty(globalThis, 'PublicKeyCredential', origPkcDesc);
    } else {
      delete globalThis.PublicKeyCredential;
    }
    await new Promise((resolve) => server.close(resolve));
  }
});
