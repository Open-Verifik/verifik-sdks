import test from 'node:test';
import assert from 'node:assert/strict';
import { VerifikAccessClient } from '@verifik/access';
import {
  SignInButton,
  StepUpGuard,
  VerifikAccessProvider,
  createHookTestHarness,
  usePasskeys,
  useSessions,
  useStepUp,
  useVerifikAuth,
} from '../dist/esm/node-entry.js';

const encoder = new TextEncoder();

function toBase64Url(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  return Buffer.from(bytes).toString('base64url');
}

async function createEs256KeyPair(kid = 'react-kid-1') {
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

test('useVerifikAuth throws helpful MISSING_PROVIDER error outside VerifikAccessProvider', () => {
  const harness = createHookTestHarness();
  assert.throws(
    () => harness.render(() => useVerifikAuth()),
    (err) => err.code === 'MISSING_PROVIDER'
  );
  harness.reset();
});

test('VerifikAccessProvider + hooks cover PKCE login/callback/logout, StepUpGuard, Passkeys, and Sessions', async () => {
  const { privateKey, jwk } = await createEs256KeyPair();
  const baseUrl = 'https://api.verifik.co';
  const clientId = 'client_react_app';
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
          sub: 'usr_react_1',
          aud: clientId,
          nonce: currentNonce,
          email: 'sam@example.com',
          name: 'Sam React',
          iat: nowSec,
          exp: nowSec + 3600,
        }
      );
      return new Response(
        JSON.stringify({
          access_token: 'at_react_1',
          refresh_token: 'rt_react_1',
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
            challengeId: 'ch_self_react',
            status: 'pending',
            projectId: 'proj_react',
            actionType: body.action_type,
            actionHash: 'hash_self',
            allowedMethods: body.methods || ['totp', 'passkey'],
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
            challengeUrl: 'https://access.verifik.co/step-up/ch_self_react',
          },
        }),
        { status: 201 }
      );
    }
    if (url === `${baseUrl}/v3/auth/step-up/ch_react_1/complete` && method === 'POST') {
      return new Response(
        JSON.stringify({
          data: {
            completed: true,
            challengeId: 'ch_react_1',
            verifiedMethod: 'totp',
            actionType: 'delete_org',
            actionHash: 'hash_org',
            amr: ['otp'],
            acr: 'urn:verifik:loa:high',
            proofToken: 'proof_jwt_react',
            returnUrl: '/settings',
            expiresAt: new Date(Date.now() + 300_000).toISOString(),
          },
        }),
        { status: 200 }
      );
    }
    if (url.startsWith(`${baseUrl}/v3/auth/passkeys`) && method === 'GET') {
      return new Response(
        JSON.stringify({
          data: {
            rpId: 'app.example.com',
            userId: 'dXNyX3JlYWN0XzE',
            credentials: [
              {
                _id: 'pk_1',
                credentialId: 'Y3JlZF8x',
                deviceName: 'MacBook Pro',
                aaguid: '00000000-0000-0000-0000-000000000000',
                deviceType: 'multiDevice',
                backedUp: true,
                transports: ['internal'],
                rpId: 'app.example.com',
                status: 'active',
                createdAt: '2026-12-01T00:00:00Z',
                lastUsedAt: null,
              },
            ],
            total: 1,
            limit: 20,
            page: 1,
            pages: 1,
          },
        }),
        { status: 200 }
      );
    }
    if (url === `${baseUrl}/v3/auth/passkeys/pk_1` && method === 'PATCH') {
      return new Response(
        JSON.stringify({
          data: {
            _id: 'pk_1',
            credentialId: 'Y3JlZF8x',
            deviceName: 'Work Laptop',
            aaguid: '00000000-0000-0000-0000-000000000000',
            deviceType: 'multiDevice',
            backedUp: true,
            transports: ['internal'],
            rpId: 'app.example.com',
            status: 'active',
            createdAt: '2026-12-01T00:00:00Z',
            lastUsedAt: null,
          },
        }),
        { status: 200 }
      );
    }
    if (url === `${baseUrl}/v3/auth/passkeys/pk_1` && method === 'DELETE') {
      const body = JSON.parse(String(init?.body || '{}'));
      assert.equal(init?.headers?.['x-step-up-proof'], 'proof_del_react');
      assert.equal(body.stepUpProof, 'proof_del_react');
      return new Response(JSON.stringify({ data: { _id: 'pk_1', status: 'revoked' } }), { status: 200 });
    }
    if (url.startsWith(`${baseUrl}/v3/auth/sessions`) && method === 'GET') {
      return new Response(
        JSON.stringify({
          data: [
            { _id: 'sess_1', status: 'active', amr: ['pwd'], acr: '1', isCurrent: true },
            { _id: 'sess_2', status: 'active', amr: ['otp'], acr: '2', isCurrent: false },
          ],
          total: 2,
          limit: 20,
          page: 1,
          pages: 1,
        }),
        { status: 200 }
      );
    }
    if (url === `${baseUrl}/v3/auth/sessions/sess_2/revoke` && method === 'POST') {
      return new Response(JSON.stringify({ data: { _id: 'sess_2', status: 'revoked' } }), { status: 200 });
    }
    if (url === `${baseUrl}/v3/auth/sessions/revoke-all` && method === 'POST') {
      const body = JSON.parse(String(init?.body || '{}'));
      assert.equal(init?.headers?.['x-step-up-proof'], 'proof_revoke_react');
      assert.equal(body.stepUpProof, 'proof_revoke_react');
      return new Response(JSON.stringify({ data: { revokedCount: 1 } }), { status: 200 });
    }

    throw new Error(`Unexpected fetch: ${method} ${url}`);
  };

  const client = new VerifikAccessClient({
    baseUrl,
    clientId,
    redirectUri: 'https://app.example.com/callback',
    fetch: mockFetch,
  });

  const harness = createHookTestHarness();
  const renderTree = () =>
    harness.render(() => {
      VerifikAccessProvider({ client, autoLoadSession: false });
      return {
        auth: useVerifikAuth(),
        stepUp: useStepUp(),
        passkeys: usePasskeys(),
        sessions: useSessions(),
        signInEl: SignInButton({ label: 'Continue with Verifik' }),
        guardEl: StepUpGuard({
          action: 'delete_org',
          verifyLabel: 'Verify to Delete Org',
          children: { type: 'div', props: { 'data-testid': 'protected-panel' }, key: null },
        }),
      };
    });

  let tree = renderTree();
  assert.equal(tree.auth.isAuthenticated, false);
  assert.equal(tree.signInEl.type, 'button');
  assert.equal(tree.signInEl.props.type, 'button');
  assert.equal(tree.signInEl.props.children, 'Continue with Verifik');
  assert.equal(tree.guardEl.type, 'div');
  assert.equal(tree.guardEl.props.children.type, 'button');
  assert.equal(tree.guardEl.props.children.props.children, 'Verify to Delete Org');

  // Login -> PKCE authorize URL -> Callback
  const authRes = await tree.auth.login({ scope: 'openid email' });
  currentNonce = authRes.nonce;
  assert.match(authRes.url, /code_challenge_method=S256/);

  await tree.auth.handleCallback(
    `https://app.example.com/callback?code=c_react&state=${encodeURIComponent(authRes.state)}`
  );

  tree = renderTree();
  assert.equal(tree.auth.isAuthenticated, true);
  assert.equal(tree.auth.user?.sub, 'usr_react_1');
  assert.equal(await tree.auth.getAccessToken(), 'at_react_1');

  // Step-Up completes -> StepUpGuard unlocks children
  await tree.stepUp.completeChallenge('ch_react_1', { method: 'totp', code: '654321' });
  tree = renderTree();
  assert.equal(tree.stepUp.hasVerifiedAction('delete_org'), true);
  assert.equal(tree.guardEl.props['data-testid'], 'protected-panel');

  // Passkeys list / rename / delete
  await tree.passkeys.listPasskeys();
  tree = renderTree();
  assert.equal(tree.passkeys.passkeys.length, 1);
  assert.equal(tree.passkeys.rpId, 'app.example.com');

  await tree.passkeys.renamePasskey('pk_1', 'Work Laptop');
  tree = renderTree();
  assert.equal(tree.passkeys.passkeys[0].deviceName, 'Work Laptop');

  const selfCh = await tree.stepUp.createSelfChallenge('account.passkey.delete');
  assert.equal(selfCh.challengeId, 'ch_self_react');
  assert.equal(selfCh.actionType, 'account.passkey.delete');

  await tree.passkeys.deletePasskey('pk_1', { stepUpProof: 'proof_del_react' });
  tree = renderTree();
  assert.equal(tree.passkeys.passkeys.length, 0);

  // Sessions list / revoke / revokeAll with stepUpProof
  await tree.sessions.listSessions();
  tree = renderTree();
  assert.equal(tree.sessions.sessions.length, 2);

  await tree.sessions.revokeSession('sess_2');
  tree = renderTree();
  assert.equal(tree.sessions.sessions.length, 1);
  assert.equal(tree.sessions.sessions[0]._id, 'sess_1');

  const revokeAllRes = await tree.sessions.revokeAllSessions({
    excludeCurrent: true,
    stepUpProof: 'proof_revoke_react',
  });
  assert.equal(revokeAllRes.revokedCount, 1);

  // Logout clears everything
  await tree.auth.logout();
  tree = renderTree();
  assert.equal(tree.auth.isAuthenticated, false);
  assert.equal(tree.auth.user, null);
  assert.equal(tree.stepUp.hasVerifiedAction('delete_org'), false);
  assert.equal(tree.sessions.sessions.length, 0);

  // SignInButton onClick invokes login() and StepUpGuard supports render-prop fallback
  let signInResult = null;
  const customBtn = harness.render(() => {
    VerifikAccessProvider({ client, autoLoadSession: false });
    return SignInButton({
      label: 'Sign In',
      onSuccess: (res) => {
        signInResult = res;
      },
    });
  });
  await customBtn.props.onClick();
  assert.ok(signInResult?.url);

  let fallbackArgs = null;
  harness.render(() => {
    VerifikAccessProvider({ client, autoLoadSession: false });
    return StepUpGuard({
      action: 'delete_org',
      fallback: (ctx) => {
        fallbackArgs = ctx;
        return null;
      },
    });
  });
  assert.equal(fallbackArgs?.action, 'delete_org');
  assert.equal(typeof fallbackArgs?.verify, 'function');

  harness.reset();
});

test('CJS entrypoint exports all React provider, hooks, and components', async () => {
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const cjs = req('../dist/cjs/node-entry.js');
  assert.equal(typeof cjs.VerifikAccessProvider, 'function');
  assert.equal(typeof cjs.useVerifikAuth, 'function');
  assert.equal(typeof cjs.useStepUp, 'function');
  assert.equal(typeof cjs.usePasskeys, 'function');
  assert.equal(typeof cjs.useSessions, 'function');
  assert.equal(typeof cjs.SignInButton, 'function');
  assert.equal(typeof cjs.StepUpGuard, 'function');
});
