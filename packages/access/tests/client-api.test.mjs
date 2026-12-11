import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VerifikAccessClient,
  VerifikAccessError,
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
  safeSignalAllAcceptedCredentials,
  serializeCredential,
} from '../dist/esm/index.js';

test('Passkeys: options parsing fallback, conditional UI, 404 signalUnknownCredential using server rpId, register/list/rename/delete', async () => {
  const signalUnknownCalls = [];
  const signalAllCalls = [];
  const originalPKC = globalThis.PublicKeyCredential;
  const originalNavigator = globalThis.navigator;

  globalThis.PublicKeyCredential = class {
    static async getClientCapabilities() {
      return { conditionalGet: true };
    }
    static async signalUnknownCredential(args) {
      signalUnknownCalls.push(args);
    }
    static async signalAllAcceptedCredentials(args) {
      signalAllCalls.push(args);
    }
  };

  let getArgs = null;
  let createArgs = null;
  const fakeRawId = new Uint8Array([1, 2, 3, 4]).buffer;

  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      credentials: {
        async get(opts) {
          getArgs = opts;
          return {
            id: 'AQIDBA',
            rawId: fakeRawId,
            type: 'public-key',
            response: {
              clientDataJSON: new Uint8Array([5, 6]).buffer,
              authenticatorData: new Uint8Array([7, 8]).buffer,
              signature: new Uint8Array([9, 10]).buffer,
            },
            getClientExtensionResults: () => ({}),
          };
        },
        async create(opts) {
          createArgs = opts;
          return {
            id: 'CREDID1',
            rawId: fakeRawId,
            type: 'public-key',
            toJSON: () => ({ id: 'CREDID1', type: 'public-key', response: {} }),
          };
        },
      },
    },
  });

  try {
    // Fallback parsing converts base64url strings to Uint8Array
    const reqOpts = parseRequestOptionsFromJSON({
      challenge: 'AQIDBA',
      rpId: 'auth.example.com',
      allowCredentials: [{ type: 'public-key', id: 'AQIDBA' }],
    });
    assert.ok(reqOpts.challenge instanceof Uint8Array);
    assert.ok(reqOpts.allowCredentials[0].id instanceof Uint8Array);

    const creOpts = parseCreationOptionsFromJSON({
      challenge: 'AQIDBA',
      user: { id: 'dXNyXzE', name: 'alex@example.com' },
      excludeCredentials: [{ type: 'public-key', id: 'AQIDBA' }],
    });
    assert.ok(creOpts.user.id instanceof Uint8Array);

    // 404 verify triggers signalUnknownCredential with server rpId (not window.location.hostname)
    const client404 = new VerifikAccessClient({
      fetch: async (url) => {
        if (url.endsWith('/v3/passkeys/authenticate/options')) {
          return new Response(
            JSON.stringify({
              data: {
                challengeId: 'pk_ch_1',
                options: { challenge: 'AQIDBA', rpId: 'server-rp.verifik.co', allowCredentials: [] },
              },
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ code: 'passkey_not_found', message: 'Not found' }), { status: 404 });
      },
    });

    const ac = new AbortController();
    await assert.rejects(
      () => client404.authenticateWithPasskey({ projectId: 'proj_1', mediation: 'conditional', signal: ac.signal }),
      (err) => err instanceof VerifikAccessError && err.status === 404 && err.code === 'passkey_not_found'
    );
    assert.equal(getArgs.mediation, 'conditional');
    assert.equal(getArgs.signal, ac.signal);
    assert.deepEqual(signalUnknownCalls, [{ rpId: 'server-rp.verifik.co', credentialId: 'AQIDBA' }]);

    // Register, list, rename, delete
    const requests = [];
    const client = new VerifikAccessClient({
      fetch: async (url, init) => {
        requests.push({ url, method: init.method, body: init.body, headers: init.headers });
        if (url.endsWith('/v3/auth/passkeys/register/options')) {
          return new Response(
            JSON.stringify({
              data: {
                challengeId: 'reg_ch_1',
                options: { challenge: 'AQIDBA', user: { id: 'dXNyXzE', name: 'alex@example.com' } },
              },
            }),
            { status: 200 }
          );
        }
        if (url.endsWith('/v3/auth/passkeys/register/verify')) {
          return new Response(
            JSON.stringify({ data: { registered: true, passkey: { _id: 'pk_1', credentialId: 'CREDID1' } } }),
            { status: 200 }
          );
        }
        if (url.includes('/v3/auth/passkeys?')) {
          return new Response(
            JSON.stringify({
              data: {
                rpId: 'access.verifik.co',
                userId: 'dXNyXzE',
                credentials: [{ _id: 'pk_1', credentialId: 'CREDID1', deviceName: 'MacBook' }],
              },
              total: 1,
              limit: 20,
              page: 1,
              pages: 1,
            }),
            { status: 200 }
          );
        }
        if (url.endsWith('/v3/auth/passkeys/pk_1') && init.method === 'PATCH') {
          return new Response(
            JSON.stringify({ data: { _id: 'pk_1', credentialId: 'CREDID1', deviceName: 'Work Mac' } }),
            { status: 200 }
          );
        }
        if (url.endsWith('/v3/auth/passkeys/pk_1') && init.method === 'DELETE') {
          return new Response(
            JSON.stringify({ data: { _id: 'pk_1', status: 'revoked' } }),
            { status: 200 }
          );
        }
        return new Response('{}', { status: 404 });
      },
    });
    await client.setTokens({ accessToken: 'end_user_jwt', tokenType: 'Bearer' });

    const reg = await client.registerPasskey({ deviceName: 'MacBook', stepUpProof: 'proof_reg_1' });
    assert.equal(reg.registered, true);
    assert.ok(createArgs.publicKey.challenge instanceof Uint8Array);
    const regOptReq = requests.find((r) => r.url.endsWith('/v3/auth/passkeys/register/options'));
    const regVerifyReq = requests.find((r) => r.url.endsWith('/v3/auth/passkeys/register/verify'));
    assert.equal(regOptReq.headers['x-step-up-proof'], 'proof_reg_1');
    assert.equal(JSON.parse(regOptReq.body).stepUpProof, 'proof_reg_1');
    assert.equal(regVerifyReq.headers['x-step-up-proof'], 'proof_reg_1');
    assert.equal(JSON.parse(regVerifyReq.body).stepUpProof, 'proof_reg_1');

    const listed = await client.listPasskeys({ limit: 20 });
    assert.equal(listed.rpId, 'access.verifik.co');
    assert.equal(listed.userId, 'dXNyXzE');
    assert.equal(listed.credentials.length, 1);

    await safeSignalAllAcceptedCredentials(listed.rpId, listed.userId, ['CREDID1', 'invalid==']);
    assert.deepEqual(signalAllCalls, [
      { rpId: 'access.verifik.co', userId: 'dXNyXzE', allAcceptedCredentialIds: ['CREDID1'] },
    ]);

    const renamed = await client.renamePasskey('pk_1', 'Work Mac');
    assert.equal(renamed.deviceName, 'Work Mac');
    const deleted = await client.deletePasskey('pk_1', { proofToken: 'proof_del_1' });
    assert.equal(deleted.status, 'revoked');
    const delReq = requests.find((r) => r.url.endsWith('/v3/auth/passkeys/pk_1') && r.method === 'DELETE');
    assert.equal(delReq.headers['x-step-up-proof'], 'proof_del_1');
    assert.equal(JSON.parse(delReq.body).stepUpProof, 'proof_del_1');

    const serialized = serializeCredential({
      id: 'abc',
      rawId: fakeRawId,
      type: 'public-key',
      response: { clientDataJSON: new Uint8Array([1]).buffer },
    });
    assert.equal(serialized.id, 'abc');
    assert.equal(serialized.rawId, 'AQIDBA');
  } finally {
    globalThis.PublicKeyCredential = originalPKC;
    if (originalNavigator) {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: originalNavigator });
    }
  }
});

test('Step-Up supports all 5 methods (totp, passkey, face_liveness, human_id, kyc) and origin-checked launchStepUp popup', async () => {
  const seen = [];
  const client = new VerifikAccessClient({
    apiKey: 'op_jwt',
    accessAppUrl: 'https://access.verifik.co',
    fetch: async (url, init) => {
      const body = init.body ? JSON.parse(String(init.body)) : undefined;
      seen.push({ url, method: init.method, body, auth: init.headers.Authorization });

      if (url.endsWith('/v3/auth/step-up/self')) {
        return new Response(
          JSON.stringify({
            data: {
              challengeId: 'stpu_self_1',
              status: 'pending',
              projectId: 'proj_1',
              actionType: body.action_type,
              actionHash: 'self_hash',
              allowedMethods: body.methods || ['totp', 'passkey'],
              expiresAt: '2026-12-31T00:00:00.000Z',
              challengeUrl: 'https://access.verifik.co/step-up/stpu_self_1',
              sandbox: false,
            },
          }),
          { status: 201 }
        );
      }
      if (url.endsWith('/v3/auth/step-up')) {
        return new Response(
          JSON.stringify({
            data: {
              challengeId: 'stpu_1',
              status: 'pending',
              projectId: 'proj_1',
              actionType: body.actionType,
              actionHash: 'abc123',
              allowedMethods: body.allowedMethods,
              expiresAt: '2026-12-31T00:00:00.000Z',
              challengeUrl: 'https://access.verifik.co/step-up/stpu_1',
            },
          }),
          { status: 201 }
        );
      }
      if (url.endsWith('/v3/auth/step-up/stpu_1/inspect')) {
        return new Response(
          JSON.stringify({
            data: {
              challengeId: 'stpu_1',
              status: 'pending',
              allowedMethods: ['totp', 'passkey', 'face_liveness', 'human_id', 'kyc'],
              availableForUser: { totp: true, passkey: true, face_liveness: true, human_id: true, kyc: true },
            },
          }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/step-up/stpu_1/passkey/options')) {
        return new Response(
          JSON.stringify({ data: { challengeId: 'pk_step_1', options: { rpId: 'access.verifik.co', challenge: 'AQID' } } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/step-up/stpu_1/complete')) {
        return new Response(
          JSON.stringify({
            data: {
              completed: true,
              challengeId: 'stpu_1',
              verifiedMethod: body.method,
              proofToken: `proof_${body.method}`,
              amr: ['hwk'],
              acr: 'aal2',
            },
          }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/step-up/verify')) {
        if (body.proofToken === 'proof_sandbox') {
          return new Response(
            JSON.stringify({ data: { valid: true, challengeId: 'stpu_sb', verifiedMethod: 'face_liveness', acr: 'aal2', sandbox: true } }),
            { status: 200 }
          );
        }
        return new Response(
          JSON.stringify({ data: { valid: true, challengeId: 'stpu_1', verifiedMethod: 'kyc', acr: 'aal2', sandbox: false } }),
          { status: 200 }
        );
      }
      return new Response('{}', { status: 404 });
    },
  });

  const created = await client.createChallenge({
    projectId: 'proj_1',
    authUserId: 'usr_1',
    actionType: 'wire_transfer',
    actionMetadata: { amount: 500 },
    allowedMethods: ['totp', 'passkey', 'face_liveness', 'human_id', 'kyc'],
  });
  assert.equal(created.challengeId, 'stpu_1');

  const inspected = await client.inspectChallenge('stpu_1', 'user_jwt');
  assert.equal(inspected.availableForUser.kyc, true);

  const pkOpts = await client.getPasskeyOptions('stpu_1', 'user_jwt');
  assert.equal(pkOpts.challengeId, 'pk_step_1');

  const selfChallenge = await client.createSelfChallenge(
    'account.sessions.revoke_all',
    { methods: ['totp', 'passkey'] },
    'user_jwt'
  );
  assert.equal(selfChallenge.challengeId, 'stpu_self_1');
  assert.equal(selfChallenge.actionType, 'account.sessions.revoke_all');
  const selfReq = seen.find((s) => s.url.endsWith('/v3/auth/step-up/self'));
  assert.equal(selfReq.body.action_type, 'account.sessions.revoke_all');
  assert.deepEqual(selfReq.body.methods, ['totp', 'passkey']);
  assert.equal(selfReq.auth, 'Bearer user_jwt');

  const payloads = [
    { method: 'totp', code: '123456' },
    { method: 'passkey', passkeyChallengeId: 'pk_step_1', credential: { id: 'cred_1' } },
    { method: 'face_liveness', image: 'data:image/jpeg;base64,/9j/4AAQ' },
    { method: 'human_id', humanIdToken: 'hid_jwt', image: 'base64img' },
    { method: 'human_id', faceBase64: 'base64face' },
    { method: 'human_id', selfie: 'base64selfie' },
    { method: 'kyc', documentNumber: 'AB123456' },
  ];
  for (const p of payloads) {
    const res = await client.completeChallenge('stpu_1', p, 'user_jwt');
    assert.equal(res.completed, true);
    assert.equal(res.verifiedMethod, p.method);
  }

  // Bare human_id without selfie or biometricValidationId is rejected client-side
  await assert.rejects(
    () => client.completeChallenge('stpu_1', { method: 'human_id', humanIdToken: 'hid_jwt' }, 'user_jwt'),
    (err) => err instanceof VerifikAccessError && err.status === 400 && err.code === 'humanid_proof_requires_biometric'
  );

  const verified = await client.verifyProof({ proofToken: 'proof_kyc', expectedActionType: 'wire_transfer' });
  assert.equal(verified.valid, true);
  assert.equal(verified.sandbox, false);

  await assert.rejects(
    () => client.verifyProof({ proofToken: 'proof_sandbox', expectedActionType: 'wire_transfer' }),
    (err) => err instanceof VerifikAccessError && err.status === 403 && err.code === 'sandbox_proof_rejected'
  );
  const sandboxVerified = await client.verifyProof({
    proofToken: 'proof_sandbox',
    expectedActionType: 'wire_transfer',
    allowSandbox: true,
  });
  assert.equal(sandboxVerified.valid, true);
  assert.equal(sandboxVerified.sandbox, true);

  // Mock browser window for launchStepUp popup postMessage + strict validateOrigin check
  const listeners = new Map();
  let closed = false;
  const originalWindow = globalThis.window;
  globalThis.window = {
    open: () => ({ closed: false, close: () => { closed = true; } }),
    addEventListener: (type, fn) => listeners.set(type, fn),
    removeEventListener: (type) => listeners.delete(type),
  };

  try {
    const promise = client.launchStepUp({ challengeId: 'stpu_1', returnUrl: 'https://app.example.com/cb' });
    const handler = listeners.get('message');
    assert.ok(handler);

    // Spoofed origin message MUST be ignored
    handler({ origin: 'https://access.verifik.co.evil.com', data: { proofToken: 'spoofed', challengeId: 'stpu_1' } });
    // Opaque null origin MUST be ignored
    handler({ origin: 'null', data: { proofToken: 'spoofed2', challengeId: 'stpu_1' } });
    // Trusted origin resolves
    handler({
      origin: 'https://access.verifik.co',
      data: { type: 'verifik:step_up_completed', proofToken: 'real_proof', challengeId: 'stpu_1', verifiedMethod: 'passkey' },
    });

    const popupRes = await promise;
    assert.equal(popupRes.proofToken, 'real_proof');
    assert.equal(popupRes.verifiedMethod, 'passkey');
    assert.equal(closed, true);
  } finally {
    globalThis.window = originalWindow;
  }
});

test('Self-service Sessions and TOTP MFA endpoints + OAuth error mapping', async () => {
  const client = new VerifikAccessClient({
    fetch: async (url, init) => {
      if (url.endsWith('/v3/auth/sessions') || url.includes('/v3/auth/sessions?')) {
        return new Response(
          JSON.stringify({ data: [{ _id: 's1', isCurrent: true, status: 'active' }], total: 1, limit: 20, page: 1, pages: 1 }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/sessions/s2/revoke')) {
        return new Response(JSON.stringify({ data: { _id: 's2', status: 'revoked' } }), { status: 200 });
      }
      if (url.endsWith('/v3/auth/sessions/revoke-all')) {
        const body = JSON.parse(String(init.body || '{}'));
        if (!init.headers['x-step-up-proof'] || body.stepUpProof !== init.headers['x-step-up-proof']) {
          return new Response(
            JSON.stringify({ code: 'Forbidden', message: 'step_up_required', action_type: 'account.sessions.revoke_all' }),
            { status: 403 }
          );
        }
        return new Response(JSON.stringify({ data: { revokedCount: 2 } }), { status: 200 });
      }
      if (url.endsWith('/v3/auth/mfa/status')) {
        return new Response(JSON.stringify({ data: { mfaEnabled: false, mfaPolicy: 'optional' } }), { status: 200 });
      }
      if (url.endsWith('/v3/auth/mfa/totp/enroll')) {
        return new Response(
          JSON.stringify({ data: { factorId: 'f1', secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/...' } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/mfa/totp/confirm')) {
        return new Response(
          JSON.stringify({ data: { enrolled: true, mfaVerified: true, token: 'jwt2', recoveryCodes: ['AAAA-BBBB'] } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/mfa/totp/verify')) {
        const body = JSON.parse(String(init.body || '{}'));
        if (body.code === '000000') {
          return new Response(JSON.stringify({ code: 'invalid_totp_code', message: 'Invalid TOTP code' }), { status: 403 });
        }
        return new Response(
          JSON.stringify({ data: { verified: true, usedRecoveryCode: false, token: 'jwt3' } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/mfa/recovery-codes/regenerate')) {
        return new Response(
          JSON.stringify({ data: { recoveryCodes: ['CCCC-DDDD'], recoveryCodesRemaining: 1 } }),
          { status: 200 }
        );
      }
      if (url.endsWith('/v3/auth/mfa/totp/disable')) {
        return new Response(JSON.stringify({ data: { disabled: true } }), { status: 200 });
      }
      return new Response(JSON.stringify({ code: 'invalid_totp_code', message: 'Invalid TOTP code' }), { status: 403 });
    },
  });
  await client.setTokens({ accessToken: 'user_jwt', tokenType: 'Bearer' });

  const sessions = await client.listSessions();
  assert.equal(sessions.data[0].isCurrent, true);
  assert.equal((await client.revokeSession('s2')).status, 'revoked');
  await assert.rejects(
    () => client.revokeAllSessions({ excludeCurrent: true }),
    (err) =>
      err instanceof VerifikAccessError &&
      err.status === 403 &&
      err.message === 'step_up_required' &&
      err.actionType === 'account.sessions.revoke_all'
  );
  assert.equal(
    (await client.revokeAllSessions({ excludeCurrent: true, stepUpProof: 'proof_revoke_1' })).revokedCount,
    2
  );

  assert.equal((await client.getMfaStatus()).mfaPolicy, 'optional');
  assert.equal((await client.enrollTotp()).factorId, 'f1');
  assert.equal((await client.confirmTotp('123456')).enrolled, true);
  assert.equal((await client.verifyTotp('123456')).verified, true);
  await assert.rejects(
    () => client.verifyTotp('000000'),
    (err) => err instanceof VerifikAccessError && err.status === 403 && err.code === 'invalid_totp_code'
  );
  assert.equal((await client.regenerateRecoveryCodes('123456')).recoveryCodesRemaining, 1);
  assert.equal((await client.disableTotp('123456')).disabled, true);
});
