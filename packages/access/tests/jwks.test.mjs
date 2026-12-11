import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  JwksClient,
  VerifikAccessError,
  computeActionHash,
  toBase64Url,
  verifyIdToken,
  verifyJwt,
  verifyStepUpProofToken,
} from '../dist/esm/index.js';

async function createEs256KeyPair(kid) {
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

test('JwksClient caches JWKS by TTL and auto-refreshes when encountering unknown kid', async () => {
  const key1 = await createEs256KeyPair('kid_1');
  const key2 = await createEs256KeyPair('kid_2');
  let activeKeys = [key1.publicJwk];
  let fetchCount = 0;

  const jwksClient = new JwksClient({
    jwksUri: 'https://api.verifik.co/.well-known/jwks.json',
    cacheTtlMs: 60_000,
    fetch: async () => {
      fetchCount++;
      return new Response(JSON.stringify({ keys: activeKeys }), { status: 200 });
    },
  });

  const now = Math.floor(Date.now() / 1000);
  const token1 = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'c1', exp: now + 300 },
    key1
  );
  const token1b = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'c1', exp: now + 300 },
    key1
  );

  await verifyIdToken(token1, { jwksClient, issuer: 'https://api.verifik.co', audience: 'c1' });
  await verifyIdToken(token1b, { jwksClient, issuer: 'https://api.verifik.co', audience: 'c1' });
  assert.equal(fetchCount, 1);

  // Rotate to key2 and verify unknown kid triggers automatic refresh
  activeKeys = [key1.publicJwk, key2.publicJwk];
  const token2 = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u2', aud: 'c1', exp: now + 300 },
    key2
  );
  const claims2 = await verifyIdToken(token2, { jwksClient, issuer: 'https://api.verifik.co', audience: 'c1' });
  assert.equal(claims2.sub, 'u2');
  assert.equal(fetchCount, 2);
});

test('verifyJwt rejects tampered signature, wrong alg, expired exp, future nbf, wrong iss/aud/nonce', async () => {
  const kp = await createEs256KeyPair('k_sec');
  const now = Math.floor(Date.now() / 1000);

  const valid = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'client_a', nonce: 'n1', exp: now + 120, nbf: now - 10 },
    kp
  );

  // Tampered payload
  const parts = valid.split('.');
  const tamperedPayload = toBase64Url(JSON.stringify({ iss: 'https://api.verifik.co', sub: 'admin', aud: 'client_a', exp: now + 120 }));
  await assert.rejects(
    () => verifyJwt(`${parts[0]}.${tamperedPayload}.${parts[2]}`, { jwk: kp.publicJwk }),
    (err) => err instanceof VerifikAccessError && err.code === 'INVALID_SIGNATURE'
  );

  // Alg confusion
  const noneHeader = toBase64Url(JSON.stringify({ alg: 'none', kid: 'k_sec' }));
  await assert.rejects(
    () => verifyJwt(`${noneHeader}.${parts[1]}.${parts[2]}`, { jwk: kp.publicJwk }),
    (err) => err instanceof VerifikAccessError && err.code === 'UNSUPPORTED_ALG'
  );

  // Expired beyond clock tolerance
  const expired = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'client_a', exp: now - 120 },
    kp
  );
  await assert.rejects(
    () => verifyJwt(expired, { jwk: kp.publicJwk, clockToleranceSeconds: 30 }),
    (err) => err instanceof VerifikAccessError && err.code === 'TOKEN_EXPIRED'
  );

  // Within clock tolerance succeeds
  const withinTolerance = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'client_a', exp: now - 10 },
    kp
  );
  const ok = await verifyJwt(withinTolerance, { jwk: kp.publicJwk, clockToleranceSeconds: 30 });
  assert.equal(ok.claims.sub, 'u1');

  // Future nbf
  const futureNbf = await signEs256Jwt(
    { iss: 'https://api.verifik.co', sub: 'u1', aud: 'client_a', exp: now + 300, nbf: now + 120 },
    kp
  );
  await assert.rejects(
    () => verifyJwt(futureNbf, { jwk: kp.publicJwk, clockToleranceSeconds: 10 }),
    (err) => err instanceof VerifikAccessError && err.code === 'TOKEN_NOT_YET_VALID'
  );

  // Wrong issuer / audience / nonce
  await assert.rejects(
    () => verifyIdToken(valid, { jwk: kp.publicJwk, issuer: 'https://evil.example' }),
    (err) => err instanceof VerifikAccessError && err.code === 'INVALID_ISSUER'
  );
  await assert.rejects(
    () => verifyIdToken(valid, { jwk: kp.publicJwk, audience: 'other_client' }),
    (err) => err instanceof VerifikAccessError && err.code === 'INVALID_AUDIENCE'
  );
  await assert.rejects(
    () => verifyIdToken(valid, { jwk: kp.publicJwk, nonce: 'wrong_nonce' }),
    (err) => err instanceof VerifikAccessError && err.code === 'INVALID_NONCE'
  );
});

test('verifyStepUpProofToken enforces verifik.step_up+jwt, action_type, canonical action_hash, sub, acr, and amr', async () => {
  const kp = await createEs256KeyPair('stepup_k1');
  const now = Math.floor(Date.now() / 1000);
  const hashA = await computeActionHash('wire_transfer', { currency: 'USD', amount: 500 });
  const hashB = await computeActionHash('wire_transfer', { amount: 500, currency: 'USD' });
  assert.equal(hashA, hashB);

  const proof = await signEs256Jwt(
    {
      typ: 'verifik.step_up+jwt',
      iss: 'https://api.verifik.co',
      aud: 'proj_1',
      sub: 'usr_1',
      jti: 'stpp_123',
      step_up_id: 'stpu_123',
      action_type: 'wire_transfer',
      action_hash: hashA,
      amr: ['hwk', 'uv'],
      acr: 'aal2',
      exp: now + 300,
    },
    kp
  );

  const verified = await verifyStepUpProofToken(proof, {
    jwk: kp.publicJwk,
    issuer: 'https://api.verifik.co',
    audience: 'proj_1',
    expectedSub: 'usr_1',
    expectedActionType: 'wire_transfer',
    expectedActionMetadata: { amount: 500, currency: 'USD' },
    requiredAcr: 'aal2',
    requiredAmr: ['hwk'],
  });
  assert.equal(verified.step_up_id, 'stpu_123');
  assert.deepEqual(verified.amr, ['hwk', 'uv']);

  await assert.rejects(
    () =>
      verifyStepUpProofToken(proof, {
        jwk: kp.publicJwk,
        expectedActionType: 'wire_transfer',
        expectedActionMetadata: { amount: 999, currency: 'USD' },
      }),
    (err) => err instanceof VerifikAccessError && err.code === 'STEP_UP_ACTION_HASH_MISMATCH'
  );

  await assert.rejects(
    () =>
      verifyStepUpProofToken(proof, {
        jwk: kp.publicJwk,
        expectedActionType: 'delete_account',
      }),
    (err) => err instanceof VerifikAccessError && err.code === 'STEP_UP_ACTION_MISMATCH'
  );

  await assert.rejects(
    () =>
      verifyStepUpProofToken(proof, {
        jwk: kp.publicJwk,
        requiredAmr: ['kyc'],
      }),
    (err) => err instanceof VerifikAccessError && err.code === 'STEP_UP_AMR_MISMATCH'
  );

  // Sandbox proofs (sandbox: true) are rejected by default (fail-closed) unless allowSandbox: true
  const sandboxProof = await signEs256Jwt(
    {
      typ: 'verifik.step_up+jwt',
      iss: 'https://api.verifik.co',
      aud: 'proj_1',
      sub: 'usr_1',
      jti: 'stpp_sb_1',
      step_up_id: 'stpu_sb_1',
      action_type: 'wire_transfer',
      action_hash: hashA,
      amr: ['face_liveness'],
      acr: 'aal2',
      sandbox: true,
      exp: now + 300,
    },
    kp
  );

  await assert.rejects(
    () =>
      verifyStepUpProofToken(sandboxProof, {
        jwk: kp.publicJwk,
        expectedActionType: 'wire_transfer',
      }),
    (err) => err instanceof VerifikAccessError && err.status === 403 && err.code === 'sandbox_proof_rejected'
  );

  const allowedSandbox = await verifyStepUpProofToken(sandboxProof, {
    jwk: kp.publicJwk,
    expectedActionType: 'wire_transfer',
    allowSandbox: true,
  });
  assert.equal(allowedSandbox.sandbox, true);
  assert.equal(allowedSandbox.step_up_id, 'stpu_sb_1');
});
