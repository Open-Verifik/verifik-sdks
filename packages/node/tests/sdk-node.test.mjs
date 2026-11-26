import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Verifik, VerifikApiError } from '../dist/esm/index.js';

test('Verifik Node SDK sends multipart/form-data to POST /v3/biometrics/face-match for binary buffers', async () => {
  let capturedUrl = '';
  let capturedOpts = null;

  const mockFetch = async (url, opts) => {
    capturedUrl = url;
    capturedOpts = opts;
    return new Response(
      JSON.stringify({
        data: {
          request_id: 'fm_123',
          face_match: { status: 'Approved', score: 97.5 },
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  };

  const verifik = new Verifik({
    apiKey: 'jwt_test_key_123456',
    baseUrl: 'https://api.verifik.co',
    fetchImpl: mockFetch,
  });

  const res = await verifik.biometrics.faceMatch({
    userImage: Buffer.from([0xff, 0xd8, 0xff]),
    refImage: Buffer.from([0xff, 0xd8, 0xff]),
    requireLiveness: true,
    approveThreshold: 85,
    vendorData: 'user_99',
    metadata: { plan: 'enterprise' },
  });

  assert.equal(capturedUrl, 'https://api.verifik.co/v3/biometrics/face-match');
  assert.equal(capturedOpts.method, 'POST');
  assert.equal(capturedOpts.headers.Authorization, 'Bearer jwt_test_key_123456');
  assert.ok(capturedOpts.body instanceof FormData);
  assert.equal(capturedOpts.body.get('require_liveness'), 'true');
  assert.equal(capturedOpts.body.get('approve_threshold'), '85');
  assert.equal(capturedOpts.body.get('vendor_data'), 'user_99');
  assert.equal(res.face_match.status, 'Approved');
  assert.equal(res.face_match.score, 97.5);
});

test('Verifik Node SDK creates sessions with Idempotency-Key and maps API errors to VerifikApiError', async () => {
  let capturedHeaders = {};
  const mockFetch = async (_url, opts) => {
    capturedHeaders = opts.headers;
    return new Response(
      JSON.stringify({
        data: {
          session_id: 'sess_1',
          session_token: 'vks_live_1',
          status: 'Not Started',
          url: 'https://access.verifik.co/s/vks_live_1',
        },
      }),
      { status: 201 }
    );
  };

  const verifik = new Verifik({ apiKey: 'jwt_key_abc', fetchImpl: mockFetch });
  const session = await verifik.sessions.create(
    { projectFlowId: 'flow_1', vendorData: 'v_1' },
    { idempotencyKey: 'idem_001' }
  );

  assert.equal(capturedHeaders['Idempotency-Key'], 'idem_001');
  assert.equal(session.session_token, 'vks_live_1');

  const failingVerifik = new Verifik({
    apiKey: 'jwt_key_abc',
    fetchImpl: async () =>
      new Response(JSON.stringify({ code: 'NO_FACE_DETECTED', message: 'No face found' }), { status: 422 }),
  });

  await assert.rejects(
    () => failingVerifik.biometrics.faceMatch({ userImage: 'base64a', refImage: 'base64b' }),
    (err) => err instanceof VerifikApiError && err.status === 422 && err.code === 'NO_FACE_DETECTED'
  );
});

test('Verifik.webhooks.verifySignature verifies valid SHA-256 HMAC signatures and rejects tampering', () => {
  const secret = 'whsec_test_secret';
  const body = JSON.stringify({ event: 'session.completed', status: 'Approved' });
  const sig = crypto.createHmac('sha256', secret).update(body).digest('hex');

  assert.equal(Verifik.webhooks.verifySignature(body, `sha256=${sig}`, secret), true);
  assert.equal(Verifik.webhooks.verifySignature(body, sig, secret), true);
  assert.equal(Verifik.webhooks.verifySignature(`${body} `, sig, secret), false);
  assert.equal(Verifik.webhooks.verifySignature(body, 'deadbeef', secret), false);
});
