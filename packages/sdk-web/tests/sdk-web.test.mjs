import test from 'node:test';
import assert from 'node:assert/strict';
import { Verifik, buildVerifikFlowUrl, IFRAME_ALLOW_PERMISSIONS } from '../dist/esm/index.js';

test('buildVerifikFlowUrl builds /s/:sessionToken URL with embed and parentOrigin query params', () => {
  const res = buildVerifikFlowUrl(
    {
      sessionToken: 'vks_live_abc123',
      mode: 'modal',
      locale: 'es',
      vendorData: 'user_42',
      baseUrl: 'https://access.verifik.co',
    },
    'https://merchant.example.com'
  );

  assert.equal(res.origin, 'https://access.verifik.co');
  const parsed = new URL(res.url);
  assert.equal(parsed.pathname, '/s/vks_live_abc123');
  assert.equal(parsed.searchParams.get('embed'), 'modal');
  assert.equal(parsed.searchParams.get('parentOrigin'), 'https://merchant.example.com');
  assert.equal(parsed.searchParams.get('locale'), 'es');
  assert.equal(parsed.searchParams.get('vendorData'), 'user_42');
});

test('buildVerifikFlowUrl supports direct existing customer projectId embeds across kyc, kyb, auth, and human_authn', () => {
  const kyc = buildVerifikFlowUrl({ projectId: 'proj1', flowType: 'kyc' });
  assert.equal(new URL(kyc.url).pathname, '/verify/proj1');

  const kycExplicit = buildVerifikFlowUrl({ projectId: 'proj1', flowType: 'kyc', useV3Verify: true });
  assert.equal(new URL(kycExplicit.url).pathname, '/verify/proj1');

  const kyb = buildVerifikFlowUrl({ projectId: 'proj1', flowType: 'kyb' });
  assert.equal(new URL(kyb.url).pathname, '/verify-business/proj1');

  const auth = buildVerifikFlowUrl({ projectId: 'proj1', flowType: 'auth' });
  assert.equal(new URL(auth.url).pathname, '/sign-in/proj1');

  const humanAuthn = buildVerifikFlowUrl({ projectId: 'proj1', flowType: 'human_authn' });
  assert.equal(new URL(humanAuthn.url).pathname, '/sign-in/proj1/human-id');
});

test('buildVerifikFlowUrl throws when neither sessionToken nor projectId/projectFlowId is passed', () => {
  assert.throws(() => buildVerifikFlowUrl({}), /requires either sessionToken or projectId/);
});

test('IFRAME_ALLOW_PERMISSIONS enables camera, microphone, and WebAuthn passkeys', () => {
  assert.match(IFRAME_ALLOW_PERMISSIONS, /camera/);
  assert.match(IFRAME_ALLOW_PERMISSIONS, /publickey-credentials-get/);
  assert.match(IFRAME_ALLOW_PERMISSIONS, /publickey-credentials-create/);
});

test('Verifik.open works in redirect mode in Node/DOM-less tests without error', () => {
  const handle = Verifik.open({ sessionToken: 'vks_test_xyz', mode: 'redirect' });
  assert.equal(handle.mode, 'redirect');
  assert.match(handle.url, /\/s\/vks_test_xyz/);
});
