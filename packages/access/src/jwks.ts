import {
  decodeBase64UrlText,
  fromBase64Url,
  getWebCrypto,
  sha256Hex,
} from './base64url.js';
import { VerifikAccessError, parseHttpError } from './errors.js';
import type {
  Es256Jwk,
  IdTokenClaims,
  JwksResponse,
  JwtClaims,
  JwtHeader,
  StepUpProofClaims,
  VerifiedJwt,
  VerifyJwtOptions,
  VerifyStepUpProofOptions,
} from './types.js';

const textEncoder = new TextEncoder();

export interface JwksClientConfig {
  jwksUri: string;
  cacheTtlMs?: number;
  fetch?: typeof fetch;
  crypto?: Crypto;
}

interface CachedKeyEntry {
  key: CryptoKey;
  jwk: Es256Jwk;
}

/**
 * Caches and imports ES256 (`P-256`) public keys from an OIDC JWKS endpoint.
 * Automatically refreshes the JWKS cache on cache expiry or when encountering an unknown `kid`.
 */
export class JwksClient {
  readonly jwksUri: string;
  private readonly cacheTtlMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly cryptoImpl?: Crypto;
  private cache = new Map<string, CachedKeyEntry>();
  private cacheExpiresAt = 0;
  private inflightFetch: Promise<Map<string, CachedKeyEntry>> | null = null;

  constructor(config: JwksClientConfig) {
    if (!config?.jwksUri) {
      throw new VerifikAccessError(400, 'INVALID_JWKS_URI', 'jwksUri is required.');
    }
    this.jwksUri = config.jwksUri;
    this.cacheTtlMs = config.cacheTtlMs ?? 300_000;
    this.fetchImpl = config.fetch ?? globalThis.fetch;
    this.cryptoImpl = config.crypto;
    if (typeof this.fetchImpl !== 'function') {
      throw new VerifikAccessError(0, 'FETCH_UNAVAILABLE', 'fetch is unavailable.');
    }
  }

  clearCache(): void {
    this.cache.clear();
    this.cacheExpiresAt = 0;
  }

  private async importEs256Jwk(jwk: Es256Jwk): Promise<CryptoKey> {
    if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
      throw new VerifikAccessError(401, 'INVALID_JWK', 'Only EC P-256 (ES256) JWKs are supported.');
    }
    if (jwk.alg && jwk.alg !== 'ES256') {
      throw new VerifikAccessError(401, 'INVALID_JWK', `Unsupported JWK algorithm: ${jwk.alg}`);
    }
    const c = getWebCrypto(this.cryptoImpl);
    return c.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  }

  private async refreshKeys(): Promise<Map<string, CachedKeyEntry>> {
    if (this.inflightFetch) {
      return this.inflightFetch;
    }

    this.inflightFetch = (async () => {
      const response = await this.fetchImpl(this.jwksUri, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!response.ok) {
        throw await parseHttpError(response);
      }
      const body = (await response.json()) as JwksResponse;
      if (!body || !Array.isArray(body.keys)) {
        throw new VerifikAccessError(502, 'INVALID_JWKS_RESPONSE', 'JWKS response must contain a keys array.');
      }

      const nextCache = new Map<string, CachedKeyEntry>();
      for (const jwk of body.keys) {
        if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') continue;
        if (jwk.use && jwk.use !== 'sig') continue;
        if (jwk.alg && jwk.alg !== 'ES256') continue;
        const key = await this.importEs256Jwk(jwk);
        if (jwk.kid) {
          nextCache.set(jwk.kid, { key, jwk });
        }
      }

      this.cache = nextCache;
      this.cacheExpiresAt = Date.now() + this.cacheTtlMs;
      return nextCache;
    })();

    try {
      return await this.inflightFetch;
    } finally {
      this.inflightFetch = null;
    }
  }

  async getKey(kid: string, options?: { forceRefresh?: boolean }): Promise<CryptoKey> {
    if (!kid) {
      throw new VerifikAccessError(401, 'MISSING_KID', 'JWT header must include kid.');
    }

    const now = Date.now();
    if (!options?.forceRefresh && now < this.cacheExpiresAt) {
      const cached = this.cache.get(kid);
      if (cached) return cached.key;
    }

    const keys = await this.refreshKeys();
    const found = keys.get(kid);
    if (!found) {
      throw new VerifikAccessError(401, 'JWKS_KEY_NOT_FOUND', `Signing key "${kid}" not found in JWKS.`);
    }
    return found.key;
  }
}

/**
 * Decodes JWT header and payload without verifying the signature.
 */
export function decodeJwt<T extends JwtClaims = JwtClaims>(token: string): VerifiedJwt<T> {
  if (typeof token !== 'string') {
    throw new VerifikAccessError(401, 'INVALID_JWT', 'JWT must be a string.');
  }
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new VerifikAccessError(401, 'INVALID_JWT', 'Malformed JWT structure.');
  }
  try {
    const header = JSON.parse(decodeBase64UrlText(parts[0])) as JwtHeader;
    const claims = JSON.parse(decodeBase64UrlText(parts[1])) as T;
    if (!header || typeof header !== 'object' || !claims || typeof claims !== 'object') {
      throw new Error('Invalid JSON');
    }
    return { header, claims };
  } catch {
    throw new VerifikAccessError(401, 'INVALID_JWT', 'Failed to decode JWT header or payload.');
  }
}

function normalizeClaimList(val: string | string[] | undefined): string[] {
  if (!val) return [];
  return Array.isArray(val) ? val : [val];
}

function canonicalizeValue(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) return value.map(canonicalizeValue);
  if (typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort()) {
      sorted[key] = canonicalizeValue(record[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Computes the deterministic SHA-256 action hash matching `verifik-backend` Step-Up challenges.
 */
export async function computeActionHash(
  actionType: string,
  actionMetadata: Record<string, unknown> = {},
  customCrypto?: Crypto
): Promise<string> {
  const canonical = JSON.stringify({
    actionType: String(actionType || '').trim(),
    actionMetadata: canonicalizeValue(
      actionMetadata && typeof actionMetadata === 'object' ? actionMetadata : {}
    ),
  });
  return sha256Hex(canonical, customCrypto);
}

async function resolveVerificationKey(
  header: JwtHeader,
  options: VerifyJwtOptions & { jwksClient?: JwksClient; crypto?: Crypto }
): Promise<CryptoKey> {
  const c = getWebCrypto(options.crypto);

  if (options.jwk) {
    if (options.jwk.kid && header.kid && options.jwk.kid !== header.kid) {
      throw new VerifikAccessError(401, 'JWKS_KEY_NOT_FOUND', 'JWT kid does not match provided JWK.');
    }
    return c.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: options.jwk.x, y: options.jwk.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  }

  if (options.jwks) {
    const list = Array.isArray(options.jwks) ? options.jwks : options.jwks.keys;
    const match = header.kid
      ? list.find((k) => k.kid === header.kid)
      : list.length === 1
        ? list[0]
        : undefined;
    if (!match || match.kty !== 'EC' || match.crv !== 'P-256') {
      throw new VerifikAccessError(401, 'JWKS_KEY_NOT_FOUND', 'Matching ES256 JWK not found.');
    }
    return c.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: match.x, y: match.y, ext: true },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  }

  const client =
    options.jwksClient ??
    (options.jwksUri ? new JwksClient({ jwksUri: options.jwksUri, crypto: options.crypto }) : null);
  if (!client) {
    throw new VerifikAccessError(400, 'MISSING_VERIFICATION_KEY', 'Provide jwksClient, jwksUri, jwks, or jwk.');
  }
  if (!header.kid) {
    throw new VerifikAccessError(401, 'MISSING_KID', 'JWT header must include kid.');
  }
  return client.getKey(header.kid);
}

/**
 * Verifies an ES256 (`ECDSA P-256` + `SHA-256`) JWT and validates standard claims (`exp`, `nbf`, `iss`, `aud`, `typ`, `nonce`).
 */
export async function verifyJwt<T extends JwtClaims = JwtClaims>(
  token: string,
  options: VerifyJwtOptions & { jwksClient?: JwksClient; crypto?: Crypto } = {}
): Promise<VerifiedJwt<T>> {
  const { header, claims } = decodeJwt<T>(token);

  if (header.alg !== 'ES256') {
    throw new VerifikAccessError(401, 'UNSUPPORTED_ALG', `Unsupported JWT algorithm "${String(header.alg)}"; expected ES256.`);
  }

  if (options.typ && header.typ !== options.typ && claims.typ !== options.typ) {
    throw new VerifikAccessError(401, 'INVALID_TOKEN_TYPE', `Expected token typ "${options.typ}".`);
  }

  const parts = token.split('.');
  const signingInput = textEncoder.encode(`${parts[0]}.${parts[1]}`);
  const signatureBytes = fromBase64Url(parts[2]);

  if (signatureBytes.length !== 64) {
    throw new VerifikAccessError(401, 'INVALID_SIGNATURE', 'Invalid ES256 signature length.');
  }

  const key = await resolveVerificationKey(header, options);
  const c = getWebCrypto(options.crypto);
  const validSig = await c.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    signatureBytes as BufferSource,
    signingInput
  );

  if (!validSig) {
    throw new VerifikAccessError(401, 'INVALID_SIGNATURE', 'JWT signature verification failed.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const tolerance = Math.max(0, options.clockToleranceSeconds ?? 30);

  if (!options.ignoreExpiration) {
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
      throw new VerifikAccessError(401, 'MISSING_EXP', 'JWT is missing exp claim.');
    }
    if (nowSec - tolerance >= claims.exp) {
      throw new VerifikAccessError(401, 'TOKEN_EXPIRED', 'JWT has expired.');
    }
  }

  if (typeof claims.nbf === 'number' && nowSec + tolerance < claims.nbf) {
    throw new VerifikAccessError(401, 'TOKEN_NOT_YET_VALID', 'JWT is not valid yet (nbf).');
  }

  if (options.issuer) {
    const allowedIssuers = normalizeClaimList(options.issuer).map((s) => s.replace(/\/+$/, ''));
    const actualIssuer = typeof claims.iss === 'string' ? claims.iss.replace(/\/+$/, '') : '';
    if (!actualIssuer || !allowedIssuers.includes(actualIssuer)) {
      throw new VerifikAccessError(401, 'INVALID_ISSUER', `Unexpected JWT issuer "${String(claims.iss || '')}".`);
    }
  }

  if (options.audience) {
    const expectedAudiences = normalizeClaimList(options.audience);
    const actualAudiences = normalizeClaimList(claims.aud);
    if (!actualAudiences.some((aud) => expectedAudiences.includes(aud))) {
      throw new VerifikAccessError(401, 'INVALID_AUDIENCE', 'JWT audience does not match.');
    }
  }

  if (options.nonce !== undefined) {
    if (claims.nonce !== options.nonce) {
      throw new VerifikAccessError(401, 'INVALID_NONCE', 'JWT nonce mismatch.');
    }
  }

  return { header, claims };
}

/**
 * Verifies an OIDC `id_token` signed with ES256 and enforces `sub` presence plus optional `issuer`, `audience`, and `nonce`.
 */
export async function verifyIdToken(
  idToken: string,
  options: VerifyJwtOptions & { jwksClient?: JwksClient; crypto?: Crypto } = {}
): Promise<IdTokenClaims> {
  const { claims } = await verifyJwt<IdTokenClaims>(idToken, options);
  if (!claims.sub || typeof claims.sub !== 'string') {
    throw new VerifikAccessError(401, 'MISSING_SUB', 'ID token is missing sub claim.');
  }
  return claims;
}

/**
 * Verifies a Verifik Step-Up proof JWT (`verifik.step_up+jwt`) signed with ES256 and enforces action/subject/AMR/ACR claims.
 */
export async function verifyStepUpProofToken(
  proofToken: string,
  options: VerifyStepUpProofOptions & { jwksClient?: JwksClient; crypto?: Crypto } = {}
): Promise<StepUpProofClaims> {
  const { claims } = await verifyJwt<StepUpProofClaims>(proofToken, {
    ...options,
    typ: 'verifik.step_up+jwt',
  });

  if (!claims.step_up_id || !claims.jti || !claims.sub) {
    throw new VerifikAccessError(401, 'INVALID_STEP_UP_PROOF', 'Step-Up proof token is missing required claims.');
  }

  if (claims.sandbox === true && options.allowSandbox !== true) {
    throw new VerifikAccessError(
      403,
      'sandbox_proof_rejected',
      'Sandbox Step-Up proofs are rejected unless allowSandbox: true is explicitly passed.'
    );
  }

  if (options.expectedSub && String(claims.sub) !== String(options.expectedSub)) {
    throw new VerifikAccessError(403, 'STEP_UP_SUBJECT_MISMATCH', 'Step-Up proof subject mismatch.');
  }

  if (options.expectedActionType && claims.action_type !== options.expectedActionType.trim()) {
    throw new VerifikAccessError(403, 'STEP_UP_ACTION_MISMATCH', 'Step-Up proof action_type mismatch.');
  }

  let expectedHash = options.expectedActionHash?.trim() || '';
  if (!expectedHash && options.expectedActionType && options.expectedActionMetadata) {
    expectedHash = await computeActionHash(
      options.expectedActionType,
      options.expectedActionMetadata,
      options.crypto
    );
  }
  if (expectedHash && claims.action_hash !== expectedHash) {
    throw new VerifikAccessError(403, 'STEP_UP_ACTION_HASH_MISMATCH', 'Step-Up proof action_hash mismatch.');
  }

  if (options.requiredAcr && claims.acr !== options.requiredAcr) {
    throw new VerifikAccessError(403, 'STEP_UP_ACR_MISMATCH', `Expected acr "${options.requiredAcr}".`);
  }

  if (options.requiredAmr && options.requiredAmr.length > 0) {
    const tokenAmr = Array.isArray(claims.amr) ? claims.amr : [];
    if (!options.requiredAmr.some((m) => tokenAmr.includes(m))) {
      throw new VerifikAccessError(403, 'STEP_UP_AMR_MISMATCH', 'Step-Up proof does not satisfy required amr.');
    }
  }

  return claims;
}
