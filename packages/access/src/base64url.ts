import { VerifikAccessError } from './errors.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Returns the WebCrypto implementation from `globalThis.crypto`.
 */
export function getWebCrypto(customCrypto?: Crypto): Crypto {
  const c = customCrypto ?? globalThis.crypto;
  if (!c?.subtle || typeof c.getRandomValues !== 'function') {
    throw new VerifikAccessError(
      0,
      'CRYPTO_UNAVAILABLE',
      'WebCrypto API (globalThis.crypto.subtle) is required.'
    );
  }
  return c;
}

/**
 * Encodes bytes or UTF-8 string into unpadded Base64URL.
 */
export function toBase64Url(input: ArrayBuffer | Uint8Array | string): string {
  const bytes =
    typeof input === 'string'
      ? encoder.encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);

  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Decodes a padded or unpadded Base64URL string into bytes.
 */
export function fromBase64Url(input: string): Uint8Array {
  const clean = String(input || '').trim();
  if (!clean || !/^[A-Za-z0-9_-]+={0,2}$/.test(clean)) {
    throw new VerifikAccessError(400, 'INVALID_BASE64URL', 'Invalid Base64URL string');
  }
  const base64 = clean.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Decodes a Base64URL string as UTF-8 text.
 */
export function decodeBase64UrlText(input: string): string {
  return decoder.decode(fromBase64Url(input));
}

/**
 * Validates that a string is strict unpadded Base64URL (`^[A-Za-z0-9_-]+$`).
 */
export function isUnpaddedBase64Url(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value);
}

/**
 * Generates cryptographically random unpadded Base64URL bytes.
 */
export function randomBase64Url(byteLength = 32, customCrypto?: Crypto): string {
  const c = getWebCrypto(customCrypto);
  const bytes = new Uint8Array(byteLength);
  c.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Computes SHA-256 of UTF-8 input encoded as unpadded Base64URL (for PKCE S256).
 */
export async function sha256Base64Url(input: string, customCrypto?: Crypto): Promise<string> {
  const c = getWebCrypto(customCrypto);
  const digest = await c.subtle.digest('SHA-256', encoder.encode(input));
  return toBase64Url(digest);
}

/**
 * Computes SHA-256 hex digest of UTF-8 input.
 */
export async function sha256Hex(input: string, customCrypto?: Crypto): Promise<string> {
  const c = getWebCrypto(customCrypto);
  const digest = new Uint8Array(await c.subtle.digest('SHA-256', encoder.encode(input)));
  let hex = '';
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i].toString(16).padStart(2, '0');
  }
  return hex;
}
