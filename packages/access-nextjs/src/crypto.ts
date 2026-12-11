const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ENVELOPE_VERSION = 'v1';
const HKDF_SALT = encoder.encode('verifik-access-nextjs-cookie-salt-v1');

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API (crypto.subtle) is required by @verifik/access-nextjs');
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function fromBase64Url(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((value.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

const keyCache = new Map<string, Promise<CryptoKey>>();

async function deriveAesGcmKey(secret: string, purpose: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('Verifik sessionSecret must be a string of at least 16 characters (32+ recommended)');
  }
  const cacheKey = `${purpose}:${secret}`;
  const cached = keyCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const cryptoApi = getWebCrypto();
  const promise = (async () => {
    const baseKey = await cryptoApi.subtle.importKey(
      'raw',
      encoder.encode(secret),
      'HKDF',
      false,
      ['deriveKey']
    );
    return cryptoApi.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: HKDF_SALT,
        info: encoder.encode(`verifik:nextjs:${purpose}`),
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  })();

  if (keyCache.size > 32) {
    keyCache.clear();
  }
  keyCache.set(cacheKey, promise);
  return promise;
}

export async function sealCookiePayload<T>(
  payload: T,
  secret: string,
  purpose: 'session' | 'tx'
): Promise<string> {
  const cryptoApi = getWebCrypto();
  const key = await deriveAesGcmKey(secret, purpose);
  const iv = cryptoApi.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(payload));
  const aad = encoder.encode(purpose);

  const ciphertext = new Uint8Array(
    await cryptoApi.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aad,
      },
      key,
      plaintext
    )
  );

  return `${ENVELOPE_VERSION}.${toBase64Url(iv)}.${toBase64Url(ciphertext)}`;
}

export async function unsealCookiePayload<T>(
  sealed: string | null | undefined,
  secret: string,
  purpose: 'session' | 'tx'
): Promise<T | null> {
  if (!sealed || typeof sealed !== 'string') {
    return null;
  }

  const parts = sealed.split('.');
  if (parts.length !== 3 || parts[0] !== ENVELOPE_VERSION) {
    return null;
  }

  try {
    const cryptoApi = getWebCrypto();
    const key = await deriveAesGcmKey(secret, purpose);
    const iv = new Uint8Array(fromBase64Url(parts[1]));
    const ciphertext = new Uint8Array(fromBase64Url(parts[2]));
    const aad = encoder.encode(purpose);

    const plaintext = await cryptoApi.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aad,
      },
      key,
      ciphertext
    );

    const parsed = JSON.parse(decoder.decode(plaintext)) as T & { exp?: number; expiresAt?: number };
    const nowMs = Date.now();
    if (typeof parsed.exp === 'number' && parsed.exp * 1000 <= nowMs) {
      return null;
    }
    if (typeof parsed.expiresAt === 'number' && parsed.expiresAt <= nowMs) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
