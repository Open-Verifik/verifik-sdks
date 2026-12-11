export { VerifikAccessClient } from './client.js';
export { VerifikAccessError } from './errors.js';
export {
  JwksClient,
  computeActionHash,
  decodeJwt,
  verifyIdToken,
  verifyJwt,
  verifyStepUpProofToken,
} from './jwks.js';
export type { JwksClientConfig } from './jwks.js';
export { isSafeRedirectUrl, normalizeOrigin, validateOrigin } from './origin.js';
export type { OriginCandidate } from './origin.js';
export {
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
  safeSignalAllAcceptedCredentials,
  safeSignalUnknownCredential,
  serializeCredential,
} from './passkeys.js';
export {
  MemoryTokenStore,
  SessionStorageTokenStore,
  type StorageAdapter,
} from './storage.js';
export {
  fromBase64Url,
  isUnpaddedBase64Url,
  randomBase64Url,
  sha256Base64Url,
  toBase64Url,
} from './base64url.js';
export type * from './types.js';
export { VerifikAccessClient as default } from './client.js';
