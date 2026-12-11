import type { StorageAdapter } from './storage.js';

export type StepUpMethod = 'totp' | 'passkey' | 'face_liveness' | 'human_id' | 'kyc';

export interface VerifikAccessClientConfig {
  /** Verifik API base URL. Defaults to `https://api.verifik.co`. */
  baseUrl?: string;
  /** Hosted Verifik SmartAccess web URL. Defaults to `https://access.verifik.co`. */
  accessAppUrl?: string;
  /** OAuth2 / OIDC `client_id` configured for the SmartAccess Login flow. */
  clientId?: string;
  /** Optional OAuth2 `client_secret` (server/BFF usage only; never expose in browser). */
  clientSecret?: string;
  /** Default OAuth2 `redirect_uri` for authorization code + PKCE flows. */
  redirectUri?: string;
  /** Default OIDC issuer URL for JWT verification (defaults to `baseUrl`). */
  issuer?: string;
  /** Optional operator API key / JWT for server-side Step-Up challenge creation and proof verification. */
  apiKey?: string;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof fetch;
  /** Token & PKCE transaction storage adapter (defaults to `MemoryTokenStore`). */
  storage?: StorageAdapter;
  /** Storage key prefix (defaults to `'verifik:access:'`). */
  storagePrefix?: string;
  /** JWKS cache TTL in milliseconds (defaults to `300_000`). */
  jwksCacheTtlMs?: number;
  /** Optional custom `Crypto` instance (defaults to `globalThis.crypto`). */
  crypto?: Crypto;
}

export interface StoredTokenSet {
  accessToken: string;
  tokenType: string;
  expiresAt?: number;
  refreshToken?: string;
  idToken?: string;
  scope?: string;
}

export interface AuthorizeUrlOptions {
  redirectUri?: string;
  scope?: string;
  state?: string;
  nonce?: string;
  codeVerifier?: string;
  prompt?: string;
  loginHint?: string;
  acrValues?: string;
  extraParams?: Record<string, string>;
  /** Persist `{ state, nonce, codeVerifier, redirectUri }` in `storage` for `handleCallback()`. Default `true`. */
  saveTransaction?: boolean;
}

export interface AuthorizeUrlResult {
  url: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  codeChallenge: string;
  redirectUri: string;
}

export interface OidcTokenResponse {
  access_token: string;
  token_type: 'Bearer' | string;
  expires_in: number;
  scope?: string;
  id_token?: string;
  refresh_token?: string;
}

export interface ExchangeCodeParams {
  code: string;
  codeVerifier: string;
  redirectUri?: string;
  clientId?: string;
  clientSecret?: string;
}

export interface HandleCallbackOptions {
  expectedState?: string;
  codeVerifier?: string;
  expectedNonce?: string;
  redirectUri?: string;
  verifyIdToken?: boolean;
  persistTokens?: boolean;
  clockToleranceSeconds?: number;
}

export interface CallbackResult {
  tokens: OidcTokenResponse;
  idTokenClaims?: IdTokenClaims;
  state: string;
}

export interface LogoutUrlOptions {
  idTokenHint?: string;
  postLogoutRedirectUri?: string;
  state?: string;
}

export interface OidcUserInfo {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  phone_number_verified?: boolean;
  [key: string]: unknown;
}

export interface OidcDiscoveryDocument {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  userinfo_endpoint: string;
  revocation_endpoint: string;
  introspection_endpoint: string;
  end_session_endpoint: string;
  jwks_uri: string;
  [key: string]: unknown;
}

export interface Es256Jwk {
  kty: 'EC' | string;
  crv: 'P-256' | string;
  x: string;
  y: string;
  kid?: string;
  use?: string;
  alg?: string;
}

export interface JwksResponse {
  keys: Es256Jwk[];
}

export interface JwtHeader {
  alg: string;
  kid?: string;
  typ?: string;
  [key: string]: unknown;
}

export interface JwtClaims {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [key: string]: unknown;
}

export interface IdTokenClaims extends JwtClaims {
  sub: string;
  sid?: string;
  nonce?: string;
  auth_time?: number;
  amr?: string[];
  acr?: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  phone_number?: string;
  phone_number_verified?: boolean;
}

export interface StepUpProofClaims extends JwtClaims {
  typ: 'verifik.step_up+jwt' | string;
  sub: string;
  jti: string;
  step_up_id: string;
  action_type: string;
  action_hash: string;
  amr: string[];
  acr: string;
  sandbox?: boolean;
}

export interface VerifyJwtOptions {
  issuer?: string | string[];
  audience?: string | string[];
  typ?: string;
  nonce?: string;
  clockToleranceSeconds?: number;
  ignoreExpiration?: boolean;
  jwksUri?: string;
  jwks?: JwksResponse | Es256Jwk[];
  jwk?: Es256Jwk;
}

export interface VerifyStepUpProofOptions extends VerifyJwtOptions {
  expectedActionType?: string;
  expectedActionHash?: string;
  expectedActionMetadata?: Record<string, unknown>;
  expectedSub?: string;
  requiredAmr?: string[];
  requiredAcr?: string;
  /** Allow Step-Up proofs minted in sandbox/demo mode (`sandbox: true`). Default `false` (fail-closed). */
  allowSandbox?: boolean;
}

export interface VerifiedJwt<T extends JwtClaims = JwtClaims> {
  header: JwtHeader;
  claims: T;
}

export interface PasskeyCredentialRecord {
  _id: string;
  credentialId: string;
  deviceName: string;
  nickname?: string;
  aaguid: string;
  deviceType: string;
  backedUp: boolean;
  transports: string[];
  rpId: string;
  status: string;
  createdAt: string | null;
  lastUsedAt: string | null;
}

export interface PasskeyListResponse {
  rpId: string;
  userId: string | null;
  credentials: PasskeyCredentialRecord[];
  total: number;
  limit: number;
  page: number;
  pages: number;
}

export interface AuthenticatePasskeyOptions {
  projectId?: string;
  projectFlowId?: string;
  email?: string;
  phone?: string;
  countryCode?: string;
  mediation?: CredentialMediationRequirement;
  signal?: AbortSignal;
  accessToken?: string;
  persistToken?: boolean;
}

export interface AuthenticatePasskeyResult {
  verified: boolean;
  token: string;
  appLogin?: Record<string, unknown>;
  authUser: {
    _id: string;
    email?: string;
    phone?: string;
    fullName?: string;
  };
}

export interface RegisterPasskeyOptions {
  deviceName?: string;
  signal?: AbortSignal;
  accessToken?: string;
  stepUpProof?: string;
  proofToken?: string;
}

export interface DeletePasskeyOptions {
  accessToken?: string;
  stepUpProof?: string;
  proofToken?: string;
}

export interface RevokeAllSessionsOptions {
  excludeCurrent?: boolean;
  excludeSessionId?: string;
  reason?: string;
  accessToken?: string;
  stepUpProof?: string;
  proofToken?: string;
}

export interface RegisterPasskeyResult {
  registered: boolean;
  passkey: PasskeyCredentialRecord;
}

export type AccountStepUpActionType =
  | 'account.sessions.revoke_all'
  | 'account.passkey.register'
  | 'account.passkey.delete'
  | (string & {});

export interface CreateSelfStepUpChallengeOptions {
  methods?: StepUpMethod[];
  allowedMethods?: StepUpMethod[];
  returnUrl?: string;
}

export interface CreateStepUpChallengeParams {
  projectId: string;
  projectFlowId?: string;
  authUserId?: string;
  externalUserId?: string;
  email?: string;
  actionType: string;
  actionMetadata?: Record<string, unknown>;
  allowedMethods?: StepUpMethod[];
  returnUrl?: string;
  ttlSeconds?: number;
}

export interface StepUpChallengeSummary {
  challengeId: string;
  status: 'pending' | 'completed' | 'expired' | string;
  projectId: string;
  projectFlowId: string | null;
  authUserId?: string | null;
  externalUserId?: string | null;
  actionType: string;
  actionHash: string;
  allowedMethods: StepUpMethod[];
  returnUrl?: string;
  expiresAt: string;
  challengeUrl?: string;
  verifiedMethod?: StepUpMethod | null;
  verifiedAt?: string | null;
  amr?: string[];
  actionMetadata?: Record<string, unknown>;
  sandbox?: boolean;
}

export interface StepUpInspectResponse {
  challengeId: string;
  status: string;
  projectId: string;
  projectFlowId: string | null;
  projectName: string;
  branding: Record<string, unknown>;
  actionType: string;
  actionHash: string;
  allowedMethods: StepUpMethod[];
  returnUrl: string;
  availableForUser: Record<StepUpMethod, boolean>;
  expiresAt: string;
  sandbox?: boolean;
}

/**
 * HumanID Step-Up requires either `biometricValidationId` or a live biometric selfie
 * (`image`, `faceBase64`, or `selfie`). Bare `humanIdToken`-only calls are disallowed.
 */
export type HumanIdStepUpPayload =
  | {
      method: 'human_id';
      biometricValidationId: string;
      humanIdToken?: string;
      image?: string;
      faceBase64?: string;
      selfie?: string;
      qrImageBase64?: string;
      os?: string;
    }
  | {
      method: 'human_id';
      image: string;
      faceBase64?: string;
      selfie?: string;
      humanIdToken?: string;
      qrImageBase64?: string;
      biometricValidationId?: string;
      os?: string;
    }
  | {
      method: 'human_id';
      faceBase64: string;
      image?: string;
      selfie?: string;
      humanIdToken?: string;
      qrImageBase64?: string;
      biometricValidationId?: string;
      os?: string;
    }
  | {
      method: 'human_id';
      selfie: string;
      image?: string;
      faceBase64?: string;
      humanIdToken?: string;
      qrImageBase64?: string;
      biometricValidationId?: string;
      os?: string;
    };

export type StepUpCompletePayload =
  | { method: 'totp'; code: string }
  | { method: 'passkey'; passkeyChallengeId: string; credential: Record<string, unknown> }
  | { method: 'face_liveness'; image: string }
  | HumanIdStepUpPayload
  | {
      method: 'kyc';
      appRegistrationId?: string;
      documentValidationId?: string;
      documentNumber?: string;
    };

export interface StepUpCompleteResponse {
  completed: boolean;
  challengeId: string;
  verifiedMethod: StepUpMethod;
  actionType: string;
  actionHash: string;
  amr: string[];
  acr: string;
  proofToken: string;
  returnUrl: string;
  expiresAt: string;
  sandbox?: boolean;
}

export interface VerifyStepUpProofParams {
  proofToken: string;
  expectedActionType?: string;
  expectedActionHash?: string;
  expectedActionMetadata?: Record<string, unknown>;
  expectedSub?: string;
  /** Allow Step-Up proofs minted in sandbox/demo mode (`sandbox: true`). Default `false` (fail-closed). */
  allowSandbox?: boolean;
}

export interface VerifyStepUpProofResponse {
  valid: boolean;
  challengeId: string;
  sub: string;
  actionType: string;
  actionHash: string;
  verifiedMethod: StepUpMethod;
  amr: string[];
  acr: string;
  verifiedAt: string | null;
  sandbox?: boolean;
}

export interface LaunchStepUpOptions {
  challengeId: string;
  mode?: 'popup' | 'redirect';
  returnUrl?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
  windowFeatures?: string;
}

export interface LaunchStepUpResult {
  challengeId: string;
  proofToken: string;
  verifiedMethod?: string;
  sandbox?: boolean;
}

export interface AuthSessionRecord {
  _id: string;
  status: 'active' | 'revoked' | 'expired' | string;
  amr: string[];
  acr: string;
  ipAddress?: string;
  userAgent?: string;
  deviceInfo?: {
    browser?: string;
    os?: string;
    device?: string;
  };
  isCurrent?: boolean;
  lastActivityAt?: string;
  expiresAt?: string;
  createdAt?: string;
}

export interface AuthSessionListResponse {
  data: AuthSessionRecord[];
  total: number;
  limit: number;
  page: number;
  pages: number;
}

export interface MfaStatusResponse {
  mfaPolicy: 'off' | 'optional' | 'required' | string;
  mfaEnabled: boolean;
  mfaVerifiedInSession: boolean;
  requiresEnrollment: boolean;
  requiresChallenge: boolean;
  canOptionalEnroll: boolean;
  recoveryCodesRemaining: number;
  enrolledAt: string | null;
  lastUsedAt: string | null;
}

export interface MfaEnrollTotpResponse {
  factorId: string;
  secret: string;
  otpauthUri: string;
  issuer: string;
  accountName: string;
}

export interface MfaConfirmTotpResponse {
  enrolled: boolean;
  mfaVerified: boolean;
  token: string;
  amr: string[];
  acr: string;
  recoveryCodes: string[];
  recoveryCodesRemaining: number;
}

export interface MfaVerifyTotpResponse {
  verified: boolean;
  usedRecoveryCode: boolean;
  recoveryCodesRemaining: number;
  token: string;
  amr: string[];
  acr: string;
}

export interface MfaRecoveryCodesResponse {
  recoveryCodes: string[];
  recoveryCodesRemaining: number;
}
