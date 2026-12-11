import { VerifikAccessError } from './errors.js';
import { AccessHttpTransport } from './http.js';
import { JwksClient, verifyIdToken, verifyJwt, verifyStepUpProofToken } from './jwks.js';
import { OidcClient } from './oidc.js';
import { PasskeysClient } from './passkeys.js';
import { SessionsMfaClient } from './sessions-mfa.js';
import { StepUpClient } from './step-up.js';
import { MemoryTokenStore, type StorageAdapter } from './storage.js';
import type {
  AccountStepUpActionType,
  AuthenticatePasskeyOptions,
  AuthenticatePasskeyResult,
  AuthSessionListResponse,
  AuthSessionRecord,
  AuthorizeUrlOptions,
  AuthorizeUrlResult,
  CallbackResult,
  CreateSelfStepUpChallengeOptions,
  CreateStepUpChallengeParams,
  DeletePasskeyOptions,
  ExchangeCodeParams,
  HandleCallbackOptions,
  IdTokenClaims,
  JwtClaims,
  LaunchStepUpOptions,
  LaunchStepUpResult,
  LogoutUrlOptions,
  MfaConfirmTotpResponse,
  MfaEnrollTotpResponse,
  MfaRecoveryCodesResponse,
  MfaStatusResponse,
  MfaVerifyTotpResponse,
  OidcDiscoveryDocument,
  OidcTokenResponse,
  OidcUserInfo,
  PasskeyCredentialRecord,
  PasskeyListResponse,
  RegisterPasskeyOptions,
  RegisterPasskeyResult,
  RevokeAllSessionsOptions,
  StepUpChallengeSummary,
  StepUpCompletePayload,
  StepUpCompleteResponse,
  StepUpInspectResponse,
  StepUpProofClaims,
  StoredTokenSet,
  VerifikAccessClientConfig,
  VerifiedJwt,
  VerifyJwtOptions,
  VerifyStepUpProofOptions,
  VerifyStepUpProofParams,
  VerifyStepUpProofResponse,
} from './types.js';

/**
 * Top-level client facade for `@verifik/access` covering OIDC PKCE, ES256 JWKS verification,
 * WebAuthn Passkeys, 5-method Step-Up Auth, self-service Sessions, and TOTP MFA.
 */
export class VerifikAccessClient {
  readonly baseUrl: string;
  readonly accessAppUrl: string;
  readonly clientId?: string;
  readonly redirectUri?: string;
  readonly issuer: string;
  readonly storage: StorageAdapter;
  readonly jwks: JwksClient;

  private readonly http: AccessHttpTransport;
  private readonly oidc: OidcClient;
  private readonly passkeys: PasskeysClient;
  private readonly stepUp: StepUpClient;
  private readonly sessionsMfa: SessionsMfaClient;
  private readonly customCrypto?: Crypto;

  constructor(config: VerifikAccessClientConfig = {}) {
    this.baseUrl = (config.baseUrl || 'https://api.verifik.co').trim().replace(/\/+$/, '');
    this.accessAppUrl = (config.accessAppUrl || 'https://access.verifik.co').trim().replace(/\/+$/, '');
    this.clientId = config.clientId?.trim() || undefined;
    this.redirectUri = config.redirectUri?.trim() || undefined;
    this.issuer = (config.issuer || this.baseUrl).trim().replace(/\/+$/, '');
    this.storage = config.storage ?? new MemoryTokenStore();
    this.customCrypto = config.crypto;

    const fetchImpl = config.fetch ?? globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
      throw new VerifikAccessError(
        0,
        'FETCH_UNAVAILABLE',
        'Global fetch is unavailable; use Node >= 18 or pass config.fetch.'
      );
    }

    this.http = new AccessHttpTransport({
      baseUrl: this.baseUrl,
      fetchImpl,
      storage: this.storage,
      storagePrefix: config.storagePrefix ?? 'verifik:access:',
      apiKey: config.apiKey,
    });

    this.jwks = new JwksClient({
      jwksUri: `${this.baseUrl}/.well-known/jwks.json`,
      cacheTtlMs: config.jwksCacheTtlMs,
      fetch: fetchImpl,
      crypto: this.customCrypto,
    });

    this.oidc = new OidcClient(this.http, this.jwks, {
      clientId: this.clientId,
      clientSecret: config.clientSecret,
      redirectUri: this.redirectUri,
      issuer: this.issuer,
      crypto: this.customCrypto,
    });

    this.passkeys = new PasskeysClient(this.http);
    this.stepUp = new StepUpClient(this.http, this.accessAppUrl);
    this.sessionsMfa = new SessionsMfaClient(this.http);
  }

  // --- Token helpers ---
  getTokens(): Promise<StoredTokenSet | null> {
    return this.http.getStoredTokens();
  }

  setTokens(tokens: StoredTokenSet | null): Promise<void> {
    return this.http.setStoredTokens(tokens);
  }

  // --- OAuth2 / OIDC + PKCE ---
  getDiscovery(): Promise<OidcDiscoveryDocument> {
    return this.oidc.getDiscovery();
  }

  createAuthorizeUrl(options?: AuthorizeUrlOptions): Promise<AuthorizeUrlResult> {
    return this.oidc.createAuthorizeUrl(options);
  }

  handleCallback(
    callbackUrlOrParams: string | URL | URLSearchParams | Record<string, string>,
    options?: HandleCallbackOptions
  ): Promise<CallbackResult> {
    return this.oidc.handleCallback(callbackUrlOrParams, options);
  }

  exchangeCode(params: ExchangeCodeParams): Promise<OidcTokenResponse> {
    return this.oidc.exchangeCode(params);
  }

  refreshTokens(
    refreshToken?: string,
    options?: { persistTokens?: boolean; clientId?: string; clientSecret?: string }
  ): Promise<OidcTokenResponse> {
    return this.oidc.refreshTokens(refreshToken, options);
  }

  revokeToken(
    token?: string,
    tokenTypeHint?: 'access_token' | 'refresh_token'
  ): Promise<{ revoked: boolean }> {
    return this.oidc.revokeToken(token, tokenTypeHint);
  }

  getUserInfo(accessToken?: string): Promise<OidcUserInfo> {
    return this.oidc.getUserInfo(accessToken);
  }

  buildLogoutUrl(options?: LogoutUrlOptions): string {
    return this.oidc.buildLogoutUrl(options);
  }

  // --- ES256 JWT Verification ---
  verifyJwt<T extends JwtClaims = JwtClaims>(
    token: string,
    options: VerifyJwtOptions = {}
  ): Promise<VerifiedJwt<T>> {
    return verifyJwt<T>(token, {
      jwksClient: this.jwks,
      issuer: this.issuer,
      crypto: this.customCrypto,
      ...options,
    });
  }

  verifyIdToken(idToken: string, options: VerifyJwtOptions = {}): Promise<IdTokenClaims> {
    return verifyIdToken(idToken, {
      jwksClient: this.jwks,
      issuer: this.issuer,
      audience: this.clientId,
      crypto: this.customCrypto,
      ...options,
    });
  }

  verifyStepUpProofToken(
    proofToken: string,
    options: VerifyStepUpProofOptions = {}
  ): Promise<StepUpProofClaims> {
    return verifyStepUpProofToken(proofToken, {
      jwksClient: this.jwks,
      issuer: this.issuer,
      crypto: this.customCrypto,
      ...options,
    });
  }

  // --- WebAuthn / Passkeys ---
  getPasskeyCapabilities(): Promise<Record<string, boolean>> {
    return this.passkeys.getCapabilities();
  }

  authenticateWithPasskey(
    options?: AuthenticatePasskeyOptions
  ): Promise<AuthenticatePasskeyResult> {
    return this.passkeys.authenticateWithPasskey(options);
  }

  registerPasskey(options?: RegisterPasskeyOptions): Promise<RegisterPasskeyResult> {
    return this.passkeys.registerPasskey(options);
  }

  listPasskeys(
    query?: { page?: number; limit?: number; status?: string },
    accessToken?: string
  ): Promise<PasskeyListResponse> {
    return this.passkeys.listPasskeys(query, accessToken);
  }

  renamePasskey(
    id: string,
    deviceName: string,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    return this.passkeys.renamePasskey(id, deviceName, accessToken);
  }

  deletePasskey(
    id: string,
    optionsOrToken?: string | DeletePasskeyOptions,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    return this.passkeys.deletePasskey(id, optionsOrToken, accessToken);
  }

  // --- Step-Up Auth ---
  createChallenge(
    params: CreateStepUpChallengeParams,
    operatorToken?: string
  ): Promise<StepUpChallengeSummary> {
    return this.stepUp.createChallenge(params, operatorToken);
  }

  createSelfChallenge(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions,
    accessToken?: string
  ): Promise<StepUpChallengeSummary> {
    return this.stepUp.createSelfChallenge(actionType, options, accessToken);
  }

  getChallenge(challengeId: string, operatorToken?: string): Promise<StepUpChallengeSummary> {
    return this.stepUp.getChallenge(challengeId, operatorToken);
  }

  inspectChallenge(challengeId: string, accessToken?: string): Promise<StepUpInspectResponse> {
    return this.stepUp.inspectChallenge(challengeId, accessToken);
  }

  getPasskeyOptions(
    challengeId: string,
    accessToken?: string
  ): Promise<{ challengeId: string; options: Record<string, unknown> }> {
    return this.stepUp.getPasskeyOptions(challengeId, accessToken);
  }

  completeChallenge(
    challengeId: string,
    payload: StepUpCompletePayload,
    accessToken?: string
  ): Promise<StepUpCompleteResponse> {
    return this.stepUp.completeChallenge(challengeId, payload, accessToken);
  }

  verifyProof(
    params: VerifyStepUpProofParams,
    operatorToken?: string
  ): Promise<VerifyStepUpProofResponse> {
    return this.stepUp.verifyProof(params, operatorToken);
  }

  launchStepUp(options: LaunchStepUpOptions): Promise<LaunchStepUpResult> {
    return this.stepUp.launchStepUp(options);
  }

  // --- Self-Service Sessions ---
  listSessions(
    query?: { status?: string; page?: number; limit?: number; sort?: string },
    accessToken?: string
  ): Promise<AuthSessionListResponse> {
    return this.sessionsMfa.listSessions(query, accessToken);
  }

  revokeSession(
    sessionId: string,
    reason?: string,
    accessToken?: string
  ): Promise<AuthSessionRecord> {
    return this.sessionsMfa.revokeSession(sessionId, reason, accessToken);
  }

  revokeAllSessions(
    options?: RevokeAllSessionsOptions,
    accessToken?: string
  ): Promise<{ revokedCount: number }> {
    return this.sessionsMfa.revokeAllSessions(options, accessToken);
  }

  // --- Self-Service TOTP MFA ---
  getMfaStatus(accessToken?: string): Promise<MfaStatusResponse> {
    return this.sessionsMfa.getMfaStatus(accessToken);
  }

  enrollTotp(accessToken?: string): Promise<MfaEnrollTotpResponse> {
    return this.sessionsMfa.enrollTotp(accessToken);
  }

  confirmTotp(code: string, accessToken?: string): Promise<MfaConfirmTotpResponse> {
    return this.sessionsMfa.confirmTotp(code, accessToken);
  }

  verifyTotp(code: string, accessToken?: string): Promise<MfaVerifyTotpResponse> {
    return this.sessionsMfa.verifyTotp(code, accessToken);
  }

  disableTotp(code: string, accessToken?: string): Promise<{ disabled: boolean }> {
    return this.sessionsMfa.disableTotp(code, accessToken);
  }

  regenerateRecoveryCodes(
    code: string,
    accessToken?: string
  ): Promise<MfaRecoveryCodesResponse> {
    return this.sessionsMfa.regenerateRecoveryCodes(code, accessToken);
  }
}
