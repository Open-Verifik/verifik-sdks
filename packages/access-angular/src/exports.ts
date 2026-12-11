import {
  VerifikAccessClient,
  VerifikAccessError,
  decodeJwt,
  safeSignalAllAcceptedCredentials,
  validateOrigin,
  type AccountStepUpActionType,
  type AuthSessionListResponse,
  type AuthSessionRecord,
  type AuthenticatePasskeyOptions,
  type AuthenticatePasskeyResult,
  type AuthorizeUrlOptions,
  type AuthorizeUrlResult,
  type CallbackResult,
  type CreateSelfStepUpChallengeOptions,
  type CreateStepUpChallengeParams,
  type DeletePasskeyOptions,
  type HandleCallbackOptions,
  type LaunchStepUpOptions,
  type LaunchStepUpResult,
  type LogoutUrlOptions,
  type PasskeyCredentialRecord,
  type PasskeyListResponse,
  type RegisterPasskeyOptions,
  type RegisterPasskeyResult,
  type RevokeAllSessionsOptions,
  type StepUpChallengeSummary,
  type StepUpCompletePayload,
  type StepUpCompleteResponse,
  type StepUpInspectResponse,
  type VerifikAccessClientConfig,
} from '@verifik/access';
import { getAngularRuntime, resolveInject } from './runtime.js';
import type {
  VerifikCanActivateFn,
  VerifikHttpHandlerFn,
  VerifikHttpInterceptorFn,
  VerifikHttpRequestLike,
  VerifikInjectionToken,
  VerifikProvider,
  VerifikRouterLike,
  VerifikSignal,
  VerifikUser,
  VerifikWritableSignal,
} from './types.js';

export interface VerifikAngularConfig extends VerifikAccessClientConfig {
  /** Trusted API origins eligible to receive `Authorization: Bearer` from `verifikAuthInterceptor`. */
  apiOrigins?: string[];
  /** Alias for `apiOrigins` for consistency across framework SDKs. */
  allowedOrigins?: string[];
  /** Allow relative `/api/...` paths in `verifikAuthInterceptor` (default: `true`). */
  allowRelativeApiUrls?: boolean;
  /** Route path to redirect to when `verifikAuthGuard` blocks access (e.g. `'/login'`). */
  loginRedirectRoute?: string;
  /** Route path to redirect to when `verifikStepUpGuard` blocks access (e.g. `'/step-up'`). */
  stepUpRedirectRoute?: string;
  /** Automatically load stored session on service construction (default: `true`). */
  autoLoadSession?: boolean;
  /** Optional initial user state (useful for SSR hydration or testing). */
  initialUser?: VerifikUser | null;
}

export interface StepUpGrantRecord {
  action: string;
  proofToken: string;
  amr?: string[];
  verifiedAt: number;
  expiresAt?: number;
  sandbox?: boolean;
}

export interface TriggerStepUpOptions extends LaunchStepUpOptions {
  action?: string;
  payload?: StepUpCompletePayload;
  accessToken?: string;
}

export interface StepUpGuardOptions {
  maxAgeSeconds?: number;
  redirectTo?: string;
}

let cachedConfigToken: VerifikInjectionToken<VerifikAngularConfig> | null = null;

function getConfigToken(): VerifikInjectionToken<VerifikAngularConfig> {
  if (!cachedConfigToken) {
    cachedConfigToken = getAngularRuntime().createInjectionToken<VerifikAngularConfig>(
      'VERIFIK_ACCESS_CONFIG'
    );
  }
  return cachedConfigToken;
}

export const VERIFIK_ACCESS_CONFIG: VerifikInjectionToken<VerifikAngularConfig> = {
  get _desc(): string {
    return getConfigToken()._desc;
  },
};

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

const SAFE_RELATIVE_URL_RE = /^\/(?!\/|\\)/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;

/**
 * Checks whether a request URL is eligible to receive a Bearer token from `verifikAuthInterceptor`
 * using strict `validateOrigin` (never prefix/substring matching).
 */
export function isTrustedVerifikApiRequest(url: string, config: VerifikAngularConfig): boolean {
  if (typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!trimmed || CONTROL_CHARS_RE.test(trimmed)) return false;

  if (SAFE_RELATIVE_URL_RE.test(trimmed)) {
    return config.allowRelativeApiUrls !== false;
  }

  const configuredOrigins = [
    ...(config.apiOrigins ?? []),
    ...(config.allowedOrigins ?? []),
  ];
  const allowList =
    configuredOrigins.length > 0
      ? configuredOrigins
      : [config.baseUrl || 'https://api.verifik.co'];

  return validateOrigin(trimmed, allowList);
}

/**
 * Angular Signal-based service wrapping `@verifik/access` for OIDC PKCE,
 * Step-Up verification, Passkeys, and Session management.
 */
export class VerifikAccessService {
  readonly config: VerifikAngularConfig;
  readonly client: VerifikAccessClient;

  private readonly _user: VerifikWritableSignal<VerifikUser | null>;
  private readonly _isLoading: VerifikWritableSignal<boolean>;
  private readonly _error: VerifikWritableSignal<Error | null>;
  private readonly _stepUpGrants: VerifikWritableSignal<Record<string, StepUpGrantRecord>>;
  private readonly _passkeys: VerifikWritableSignal<PasskeyCredentialRecord[]>;
  private readonly _sessions: VerifikWritableSignal<AuthSessionRecord[]>;

  readonly user: VerifikSignal<VerifikUser | null>;
  readonly isAuthenticated: VerifikSignal<boolean>;
  readonly isLoading: VerifikSignal<boolean>;
  readonly error: VerifikSignal<Error | null>;
  readonly stepUpGrants: VerifikSignal<Record<string, StepUpGrantRecord>>;
  readonly passkeys: VerifikSignal<PasskeyCredentialRecord[]>;
  readonly sessions: VerifikSignal<AuthSessionRecord[]>;

  private cachedAccessToken: string | null = null;
  private passkeyRpId: string | null = null;
  private passkeyUserId: string | null = null;

  constructor(config?: VerifikAngularConfig, client?: VerifikAccessClient) {
    const resolvedConfig =
      config ?? resolveInject<VerifikAngularConfig>(VERIFIK_ACCESS_CONFIG, { optional: true }) ?? {};
    this.config = resolvedConfig;
    this.client = client ?? new VerifikAccessClient(resolvedConfig);

    const rt = getAngularRuntime();
    this._user = rt.signal<VerifikUser | null>(resolvedConfig.initialUser ?? null);
    this._isLoading = rt.signal<boolean>(false);
    this._error = rt.signal<Error | null>(null);
    this._stepUpGrants = rt.signal<Record<string, StepUpGrantRecord>>({});
    this._passkeys = rt.signal<PasskeyCredentialRecord[]>([]);
    this._sessions = rt.signal<AuthSessionRecord[]>([]);

    this.user = this._user.asReadonly();
    this.isAuthenticated = rt.computed(() => Boolean(this._user()));
    this.isLoading = this._isLoading.asReadonly();
    this.error = this._error.asReadonly();
    this.stepUpGrants = this._stepUpGrants.asReadonly();
    this.passkeys = this._passkeys.asReadonly();
    this.sessions = this._sessions.asReadonly();

    if (resolvedConfig.autoLoadSession !== false) {
      void this.hydrateFromStorage();
    }
  }

  private async hydrateFromStorage(): Promise<void> {
    try {
      const tokens = await this.client.getTokens();
      if (!tokens?.accessToken) return;
      this.cachedAccessToken = tokens.accessToken;
      if (this._user()) return;
      this._isLoading.set(true);
      try {
        const info = await this.client.getUserInfo(tokens.accessToken);
        this._user.set(info as VerifikUser);
      } catch {
        if (tokens.idToken) {
          try {
            const decoded = decodeJwt(tokens.idToken);
            if (decoded.claims.sub) {
              this._user.set(decoded.claims as VerifikUser);
            }
          } catch {
            // ignore corrupt cached id_token
          }
        }
      } finally {
        this._isLoading.set(false);
      }
    } catch {
      // ignore storage unavailable during SSR
    }
  }

  getAccessTokenSync(): string | null {
    return this.cachedAccessToken;
  }

  async getAccessToken(): Promise<string | null> {
    const tokens = await this.client.getTokens();
    this.cachedAccessToken = tokens?.accessToken ?? null;
    return this.cachedAccessToken;
  }

  async setAccessToken(accessToken: string | null, user?: VerifikUser | null): Promise<void> {
    this.cachedAccessToken = accessToken;
    if (accessToken) {
      await this.client.setTokens({ accessToken, tokenType: 'Bearer' });
      if (user !== undefined) {
        this._user.set(user);
      }
    } else {
      await this.client.setTokens(null);
      this._user.set(null);
    }
  }

  async login(options?: AuthorizeUrlOptions): Promise<AuthorizeUrlResult> {
    this._isLoading.set(true);
    this._error.set(null);
    try {
      const result = await this.client.createAuthorizeUrl(options);
      const win = (globalThis as { window?: { location?: { assign(url: string): void } } }).window;
      if (win?.location && typeof win.location.assign === 'function') {
        win.location.assign(result.url);
      }
      return result;
    } catch (err) {
      const mapped = toError(err);
      this._error.set(mapped);
      throw mapped;
    } finally {
      this._isLoading.set(false);
    }
  }

  async handleCallback(
    callbackUrlOrParams?: string | URL | URLSearchParams | Record<string, string>,
    options?: HandleCallbackOptions
  ): Promise<CallbackResult> {
    this._isLoading.set(true);
    this._error.set(null);
    try {
      const input =
        callbackUrlOrParams ??
        (globalThis as { window?: { location?: { href?: string } } }).window?.location?.href ??
        '';
      const result = await this.client.handleCallback(input, options);
      this.cachedAccessToken = result.tokens.access_token;
      if (result.idTokenClaims) {
        this._user.set(result.idTokenClaims as VerifikUser);
      } else if (result.tokens.access_token) {
        const info = await this.client.getUserInfo(result.tokens.access_token);
        this._user.set(info as VerifikUser);
      }
      return result;
    } catch (err) {
      const mapped = toError(err);
      this._error.set(mapped);
      throw mapped;
    } finally {
      this._isLoading.set(false);
    }
  }

  async refreshSession(): Promise<void> {
    this._isLoading.set(true);
    this._error.set(null);
    try {
      const tokens = await this.client.refreshTokens();
      this.cachedAccessToken = tokens.access_token;
      if (tokens.access_token) {
        const info = await this.client.getUserInfo(tokens.access_token).catch(() => null);
        if (info) {
          this._user.set(info as VerifikUser);
        }
      }
    } catch (err) {
      const mapped = toError(err);
      this._error.set(mapped);
      throw mapped;
    } finally {
      this._isLoading.set(false);
    }
  }

  async logout(options?: LogoutUrlOptions & { redirect?: boolean }): Promise<void> {
    this._isLoading.set(true);
    this._error.set(null);
    try {
      const stored = await this.client.getTokens();
      if (stored?.refreshToken || stored?.accessToken) {
        await this.client.revokeToken().catch(() => undefined);
      }
      await this.client.setTokens(null);
      this.cachedAccessToken = null;
      this._user.set(null);
      this._stepUpGrants.set({});
      this._passkeys.set([]);
      this._sessions.set([]);

      if (options?.redirect) {
        const logoutUrl = this.client.buildLogoutUrl({
          idTokenHint: options.idTokenHint ?? stored?.idToken,
          postLogoutRedirectUri: options.postLogoutRedirectUri,
          state: options.state,
        });
        const win = (globalThis as { window?: { location?: { assign(url: string): void } } }).window;
        if (win?.location && typeof win.location.assign === 'function') {
          win.location.assign(logoutUrl);
        }
      }
    } catch (err) {
      const mapped = toError(err);
      this._error.set(mapped);
      throw mapped;
    } finally {
      this._isLoading.set(false);
    }
  }

  hasVerifiedStepUp(action: string, maxAgeSeconds?: number): boolean {
    const grant = this._stepUpGrants()[action];
    if (!grant) return false;
    const now = Date.now();
    if (typeof grant.expiresAt === 'number' && grant.expiresAt <= now) return false;
    if (typeof maxAgeSeconds === 'number' && maxAgeSeconds > 0) {
      if (now - grant.verifiedAt > maxAgeSeconds * 1000) return false;
    }
    return true;
  }

  recordStepUpGrant(grant: StepUpGrantRecord): void {
    this._stepUpGrants.update((prev) => ({
      ...prev,
      [grant.action]: grant,
    }));
  }

  async createStepUpChallenge(
    params: CreateStepUpChallengeParams,
    operatorToken?: string
  ): Promise<StepUpChallengeSummary> {
    return this.client.createChallenge(params, operatorToken);
  }

  async createSelfChallenge(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions,
    accessToken?: string
  ): Promise<StepUpChallengeSummary> {
    return this.client.createSelfChallenge(actionType, options, accessToken);
  }

  async startSelfStepUp(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions &
      Omit<LaunchStepUpOptions, 'challengeId'> & { accessToken?: string }
  ): Promise<LaunchStepUpResult> {
    const challenge = await this.createSelfChallenge(
      actionType,
      {
        methods: options?.methods,
        allowedMethods: options?.allowedMethods,
        returnUrl: options?.returnUrl,
      },
      options?.accessToken
    );
    return (await this.triggerStepUp({
      ...options,
      challengeId: challenge.challengeId,
      action: actionType,
    })) as LaunchStepUpResult;
  }

  async inspectStepUpChallenge(
    challengeId: string,
    accessToken?: string
  ): Promise<StepUpInspectResponse> {
    return this.client.inspectChallenge(challengeId, accessToken);
  }

  async completeStepUpChallenge(
    challengeId: string,
    payload: StepUpCompletePayload,
    accessToken?: string
  ): Promise<StepUpCompleteResponse> {
    const res = await this.client.completeChallenge(challengeId, payload, accessToken);
    if (res.completed && res.proofToken) {
      this.recordStepUpGrant({
        action: res.actionType,
        proofToken: res.proofToken,
        amr: res.amr,
        verifiedAt: Date.now(),
        expiresAt: res.expiresAt ? Date.parse(res.expiresAt) : undefined,
        ...(typeof res.sandbox === 'boolean' ? { sandbox: res.sandbox } : {}),
      });
    }
    return res;
  }

  async triggerStepUp(
    options: TriggerStepUpOptions
  ): Promise<LaunchStepUpResult | StepUpCompleteResponse> {
    this._error.set(null);
    try {
      if (options.payload) {
        return await this.completeStepUpChallenge(
          options.challengeId,
          options.payload,
          options.accessToken
        );
      }

      const result = await this.client.launchStepUp(options);
      if (result.proofToken) {
        let action = options.action || '';
        let amr: string[] | undefined;
        let expiresAt: number | undefined;
        let sandbox = result.sandbox;
        try {
          const decoded = decodeJwt(result.proofToken);
          if (!action && typeof decoded.claims.action_type === 'string') {
            action = decoded.claims.action_type;
          }
          if (Array.isArray(decoded.claims.amr)) {
            amr = decoded.claims.amr as string[];
          }
          if (typeof decoded.claims.exp === 'number') {
            expiresAt = decoded.claims.exp * 1000;
          }
          if (sandbox === undefined && typeof decoded.claims.sandbox === 'boolean') {
            sandbox = decoded.claims.sandbox;
          }
        } catch {
          // ignore non-JWT proof token
        }
        if (action) {
          this.recordStepUpGrant({
            action,
            proofToken: result.proofToken,
            amr,
            verifiedAt: Date.now(),
            expiresAt,
            ...(typeof sandbox === 'boolean' ? { sandbox } : {}),
          });
        }
      }
      return result;
    } catch (err) {
      const mapped = toError(err);
      this._error.set(mapped);
      throw mapped;
    }
  }

  async listPasskeys(
    query?: { page?: number; limit?: number; status?: string },
    accessToken?: string
  ): Promise<PasskeyListResponse> {
    const res = await this.client.listPasskeys(query, accessToken);
    this._passkeys.set(res.credentials);
    this.passkeyRpId = res.rpId;
    this.passkeyUserId = res.userId;
    return res;
  }

  async registerPasskey(options?: RegisterPasskeyOptions): Promise<RegisterPasskeyResult> {
    const res = await this.client.registerPasskey(options);
    if (res.passkey) {
      this._passkeys.update((prev) => [...prev, res.passkey]);
    }
    return res;
  }

  async authenticateWithPasskey(
    options?: AuthenticatePasskeyOptions
  ): Promise<AuthenticatePasskeyResult> {
    const res = await this.client.authenticateWithPasskey(options);
    if (res.verified && res.token) {
      this.cachedAccessToken = res.token;
    }
    if (res.verified && res.authUser) {
      this._user.set({
        sub: res.authUser._id,
        email: res.authUser.email,
        phone_number: res.authUser.phone,
        name: res.authUser.fullName,
      });
    }
    return res;
  }

  async renamePasskey(
    id: string,
    deviceName: string,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    const updated = await this.client.renamePasskey(id, deviceName, accessToken);
    this._passkeys.update((prev) =>
      prev.map((p) => (p._id === id || p.credentialId === id ? updated : p))
    );
    return updated;
  }

  async deletePasskey(
    id: string,
    optionsOrToken?: string | DeletePasskeyOptions,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    const deleted = await this.client.deletePasskey(id, optionsOrToken, accessToken);
    const remaining = this._passkeys().filter((p) => p._id !== id && p.credentialId !== id);
    this._passkeys.set(remaining);
    if (this.passkeyRpId && this.passkeyUserId) {
      await safeSignalAllAcceptedCredentials(
        this.passkeyRpId,
        this.passkeyUserId,
        remaining.map((p) => p.credentialId)
      );
    }
    return deleted;
  }

  async listSessions(
    query?: { status?: string; page?: number; limit?: number; sort?: string },
    accessToken?: string
  ): Promise<AuthSessionListResponse> {
    const res = await this.client.listSessions(query, accessToken);
    this._sessions.set(Array.isArray(res.data) ? res.data : []);
    return res;
  }

  async revokeSession(
    sessionId: string,
    reason?: string,
    accessToken?: string
  ): Promise<AuthSessionRecord> {
    const res = await this.client.revokeSession(sessionId, reason, accessToken);
    this._sessions.update((prev) => prev.filter((s) => s._id !== sessionId));
    return res;
  }

  async revokeAllSessions(
    options?: RevokeAllSessionsOptions,
    accessToken?: string
  ): Promise<{ revokedCount: number }> {
    const res = await this.client.revokeAllSessions(options, accessToken);
    if (options?.excludeCurrent !== false) {
      this._sessions.update((prev) => prev.filter((s) => s.isCurrent));
    } else {
      this._sessions.set([]);
    }
    return res;
  }
}

/**
 * Provides `VERIFIK_ACCESS_CONFIG` and `VerifikAccessService` in Angular standalone `ApplicationConfig`
 * or `TestBed` without requiring AOT Ivy compilation.
 */
export function provideVerifikAccess(config: VerifikAngularConfig): VerifikProvider[] {
  const token = getConfigToken();
  const providers: VerifikProvider[] = [
    { provide: token, useValue: config },
    {
      provide: VerifikAccessService,
      useFactory: (cfg: VerifikAngularConfig) => new VerifikAccessService(cfg),
      deps: [token],
    },
  ];
  if (token !== VERIFIK_ACCESS_CONFIG) {
    providers.push({ provide: VERIFIK_ACCESS_CONFIG, useValue: config });
  }
  return providers;
}

/**
 * Functional Angular route guard (`CanActivateFn` / `CanActivateChildFn`) requiring
 * an authenticated Verifik session.
 */
export const verifikAuthGuard: VerifikCanActivateFn = (_route, state) => {
  const service = resolveInject<VerifikAccessService>(VerifikAccessService);
  if (service.isAuthenticated()) {
    return true;
  }

  const routerToken = getAngularRuntime().RouterToken;
  const router = routerToken
    ? resolveInject<VerifikRouterLike | null>(routerToken, { optional: true })
    : null;

  const loginRoute = service.config.loginRedirectRoute;
  if (router && loginRoute) {
    return router.createUrlTree([loginRoute], {
      queryParams: state?.url ? { returnUrl: state.url } : undefined,
    });
  }
  return false;
};

/**
 * Functional Angular route guard factory requiring both authentication and a valid
 * Step-Up verification proof for `action`.
 */
export function verifikStepUpGuard(
  action: string,
  options: StepUpGuardOptions = {}
): VerifikCanActivateFn {
  return (_route, state) => {
    const service = resolveInject<VerifikAccessService>(VerifikAccessService);
    if (!service.isAuthenticated()) {
      const routerToken = getAngularRuntime().RouterToken;
      const router = routerToken
        ? resolveInject<VerifikRouterLike | null>(routerToken, { optional: true })
        : null;
      if (router && service.config.loginRedirectRoute) {
        return router.createUrlTree([service.config.loginRedirectRoute], {
          queryParams: state?.url ? { returnUrl: state.url } : undefined,
        });
      }
      return false;
    }

    if (service.hasVerifiedStepUp(action, options.maxAgeSeconds)) {
      return true;
    }

    const routerToken = getAngularRuntime().RouterToken;
    const router = routerToken
      ? resolveInject<VerifikRouterLike | null>(routerToken, { optional: true })
      : null;
    const redirectRoute = options.redirectTo ?? service.config.stepUpRedirectRoute;
    if (router && redirectRoute) {
      return router.createUrlTree([redirectRoute], {
        queryParams: {
          action,
          ...(state?.url ? { returnUrl: state.url } : {}),
        },
      });
    }
    return false;
  };
}

/**
 * Functional Angular `HttpInterceptorFn` that attaches `Authorization: Bearer <token>`
 * ONLY to requests targeting trusted `apiOrigins` / `allowedOrigins` validated via `validateOrigin`.
 */
export const verifikAuthInterceptor: VerifikHttpInterceptorFn = (
  req: VerifikHttpRequestLike<unknown>,
  next: VerifikHttpHandlerFn
) => {
  const service = resolveInject<VerifikAccessService>(VerifikAccessService);
  const token = service.getAccessTokenSync();

  if (
    token &&
    !req.headers.has('Authorization') &&
    isTrustedVerifikApiRequest(req.url, service.config)
  ) {
    const cloned = req.clone({
      headers: req.headers.set('Authorization', `Bearer ${token}`),
    });
    return next(cloned);
  }

  return next(req);
};

export { runInVerifikInjectionContext } from './runtime.js';
export type * from './types.js';
