import {
  VerifikAccessClient,
  VerifikAccessError,
  decodeJwt,
  safeSignalAllAcceptedCredentials,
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
import { getReactRuntime } from './runtime.js';
import type {
  StepUpProofGrant,
  VerifikReactContext,
  VerifikReactElement,
  VerifikReactNode,
  VerifikUser,
} from './types.js';

export interface VerifikAccessContextValue {
  client: VerifikAccessClient;
  user: VerifikUser | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: Error | null;
  login(options?: AuthorizeUrlOptions): Promise<AuthorizeUrlResult>;
  handleCallback(
    callbackUrlOrParams?: string | URL | URLSearchParams | Record<string, string>,
    options?: HandleCallbackOptions
  ): Promise<CallbackResult>;
  logout(options?: LogoutUrlOptions & { redirect?: boolean }): Promise<void>;
  refreshSession(): Promise<void>;
  getAccessToken(): Promise<string | null>;

  // Step-Up
  isVerifyingStepUp: boolean;
  lastStepUpProof: StepUpProofGrant | null;
  stepUpGrants: Record<string, StepUpProofGrant>;
  stepUpError: Error | null;
  createChallenge(
    params: CreateStepUpChallengeParams,
    operatorToken?: string
  ): Promise<StepUpChallengeSummary>;
  createSelfChallenge(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions,
    accessToken?: string
  ): Promise<StepUpChallengeSummary>;
  startSelfStepUp(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions &
      Omit<LaunchStepUpOptions, 'challengeId'> & { accessToken?: string }
  ): Promise<LaunchStepUpResult>;
  inspectChallenge(challengeId: string, accessToken?: string): Promise<StepUpInspectResponse>;
  getPasskeyOptions(
    challengeId: string,
    accessToken?: string
  ): Promise<{ challengeId: string; options: Record<string, unknown> }>;
  completeChallenge(
    challengeId: string,
    payload: StepUpCompletePayload,
    accessToken?: string
  ): Promise<StepUpCompleteResponse>;
  launchStepUp(options: LaunchStepUpOptions & { action?: string }): Promise<LaunchStepUpResult>;
  hasVerifiedAction(action: string, maxAgeSeconds?: number): boolean;
  clearStepUp(action?: string): void;

  // Passkeys
  passkeys: PasskeyCredentialRecord[];
  passkeyRpId: string | null;
  passkeysLoading: boolean;
  passkeysError: Error | null;
  listPasskeys(
    query?: { page?: number; limit?: number; status?: string },
    accessToken?: string
  ): Promise<PasskeyListResponse>;
  registerPasskey(options?: RegisterPasskeyOptions): Promise<RegisterPasskeyResult>;
  authenticateWithPasskey(options?: AuthenticatePasskeyOptions): Promise<AuthenticatePasskeyResult>;
  renamePasskey(id: string, deviceName: string, accessToken?: string): Promise<PasskeyCredentialRecord>;
  deletePasskey(
    id: string,
    optionsOrToken?: string | DeletePasskeyOptions,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord>;

  // Sessions
  sessions: AuthSessionRecord[];
  sessionsLoading: boolean;
  sessionsError: Error | null;
  listSessions(
    query?: { status?: string; page?: number; limit?: number; sort?: string },
    accessToken?: string
  ): Promise<AuthSessionListResponse>;
  revokeSession(sessionId: string, reason?: string, accessToken?: string): Promise<AuthSessionRecord>;
  revokeAllSessions(
    options?: RevokeAllSessionsOptions,
    accessToken?: string
  ): Promise<{ revokedCount: number }>;
}

let cachedContext: VerifikReactContext<VerifikAccessContextValue | null> | null = null;

function getVerifikContext(): VerifikReactContext<VerifikAccessContextValue | null> {
  if (!cachedContext) {
    cachedContext = getReactRuntime().createContext<VerifikAccessContextValue | null>(null);
  }
  return cachedContext;
}

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

function isStepUpGrantValid(grant: StepUpProofGrant | undefined, maxAgeSeconds?: number): boolean {
  if (!grant) return false;
  const now = Date.now();
  if (typeof grant.expiresAt === 'number' && grant.expiresAt <= now) return false;
  if (typeof maxAgeSeconds === 'number' && maxAgeSeconds > 0) {
    if (now - grant.verifiedAt > maxAgeSeconds * 1000) return false;
  }
  return true;
}

export interface VerifikAccessProviderProps {
  config?: VerifikAccessClientConfig;
  client?: VerifikAccessClient;
  initialUser?: VerifikUser | null;
  autoLoadSession?: boolean;
  onAuthStateChange?: (state: { isAuthenticated: boolean; user: VerifikUser | null }) => void;
  children?: VerifikReactNode;
}

/**
 * Provides `@verifik/access` authentication, Step-Up, Passkeys, and Sessions state
 * to React components via Context + Hooks.
 */
export function VerifikAccessProvider(props: VerifikAccessProviderProps): VerifikReactElement {
  const rt = getReactRuntime();
  const VerifikContext = getVerifikContext();

  const client = rt.useMemo(
    () => props.client ?? new VerifikAccessClient(props.config),
    [props.client, props.config]
  );

  const [user, setUser] = rt.useState<VerifikUser | null>(props.initialUser ?? null);
  const [isLoading, setIsLoading] = rt.useState<boolean>(false);
  const [error, setError] = rt.useState<Error | null>(null);

  const [isVerifyingStepUp, setIsVerifyingStepUp] = rt.useState<boolean>(false);
  const [stepUpGrants, setStepUpGrants] = rt.useState<Record<string, StepUpProofGrant>>({});
  const [lastStepUpProof, setLastStepUpProof] = rt.useState<StepUpProofGrant | null>(null);
  const [stepUpError, setStepUpError] = rt.useState<Error | null>(null);

  const [passkeys, setPasskeys] = rt.useState<PasskeyCredentialRecord[]>([]);
  const [passkeyRpId, setPasskeyRpId] = rt.useState<string | null>(null);
  const [passkeyUserId, setPasskeyUserId] = rt.useState<string | null>(null);
  const [passkeysLoading, setPasskeysLoading] = rt.useState<boolean>(false);
  const [passkeysError, setPasskeysError] = rt.useState<Error | null>(null);

  const [sessions, setSessions] = rt.useState<AuthSessionRecord[]>([]);
  const [sessionsLoading, setSessionsLoading] = rt.useState<boolean>(false);
  const [sessionsError, setSessionsError] = rt.useState<Error | null>(null);

  const updateUser = rt.useCallback(
    (nextUser: VerifikUser | null) => {
      setUser(nextUser);
      props.onAuthStateChange?.({ isAuthenticated: Boolean(nextUser), user: nextUser });
    },
    [props.onAuthStateChange]
  );

  rt.useEffect(() => {
    if (props.autoLoadSession === false || props.initialUser) {
      return;
    }
    let cancelled = false;
    (async () => {
      const stored = await client.getTokens();
      if (!stored?.accessToken || cancelled) return;
      setIsLoading(true);
      try {
        const info = await client.getUserInfo(stored.accessToken);
        if (!cancelled) {
          updateUser(info as VerifikUser);
        }
      } catch (err) {
        if (stored.idToken) {
          try {
            const decoded = decodeJwt(stored.idToken);
            if (!cancelled && decoded.claims.sub) {
              updateUser(decoded.claims as VerifikUser);
            }
            return;
          } catch {
            // fall through to error
          }
        }
        if (!cancelled) {
          setError(toError(err));
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [client, props.autoLoadSession]);

  const login = rt.useCallback(
    async (options?: AuthorizeUrlOptions): Promise<AuthorizeUrlResult> => {
      setIsLoading(true);
      setError(null);
      try {
        const result = await client.createAuthorizeUrl(options);
        const win = (globalThis as { window?: { location?: { assign(url: string): void } } }).window;
        if (win?.location && typeof win.location.assign === 'function') {
          win.location.assign(result.url);
        }
        return result;
      } catch (err) {
        const mapped = toError(err);
        setError(mapped);
        throw mapped;
      } finally {
        setIsLoading(false);
      }
    },
    [client]
  );

  const handleCallback = rt.useCallback(
    async (
      callbackUrlOrParams?: string | URL | URLSearchParams | Record<string, string>,
      options?: HandleCallbackOptions
    ): Promise<CallbackResult> => {
      setIsLoading(true);
      setError(null);
      try {
        const input =
          callbackUrlOrParams ??
          (globalThis as { window?: { location?: { href?: string } } }).window?.location?.href ??
          '';
        const res = await client.handleCallback(input, options);
        if (res.idTokenClaims) {
          updateUser(res.idTokenClaims as VerifikUser);
        } else if (res.tokens.access_token) {
          const info = await client.getUserInfo(res.tokens.access_token);
          updateUser(info as VerifikUser);
        }
        return res;
      } catch (err) {
        const mapped = toError(err);
        setError(mapped);
        throw mapped;
      } finally {
        setIsLoading(false);
      }
    },
    [client, updateUser]
  );

  const logout = rt.useCallback(
    async (options?: LogoutUrlOptions & { redirect?: boolean }): Promise<void> => {
      setIsLoading(true);
      setError(null);
      try {
        const stored = await client.getTokens();
        if (stored?.refreshToken || stored?.accessToken) {
          await client.revokeToken().catch(() => undefined);
        }
        await client.setTokens(null);
        setStepUpGrants({});
        setLastStepUpProof(null);
        setPasskeys([]);
        setSessions([]);
        updateUser(null);

        if (options?.redirect) {
          const logoutUrl = client.buildLogoutUrl({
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
        setError(mapped);
        throw mapped;
      } finally {
        setIsLoading(false);
      }
    },
    [client, updateUser]
  );

  const refreshSession = rt.useCallback(async (): Promise<void> => {
    setIsLoading(true);
    setError(null);
    try {
      const tokens = await client.refreshTokens();
      if (tokens.access_token) {
        const info = await client.getUserInfo(tokens.access_token).catch(() => null);
        if (info) {
          updateUser(info as VerifikUser);
        }
      }
    } catch (err) {
      const mapped = toError(err);
      setError(mapped);
      throw mapped;
    } finally {
      setIsLoading(false);
    }
  }, [client, updateUser]);

  const getAccessToken = rt.useCallback(async (): Promise<string | null> => {
    const tokens = await client.getTokens();
    return tokens?.accessToken ?? null;
  }, [client]);

  const recordGrant = rt.useCallback((grant: StepUpProofGrant) => {
    setLastStepUpProof(grant);
    setStepUpGrants((prev) => ({
      ...prev,
      [grant.action]: grant,
    }));
  }, []);

  const createChallenge = rt.useCallback(
    async (params: CreateStepUpChallengeParams, operatorToken?: string) => {
      setStepUpError(null);
      try {
        return await client.createChallenge(params, operatorToken);
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      }
    },
    [client]
  );

  const createSelfChallenge = rt.useCallback(
    async (
      actionType: AccountStepUpActionType,
      options?: CreateSelfStepUpChallengeOptions,
      accessToken?: string
    ) => {
      setStepUpError(null);
      try {
        return await client.createSelfChallenge(actionType, options, accessToken);
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      }
    },
    [client]
  );

  const inspectChallenge = rt.useCallback(
    async (challengeId: string, accessToken?: string) => {
      setStepUpError(null);
      try {
        return await client.inspectChallenge(challengeId, accessToken);
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      }
    },
    [client]
  );

  const getPasskeyOptions = rt.useCallback(
    async (challengeId: string, accessToken?: string) => {
      setStepUpError(null);
      try {
        return await client.getPasskeyOptions(challengeId, accessToken);
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      }
    },
    [client]
  );

  const completeChallenge = rt.useCallback(
    async (challengeId: string, payload: StepUpCompletePayload, accessToken?: string) => {
      setIsVerifyingStepUp(true);
      setStepUpError(null);
      try {
        const result = await client.completeChallenge(challengeId, payload, accessToken);
        if (result.completed && result.proofToken) {
          recordGrant({
            action: result.actionType,
            proofToken: result.proofToken,
            amr: result.amr,
            verifiedAt: Date.now(),
            expiresAt: result.expiresAt ? Date.parse(result.expiresAt) : undefined,
            ...(typeof result.sandbox === 'boolean' ? { sandbox: result.sandbox } : {}),
          });
        }
        return result;
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      } finally {
        setIsVerifyingStepUp(false);
      }
    },
    [client, recordGrant]
  );

  const launchStepUp = rt.useCallback(
    async (options: LaunchStepUpOptions & { action?: string }) => {
      setIsVerifyingStepUp(true);
      setStepUpError(null);
      try {
        const result = await client.launchStepUp(options);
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
            // Non-JWT opaque proof token fallback
          }
          if (action) {
            recordGrant({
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
        setStepUpError(mapped);
        throw mapped;
      } finally {
        setIsVerifyingStepUp(false);
      }
    },
    [client, recordGrant]
  );

  const startSelfStepUp = rt.useCallback(
    async (
      actionType: AccountStepUpActionType,
      options?: CreateSelfStepUpChallengeOptions &
        Omit<LaunchStepUpOptions, 'challengeId'> & { accessToken?: string }
    ) => {
      setIsVerifyingStepUp(true);
      setStepUpError(null);
      try {
        const challenge = await client.createSelfChallenge(
          actionType,
          {
            methods: options?.methods,
            allowedMethods: options?.allowedMethods,
            returnUrl: options?.returnUrl,
          },
          options?.accessToken
        );
        return await launchStepUp({
          ...options,
          challengeId: challenge.challengeId,
          action: actionType,
        });
      } catch (err) {
        const mapped = toError(err);
        setStepUpError(mapped);
        throw mapped;
      } finally {
        setIsVerifyingStepUp(false);
      }
    },
    [client, launchStepUp]
  );

  const hasVerifiedAction = rt.useCallback(
    (action: string, maxAgeSeconds?: number): boolean => {
      return isStepUpGrantValid(stepUpGrants[action], maxAgeSeconds);
    },
    [stepUpGrants]
  );

  const clearStepUp = rt.useCallback((action?: string) => {
    if (!action) {
      setStepUpGrants({});
      setLastStepUpProof(null);
      return;
    }
    setStepUpGrants((prev) => {
      const next = { ...prev };
      delete next[action];
      return next;
    });
  }, []);

  const listPasskeys = rt.useCallback(
    async (query?: { page?: number; limit?: number; status?: string }, accessToken?: string) => {
      setPasskeysLoading(true);
      setPasskeysError(null);
      try {
        const res = await client.listPasskeys(query, accessToken);
        setPasskeys(res.credentials);
        setPasskeyRpId(res.rpId);
        setPasskeyUserId(res.userId);
        return res;
      } catch (err) {
        const mapped = toError(err);
        setPasskeysError(mapped);
        throw mapped;
      } finally {
        setPasskeysLoading(false);
      }
    },
    [client]
  );

  const registerPasskey = rt.useCallback(
    async (options?: RegisterPasskeyOptions) => {
      setPasskeysLoading(true);
      setPasskeysError(null);
      try {
        const res = await client.registerPasskey(options);
        if (res.passkey) {
          setPasskeys((prev) => [...prev, res.passkey]);
        }
        return res;
      } catch (err) {
        const mapped = toError(err);
        setPasskeysError(mapped);
        throw mapped;
      } finally {
        setPasskeysLoading(false);
      }
    },
    [client]
  );

  const authenticateWithPasskey = rt.useCallback(
    async (options?: AuthenticatePasskeyOptions) => {
      setPasskeysLoading(true);
      setPasskeysError(null);
      try {
        const res = await client.authenticateWithPasskey(options);
        if (res.verified && res.authUser) {
          updateUser({
            sub: res.authUser._id,
            email: res.authUser.email,
            phone_number: res.authUser.phone,
            name: res.authUser.fullName,
          });
        }
        return res;
      } catch (err) {
        const mapped = toError(err);
        setPasskeysError(mapped);
        throw mapped;
      } finally {
        setPasskeysLoading(false);
      }
    },
    [client, updateUser]
  );

  const renamePasskey = rt.useCallback(
    async (id: string, deviceName: string, accessToken?: string) => {
      setPasskeysLoading(true);
      setPasskeysError(null);
      try {
        const updated = await client.renamePasskey(id, deviceName, accessToken);
        setPasskeys((prev) => prev.map((p) => (p._id === id || p.credentialId === id ? updated : p)));
        return updated;
      } catch (err) {
        const mapped = toError(err);
        setPasskeysError(mapped);
        throw mapped;
      } finally {
        setPasskeysLoading(false);
      }
    },
    [client]
  );

  const deletePasskey = rt.useCallback(
    async (
      id: string,
      optionsOrToken?: string | DeletePasskeyOptions,
      accessToken?: string
    ) => {
      setPasskeysLoading(true);
      setPasskeysError(null);
      try {
        const deleted = await client.deletePasskey(id, optionsOrToken, accessToken);
        const remaining = passkeys.filter((p) => p._id !== id && p.credentialId !== id);
        setPasskeys(remaining);
        if (passkeyRpId && passkeyUserId) {
          await safeSignalAllAcceptedCredentials(
            passkeyRpId,
            passkeyUserId,
            remaining.map((p) => p.credentialId)
          );
        }
        return deleted;
      } catch (err) {
        const mapped = toError(err);
        setPasskeysError(mapped);
        throw mapped;
      } finally {
        setPasskeysLoading(false);
      }
    },
    [client, passkeys, passkeyRpId, passkeyUserId]
  );

  const listSessions = rt.useCallback(
    async (
      query?: { status?: string; page?: number; limit?: number; sort?: string },
      accessToken?: string
    ) => {
      setSessionsLoading(true);
      setSessionsError(null);
      try {
        const res = await client.listSessions(query, accessToken);
        setSessions(Array.isArray(res.data) ? res.data : []);
        return res;
      } catch (err) {
        const mapped = toError(err);
        setSessionsError(mapped);
        throw mapped;
      } finally {
        setSessionsLoading(false);
      }
    },
    [client]
  );

  const revokeSession = rt.useCallback(
    async (sessionId: string, reason?: string, accessToken?: string) => {
      setSessionsLoading(true);
      setSessionsError(null);
      try {
        const revoked = await client.revokeSession(sessionId, reason, accessToken);
        setSessions((prev) => prev.filter((s) => s._id !== sessionId));
        return revoked;
      } catch (err) {
        const mapped = toError(err);
        setSessionsError(mapped);
        throw mapped;
      } finally {
        setSessionsLoading(false);
      }
    },
    [client]
  );

  const revokeAllSessions = rt.useCallback(
    async (options?: RevokeAllSessionsOptions, accessToken?: string) => {
      setSessionsLoading(true);
      setSessionsError(null);
      try {
        const res = await client.revokeAllSessions(options, accessToken);
        if (options?.excludeCurrent !== false) {
          setSessions((prev) => prev.filter((s) => s.isCurrent));
        } else {
          setSessions([]);
        }
        return res;
      } catch (err) {
        const mapped = toError(err);
        setSessionsError(mapped);
        throw mapped;
      } finally {
        setSessionsLoading(false);
      }
    },
    [client]
  );

  const value = rt.useMemo<VerifikAccessContextValue>(
    () => ({
      client,
      user,
      isAuthenticated: Boolean(user),
      isLoading,
      error,
      login,
      handleCallback,
      logout,
      refreshSession,
      getAccessToken,
      isVerifyingStepUp,
      lastStepUpProof,
      stepUpGrants,
      stepUpError,
      createChallenge,
      createSelfChallenge,
      startSelfStepUp,
      inspectChallenge,
      getPasskeyOptions,
      completeChallenge,
      launchStepUp,
      hasVerifiedAction,
      clearStepUp,
      passkeys,
      passkeyRpId,
      passkeysLoading,
      passkeysError,
      listPasskeys,
      registerPasskey,
      authenticateWithPasskey,
      renamePasskey,
      deletePasskey,
      sessions,
      sessionsLoading,
      sessionsError,
      listSessions,
      revokeSession,
      revokeAllSessions,
    }),
    [
      client,
      user,
      isLoading,
      error,
      login,
      handleCallback,
      logout,
      refreshSession,
      getAccessToken,
      isVerifyingStepUp,
      lastStepUpProof,
      stepUpGrants,
      stepUpError,
      createChallenge,
      createSelfChallenge,
      startSelfStepUp,
      inspectChallenge,
      getPasskeyOptions,
      completeChallenge,
      launchStepUp,
      hasVerifiedAction,
      clearStepUp,
      passkeys,
      passkeyRpId,
      passkeysLoading,
      passkeysError,
      listPasskeys,
      registerPasskey,
      authenticateWithPasskey,
      renamePasskey,
      deletePasskey,
      sessions,
      sessionsLoading,
      sessionsError,
      listSessions,
      revokeSession,
      revokeAllSessions,
    ]
  );

  return rt.createElement(
    VerifikContext.Provider,
    { value },
    props.children
  );
}

function useRequiredContext(): VerifikAccessContextValue {
  const ctx = getReactRuntime().useContext(getVerifikContext());
  if (!ctx) {
    throw new VerifikAccessError(
      500,
      'MISSING_PROVIDER',
      'Verifik hooks must be used inside <VerifikAccessProvider>.'
    );
  }
  return ctx;
}

export interface UseVerifikAuthResult {
  client: VerifikAccessClient;
  user: VerifikUser | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: Error | null;
  login: VerifikAccessContextValue['login'];
  handleCallback: VerifikAccessContextValue['handleCallback'];
  logout: VerifikAccessContextValue['logout'];
  refreshSession: VerifikAccessContextValue['refreshSession'];
  getAccessToken: VerifikAccessContextValue['getAccessToken'];
}

export function useVerifikAuth(): UseVerifikAuthResult {
  const ctx = useRequiredContext();
  return {
    client: ctx.client,
    user: ctx.user,
    isAuthenticated: ctx.isAuthenticated,
    isLoading: ctx.isLoading,
    error: ctx.error,
    login: ctx.login,
    handleCallback: ctx.handleCallback,
    logout: ctx.logout,
    refreshSession: ctx.refreshSession,
    getAccessToken: ctx.getAccessToken,
  };
}

export interface UseStepUpResult {
  isVerifying: boolean;
  lastProof: StepUpProofGrant | null;
  grants: Record<string, StepUpProofGrant>;
  error: Error | null;
  createChallenge: VerifikAccessContextValue['createChallenge'];
  createSelfChallenge: VerifikAccessContextValue['createSelfChallenge'];
  startSelfStepUp: VerifikAccessContextValue['startSelfStepUp'];
  inspectChallenge: VerifikAccessContextValue['inspectChallenge'];
  getPasskeyOptions: VerifikAccessContextValue['getPasskeyOptions'];
  completeChallenge: VerifikAccessContextValue['completeChallenge'];
  launchStepUp: VerifikAccessContextValue['launchStepUp'];
  hasVerifiedAction: VerifikAccessContextValue['hasVerifiedAction'];
  clearStepUp: VerifikAccessContextValue['clearStepUp'];
}

export function useStepUp(): UseStepUpResult {
  const ctx = useRequiredContext();
  return {
    isVerifying: ctx.isVerifyingStepUp,
    lastProof: ctx.lastStepUpProof,
    grants: ctx.stepUpGrants,
    error: ctx.stepUpError,
    createChallenge: ctx.createChallenge,
    createSelfChallenge: ctx.createSelfChallenge,
    startSelfStepUp: ctx.startSelfStepUp,
    inspectChallenge: ctx.inspectChallenge,
    getPasskeyOptions: ctx.getPasskeyOptions,
    completeChallenge: ctx.completeChallenge,
    launchStepUp: ctx.launchStepUp,
    hasVerifiedAction: ctx.hasVerifiedAction,
    clearStepUp: ctx.clearStepUp,
  };
}

export interface UsePasskeysResult {
  passkeys: PasskeyCredentialRecord[];
  rpId: string | null;
  isLoading: boolean;
  error: Error | null;
  listPasskeys: VerifikAccessContextValue['listPasskeys'];
  registerPasskey: VerifikAccessContextValue['registerPasskey'];
  authenticateWithPasskey: VerifikAccessContextValue['authenticateWithPasskey'];
  renamePasskey: VerifikAccessContextValue['renamePasskey'];
  deletePasskey: VerifikAccessContextValue['deletePasskey'];
}

export function usePasskeys(): UsePasskeysResult {
  const ctx = useRequiredContext();
  return {
    passkeys: ctx.passkeys,
    rpId: ctx.passkeyRpId,
    isLoading: ctx.passkeysLoading,
    error: ctx.passkeysError,
    listPasskeys: ctx.listPasskeys,
    registerPasskey: ctx.registerPasskey,
    authenticateWithPasskey: ctx.authenticateWithPasskey,
    renamePasskey: ctx.renamePasskey,
    deletePasskey: ctx.deletePasskey,
  };
}

export interface UseSessionsResult {
  sessions: AuthSessionRecord[];
  isLoading: boolean;
  error: Error | null;
  listSessions: VerifikAccessContextValue['listSessions'];
  revokeSession: VerifikAccessContextValue['revokeSession'];
  revokeAllSessions: VerifikAccessContextValue['revokeAllSessions'];
}

export function useSessions(): UseSessionsResult {
  const ctx = useRequiredContext();
  return {
    sessions: ctx.sessions,
    isLoading: ctx.sessionsLoading,
    error: ctx.sessionsError,
    listSessions: ctx.listSessions,
    revokeSession: ctx.revokeSession,
    revokeAllSessions: ctx.revokeAllSessions,
  };
}

export interface SignInButtonProps {
  authorizeOptions?: AuthorizeUrlOptions;
  label?: string;
  loadingLabel?: string;
  disabled?: boolean;
  className?: string;
  style?: Record<string, string | number>;
  onSuccess?: (result: AuthorizeUrlResult) => void;
  onError?: (error: Error) => void;
  children?: VerifikReactNode;
}

export function SignInButton(props: SignInButtonProps): VerifikReactElement {
  const rt = getReactRuntime();
  const { login, isLoading } = useVerifikAuth();

  const handleClick = async () => {
    try {
      const result = await login(props.authorizeOptions);
      props.onSuccess?.(result);
    } catch (err) {
      props.onError?.(toError(err));
    }
  };

  const label = isLoading
    ? (props.loadingLabel ?? 'Signing in...')
    : (props.children ?? props.label ?? 'Sign in with Verifik');

  return rt.createElement(
    'button',
    {
      type: 'button',
      disabled: Boolean(props.disabled || isLoading),
      'aria-busy': isLoading ? 'true' : 'false',
      className: props.className,
      style: props.style,
      onClick: handleClick,
    },
    label
  );
}

export interface StepUpGuardRenderContext {
  action: string;
  isVerifying: boolean;
  error: Error | null;
  verify: () => Promise<void>;
}

export interface StepUpGuardProps {
  action: string;
  maxAgeSeconds?: number;
  challengeId?: string;
  selfService?: boolean;
  onRequestChallenge?: () => Promise<string>;
  onVerified?: (grant: StepUpProofGrant) => void;
  onError?: (error: Error) => void;
  fallback?: VerifikReactNode | ((ctx: StepUpGuardRenderContext) => VerifikReactNode);
  verifyLabel?: string;
  className?: string;
  children?: VerifikReactNode;
}

export function StepUpGuard(props: StepUpGuardProps): VerifikReactElement | null {
  const rt = getReactRuntime();
  const stepUp = useStepUp();

  const verified = stepUp.hasVerifiedAction(props.action, props.maxAgeSeconds);
  if (verified) {
    if (
      props.children &&
      typeof props.children === 'object' &&
      'type' in (props.children as VerifikReactElement)
    ) {
      return props.children as VerifikReactElement;
    }
    return rt.createElement(rt.Fragment ?? 'div', null, props.children);
  }

  const verify = async () => {
    try {
      const cid =
        props.challengeId ??
        (await props.onRequestChallenge?.()) ??
        (props.selfService ? (await stepUp.createSelfChallenge(props.action)).challengeId : undefined);
      if (!cid) {
        throw new VerifikAccessError(
          400,
          'STEP_UP_CHALLENGE_REQUIRED',
          'StepUpGuard requires either challengeId, onRequestChallenge(), or selfService: true.'
        );
      }
      const res = await stepUp.launchStepUp({ challengeId: cid, action: props.action });
      if (res.proofToken) {
        props.onVerified?.({
          action: props.action,
          proofToken: res.proofToken,
          verifiedAt: Date.now(),
        });
      }
    } catch (err) {
      props.onError?.(toError(err));
    }
  };

  if (typeof props.fallback === 'function') {
    const rendered = props.fallback({
      action: props.action,
      isVerifying: stepUp.isVerifying,
      error: stepUp.error,
      verify,
    });
    return rt.createElement(rt.Fragment ?? 'div', null, rendered);
  }

  if (props.fallback !== undefined) {
    return rt.createElement(rt.Fragment ?? 'div', null, props.fallback);
  }

  return rt.createElement(
    'div',
    {
      role: 'region',
      'aria-label': `Verification required for ${props.action}`,
      className: props.className,
    },
    rt.createElement(
      'button',
      {
        type: 'button',
        disabled: stepUp.isVerifying,
        'aria-busy': stepUp.isVerifying ? 'true' : 'false',
        onClick: verify,
      },
      stepUp.isVerifying ? 'Verifying...' : (props.verifyLabel ?? 'Verify identity to continue')
    )
  );
}

export { createHookTestHarness, fallbackReactRuntime, getReactRuntime, setReactRuntime } from './runtime.js';
export type {
  StepUpProofGrant,
  VerifikFC,
  VerifikReactContext,
  VerifikReactElement,
  VerifikReactNode,
  VerifikReactRuntime,
  VerifikUser,
} from './types.js';
