import { randomBase64Url, sha256Base64Url } from './base64url.js';
import { VerifikAccessError } from './errors.js';
import type { AccessHttpTransport } from './http.js';
import { JwksClient, verifyIdToken } from './jwks.js';
import type {
  AuthorizeUrlOptions,
  AuthorizeUrlResult,
  CallbackResult,
  ExchangeCodeParams,
  HandleCallbackOptions,
  IdTokenClaims,
  LogoutUrlOptions,
  OidcDiscoveryDocument,
  OidcTokenResponse,
  OidcUserInfo,
} from './types.js';

interface StoredAuthTx {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
}

export class OidcClient {
  constructor(
    private readonly http: AccessHttpTransport,
    private readonly jwksClient: JwksClient,
    private readonly defaults: {
      clientId?: string;
      clientSecret?: string;
      redirectUri?: string;
      issuer: string;
      crypto?: Crypto;
    }
  ) {}

  private txKey(state: string): string {
    return this.http.storageKey(`tx:${state}`);
  }

  private resolveClientId(override?: string): string {
    const id = override?.trim() || this.defaults.clientId?.trim();
    if (!id) {
      throw new VerifikAccessError(400, 'CLIENT_ID_REQUIRED', 'clientId is required for OIDC operations.');
    }
    return id;
  }

  private resolveRedirectUri(override?: string): string {
    const uri = override?.trim() || this.defaults.redirectUri?.trim();
    if (!uri) {
      throw new VerifikAccessError(400, 'REDIRECT_URI_REQUIRED', 'redirectUri is required.');
    }
    return uri;
  }

  async getDiscovery(): Promise<OidcDiscoveryDocument> {
    return this.http.requestRaw<OidcDiscoveryDocument>({
      method: 'GET',
      path: '/.well-known/openid-configuration',
    });
  }

  async createAuthorizeUrl(options: AuthorizeUrlOptions = {}): Promise<AuthorizeUrlResult> {
    const clientId = this.resolveClientId();
    const redirectUri = this.resolveRedirectUri(options.redirectUri);
    const state = options.state || randomBase64Url(24, this.defaults.crypto);
    const nonce = options.nonce || randomBase64Url(24, this.defaults.crypto);
    const codeVerifier = options.codeVerifier || randomBase64Url(48, this.defaults.crypto);
    const codeChallenge = await sha256Base64Url(codeVerifier, this.defaults.crypto);

    const url = new URL(`${this.http.baseUrl}/oauth2/authorize`);
    url.searchParams.set('client_id', clientId);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('redirect_uri', redirectUri);
    url.searchParams.set('scope', options.scope?.trim() || 'openid profile email');
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');

    if (options.prompt) url.searchParams.set('prompt', options.prompt);
    if (options.loginHint) url.searchParams.set('login_hint', options.loginHint);
    if (options.acrValues) url.searchParams.set('acr_values', options.acrValues);
    if (options.extraParams) {
      for (const [k, v] of Object.entries(options.extraParams)) {
        if (v !== undefined && v !== '') url.searchParams.set(k, v);
      }
    }

    if (options.saveTransaction !== false) {
      const tx: StoredAuthTx = { state, nonce, codeVerifier, redirectUri };
      await this.http.storage.setItem(this.txKey(state), JSON.stringify(tx));
    }

    return {
      url: url.toString(),
      state,
      nonce,
      codeVerifier,
      codeChallenge,
      redirectUri,
    };
  }

  async exchangeCode(params: ExchangeCodeParams): Promise<OidcTokenResponse> {
    if (!params?.code) {
      throw new VerifikAccessError(400, 'MISSING_CODE', 'Authorization code is required.');
    }
    if (!params?.codeVerifier) {
      throw new VerifikAccessError(400, 'MISSING_CODE_VERIFIER', 'PKCE codeVerifier is required.');
    }
    const clientId = this.resolveClientId(params.clientId);
    const redirectUri = this.resolveRedirectUri(params.redirectUri);
    const clientSecret = params.clientSecret ?? this.defaults.clientSecret;

    return this.http.requestRaw<OidcTokenResponse>({
      method: 'POST',
      path: '/oauth2/token',
      form: {
        grant_type: 'authorization_code',
        client_id: clientId,
        code: params.code,
        redirect_uri: redirectUri,
        code_verifier: params.codeVerifier,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
      },
    });
  }

  async handleCallback(
    callbackUrlOrParams: string | URL | URLSearchParams | Record<string, string>,
    options: HandleCallbackOptions = {}
  ): Promise<CallbackResult> {
    let params: URLSearchParams;
    if (callbackUrlOrParams instanceof URLSearchParams) {
      params = callbackUrlOrParams;
    } else if (callbackUrlOrParams instanceof URL) {
      params = callbackUrlOrParams.searchParams;
    } else if (typeof callbackUrlOrParams === 'string') {
      const parsed = callbackUrlOrParams.includes('://')
        ? new URL(callbackUrlOrParams)
        : new URL(callbackUrlOrParams.startsWith('?') ? `https://cb.invalid${callbackUrlOrParams}` : `https://cb.invalid?${callbackUrlOrParams}`);
      params = parsed.searchParams;
    } else {
      params = new URLSearchParams(callbackUrlOrParams);
    }

    const oauthError = params.get('error');
    if (oauthError) {
      const desc = params.get('error_description') || oauthError;
      throw new VerifikAccessError(400, oauthError, desc, {
        error: oauthError,
        error_description: desc,
      });
    }

    const code = params.get('code')?.trim() || '';
    const state = params.get('state') || '';
    if (!code) {
      throw new VerifikAccessError(400, 'MISSING_CODE', 'Callback URL is missing authorization code.');
    }

    let storedTx: StoredAuthTx | null = null;
    if (state) {
      const rawTx = await this.http.storage.getItem(this.txKey(state));
      if (rawTx) {
        try {
          storedTx = JSON.parse(rawTx) as StoredAuthTx;
        } catch {
          storedTx = null;
        }
        await this.http.storage.removeItem(this.txKey(state));
      }
    }

    const expectedState = options.expectedState ?? storedTx?.state;
    if (!expectedState || state !== expectedState) {
      throw new VerifikAccessError(400, 'STATE_MISMATCH', 'OAuth state validation failed.');
    }

    const codeVerifier = options.codeVerifier ?? storedTx?.codeVerifier;
    if (!codeVerifier) {
      throw new VerifikAccessError(400, 'MISSING_CODE_VERIFIER', 'PKCE codeVerifier not found for state.');
    }

    const redirectUri = options.redirectUri ?? storedTx?.redirectUri ?? this.defaults.redirectUri;
    const expectedNonce = options.expectedNonce ?? storedTx?.nonce;

    const tokens = await this.exchangeCode({
      code,
      codeVerifier,
      redirectUri,
    });

    let idTokenClaims: IdTokenClaims | undefined;
    if (tokens.id_token && options.verifyIdToken !== false) {
      idTokenClaims = await verifyIdToken(tokens.id_token, {
        jwksClient: this.jwksClient,
        issuer: this.defaults.issuer,
        audience: this.defaults.clientId,
        nonce: expectedNonce,
        clockToleranceSeconds: options.clockToleranceSeconds,
        crypto: this.defaults.crypto,
      });
    }

    if (options.persistTokens !== false) {
      await this.http.setStoredTokens({
        accessToken: tokens.access_token,
        tokenType: tokens.token_type || 'Bearer',
        expiresAt: tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined,
        refreshToken: tokens.refresh_token,
        idToken: tokens.id_token,
        scope: tokens.scope,
      });
    }

    return { tokens, idTokenClaims, state };
  }

  async refreshTokens(
    refreshToken?: string,
    options: { persistTokens?: boolean; clientId?: string; clientSecret?: string } = {}
  ): Promise<OidcTokenResponse> {
    const stored = await this.http.getStoredTokens();
    const rt = refreshToken?.trim() || stored?.refreshToken;
    if (!rt) {
      throw new VerifikAccessError(400, 'MISSING_REFRESH_TOKEN', 'Refresh token is required.');
    }

    const clientId = this.resolveClientId(options.clientId);
    const clientSecret = options.clientSecret ?? this.defaults.clientSecret;

    const tokens = await this.http.requestRaw<OidcTokenResponse>({
      method: 'POST',
      path: '/oauth2/token',
      form: {
        grant_type: 'refresh_token',
        client_id: clientId,
        refresh_token: rt,
        ...(clientSecret ? { client_secret: clientSecret } : {}),
      },
    });

    if (options.persistTokens !== false) {
      await this.http.setStoredTokens({
        accessToken: tokens.access_token,
        tokenType: tokens.token_type || 'Bearer',
        expiresAt: tokens.expires_in ? Date.now() + tokens.expires_in * 1000 : undefined,
        refreshToken: tokens.refresh_token ?? rt,
        idToken: tokens.id_token ?? stored?.idToken,
        scope: tokens.scope ?? stored?.scope,
      });
    }

    return tokens;
  }

  async revokeToken(
    token?: string,
    tokenTypeHint?: 'access_token' | 'refresh_token'
  ): Promise<{ revoked: boolean }> {
    const stored = await this.http.getStoredTokens();
    const targetToken = token?.trim() || stored?.refreshToken || stored?.accessToken;
    if (!targetToken) {
      throw new VerifikAccessError(400, 'MISSING_TOKEN', 'Token to revoke is required.');
    }

    const res = await this.http.requestRaw<{ revoked: boolean }>({
      method: 'POST',
      path: '/oauth2/revoke',
      form: {
        token: targetToken,
        ...(tokenTypeHint ? { token_type_hint: tokenTypeHint } : {}),
        ...(this.defaults.clientId ? { client_id: this.defaults.clientId } : {}),
        ...(this.defaults.clientSecret ? { client_secret: this.defaults.clientSecret } : {}),
      },
    });

    if (!token || token === stored?.accessToken || token === stored?.refreshToken) {
      await this.http.setStoredTokens(null);
    }

    return res;
  }

  async getUserInfo(accessToken?: string): Promise<OidcUserInfo> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestRaw<OidcUserInfo>({
      method: 'GET',
      path: '/oauth2/userinfo',
      token,
    });
  }

  buildLogoutUrl(options: LogoutUrlOptions = {}): string {
    const url = new URL(`${this.http.baseUrl}/oauth2/logout`);
    if (options.idTokenHint) url.searchParams.set('id_token_hint', options.idTokenHint);
    if (options.postLogoutRedirectUri) {
      url.searchParams.set('post_logout_redirect_uri', options.postLogoutRedirectUri);
    }
    if (options.state) url.searchParams.set('state', options.state);
    return url.toString();
  }
}
