export interface VerifikStepUpGrant {
  action: string;
  amr: string[];
  jti?: string;
  verifiedAt: number;
  expiresAt: number;
  sandbox?: boolean;
}

export interface VerifikUserClaims {
  sub: string;
  email?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  phone_number?: string;
  picture?: string;
  project?: string;
  [key: string]: unknown;
}

export interface VerifikSession {
  user: VerifikUserClaims;
  accessToken: string;
  refreshToken?: string;
  idToken?: string;
  tokenType?: string;
  scope?: string;
  expiresAt: number;
  issuedAt: number;
  stepUp?: Record<string, VerifikStepUpGrant>;
}

export interface VerifikPublicSession {
  authenticated: boolean;
  user: VerifikUserClaims | null;
  expiresAt: number | null;
  stepUpActions: string[];
}

export interface VerifikTransactionState {
  codeVerifier: string;
  state: string;
  nonce: string;
  returnTo: string;
  exp: number;
}

export interface VerifikNextJsConfig {
  /** Verifik API base URL, e.g. https://api.verifik.co */
  baseUrl?: string;
  /** Verifik Hosted Access URL, e.g. https://access.verifik.co */
  accessAppUrl?: string;
  /** OAuth2 / OIDC Client ID */
  clientId: string;
  /** Optional OAuth2 Client Secret (confidential client) */
  clientSecret?: string;
  /** Full callback URL, e.g. https://app.example.com/api/auth/callback */
  redirectUri: string;
  /** Secret used to derive AES-GCM key for sealing HttpOnly session cookies (32+ chars recommended) */
  sessionSecret: string;
  /** Default OAuth scopes (defaults to 'openid profile email') */
  scope?: string;
  /** Session lifetime in seconds when token expires_in is absent (default: 3600) */
  sessionMaxAgeSeconds?: number;
  /** Transaction cookie lifetime in seconds (default: 600) */
  transactionMaxAgeSeconds?: number;
  /** Base cookie name without __Host- prefix (default: 'verifik_session') */
  cookieName?: string;
  /** Base transaction cookie name without __Host- prefix (default: 'verifik_tx') */
  transactionCookieName?: string;
  /** Force Secure + __Host- cookies; defaults to auto-detecting https:// from redirectUri or request */
  secureCookies?: boolean;
  /** Allowed origins for CSRF and post-login redirect validation */
  allowedOrigins?: string[];
  /** Post-logout redirect path (default: '/') */
  postLogoutRedirectUri?: string;
  /** Route base prefix for BFF auth handlers (default: '/api/auth') */
  authBasePath?: string;
  /** Custom fetch implementation (useful for testing) */
  fetch?: typeof globalThis.fetch;
  /** Optional expected OIDC issuer (defaults to baseUrl) */
  issuer?: string;
  /** Clock tolerance in seconds for JWT verification (default: 30) */
  clockToleranceSeconds?: number;
  /** Skip ES256 ID token verification (NOT recommended outside unit tests with opaque tokens) */
  skipIdTokenVerification?: boolean;
  /** Allow sandbox/demo Step-Up proofs (`sandbox: true`). Default: false (fail-closed) */
  allowSandbox?: boolean;
}

export type RoutePattern = string | RegExp;

export interface VerifikMiddlewareConfig extends VerifikNextJsConfig {
  /** Routes accessible without a session (e.g. ['/', '/login', '/api/auth/*']) */
  publicRoutes?: RoutePattern[];
  /** Routes requiring authentication (when set, unmatched routes are allowed unless matched here) */
  protectedRoutes?: RoutePattern[];
  /** Path to redirect unauthenticated browser requests to (default: `${authBasePath}/login`) */
  loginPath?: string;
  /** Path to redirect users missing required step-up verification to */
  stepUpPath?: string;
  /** Require a verified step-up action globally or per-pathname */
  requireStepUpAction?: string | ((pathname: string, request: Request) => string | undefined);
  /** Maximum age in seconds for step-up grants */
  stepUpMaxAgeSeconds?: number;
  /** Return 401/403 JSON instead of redirecting for API routes or JSON Accept headers (default: 'auto') */
  unauthorizedMode?: 'auto' | 'redirect' | 'json';
  /** Automatically attempt token refresh in middleware when access token is expired and refreshToken exists */
  autoRefresh?: boolean;
}

export interface CookieStoreLike {
  get(name: string): { name?: string; value: string } | undefined;
  getAll?(): Array<{ name: string; value: string }>;
}

export type CookiesOrHeadersInput =
  | Request
  | Headers
  | CookieStoreLike
  | string
  | { headers?: Headers; cookies?: CookieStoreLike }
  | Promise<Headers | CookieStoreLike>;

export interface RequireStepUpOptions extends VerifikNextJsConfig {
  action: string;
  maxAgeSeconds?: number;
  /** Optional explicit proof token (otherwise read from X-Verifik-StepUp-Proof / x-step-up-proof header or sealed session) */
  proofToken?: string;
  /** Allow sandbox/demo Step-Up proofs (`sandbox: true`). Default: false (fail-closed) */
  allowSandbox?: boolean;
}

export interface StepUpAuthorizedResult {
  authorized: true;
  session: VerifikSession;
  grant: VerifikStepUpGrant;
}

export interface VerifikAuthRouteHandlers {
  GET: (request: Request, context?: unknown) => Promise<Response>;
  POST: (request: Request, context?: unknown) => Promise<Response>;
  handlers: {
    GET: (request: Request, context?: unknown) => Promise<Response>;
    POST: (request: Request, context?: unknown) => Promise<Response>;
  };
}
