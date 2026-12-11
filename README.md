# Verifik Official SDKs (`verifik-sdks`)

Unified client and server SDKs for **Verifik Biometrics 2.0**, **SmartEnroll (KYC)**, **SmartBusiness (KYB)**, **SmartAccess / HumanAuthn**, and **SmartCheck**.

## Packages

| Package | Registry | Target | Status |
| --- | --- | --- | --- |
| `@verifik/sdk-web` | npm | Browser (Modal, Inline, Redirect, `<verifik-verify>`) | Implemented |
| `@verifik/node` | npm | Node.js 18+ / Edge (`sessions`, `faceMatch` multipart/URL, `smartCheck`, `webhooks`) | Implemented |
| `@verifik/access` | npm | Zero-dep Browser / Node 18+ / Edge (OIDC PKCE, ES256 JWKS, Passkeys, 5-method Step-Up, Sessions, TOTP MFA) | Implemented |
| `@verifik/access-react` | npm | React 18+ / 19+ (`VerifikAccessProvider`, Hooks, `SignInButton`, `StepUpGuard`) | Implemented |
| `@verifik/access-nextjs` | npm | Next.js 14+ / 15+ App Router BFF & Edge Middleware (`__Host-` AES-GCM cookies, PKCE, Step-Up) | Implemented |
| `@verifik/access-angular` | npm | Angular 17+ Standalone & Signals (`provideVerifikAccess`, `VerifikAccessService`, Guards, Interceptor) | Implemented |
| `VerifikSDK` | SwiftPM / CocoaPods | iOS 15+ (Phase 3 roadmap) | Planned |
| `co.verifik:verifik-sdk` | Maven Central | Android API 23+ (Phase 3 roadmap) | Planned |
| `verifik_sdk` | pub.dev | Flutter 3.16+ (Phase 3 roadmap) | Planned |
| `@verifik/sdk-react-native` | npm | React Native 0.73+ (Phase 3 roadmap) | Planned |

## Quick Start

### 1. Server (`@verifik/node`)

```ts
import { Verifik } from '@verifik/node';

const verifik = new Verifik({ apiKey: process.env.VERIFIK_API_KEY! });

// Create a session for an existing ProjectFlow
const session = await verifik.sessions.create({
  projectFlowId: '65f...',
  vendorData: 'user_12345',
  locale: 'es',
});

// Or run standalone 1:1 Face Match (multipart Buffer or URL/base64)
const match = await verifik.biometrics.faceMatch({
  userImage: selfieBuffer,
  refImage: idCardBuffer,
  requireLiveness: true,
});
```

### 2. Browser (`@verifik/sdk-web`)

```ts
import { Verifik } from '@verifik/sdk-web';

// Works with /v3/sessions OR existing customer projectId / projectFlowId!
const handle = Verifik.open({
  sessionToken: session.session_token,
  mode: 'modal',
  onComplete: (result) => console.log('Verified:', result),
  onCancel: () => console.log('User closed'),
});
```

### 3. SmartAccess Core (`@verifik/access`)

Zero-dependency TypeScript SDK for OIDC + PKCE (`S256`), ES256 JWKS verification, WebAuthn Passkeys, 5-method Step-Up (`totp`, `passkey`, `face_liveness`, `human_id`, `kyc`), self-service Sessions, and TOTP MFA.

```ts
import { VerifikAccessClient } from '@verifik/access';

const access = new VerifikAccessClient({
  baseUrl: 'https://api.verifik.co',
  accessAppUrl: 'https://access.verifik.co',
  clientId: 'your_oidc_client_id',
  redirectUri: 'https://your-app.example.com/callback',
});

// 1. Redirect user to OIDC + PKCE login
const { url } = await access.createAuthorizeUrl({ scope: 'openid profile email' });

// 2. Handle callback and verify ES256 id_token via JWKS
const { idTokenClaims } = await access.handleCallback(window.location.href);

// 3. Launch hosted Step-Up popup or verify proof JWT on your backend
//    (sandbox: true proofs are rejected with 403 sandbox_proof_rejected unless allowSandbox: true)
const { proofToken } = await access.launchStepUp({ challengeId: 'ch_123' });
const proof = await access.verifyStepUpProofToken(proofToken, {
  expectedActionType: 'wire_transfer',
  expectedSub: idTokenClaims?.sub,
});

// 4. End-user self-service Step-Up for account actions (e.g. revokeAllSessions, passkeys)
const selfChallenge = await access.createSelfChallenge('account.sessions.revoke_all');
const selfStepUp = await access.launchStepUp({ challengeId: selfChallenge.challengeId });
await access.revokeAllSessions({ excludeCurrent: true, stepUpProof: selfStepUp.proofToken });
```

### 4. React (`@verifik/access-react`)

Requires `react >= 18.0.0`.

```tsx
import {
  VerifikAccessProvider,
  useVerifikAuth,
  useStepUp,
  usePasskeys,
  useSessions,
  SignInButton,
  StepUpGuard,
} from '@verifik/access-react';

export function App() {
  return (
    <VerifikAccessProvider
      config={{
        baseUrl: 'https://api.verifik.co',
        clientId: 'your_oidc_client_id',
        redirectUri: 'https://your-app.example.com/callback',
      }}
    >
      <Dashboard />
    </VerifikAccessProvider>
  );
}

function Dashboard() {
  const { user, isAuthenticated, logout } = useVerifikAuth();
  const { startSelfStepUp } = useStepUp();
  const { passkeys, listPasskeys, registerPasskey, deletePasskey } = usePasskeys();
  const { sessions, listSessions, revokeAllSessions } = useSessions();

  if (!isAuthenticated) {
    return <SignInButton label="Sign in with Verifik" />;
  }

  return (
    <div>
      <p>Signed in as {user?.email}</p>
      <StepUpGuard action="wire_transfer" onRequestChallenge={fetchChallengeId}>
        <button type="button">Execute Wire Transfer</button>
      </StepUpGuard>
      <button
        type="button"
        onClick={async () => {
          const { proofToken } = await startSelfStepUp('account.sessions.revoke_all');
          await revokeAllSessions({ excludeCurrent: true, stepUpProof: proofToken });
        }}
      >
        Revoke Other Sessions
      </button>
      <button type="button" onClick={() => logout()}>Sign out</button>
    </div>
  );
}
```

### 5. Next.js App Router & Edge Middleware (`@verifik/access-nextjs`)

Security-first BFF using Web Crypto `AES-GCM` (`A256GCM`) sealed `HttpOnly; SameSite=Lax; Path=/` cookies (`__Host-` + `Secure` on HTTPS, automatic `http://localhost` fallback), signed PKCE transaction cookies, and strict CSRF / open-redirect checks.

**`app/api/auth/[...verifik]/route.ts`:**

```ts
import { createVerifikAuthHandlers } from '@verifik/access-nextjs';

export const { GET, POST } = createVerifikAuthHandlers({
  baseUrl: 'https://api.verifik.co',
  clientId: process.env.VERIFIK_CLIENT_ID!,
  clientSecret: process.env.VERIFIK_CLIENT_SECRET,
  redirectUri: `${process.env.APP_URL}/api/auth/callback`,
  sessionSecret: process.env.VERIFIK_SESSION_SECRET!, // 32+ chars
});
```

**`middleware.ts`:**

```ts
import { createVerifikMiddleware } from '@verifik/access-nextjs';

export const middleware = createVerifikMiddleware({
  clientId: process.env.VERIFIK_CLIENT_ID!,
  redirectUri: `${process.env.APP_URL}/api/auth/callback`,
  sessionSecret: process.env.VERIFIK_SESSION_SECRET!,
  publicRoutes: ['/', '/pricing'],
  protectedRoutes: ['/dashboard/*', '/admin/*'],
  requireStepUpAction: (pathname) => (pathname.startsWith('/admin/') ? 'admin_action' : undefined),
});
```

**Server Components / Route Handlers (`getServerSession` & `requireStepUp`):**

```ts
import { cookies } from 'next/headers';
import { getServerSession, requireStepUp } from '@verifik/access-nextjs';

const session = await getServerSession(await cookies(), authConfig);
// Rejects sandbox: true proofs unless allowSandbox: true is explicitly passed
const { grant } = await requireStepUp(request, { ...authConfig, action: 'wire_transfer' });
```

### 6. Angular 17+ Standalone & Signals (`@verifik/access-angular`)

Requires `@angular/core`, `@angular/common`, and `@angular/router` (`>= 17.0.0`).

**`app.config.ts`:**

```ts
import { ApplicationConfig } from '@angular/core';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import {
  provideVerifikAccess,
  verifikAuthInterceptor,
  verifikAuthGuard,
  verifikStepUpGuard,
} from '@verifik/access-angular';

export const appConfig: ApplicationConfig = {
  providers: [
    provideVerifikAccess({
      baseUrl: 'https://api.verifik.co',
      clientId: 'your_oidc_client_id',
      redirectUri: 'https://your-app.example.com/callback',
      apiOrigins: ['https://api.verifik.co'], // Strict validateOrigin() check
      loginRedirectRoute: '/login',
      stepUpRedirectRoute: '/step-up',
    }),
    provideHttpClient(withInterceptors([verifikAuthInterceptor])),
    provideRouter([
      { path: 'dashboard', canActivate: [verifikAuthGuard], loadComponent: () => import('./dashboard.component') },
      { path: 'transfer', canActivate: [verifikStepUpGuard('wire_transfer')], loadComponent: () => import('./transfer.component') },
    ]),
  ],
};
```

**In a component (`VerifikAccessService`):**

```ts
const auth = inject(VerifikAccessService);
// Signals: auth.user(), auth.isAuthenticated(), auth.isLoading(), auth.error()
// Actions: auth.login(), auth.handleCallback(), auth.createSelfChallenge(...), auth.startSelfStepUp(...), auth.triggerStepUp(...), auth.registerPasskey({ deviceName, stepUpProof }), auth.deletePasskey(id, { stepUpProof }), auth.listSessions(), auth.revokeAllSessions({ stepUpProof }), auth.logout()
```

## Workspace Development

```bash
npm install
npm run build
npm test
```
