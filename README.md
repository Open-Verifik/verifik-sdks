# Verifik Official SDKs (`verifik-sdks`)

Unified client and server SDKs for **Verifik Biometrics 2.0**, **SmartEnroll (KYC)**, **SmartBusiness (KYB)**, **SmartAccess / HumanAuthn**, and **SmartCheck**.

## Packages

| Package | Registry | Target | Status |
| --- | --- | --- | --- |
| `@verifik/sdk-web` | npm | Browser (Modal, Inline, Redirect, `<verifik-verify>`) | Implemented |
| `@verifik/node` | npm | Node.js 18+ / Edge (`sessions`, `faceMatch` multipart/URL, `smartCheck`, `webhooks`) | Implemented |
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
