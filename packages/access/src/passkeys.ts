import { fromBase64Url, isUnpaddedBase64Url, toBase64Url } from './base64url.js';
import { VerifikAccessError } from './errors.js';
import type { AccessHttpTransport } from './http.js';
import type {
  AuthenticatePasskeyOptions,
  AuthenticatePasskeyResult,
  DeletePasskeyOptions,
  PasskeyCredentialRecord,
  PasskeyListResponse,
  RegisterPasskeyOptions,
  RegisterPasskeyResult,
} from './types.js';

interface PublicKeyCredentialStaticExt {
  parseRequestOptionsFromJSON?: (options: Record<string, unknown>) => PublicKeyCredentialRequestOptions;
  parseCreationOptionsFromJSON?: (options: Record<string, unknown>) => PublicKeyCredentialCreationOptions;
  getClientCapabilities?: () => Promise<Record<string, boolean>>;
  signalUnknownCredential?: (options: { rpId: string; credentialId: string }) => Promise<void>;
  signalAllAcceptedCredentials?: (options: {
    rpId: string;
    userId: string;
    allAcceptedCredentialIds: string[];
  }) => Promise<void>;
}

function getPublicKeyCredentialStatic(): PublicKeyCredentialStaticExt | null {
  return typeof PublicKeyCredential !== 'undefined'
    ? (PublicKeyCredential as unknown as PublicKeyCredentialStaticExt)
    : null;
}

/**
 * Decodes WebAuthn request options JSON using Level 3 `parseRequestOptionsFromJSON` with Base64URL fallback.
 */
export function parseRequestOptionsFromJSON(
  optionsJson: Record<string, unknown>
): PublicKeyCredentialRequestOptions {
  const pkc = getPublicKeyCredentialStatic();
  if (pkc && typeof pkc.parseRequestOptionsFromJSON === 'function') {
    return pkc.parseRequestOptionsFromJSON(optionsJson);
  }

  const allowRaw = Array.isArray(optionsJson.allowCredentials) ? optionsJson.allowCredentials : undefined;
  return {
    ...optionsJson,
    challenge: fromBase64Url(String(optionsJson.challenge || '')) as BufferSource,
    ...(allowRaw
      ? {
          allowCredentials: allowRaw.map((item: Record<string, unknown>) => ({
            ...item,
            type: (item.type as PublicKeyCredentialType) || 'public-key',
            id: fromBase64Url(String(item.id || '')) as BufferSource,
          })),
        }
      : {}),
  } as PublicKeyCredentialRequestOptions;
}

/**
 * Decodes WebAuthn creation options JSON using Level 3 `parseCreationOptionsFromJSON` with Base64URL fallback.
 */
export function parseCreationOptionsFromJSON(
  optionsJson: Record<string, unknown>
): PublicKeyCredentialCreationOptions {
  const pkc = getPublicKeyCredentialStatic();
  if (pkc && typeof pkc.parseCreationOptionsFromJSON === 'function') {
    return pkc.parseCreationOptionsFromJSON(optionsJson);
  }

  const userObj = (optionsJson.user || {}) as Record<string, unknown>;
  const excludeRaw = Array.isArray(optionsJson.excludeCredentials) ? optionsJson.excludeCredentials : undefined;
  return {
    ...optionsJson,
    challenge: fromBase64Url(String(optionsJson.challenge || '')) as BufferSource,
    user: {
      ...userObj,
      id: fromBase64Url(String(userObj.id || '')) as BufferSource,
    },
    ...(excludeRaw
      ? {
          excludeCredentials: excludeRaw.map((item: Record<string, unknown>) => ({
            ...item,
            type: (item.type as PublicKeyCredentialType) || 'public-key',
            id: fromBase64Url(String(item.id || '')) as BufferSource,
          })),
        }
      : {}),
  } as PublicKeyCredentialCreationOptions;
}

/**
 * Serializes a `PublicKeyCredential` using `.toJSON()` when present, with Base64URL fallback.
 */
export function serializeCredential(credential: PublicKeyCredential): Record<string, unknown> {
  const asAny = credential as PublicKeyCredential & { toJSON?: () => Record<string, unknown> };
  if (typeof asAny.toJSON === 'function') {
    return asAny.toJSON();
  }

  const response = credential.response as AuthenticatorAssertionResponse & AuthenticatorAttestationResponse;
  const serializedResponse: Record<string, unknown> = {
    clientDataJSON: toBase64Url(response.clientDataJSON),
  };

  if (response.authenticatorData) {
    serializedResponse.authenticatorData = toBase64Url(response.authenticatorData);
  }
  if (response.signature) {
    serializedResponse.signature = toBase64Url(response.signature);
  }
  if (response.userHandle) {
    serializedResponse.userHandle = toBase64Url(response.userHandle);
  }
  if (response.attestationObject) {
    serializedResponse.attestationObject = toBase64Url(response.attestationObject);
  }
  if (typeof response.getTransports === 'function') {
    serializedResponse.transports = response.getTransports();
  }

  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment ?? undefined,
    response: serializedResponse,
    clientExtensionResults:
      typeof credential.getClientExtensionResults === 'function'
        ? credential.getClientExtensionResults()
        : {},
  };
}

/**
 * Safely calls `PublicKeyCredential.signalUnknownCredential` using server-provided `rpId` and Base64URL `credentialId`.
 */
export async function safeSignalUnknownCredential(rpId: string, credentialId: string): Promise<void> {
  const pkc = getPublicKeyCredentialStatic();
  if (!pkc || typeof pkc.signalUnknownCredential !== 'function') return;
  if (!rpId || !isUnpaddedBase64Url(credentialId)) return;
  try {
    await pkc.signalUnknownCredential({ rpId, credentialId });
  } catch (err) {
    console.warn('PublicKeyCredential.signalUnknownCredential failed:', err);
  }
}

/**
 * Safely calls `PublicKeyCredential.signalAllAcceptedCredentials` with validated unpadded Base64URL IDs.
 */
export async function safeSignalAllAcceptedCredentials(
  rpId: string,
  userId: string,
  credentialIds: string[]
): Promise<void> {
  const pkc = getPublicKeyCredentialStatic();
  if (!pkc || typeof pkc.signalAllAcceptedCredentials !== 'function') return;
  if (!rpId || !isUnpaddedBase64Url(userId)) return;
  const validIds = credentialIds.filter((id) => isUnpaddedBase64Url(id));
  try {
    await pkc.signalAllAcceptedCredentials({
      rpId,
      userId,
      allAcceptedCredentialIds: validIds,
    });
  } catch (err) {
    console.warn('PublicKeyCredential.signalAllAcceptedCredentials failed:', err);
  }
}

export class PasskeysClient {
  constructor(private readonly http: AccessHttpTransport) {}

  private requireNavigatorCredentials(): CredentialsContainer {
    const creds = (globalThis as { navigator?: { credentials?: CredentialsContainer } }).navigator?.credentials;
    if (!creds) {
      throw new VerifikAccessError(
        0,
        'WEBAUTHN_UNAVAILABLE',
        'WebAuthn navigator.credentials is unavailable in this environment.'
      );
    }
    return creds;
  }

  async getCapabilities(): Promise<Record<string, boolean>> {
    const pkc = getPublicKeyCredentialStatic();
    if (!pkc || typeof pkc.getClientCapabilities !== 'function') {
      return {};
    }
    try {
      return await pkc.getClientCapabilities();
    } catch {
      return {};
    }
  }

  async authenticateWithPasskey(
    options: AuthenticatePasskeyOptions = {}
  ): Promise<AuthenticatePasskeyResult> {
    const creds = this.requireNavigatorCredentials();

    if (options.mediation === 'conditional') {
      const caps = await this.getCapabilities();
      if ('conditionalGet' in caps && caps.conditionalGet !== true) {
        throw new VerifikAccessError(
          400,
          'PASSKEY_CONDITIONAL_UNSUPPORTED',
          'Conditional passkey mediation is not supported by this browser.'
        );
      }
    }

    const optRes = await this.http.requestData<{
      challengeId: string;
      options: Record<string, unknown>;
    }>({
      method: 'POST',
      path: '/v3/passkeys/authenticate/options',
      token: options.accessToken,
      body: {
        ...(options.projectId ? { projectId: options.projectId } : {}),
        ...(options.projectFlowId ? { projectFlowId: options.projectFlowId } : {}),
        ...(options.email ? { email: options.email } : {}),
        ...(options.phone ? { phone: options.phone } : {}),
        ...(options.countryCode ? { countryCode: options.countryCode } : {}),
      },
    });

    const publicKey = parseRequestOptionsFromJSON(optRes.options);
    const credential = (await creds.get({
      publicKey,
      ...(options.signal ? { signal: options.signal } : {}),
      ...(options.mediation ? { mediation: options.mediation } : {}),
    })) as PublicKeyCredential | null;

    if (!credential) {
      throw new VerifikAccessError(400, 'PASSKEY_CANCELLED', 'No passkey credential returned.');
    }

    const encoded = serializeCredential(credential);
    try {
      const verified = await this.http.requestData<AuthenticatePasskeyResult>({
        method: 'POST',
        path: '/v3/passkeys/authenticate/verify',
        body: {
          challengeId: optRes.challengeId,
          credential: encoded,
          ...(options.projectId ? { projectId: options.projectId } : {}),
        },
      });

      if (options.persistToken && verified.token) {
        await this.http.setStoredTokens({
          accessToken: verified.token,
          tokenType: 'Bearer',
        });
      }

      return verified;
    } catch (err) {
      if (
        err instanceof VerifikAccessError &&
        err.status === 404 &&
        !options.accessToken &&
        typeof optRes.options.rpId === 'string' &&
        typeof encoded.id === 'string'
      ) {
        await safeSignalUnknownCredential(optRes.options.rpId, encoded.id);
      }
      throw err;
    }
  }

  async registerPasskey(options: RegisterPasskeyOptions = {}): Promise<RegisterPasskeyResult> {
    const creds = this.requireNavigatorCredentials();
    const token = await this.http.requireEndUserToken(options.accessToken);
    const proof = options.stepUpProof?.trim() || options.proofToken?.trim();
    const stepUpHeaders = proof ? { 'x-step-up-proof': proof } : undefined;

    const optRes = await this.http.requestData<{
      challengeId: string;
      options: Record<string, unknown>;
    }>({
      method: 'POST',
      path: '/v3/auth/passkeys/register/options',
      token,
      headers: stepUpHeaders,
      body: {
        ...(options.deviceName ? { deviceName: options.deviceName } : {}),
        ...(proof ? { stepUpProof: proof } : {}),
      },
    });

    const publicKey = parseCreationOptionsFromJSON(optRes.options);
    const credential = (await creds.create({
      publicKey,
      ...(options.signal ? { signal: options.signal } : {}),
    })) as PublicKeyCredential | null;

    if (!credential) {
      throw new VerifikAccessError(400, 'PASSKEY_CANCELLED', 'Passkey registration was cancelled.');
    }

    return this.http.requestData<RegisterPasskeyResult>({
      method: 'POST',
      path: '/v3/auth/passkeys/register/verify',
      token,
      headers: stepUpHeaders,
      body: {
        challengeId: optRes.challengeId,
        credential: serializeCredential(credential),
        ...(options.deviceName ? { deviceName: options.deviceName } : {}),
        ...(proof ? { stepUpProof: proof } : {}),
      },
    });
  }

  async listPasskeys(
    query: { page?: number; limit?: number; status?: string } = {},
    accessToken?: string
  ): Promise<PasskeyListResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    const res = await this.http.requestRaw<{
      data?: { rpId?: string; userId?: string | null; credentials?: PasskeyCredentialRecord[] } | PasskeyCredentialRecord[];
      rpId?: string;
      userId?: string | null;
      credentials?: PasskeyCredentialRecord[];
      total?: number;
      limit?: number;
      page?: number;
      pages?: number;
    }>({
      method: 'GET',
      path: '/v3/auth/passkeys',
      token,
      query,
    });

    const nested = !Array.isArray(res.data) && res.data && typeof res.data === 'object' ? res.data : null;
    const credentials =
      nested?.credentials ??
      res.credentials ??
      (Array.isArray(res.data) ? res.data : []);

    return {
      rpId: nested?.rpId ?? res.rpId ?? '',
      userId: nested?.userId ?? res.userId ?? null,
      credentials,
      total: res.total ?? credentials.length,
      limit: res.limit ?? 20,
      page: res.page ?? 1,
      pages: res.pages ?? 1,
    };
  }

  async renamePasskey(
    id: string,
    deviceName: string,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<PasskeyCredentialRecord>({
      method: 'PATCH',
      path: `/v3/auth/passkeys/${encodeURIComponent(id)}`,
      token,
      body: { deviceName },
    });
  }

  async deletePasskey(
    id: string,
    optionsOrToken?: string | DeletePasskeyOptions,
    accessToken?: string
  ): Promise<PasskeyCredentialRecord> {
    const opts = typeof optionsOrToken === 'object' && optionsOrToken !== null ? optionsOrToken : undefined;
    const explicitToken = accessToken ?? (typeof optionsOrToken === 'string' ? optionsOrToken : opts?.accessToken);
    const token = await this.http.requireEndUserToken(explicitToken);
    const proof = opts?.stepUpProof?.trim() || opts?.proofToken?.trim();
    return this.http.requestData<PasskeyCredentialRecord>({
      method: 'DELETE',
      path: `/v3/auth/passkeys/${encodeURIComponent(id)}`,
      token,
      ...(proof ? { headers: { 'x-step-up-proof': proof }, body: { stepUpProof: proof } } : {}),
    });
  }
}
