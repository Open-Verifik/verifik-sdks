import type { AccessHttpTransport } from './http.js';
import type {
  AuthSessionListResponse,
  AuthSessionRecord,
  MfaConfirmTotpResponse,
  MfaEnrollTotpResponse,
  MfaRecoveryCodesResponse,
  MfaStatusResponse,
  MfaVerifyTotpResponse,
  RevokeAllSessionsOptions,
} from './types.js';

export class SessionsMfaClient {
  constructor(private readonly http: AccessHttpTransport) {}

  async listSessions(
    query: { status?: string; page?: number; limit?: number; sort?: string } = {},
    accessToken?: string
  ): Promise<AuthSessionListResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestRaw<AuthSessionListResponse>({
      method: 'GET',
      path: '/v3/auth/sessions',
      token,
      query,
    });
  }

  async revokeSession(
    sessionId: string,
    reason?: string,
    accessToken?: string
  ): Promise<AuthSessionRecord> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<AuthSessionRecord>({
      method: 'POST',
      path: `/v3/auth/sessions/${encodeURIComponent(sessionId)}/revoke`,
      token,
      body: reason ? { reason } : {},
    });
  }

  async revokeAllSessions(
    options: RevokeAllSessionsOptions = {},
    accessToken?: string
  ): Promise<{ revokedCount: number }> {
    const token = await this.http.requireEndUserToken(accessToken ?? options.accessToken);
    const proof = options.stepUpProof?.trim() || options.proofToken?.trim();
    return this.http.requestData<{ revokedCount: number }>({
      method: 'POST',
      path: '/v3/auth/sessions/revoke-all',
      token,
      ...(proof ? { headers: { 'x-step-up-proof': proof } } : {}),
      body: {
        excludeCurrent: options.excludeCurrent ?? true,
        ...(options.excludeSessionId ? { excludeSessionId: options.excludeSessionId } : {}),
        ...(options.reason ? { reason: options.reason } : {}),
        ...(proof ? { stepUpProof: proof } : {}),
      },
    });
  }

  async getMfaStatus(accessToken?: string): Promise<MfaStatusResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<MfaStatusResponse>({
      method: 'GET',
      path: '/v3/auth/mfa/status',
      token,
    });
  }

  async enrollTotp(accessToken?: string): Promise<MfaEnrollTotpResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<MfaEnrollTotpResponse>({
      method: 'POST',
      path: '/v3/auth/mfa/totp/enroll',
      token,
      body: {},
    });
  }

  async confirmTotp(code: string, accessToken?: string): Promise<MfaConfirmTotpResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<MfaConfirmTotpResponse>({
      method: 'POST',
      path: '/v3/auth/mfa/totp/confirm',
      token,
      body: { code },
    });
  }

  async verifyTotp(code: string, accessToken?: string): Promise<MfaVerifyTotpResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<MfaVerifyTotpResponse>({
      method: 'POST',
      path: '/v3/auth/mfa/totp/verify',
      token,
      body: { code },
    });
  }

  async disableTotp(code: string, accessToken?: string): Promise<{ disabled: boolean }> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<{ disabled: boolean }>({
      method: 'POST',
      path: '/v3/auth/mfa/totp/disable',
      token,
      body: { code },
    });
  }

  async regenerateRecoveryCodes(
    code: string,
    accessToken?: string
  ): Promise<MfaRecoveryCodesResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<MfaRecoveryCodesResponse>({
      method: 'POST',
      path: '/v3/auth/mfa/recovery-codes/regenerate',
      token,
      body: { code },
    });
  }
}
