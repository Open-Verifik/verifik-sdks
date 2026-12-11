import { VerifikAccessError } from './errors.js';
import type { AccessHttpTransport } from './http.js';
import { decodeJwt } from './jwks.js';
import { validateOrigin } from './origin.js';
import type {
  AccountStepUpActionType,
  CreateSelfStepUpChallengeOptions,
  CreateStepUpChallengeParams,
  LaunchStepUpOptions,
  LaunchStepUpResult,
  StepUpChallengeSummary,
  StepUpCompletePayload,
  StepUpCompleteResponse,
  StepUpInspectResponse,
  VerifyStepUpProofParams,
  VerifyStepUpProofResponse,
} from './types.js';

export class StepUpClient {
  constructor(
    private readonly http: AccessHttpTransport,
    private readonly accessAppUrl: string
  ) {}

  async createChallenge(
    params: CreateStepUpChallengeParams,
    operatorToken?: string
  ): Promise<StepUpChallengeSummary> {
    const token = this.http.requireOperatorToken(operatorToken);
    return this.http.requestData<StepUpChallengeSummary>({
      method: 'POST',
      path: '/v3/auth/step-up',
      token,
      body: params,
    });
  }

  async createSelfChallenge(
    actionType: AccountStepUpActionType,
    options?: CreateSelfStepUpChallengeOptions,
    accessToken?: string
  ): Promise<StepUpChallengeSummary> {
    const token = await this.http.requireEndUserToken(accessToken);
    const methods = options?.methods ?? options?.allowedMethods;
    return this.http.requestData<StepUpChallengeSummary>({
      method: 'POST',
      path: '/v3/auth/step-up/self',
      token,
      body: {
        action_type: actionType,
        ...(methods && methods.length > 0 ? { methods } : {}),
        ...(options?.returnUrl ? { returnUrl: options.returnUrl } : {}),
      },
    });
  }

  async getChallenge(
    challengeId: string,
    operatorToken?: string
  ): Promise<StepUpChallengeSummary> {
    const token = this.http.requireOperatorToken(operatorToken);
    return this.http.requestData<StepUpChallengeSummary>({
      method: 'GET',
      path: `/v3/auth/step-up/${encodeURIComponent(challengeId)}`,
      token,
    });
  }

  async inspectChallenge(
    challengeId: string,
    accessToken?: string
  ): Promise<StepUpInspectResponse> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<StepUpInspectResponse>({
      method: 'GET',
      path: `/v3/auth/step-up/${encodeURIComponent(challengeId)}/inspect`,
      token,
    });
  }

  async getPasskeyOptions(
    challengeId: string,
    accessToken?: string
  ): Promise<{ challengeId: string; options: Record<string, unknown> }> {
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<{ challengeId: string; options: Record<string, unknown> }>({
      method: 'POST',
      path: `/v3/auth/step-up/${encodeURIComponent(challengeId)}/passkey/options`,
      token,
      body: {},
    });
  }

  async completeChallenge(
    challengeId: string,
    payload: StepUpCompletePayload,
    accessToken?: string
  ): Promise<StepUpCompleteResponse> {
    if (
      payload.method === 'human_id' &&
      !payload.biometricValidationId?.trim() &&
      !payload.image?.trim() &&
      !payload.faceBase64?.trim() &&
      !payload.selfie?.trim()
    ) {
      throw new VerifikAccessError(
        400,
        'humanid_proof_requires_biometric',
        'HumanID step-up requires a live biometric selfie (image, faceBase64, or selfie) or biometricValidationId.'
      );
    }
    const token = await this.http.requireEndUserToken(accessToken);
    return this.http.requestData<StepUpCompleteResponse>({
      method: 'POST',
      path: `/v3/auth/step-up/${encodeURIComponent(challengeId)}/complete`,
      token,
      body: payload,
    });
  }

  async verifyProof(
    params: VerifyStepUpProofParams,
    operatorToken?: string
  ): Promise<VerifyStepUpProofResponse> {
    const token = this.http.requireOperatorToken(operatorToken);
    const { allowSandbox, ...body } = params;
    const res = await this.http.requestData<VerifyStepUpProofResponse>({
      method: 'POST',
      path: '/v3/auth/step-up/verify',
      token,
      body,
    });
    let isSandbox = res.sandbox;
    if (isSandbox === undefined && params.proofToken) {
      try {
        const decoded = decodeJwt(params.proofToken);
        if (decoded.claims.sandbox === true) {
          isSandbox = true;
        }
      } catch {
        // Non-JWT or opaque token
      }
    }
    if (isSandbox === true && allowSandbox !== true) {
      throw new VerifikAccessError(
        403,
        'sandbox_proof_rejected',
        'Sandbox Step-Up proofs are rejected unless allowSandbox: true is explicitly passed.'
      );
    }
    return res;
  }

  buildHostedStepUpUrl(challengeId: string, returnUrl?: string): string {
    const base = this.accessAppUrl.replace(/\/+$/, '');
    const url = new URL(`${base}/step-up/${encodeURIComponent(challengeId)}`);
    if (returnUrl) {
      url.searchParams.set('returnUrl', returnUrl);
    }
    return url.toString();
  }

  async launchStepUp(options: LaunchStepUpOptions): Promise<LaunchStepUpResult> {
    if (!options?.challengeId) {
      throw new VerifikAccessError(400, 'MISSING_CHALLENGE_ID', 'challengeId is required.');
    }

    const win = (globalThis as { window?: Window }).window;
    const stepUpUrl = this.buildHostedStepUpUrl(options.challengeId, options.returnUrl);

    if (options.mode === 'redirect') {
      if (win?.location) {
        win.location.assign(stepUpUrl);
      }
      return { challengeId: options.challengeId, proofToken: '' };
    }

    if (!win || typeof win.open !== 'function') {
      throw new VerifikAccessError(
        0,
        'WINDOW_UNAVAILABLE',
        'Popup Step-Up flow requires a browser window.'
      );
    }

    const popup = win.open(
      stepUpUrl,
      'verifik_step_up',
      options.windowFeatures || 'popup=yes,width=480,height=680'
    );
    if (!popup) {
      throw new VerifikAccessError(400, 'POPUP_BLOCKED', 'Step-Up popup was blocked by the browser.');
    }

    const expectedOrigin = this.accessAppUrl;
    const timeoutMs = options.timeoutMs ?? 300_000;

    return new Promise<LaunchStepUpResult>((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        win.removeEventListener('message', onMessage);
        clearInterval(pollTimer);
        clearTimeout(timeoutTimer);
        options.signal?.removeEventListener('abort', onAbort);
      };

      const finish = (fn: () => void) => {
        if (settled) return;
        settled = true;
        cleanup();
        try {
          if (!popup.closed) popup.close();
        } catch {
          // Ignore cross-origin close restrictions
        }
        fn();
      };

      const onAbort = () => {
        finish(() => reject(new VerifikAccessError(499, 'STEP_UP_ABORTED', 'Step-Up flow was aborted.')));
      };

      const onMessage = (event: MessageEvent) => {
        if (!validateOrigin(event, expectedOrigin)) return;
        const data = event.data as Record<string, unknown> | null;
        if (!data || typeof data !== 'object') return;
        const proofToken =
          (typeof data.proofToken === 'string' && data.proofToken) ||
          (typeof data.step_up_proof === 'string' && data.step_up_proof) ||
          '';
        if (!proofToken) return;
        const msgChallengeId =
          (typeof data.challengeId === 'string' && data.challengeId) ||
          (typeof data.challenge_id === 'string' && data.challenge_id) ||
          options.challengeId;
        if (msgChallengeId !== options.challengeId) return;
        finish(() =>
          resolve({
            challengeId: msgChallengeId,
            proofToken,
            verifiedMethod: typeof data.verifiedMethod === 'string' ? data.verifiedMethod : undefined,
            ...(typeof data.sandbox === 'boolean' ? { sandbox: data.sandbox } : {}),
          })
        );
      };

      win.addEventListener('message', onMessage);
      options.signal?.addEventListener('abort', onAbort, { once: true });

      const pollTimer = setInterval(() => {
        if (popup.closed) {
          finish(() => reject(new VerifikAccessError(400, 'STEP_UP_CANCELLED', 'Step-Up popup was closed.')));
          return;
        }
        try {
          const href = popup.location?.href;
          if (href && href !== 'about:blank') {
            const parsed = new URL(href);
            const proof = parsed.searchParams.get('step_up_proof');
            const cid = parsed.searchParams.get('challenge_id') || options.challengeId;
            if (proof && cid === options.challengeId) {
              finish(() => resolve({ challengeId: cid, proofToken: proof }));
            }
          }
        } catch {
          // Cross-origin while user is on hosted accessAppUrl
        }
      }, 250);

      const timeoutTimer = setTimeout(() => {
        finish(() => reject(new VerifikAccessError(408, 'STEP_UP_TIMEOUT', 'Step-Up challenge timed out.')));
      }, timeoutMs);
    });
  }
}
