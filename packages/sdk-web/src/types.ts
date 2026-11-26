export type VerifikFlowType = 'kyc' | 'kyb' | 'auth' | 'human_authn';

export type VerifikEmbedMode = 'modal' | 'inline' | 'redirect';

export type VerifikBridgeEventName =
  | 'verifik:ready'
  | 'verifik:step'
  | 'verifik:completed'
  | 'verifik:in_review'
  | 'verifik:declined'
  | 'verifik:error'
  | 'verifik:canceled';

export interface VerifikCompletionResult {
  sessionId?: string | null;
  projectId?: string | null;
  projectFlowId?: string | null;
  flowType?: string;
  status: 'Approved' | 'In Review' | 'Declined' | string;
  token?: string;
  vendorData?: string;
  linkedRecordId?: string;
  [key: string]: any;
}

export interface VerifikStepEvent {
  step?: string;
  [key: string]: any;
}

export interface VerifikErrorEvent {
  code: string;
  message: string;
  [key: string]: any;
}

export interface VerifikOpenOptions {
  /** Session token created via POST /v3/sessions */
  sessionToken?: string;
  /** Existing customer Project ID (backward-compatible direct embed) */
  projectId?: string;
  /** Existing customer ProjectFlow ID (alias fallback when projectId is omitted) */
  projectFlowId?: string;
  /** Flow route selector when embedding via projectId/projectFlowId */
  flowType?: VerifikFlowType;
  /** Route v2 KYC to /verify/:id (true) vs /sign-up/:id (false, default) */
  useV3Verify?: boolean;
  /** Override hosted app base URL (defaults to https://access.verifik.co) */
  baseUrl?: string;
  /** Render mode: modal overlay (default), inline inside container, or full redirect */
  mode?: VerifikEmbedMode;
  /** CSS selector or HTMLElement mount target for inline mode */
  container?: string | HTMLElement;
  /** UI locale code (e.g. 'en', 'es', 'pt') */
  locale?: string;
  /** Verify UI visual preset ('a'..'f') */
  style?: string;
  /** External correlation ID passed to bridge payloads */
  vendorData?: string;
  /** Automatically close modal when verifik:completed fires (default: true) */
  closeOnComplete?: boolean;
  /** Close modal when clicking outside dialog card (default: false) */
  closeOnBackdropClick?: boolean;
  /** Z-index for modal overlay (default: 2147483000) */
  zIndex?: number;
  onReady?: (payload: Record<string, any>) => void;
  onStep?: (step: VerifikStepEvent) => void;
  onComplete?: (result: VerifikCompletionResult) => void;
  onCancel?: () => void;
  onError?: (error: VerifikErrorEvent) => void;
}

export interface VerifikInstance {
  readonly url: string;
  readonly mode: VerifikEmbedMode;
  close(): void;
  destroy(): void;
}
