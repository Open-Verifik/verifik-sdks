import type { VerifikBridgeEventName, VerifikOpenOptions } from './types.js';

export interface VerifikBridgeEnvelope {
  source?: string;
  version?: string;
  event?: VerifikBridgeEventName;
  sessionId?: string | null;
  sessionToken?: string | null;
  payload?: Record<string, any>;
}

export function attachBridgeListener(
  expectedOrigin: string,
  options: VerifikOpenOptions,
  onTerminalClose: () => void
): () => void {
  if (typeof window === 'undefined') {
    return () => {};
  }

  const handler = (event: MessageEvent) => {
    if (event.origin !== expectedOrigin) {
      return;
    }

    const data = event.data as VerifikBridgeEnvelope | null;
    if (!data || typeof data !== 'object') {
      return;
    }

    // Support legacy HumanID event envelope from standalone login route
    if ((data as any).type === 'VERIFIK_HUMAN_ID_SUCCESS') {
      options.onComplete?.({
        status: 'Approved',
        flowType: 'human_authn',
        token: (data as any).token,
        appLogin: (data as any).appLogin,
      });
      if (options.closeOnComplete !== false) onTerminalClose();
      return;
    }

    if (data.source !== 'verifik-sdk' || !data.event) {
      return;
    }

    const payload: Record<string, any> = {
      ...(data.sessionId ? { sessionId: data.sessionId } : {}),
      ...(data.payload || {}),
    };

    switch (data.event) {
      case 'verifik:ready':
        options.onReady?.(payload);
        break;
      case 'verifik:step':
        options.onStep?.(payload);
        break;
      case 'verifik:completed':
      case 'verifik:in_review':
      case 'verifik:declined': {
        const defaultStatus =
          data.event === 'verifik:in_review'
            ? 'In Review'
            : data.event === 'verifik:declined'
              ? 'Declined'
              : 'Approved';
        options.onComplete?.({
          status: defaultStatus,
          ...payload,
        });
        if (options.closeOnComplete !== false) {
          onTerminalClose();
        }
        break;
      }
      case 'verifik:canceled':
        options.onCancel?.();
        onTerminalClose();
        break;
      case 'verifik:error':
        options.onError?.({
          code: String(payload.code || 'VERIFIK_SDK_ERROR'),
          message: String(payload.message || 'Verification failed'),
          ...payload,
        });
        break;
    }
  };

  window.addEventListener('message', handler);
  return () => window.removeEventListener('message', handler);
}
