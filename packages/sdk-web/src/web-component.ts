import { openVerifikFlow } from './modal.js';
import type { VerifikFlowType, VerifikInstance } from './types.js';

export function registerVerifikElement(tagName = 'verifik-verify'): void {
  if (typeof window === 'undefined' || typeof HTMLElement === 'undefined' || !window.customElements) {
    return;
  }
  if (window.customElements.get(tagName)) {
    return;
  }

  class VerifikVerifyElement extends HTMLElement {
    private _instance: VerifikInstance | null = null;

    connectedCallback(): void {
      const sessionToken = this.getAttribute('session-token') || undefined;
      const projectId = this.getAttribute('project-id') || undefined;
      const projectFlowId = this.getAttribute('project-flow-id') || undefined;
      const flowType = (this.getAttribute('flow-type') as VerifikFlowType | null) || undefined;
      const baseUrl = this.getAttribute('base-url') || undefined;
      const locale = this.getAttribute('locale') || undefined;
      const style = this.getAttribute('style-preset') || undefined;

      if (!sessionToken && !projectId && !projectFlowId) return;

      this._instance = openVerifikFlow({
        sessionToken,
        projectId,
        projectFlowId,
        flowType,
        baseUrl,
        locale,
        style,
        mode: 'inline',
        container: this,
        onReady: (detail) => this.dispatchEvent(new CustomEvent('ready', { detail })),
        onStep: (detail) => this.dispatchEvent(new CustomEvent('step', { detail })),
        onComplete: (detail) => this.dispatchEvent(new CustomEvent('complete', { detail })),
        onCancel: () => this.dispatchEvent(new CustomEvent('cancel')),
        onError: (detail) => this.dispatchEvent(new CustomEvent('error', { detail })),
      });
    }

    disconnectedCallback(): void {
      this._instance?.destroy();
      this._instance = null;
    }
  }

  window.customElements.define(tagName, VerifikVerifyElement);
}
