import { attachBridgeListener } from './bridge.js';
import type { VerifikInstance, VerifikOpenOptions } from './types.js';
import { buildVerifikFlowUrl, IFRAME_ALLOW_PERMISSIONS } from './url.js';

function createIframe(url: string): HTMLIFrameElement {
  const iframe = document.createElement('iframe');
  iframe.src = url;
  iframe.allow = IFRAME_ALLOW_PERMISSIONS;
  iframe.setAttribute('allowfullscreen', 'true');
  iframe.setAttribute('title', 'Verifik Verification');
  iframe.style.width = '100%';
  iframe.style.height = '100%';
  iframe.style.border = '0';
  iframe.style.display = 'block';
  iframe.style.background = '#ffffff';
  return iframe;
}

function resolveContainer(target: string | HTMLElement): HTMLElement {
  if (typeof target === 'string') {
    const found = document.querySelector(target);
    if (!found) {
      throw new Error(`Verifik inline container not found: ${target}`);
    }
    return found as HTMLElement;
  }
  return target;
}

export function openVerifikFlow(options: VerifikOpenOptions): VerifikInstance {
  const mode = options.mode || 'modal';
  const parentOrigin = typeof window !== 'undefined' ? window.location.origin : undefined;
  const { url, origin } = buildVerifikFlowUrl(options, parentOrigin);

  if (mode === 'redirect') {
    if (typeof window !== 'undefined') {
      window.location.assign(url);
    }
    return {
      url,
      mode,
      close: () => {},
      destroy: () => {},
    };
  }

  if (typeof document === 'undefined') {
    throw new Error('Verifik modal/inline mode requires a browser DOM environment.');
  }

  let cleanedUp = false;
  let rootElement: HTMLElement | null = null;
  let detachListener: (() => void) | null = null;
  let detachKeydown: (() => void) | null = null;

  const cleanup = (notifyCancel = false) => {
    if (cleanedUp) return;
    cleanedUp = true;
    detachListener?.();
    detachKeydown?.();
    rootElement?.remove();
    rootElement = null;
    if (notifyCancel) {
      options.onCancel?.();
    }
  };

  detachListener = attachBridgeListener(origin, options, () => cleanup(false));

  const iframe = createIframe(url);

  if (mode === 'inline') {
    if (!options.container) {
      throw new Error('Verifik inline mode requires a container selector or HTMLElement.');
    }
    const containerEl = resolveContainer(options.container);
    const wrapper = document.createElement('div');
    wrapper.setAttribute('data-verifik-inline', 'true');
    wrapper.style.width = '100%';
    wrapper.style.height = '100%';
    wrapper.style.minHeight = '640px';
    wrapper.style.borderRadius = '12px';
    wrapper.style.overflow = 'hidden';
    wrapper.appendChild(iframe);
    containerEl.appendChild(wrapper);
    rootElement = wrapper;
  } else {
    const backdrop = document.createElement('div');
    backdrop.setAttribute('data-verifik-modal', 'true');
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.style.position = 'fixed';
    backdrop.style.inset = '0';
    backdrop.style.zIndex = String(options.zIndex ?? 2147483000);
    backdrop.style.background = 'rgba(15, 23, 42, 0.65)';
    backdrop.style.backdropFilter = 'blur(4px)';
    backdrop.style.display = 'flex';
    backdrop.style.alignItems = 'center';
    backdrop.style.justifyContent = 'center';
    backdrop.style.padding = '16px';

    const card = document.createElement('div');
    card.style.position = 'relative';
    card.style.width = '100%';
    card.style.maxWidth = '500px';
    card.style.height = 'min(760px, 92vh)';
    card.style.background = '#ffffff';
    card.style.borderRadius = '16px';
    card.style.overflow = 'hidden';
    card.style.boxShadow = '0 25px 50px -12px rgba(0, 0, 0, 0.35)';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Close verification');
    closeBtn.textContent = '×';
    closeBtn.style.position = 'absolute';
    closeBtn.style.top = '12px';
    closeBtn.style.right = '12px';
    closeBtn.style.zIndex = '10';
    closeBtn.style.width = '32px';
    closeBtn.style.height = '32px';
    closeBtn.style.borderRadius = '9999px';
    closeBtn.style.border = '1px solid rgba(15, 23, 42, 0.12)';
    closeBtn.style.background = 'rgba(255, 255, 255, 0.92)';
    closeBtn.style.color = '#0f172a';
    closeBtn.style.fontSize = '20px';
    closeBtn.style.lineHeight = '1';
    closeBtn.style.cursor = 'pointer';
    closeBtn.addEventListener('click', () => cleanup(true));

    if (options.closeOnBackdropClick) {
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) cleanup(true);
      });
    }

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') cleanup(true);
    };
    window.addEventListener('keydown', onKeyDown);
    detachKeydown = () => window.removeEventListener('keydown', onKeyDown);

    card.appendChild(closeBtn);
    card.appendChild(iframe);
    backdrop.appendChild(card);
    document.body.appendChild(backdrop);
    rootElement = backdrop;
  }

  return {
    url,
    mode,
    close: () => cleanup(true),
    destroy: () => cleanup(false),
  };
}
