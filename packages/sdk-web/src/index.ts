import { openVerifikFlow } from './modal.js';
import type { VerifikInstance, VerifikOpenOptions } from './types.js';
import { buildVerifikFlowUrl, DEFAULT_VERIFIK_ACCESS_URL, IFRAME_ALLOW_PERMISSIONS } from './url.js';
import { registerVerifikElement } from './web-component.js';

export const Verifik = {
  open(options: VerifikOpenOptions): VerifikInstance {
    return openVerifikFlow(options);
  },
  buildUrl(options: VerifikOpenOptions, parentOrigin?: string): { url: string; origin: string } {
    return buildVerifikFlowUrl(options, parentOrigin);
  },
  registerElement: registerVerifikElement,
  DEFAULT_ACCESS_URL: DEFAULT_VERIFIK_ACCESS_URL,
  IFRAME_ALLOW_PERMISSIONS,
};

export {
  openVerifikFlow,
  buildVerifikFlowUrl,
  registerVerifikElement,
  DEFAULT_VERIFIK_ACCESS_URL,
  IFRAME_ALLOW_PERMISSIONS,
};
export * from './types.js';
export default Verifik;
