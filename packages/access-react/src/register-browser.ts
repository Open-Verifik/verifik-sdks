import * as ReactModule from 'react';
import { setReactRuntime } from './runtime.js';
import type { VerifikReactRuntime } from './types.js';

if (ReactModule && typeof (ReactModule as unknown as VerifikReactRuntime).createContext === 'function') {
  setReactRuntime(ReactModule as unknown as VerifikReactRuntime);
}
