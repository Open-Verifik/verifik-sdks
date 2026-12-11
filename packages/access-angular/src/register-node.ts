import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { setAngularRuntime } from './runtime.js';
import type { VerifikInjectionToken } from './types.js';

try {
  const requireFn =
    typeof require === 'function'
      ? require
      : createRequire(pathToFileURL(`${process.cwd()}/package.json`).href);
  const ngCore = requireFn('@angular/core') as typeof import('@angular/core') | undefined;
  let ngRouter: typeof import('@angular/router') | undefined;
  try {
    ngRouter = requireFn('@angular/router') as typeof import('@angular/router');
  } catch {
    ngRouter = undefined;
  }
  if (ngCore && typeof ngCore.signal === 'function' && typeof ngCore.inject === 'function') {
    setAngularRuntime({
      signal: ngCore.signal,
      computed: ngCore.computed,
      inject: ngCore.inject,
      createInjectionToken<T>(description: string): VerifikInjectionToken<T> {
        return new ngCore.InjectionToken<T>(description) as unknown as VerifikInjectionToken<T>;
      },
      RouterToken: ngRouter?.Router,
    });
  }
} catch {
  // Angular peerDependencies not installed in this Node environment; fallback runtime remains active.
}
