import * as ngCore from '@angular/core';
import * as ngRouter from '@angular/router';
import { setAngularRuntime } from './runtime.js';
import type { VerifikInjectionToken } from './types.js';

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
