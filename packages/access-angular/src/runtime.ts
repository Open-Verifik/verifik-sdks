import type {
  VerifikAngularRuntime,
  VerifikInjectionToken,
  VerifikProvider,
  VerifikSignal,
  VerifikWritableSignal,
} from './types.js';

function createFallbackSignal<T>(initialValue: T): VerifikWritableSignal<T> {
  let value = initialValue;
  const getter = (() => value) as VerifikWritableSignal<T>;
  getter.set = (next: T) => {
    value = next;
  };
  getter.update = (fn: (prev: T) => T) => {
    value = fn(value);
  };
  getter.asReadonly = () => (() => value) as VerifikSignal<T>;
  return getter;
}

function createFallbackComputed<T>(computation: () => T): VerifikSignal<T> {
  return (() => computation()) as VerifikSignal<T>;
}

const fallbackContainerStack: Array<Map<unknown, unknown>> = [];

function fallbackInject<T>(token: unknown, options?: { optional?: boolean }): T {
  for (let i = fallbackContainerStack.length - 1; i >= 0; i--) {
    const map = fallbackContainerStack[i];
    if (map.has(token)) {
      return map.get(token) as T;
    }
  }
  if (options?.optional) {
    return null as T;
  }
  const label =
    (token as { _desc?: string; name?: string })?._desc ??
    (token as { name?: string })?.name ??
    String(token);
  throw new Error(`No provider found for ${label} in Verifik Angular injection context`);
}

export const fallbackAngularRuntime: VerifikAngularRuntime = {
  signal: createFallbackSignal,
  computed: createFallbackComputed,
  inject: fallbackInject,
  createInjectionToken<T>(description: string): VerifikInjectionToken<T> {
    return { _desc: description };
  },
  RouterToken: Symbol.for('verifik.angular.router'),
};

let currentRuntime: VerifikAngularRuntime | null = null;

export function setAngularRuntime(runtime: VerifikAngularRuntime | null): void {
  currentRuntime = runtime;
}

export function getAngularRuntime(): VerifikAngularRuntime {
  return currentRuntime ?? fallbackAngularRuntime;
}

/**
 * Resolves a token using Angular's `inject()` when running inside an Angular DI context,
 * or falls back to the active test injection container in Node unit tests.
 */
export function resolveInject<T>(token: unknown, options?: { optional?: boolean }): T {
  const runtime = getAngularRuntime();
  if (runtime !== fallbackAngularRuntime) {
    try {
      return runtime.inject<T>(token, options);
    } catch (err) {
      if (fallbackContainerStack.length > 0) {
        return fallbackInject<T>(token, options);
      }
      if (options?.optional) {
        return null as T;
      }
      throw err;
    }
  }
  return fallbackInject<T>(token, options);
}

/**
 * Pure-TS test helper to run Angular functional guards, interceptors, and providers
 * in Node unit tests without requiring `@angular/core` or `TestBed`.
 */
export function runInVerifikInjectionContext<T>(
  providers: Array<VerifikProvider | [unknown, unknown]>,
  fn: () => T
): T {
  const map = new Map<unknown, unknown>();
  for (const entry of providers) {
    if (Array.isArray(entry)) {
      map.set(entry[0], entry[1]);
    } else if ('useValue' in entry) {
      map.set(entry.provide, entry.useValue);
    } else if ('useFactory' in entry) {
      const deps = (entry.deps ?? []).map((dep) => {
        if (map.has(dep)) return map.get(dep);
        return fallbackInject(dep, { optional: true });
      });
      map.set(entry.provide, entry.useFactory(...(deps as never[])));
    }
  }
  fallbackContainerStack.push(map);
  try {
    return fn();
  } finally {
    fallbackContainerStack.pop();
  }
}
