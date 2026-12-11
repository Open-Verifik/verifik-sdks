import type { VerifikReactContext, VerifikReactElement, VerifikReactRuntime } from './types.js';

interface HookCell {
  value: unknown;
  deps?: readonly unknown[];
  cleanup?: (() => void) | void;
}

interface DispatcherState {
  cells: HookCell[];
  index: number;
  pendingEffects: Array<() => void>;
}

let activeDispatcher: DispatcherState | null = null;
const contextStack = new Map<VerifikReactContext<unknown>, unknown[]>();

function depsChanged(prev?: readonly unknown[], next?: readonly unknown[]): boolean {
  if (!prev || !next || prev.length !== next.length) return true;
  for (let i = 0; i < prev.length; i++) {
    if (!Object.is(prev[i], next[i])) return true;
  }
  return false;
}

function getDispatcher(): DispatcherState {
  if (!activeDispatcher) {
    activeDispatcher = { cells: [], index: 0, pendingEffects: [] };
  }
  return activeDispatcher;
}

export const fallbackReactRuntime: VerifikReactRuntime = {
  Fragment: Symbol.for('verifik.react.fragment'),

  createContext<T>(defaultValue: T): VerifikReactContext<T> {
    const Provider = ({ value, children }: { value: T; children?: unknown }) => {
      contextStack.set(ctx as VerifikReactContext<unknown>, [value]);
      ctx._currentValue = value;
      return {
        type: Provider,
        props: { value, children },
        key: null,
      };
    };
    (Provider as unknown as { _isContextProvider: boolean })._isContextProvider = true;
    const ctx: VerifikReactContext<T> = {
      _currentValue: defaultValue,
      Provider,
    };
    return ctx;
  },

  useContext<T>(context: VerifikReactContext<T>): T {
    const stack = contextStack.get(context as VerifikReactContext<unknown>);
    if (stack && stack.length > 0) {
      return stack[stack.length - 1] as T;
    }
    return context._currentValue as T;
  },

  useState<T>(initialState: T | (() => T)): [T, (value: T | ((prev: T) => T)) => void] {
    const dispatcher = getDispatcher();
    const idx = dispatcher.index++;
    if (!dispatcher.cells[idx]) {
      const initial = typeof initialState === 'function' ? (initialState as () => T)() : initialState;
      dispatcher.cells[idx] = { value: initial };
    }
    const cell = dispatcher.cells[idx];
    const setState = (next: T | ((prev: T) => T)) => {
      cell.value = typeof next === 'function' ? (next as (prev: T) => T)(cell.value as T) : next;
    };
    return [cell.value as T, setState];
  },

  useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void {
    const dispatcher = getDispatcher();
    const idx = dispatcher.index++;
    const prev = dispatcher.cells[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      const cell: HookCell = { value: effect, deps };
      dispatcher.cells[idx] = cell;
      dispatcher.pendingEffects.push(() => {
        if (typeof prev?.cleanup === 'function') {
          prev.cleanup();
        }
        cell.cleanup = effect();
      });
    }
  },

  useCallback<T extends (...args: never[]) => unknown>(callback: T, deps: readonly unknown[]): T {
    const dispatcher = getDispatcher();
    const idx = dispatcher.index++;
    const prev = dispatcher.cells[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      dispatcher.cells[idx] = { value: callback, deps };
    }
    return dispatcher.cells[idx].value as T;
  },

  useMemo<T>(factory: () => T, deps: readonly unknown[]): T {
    const dispatcher = getDispatcher();
    const idx = dispatcher.index++;
    const prev = dispatcher.cells[idx];
    if (!prev || depsChanged(prev.deps, deps)) {
      dispatcher.cells[idx] = { value: factory(), deps };
    }
    return dispatcher.cells[idx].value as T;
  },

  useRef<T>(initialValue: T): { current: T } {
    const dispatcher = getDispatcher();
    const idx = dispatcher.index++;
    if (!dispatcher.cells[idx]) {
      dispatcher.cells[idx] = { value: { current: initialValue } };
    }
    return dispatcher.cells[idx].value as { current: T };
  },

  createElement(
    type: unknown,
    props?: Record<string, unknown> | null,
    ...children: unknown[]
  ): VerifikReactElement {
    const normalizedProps: Record<string, unknown> = { ...(props ?? {}) };
    if (children.length === 1) {
      normalizedProps.children = children[0];
    } else if (children.length > 1) {
      normalizedProps.children = children;
    }
    if (typeof type === 'function' && (type as { _isContextProvider?: boolean })._isContextProvider) {
      return (type as (p: Record<string, unknown>) => VerifikReactElement)(normalizedProps);
    }
    return {
      type,
      props: normalizedProps,
      key: (props?.key as string | null) ?? null,
    };
  },
};

let currentRuntime: VerifikReactRuntime | null = null;

export function setReactRuntime(runtime: VerifikReactRuntime | null): void {
  currentRuntime = runtime;
}

export function getReactRuntime(): VerifikReactRuntime {
  return currentRuntime ?? fallbackReactRuntime;
}

/**
 * Lightweight deterministic test helper for exercising React providers/hooks in Node
 * without requiring React DOM or jsdom.
 */
export function createHookTestHarness(): {
  render<T>(fn: () => T): T;
  flushEffects(): void;
  reset(): void;
} {
  const state: DispatcherState = { cells: [], index: 0, pendingEffects: [] };
  return {
    render<T>(fn: () => T): T {
      const prev = activeDispatcher;
      activeDispatcher = state;
      state.index = 0;
      try {
        return fn();
      } finally {
        activeDispatcher = prev;
      }
    },
    flushEffects(): void {
      const effects = state.pendingEffects.splice(0, state.pendingEffects.length);
      for (const run of effects) {
        run();
      }
    },
    reset(): void {
      for (const cell of state.cells) {
        if (typeof cell.cleanup === 'function') {
          cell.cleanup();
        }
      }
      state.cells = [];
      state.index = 0;
      state.pendingEffects = [];
      contextStack.clear();
    },
  };
}
