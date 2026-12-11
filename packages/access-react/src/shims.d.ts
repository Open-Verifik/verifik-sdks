declare module 'react' {
  const React: {
    createContext<T>(defaultValue: T): unknown;
    useContext<T>(context: unknown): T;
    useState<T>(initialState: T | (() => T)): [T, (value: T | ((prev: T) => T)) => void];
    useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void;
    useCallback<T extends (...args: never[]) => unknown>(callback: T, deps: readonly unknown[]): T;
    useMemo<T>(factory: () => T, deps: readonly unknown[]): T;
    useRef<T>(initialValue: T): { current: T };
    createElement(type: unknown, props?: Record<string, unknown> | null, ...children: unknown[]): unknown;
    Fragment: unknown;
  };
  export = React;
}
