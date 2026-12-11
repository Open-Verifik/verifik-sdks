export interface VerifikReactElement<P = Record<string, unknown>> {
  type: unknown;
  props: P;
  key: string | null;
}

export type VerifikReactNode =
  | VerifikReactElement
  | string
  | number
  | bigint
  | boolean
  | null
  | undefined
  | Iterable<VerifikReactNode>;

export type VerifikFC<P = Record<string, unknown>> = (props: P) => VerifikReactElement | null;

export interface VerifikReactRuntime {
  createContext<T>(defaultValue: T): VerifikReactContext<T>;
  useContext<T>(context: VerifikReactContext<T>): T;
  useState<T>(initialState: T | (() => T)): [T, (value: T | ((prev: T) => T)) => void];
  useEffect(effect: () => void | (() => void), deps?: readonly unknown[]): void;
  useCallback<T extends (...args: never[]) => unknown>(callback: T, deps: readonly unknown[]): T;
  useMemo<T>(factory: () => T, deps: readonly unknown[]): T;
  useRef<T>(initialValue: T): { current: T };
  createElement(
    type: unknown,
    props?: Record<string, unknown> | null,
    ...children: unknown[]
  ): VerifikReactElement;
  Fragment?: unknown;
}

export interface VerifikReactContext<T> {
  Provider: VerifikFC<{ value: T; children?: VerifikReactNode }>;
  _currentValue?: T;
}

export interface VerifikUser {
  sub: string;
  email?: string;
  name?: string;
  given_name?: string;
  family_name?: string;
  phone_number?: string;
  picture?: string;
  project?: string;
  [key: string]: unknown;
}

export interface StepUpProofGrant {
  action: string;
  proofToken: string;
  amr?: string[];
  verifiedAt: number;
  expiresAt?: number;
  sandbox?: boolean;
}
