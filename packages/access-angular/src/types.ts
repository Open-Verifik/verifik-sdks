export interface VerifikSignal<T> {
  (): T;
  asReadonly?(): VerifikSignal<T>;
}

export interface VerifikWritableSignal<T> extends VerifikSignal<T> {
  set(value: T): void;
  update(updateFn: (value: T) => T): void;
  asReadonly(): VerifikSignal<T>;
}

export interface VerifikInjectionToken<T> {
  readonly _desc: string;
  readonly _type?: T;
}

export interface VerifikFactoryProvider<T = unknown> {
  provide: unknown;
  useFactory: (...args: never[]) => T;
  deps?: unknown[];
}

export interface VerifikValueProvider<T = unknown> {
  provide: unknown;
  useValue: T;
}

export type VerifikProvider = VerifikValueProvider | VerifikFactoryProvider;

export interface VerifikActivatedRouteSnapshot {
  url?: Array<{ path: string }>;
  params?: Record<string, string>;
  queryParams?: Record<string, string>;
  data?: Record<string, unknown>;
}

export interface VerifikRouterStateSnapshot {
  url: string;
}

export interface VerifikUrlTree {
  toString(): string;
}

export type VerifikGuardResult = boolean | VerifikUrlTree;

export type VerifikCanActivateFn = (
  route: VerifikActivatedRouteSnapshot,
  state: VerifikRouterStateSnapshot
) => VerifikGuardResult | Promise<VerifikGuardResult>;

export interface VerifikHttpHeadersLike {
  has(name: string): boolean;
  get(name: string): string | null;
  set(name: string, value: string): VerifikHttpHeadersLike;
}

export interface VerifikHttpRequestLike<T = unknown> {
  readonly url: string;
  readonly method?: string;
  readonly headers: VerifikHttpHeadersLike;
  readonly body?: T;
  clone(update?: { headers?: VerifikHttpHeadersLike }): VerifikHttpRequestLike<T>;
}

export type VerifikHttpHandlerFn = (req: VerifikHttpRequestLike<unknown>) => unknown;

export type VerifikHttpInterceptorFn = (
  req: VerifikHttpRequestLike<unknown>,
  next: VerifikHttpHandlerFn
) => unknown;

export interface VerifikRouterLike {
  createUrlTree(commands: unknown[], extras?: { queryParams?: Record<string, unknown> }): VerifikUrlTree;
  navigateByUrl?(url: string | VerifikUrlTree): Promise<boolean> | boolean;
}

export interface VerifikAngularRuntime {
  signal<T>(initialValue: T): VerifikWritableSignal<T>;
  computed<T>(computation: () => T): VerifikSignal<T>;
  inject<T>(token: unknown, options?: { optional?: boolean }): T;
  createInjectionToken<T>(description: string): VerifikInjectionToken<T>;
  RouterToken?: unknown;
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
