declare module '@angular/core' {
  export function signal<T>(initialValue: T): {
    (): T;
    set(value: T): void;
    update(updateFn: (value: T) => T): void;
    asReadonly(): () => T;
  };
  export function computed<T>(computation: () => T): () => T;
  export function inject<T>(token: unknown, options?: { optional?: boolean }): T;
  export class InjectionToken<T> {
    constructor(desc: string);
  }
}

declare module '@angular/router' {
  export class Router {
    createUrlTree(commands: unknown[], navigationExtras?: Record<string, unknown>): unknown;
    navigateByUrl(url: string | unknown): Promise<boolean>;
  }
}
