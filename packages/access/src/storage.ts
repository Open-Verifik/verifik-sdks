/**
 * Pluggable token and PKCE transaction storage adapter.
 */
export interface StorageAdapter {
  getItem(key: string): string | null | Promise<string | null>;
  setItem(key: string, value: string): void | Promise<void>;
  removeItem(key: string): void | Promise<void>;
}

/**
 * Memory-first storage adapter (default). Tokens remain strictly in JS heap memory.
 */
export class MemoryTokenStore implements StorageAdapter {
  private readonly store = new Map<string, string>();

  getItem(key: string): string | null {
    return this.store.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.store.set(key, value);
  }

  removeItem(key: string): void {
    this.store.delete(key);
  }
}

/**
 * SSR-safe `sessionStorage` adapter that transparently falls back to memory when `sessionStorage` is unavailable.
 */
export class SessionStorageTokenStore implements StorageAdapter {
  private readonly fallback = new MemoryTokenStore();

  private getSessionStorage(): Storage | null {
    try {
      const ss = (globalThis as { sessionStorage?: Storage }).sessionStorage;
      if (ss && typeof ss.getItem === 'function' && typeof ss.setItem === 'function') {
        return ss;
      }
    } catch {
      // Blocked storage in sandboxed/private contexts
    }
    return null;
  }

  getItem(key: string): string | null {
    const ss = this.getSessionStorage();
    if (!ss) return this.fallback.getItem(key);
    try {
      return ss.getItem(key);
    } catch {
      return this.fallback.getItem(key);
    }
  }

  setItem(key: string, value: string): void {
    const ss = this.getSessionStorage();
    if (!ss) {
      this.fallback.setItem(key, value);
      return;
    }
    try {
      ss.setItem(key, value);
    } catch {
      this.fallback.setItem(key, value);
    }
  }

  removeItem(key: string): void {
    const ss = this.getSessionStorage();
    if (!ss) {
      this.fallback.removeItem(key);
      return;
    }
    try {
      ss.removeItem(key);
    } catch {
      this.fallback.removeItem(key);
    }
  }
}
