import { VerifikAccessError, parseHttpError } from './errors.js';
import type { StorageAdapter } from './storage.js';
import type { StoredTokenSet } from './types.js';

export interface HttpRequestOptions {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  form?: Record<string, string | undefined>;
  headers?: Record<string, string>;
  token?: string;
}

export class AccessHttpTransport {
  readonly baseUrl: string;
  readonly fetchImpl: typeof fetch;
  readonly storage: StorageAdapter;
  readonly storagePrefix: string;
  readonly apiKey?: string;

  constructor(opts: {
    baseUrl: string;
    fetchImpl: typeof fetch;
    storage: StorageAdapter;
    storagePrefix: string;
    apiKey?: string;
  }) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, '');
    this.fetchImpl = opts.fetchImpl;
    this.storage = opts.storage;
    this.storagePrefix = opts.storagePrefix;
    this.apiKey = opts.apiKey;
  }

  storageKey(suffix: string): string {
    return `${this.storagePrefix}${suffix}`;
  }

  async getStoredTokens(): Promise<StoredTokenSet | null> {
    const raw = await this.storage.getItem(this.storageKey('tokens'));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as StoredTokenSet;
    } catch {
      return null;
    }
  }

  async setStoredTokens(tokens: StoredTokenSet | null): Promise<void> {
    const key = this.storageKey('tokens');
    if (!tokens) {
      await this.storage.removeItem(key);
      return;
    }
    await this.storage.setItem(key, JSON.stringify(tokens));
  }

  async requireEndUserToken(explicitToken?: string): Promise<string> {
    if (explicitToken && explicitToken.trim()) return explicitToken.trim();
    const stored = await this.getStoredTokens();
    if (stored?.accessToken) return stored.accessToken;
    throw new VerifikAccessError(401, 'ACCESS_TOKEN_REQUIRED', 'End-user access token is required.');
  }

  requireOperatorToken(explicitToken?: string): string {
    const token = explicitToken?.trim() || this.apiKey?.trim();
    if (!token) {
      throw new VerifikAccessError(401, 'OPERATOR_TOKEN_REQUIRED', 'Operator apiKey or token is required.');
    }
    return token;
  }

  async requestRaw<T = unknown>(opts: HttpRequestOptions): Promise<T> {
    const cleanPath = opts.path.startsWith('/') ? opts.path : `/${opts.path}`;
    const url = new URL(`${this.baseUrl}${cleanPath}`);

    if (opts.query) {
      for (const [key, val] of Object.entries(opts.query)) {
        if (val !== undefined && val !== null && val !== '') {
          url.searchParams.set(key, String(val));
        }
      }
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      ...(opts.headers || {}),
    };
    if (opts.token) {
      headers.Authorization = `Bearer ${opts.token}`;
    }

    let body: BodyInit | undefined;
    if (opts.form) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(opts.form)) {
        if (v !== undefined && v !== '') params.set(k, v);
      }
      body = params.toString();
    } else if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(opts.body);
    }

    const response = await this.fetchImpl(url.toString(), {
      method: opts.method,
      headers,
      body,
    });

    if (!response.ok) {
      throw await parseHttpError(response);
    }

    const text = await response.text();
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      return text as unknown as T;
    }
  }

  async requestData<T = unknown>(opts: HttpRequestOptions): Promise<T> {
    const res = await this.requestRaw<{ data?: T } & Record<string, unknown>>(opts);
    if (res && typeof res === 'object' && 'data' in res && res.data !== undefined) {
      return res.data;
    }
    return res as unknown as T;
  }
}
