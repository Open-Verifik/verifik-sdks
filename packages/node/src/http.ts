import type { VerifikClientConfig } from './types.js';

export class VerifikApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: any;

  constructor(status: number, code: string, message: string, details?: any) {
    super(message);
    this.name = 'VerifikApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface RequestOptions {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: any;
  formData?: FormData;
  headers?: Record<string, string>;
}

export class VerifikHttpClient {
  readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: VerifikClientConfig) {
    if (!config?.apiKey || !config.apiKey.trim()) {
      throw new Error('Verifik client requires a non-empty apiKey.');
    }
    this.apiKey = config.apiKey.trim();
    this.baseUrl = (config.baseUrl || 'https://api.verifik.co').trim().replace(/\/+$/, '');
    this.timeoutMs = config.timeoutMs ?? 30000;
    this.fetchImpl = config.fetchImpl || globalThis.fetch;
    if (typeof this.fetchImpl !== 'function') {
      throw new Error('Global fetch is unavailable; use Node.js >= 18 or pass config.fetchImpl.');
    }
  }

  async request<T = any>(opts: RequestOptions): Promise<T> {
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
      Authorization: `Bearer ${this.apiKey}`,
      ...(opts.headers || {}),
    };

    let bodyPayload: BodyInit | undefined;
    if (opts.formData) {
      bodyPayload = opts.formData;
    } else if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      bodyPayload = JSON.stringify(opts.body);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchImpl(url.toString(), {
        method: opts.method,
        headers,
        body: bodyPayload,
        signal: controller.signal,
      });

      const text = await response.text();
      let parsed: any = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = { message: text };
      }

      if (!response.ok) {
        const code = String(parsed?.code || parsed?.error || `HTTP_${response.status}`);
        const message = String(parsed?.message || response.statusText || 'Verifik API request failed');
        throw new VerifikApiError(response.status, code, message, parsed);
      }

      return parsed as T;
    } finally {
      clearTimeout(timer);
    }
  }
}
