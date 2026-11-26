import type { VerifikHttpClient } from '../http.js';

export class SmartCheckResource {
  constructor(private readonly http: VerifikHttpClient) {}

  async query<T = any>(
    endpointPath: string,
    params: Record<string, string | number | boolean | undefined | null> = {},
    method: 'GET' | 'POST' = 'GET'
  ): Promise<T> {
    const path = endpointPath.startsWith('/') ? endpointPath : `/${endpointPath}`;
    if (method === 'POST') {
      return this.http.request<T>({ method: 'POST', path, body: params });
    }
    return this.http.request<T>({ method: 'GET', path, query: params });
  }
}
