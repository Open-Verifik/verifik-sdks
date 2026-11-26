import type { VerifikHttpClient } from '../http.js';
import type { CreateSessionParams, SessionObject } from '../types.js';

export class SessionsResource {
  constructor(private readonly http: VerifikHttpClient) {}

  async create(params: CreateSessionParams, options: { idempotencyKey?: string } = {}): Promise<SessionObject> {
    const headers: Record<string, string> = {};
    const idem = options.idempotencyKey || params.idempotencyKey;
    if (idem) headers['Idempotency-Key'] = idem;

    const res = await this.http.request<{ data: SessionObject }>({
      method: 'POST',
      path: '/v3/sessions',
      body: params,
      headers,
    });
    return res.data;
  }

  async list(query: { page?: number; limit?: number; status?: string; flowType?: string; vendorData?: string } = {}) {
    const res = await this.http.request<{
      data: { docs: SessionObject[]; total: number; page: number; limit: number; pages: number };
    }>({
      method: 'GET',
      path: '/v3/sessions',
      query,
    });
    return res.data;
  }

  async retrieve(sessionId: string): Promise<SessionObject> {
    const res = await this.http.request<{ data: SessionObject }>({
      method: 'GET',
      path: `/v3/sessions/${encodeURIComponent(sessionId)}`,
    });
    return res.data;
  }

  async cancel(sessionId: string): Promise<SessionObject> {
    const res = await this.http.request<{ data: SessionObject }>({
      method: 'POST',
      path: `/v3/sessions/${encodeURIComponent(sessionId)}/cancel`,
      body: {},
    });
    return res.data;
  }
}
