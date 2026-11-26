import { VerifikApiError, VerifikHttpClient } from './http.js';
import { BiometricsResource } from './resources/biometrics.js';
import { SessionsResource } from './resources/sessions.js';
import { SmartCheckResource } from './resources/smart-check.js';
import type { VerifikClientConfig } from './types.js';
import { verifyWebhookSignature, webhooks } from './webhooks.js';

export class Verifik {
  static readonly webhooks = webhooks;

  readonly sessions: SessionsResource;
  readonly biometrics: BiometricsResource;
  readonly smartCheck: SmartCheckResource;
  private readonly http: VerifikHttpClient;

  constructor(config: VerifikClientConfig) {
    this.http = new VerifikHttpClient(config);
    this.sessions = new SessionsResource(this.http);
    this.biometrics = new BiometricsResource(this.http);
    this.smartCheck = new SmartCheckResource(this.http);
  }
}

export {
  VerifikApiError,
  SessionsResource,
  BiometricsResource,
  SmartCheckResource,
  verifyWebhookSignature,
  webhooks,
};
export * from './types.js';
export default Verifik;
