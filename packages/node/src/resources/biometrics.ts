import type { VerifikHttpClient } from '../http.js';
import type { BinaryOrStringImage, FaceMatchParams, FaceMatchResponse } from '../types.js';

function isBinaryImage(value: BinaryOrStringImage): value is Blob | Uint8Array {
  return (typeof Blob !== 'undefined' && value instanceof Blob) || value instanceof Uint8Array;
}

function toBlob(value: Blob | Uint8Array): Blob {
  if (value instanceof Uint8Array) {
    const copy = new Uint8Array(value.byteLength);
    copy.set(value);
    return new Blob([copy.buffer], { type: 'application/octet-stream' });
  }
  return value;
}

export class BiometricsResource {
  constructor(private readonly http: VerifikHttpClient) {}

  async faceMatch(params: FaceMatchParams): Promise<FaceMatchResponse> {
    const headers: Record<string, string> = {};
    if (params.idempotencyKey) headers['Idempotency-Key'] = params.idempotencyKey;

    if (isBinaryImage(params.userImage) || isBinaryImage(params.refImage)) {
      const formData = new FormData();

      if (isBinaryImage(params.userImage)) {
        formData.append('user_image', toBlob(params.userImage), 'user_image.jpg');
      } else {
        formData.append('user_image', String(params.userImage));
      }

      if (isBinaryImage(params.refImage)) {
        formData.append('ref_image', toBlob(params.refImage), 'ref_image.jpg');
      } else {
        formData.append('ref_image', String(params.refImage));
      }

      if (params.requireLiveness !== undefined) {
        formData.append('require_liveness', String(params.requireLiveness));
      }
      if (params.approveThreshold !== undefined) {
        formData.append('approve_threshold', String(params.approveThreshold));
      }
      if (params.declineThreshold !== undefined) {
        formData.append('decline_threshold', String(params.declineThreshold));
      }
      if (params.livenessMinScore !== undefined) {
        formData.append('liveness_min_score', String(params.livenessMinScore));
      }
      if (params.vendorData !== undefined) {
        formData.append('vendor_data', String(params.vendorData));
      }
      if (params.metadata !== undefined) {
        formData.append('metadata', JSON.stringify(params.metadata));
      }

      const res = await this.http.request<{ data: FaceMatchResponse }>({
        method: 'POST',
        path: '/v3/biometrics/face-match',
        formData,
        headers,
      });
      return res.data;
    }

    const res = await this.http.request<{ data: FaceMatchResponse }>({
      method: 'POST',
      path: '/v3/biometrics/face-match',
      headers,
      body: {
        user_image: params.userImage,
        ref_image: params.refImage,
        ...(params.requireLiveness !== undefined ? { require_liveness: params.requireLiveness } : {}),
        ...(params.approveThreshold !== undefined ? { approve_threshold: params.approveThreshold } : {}),
        ...(params.declineThreshold !== undefined ? { decline_threshold: params.declineThreshold } : {}),
        ...(params.livenessMinScore !== undefined ? { liveness_min_score: params.livenessMinScore } : {}),
        ...(params.vendorData !== undefined ? { vendor_data: params.vendorData } : {}),
        ...(params.metadata !== undefined ? { metadata: params.metadata } : {}),
      },
    });
    return res.data;
  }

  async liveness(params: { image: string; livenessMinScore?: number }) {
    const res = await this.http.request<{ data: any }>({
      method: 'POST',
      path: '/v2/biometrics/liveness',
      body: {
        image: params.image,
        ...(params.livenessMinScore !== undefined ? { liveness_min_score: params.livenessMinScore } : {}),
      },
    });
    return res.data;
  }

  async search(params: { image: string; collectionId?: string; minScore?: number; maxResults?: number; requireLiveness?: boolean }) {
    const res = await this.http.request<{ data: any }>({
      method: 'POST',
      path: '/v2/biometrics/search',
      body: {
        image: params.image,
        ...(params.collectionId ? { collectionId: params.collectionId } : {}),
        ...(params.minScore !== undefined ? { minScore: params.minScore } : {}),
        ...(params.maxResults !== undefined ? { maxResults: params.maxResults } : {}),
        ...(params.requireLiveness !== undefined ? { requireLiveness: params.requireLiveness } : {}),
      },
    });
    return res.data;
  }

  async compareLegacy(params: { gallery: string | string[]; probe: string | string[]; compareMinScore?: number }) {
    const res = await this.http.request<{ data: any }>({
      method: 'POST',
      path: '/v2/face-recognition/compare',
      body: {
        gallery: Array.isArray(params.gallery) ? params.gallery : [params.gallery],
        probe: Array.isArray(params.probe) ? params.probe : [params.probe],
        ...(params.compareMinScore !== undefined ? { compare_min_score: params.compareMinScore } : {}),
      },
    });
    return res.data;
  }
}
