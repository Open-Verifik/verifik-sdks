export interface VerifikClientConfig {
  apiKey: string;
  baseUrl?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export type SessionFlowType =
  | 'kyc'
  | 'kyb'
  | 'auth'
  | 'human_authn'
  | 'face_match'
  | 'liveness'
  | 'document_scan';

export interface CreateSessionParams {
  projectFlowId?: string;
  projectId?: string;
  flowType?: SessionFlowType;
  flowVersion?: number;
  vendorData?: string;
  callbackUrl?: string;
  allowedOrigins?: string[];
  locale?: string;
  expiresInSeconds?: number;
  idempotencyKey?: string;
  prefill?: {
    email?: string;
    phone?: string;
    countryCode?: string;
    fullName?: string;
    documentType?: string;
    documentNumber?: string;
  };
  metadata?: Record<string, any>;
  theme?: Record<string, any>;
}

export interface SessionObject {
  session_id: string;
  session_token: string;
  status: 'Not Started' | 'In Progress' | 'Approved' | 'In Review' | 'Declined' | 'Canceled' | 'Expired';
  flow_type: SessionFlowType;
  flow_version: number;
  project_id: string | null;
  project_flow_id: string | null;
  url: string;
  vendor_data: string | null;
  metadata: Record<string, any>;
  expires_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export type BinaryOrStringImage = string | Blob | Uint8Array;

export interface FaceMatchParams {
  userImage: BinaryOrStringImage;
  refImage: BinaryOrStringImage;
  requireLiveness?: boolean;
  approveThreshold?: number;
  declineThreshold?: number;
  livenessMinScore?: number;
  vendorData?: string;
  metadata?: Record<string, any>;
  idempotencyKey?: string;
}

export interface FaceEntity {
  bbox: [number, number, number, number];
  confidence: number;
  landmarks: Record<string, [number, number]> | null;
  pose: {
    roll_deg: number;
    yaw_ratio: number;
    pitch_ratio: number;
  };
  quality: {
    score: number;
    sharpness: number;
    brightness: number;
    iod_px: number;
    near_border: boolean;
    embedding_norm: number | null;
  };
}

export interface FaceMatchResponse {
  request_id: string;
  face_match: {
    status: 'Approved' | 'In Review' | 'Declined';
    score: number;
    legacy_score: number;
    cosine_similarity: number;
    thresholds: { approve: number; decline: number };
    user_image: { best_angle: number; face_count: number; entities: FaceEntity[] };
    ref_image: { best_angle: number; face_count: number; entities: FaceEntity[] };
    liveness: { status: string; score: number | null; passed: boolean; min_score: number; human_id?: string } | null;
    warnings: string[];
  };
  vendor_data: string | null;
  metadata: Record<string, any>;
  engine: string;
  execution_ms: number;
  created_at: string;
}
