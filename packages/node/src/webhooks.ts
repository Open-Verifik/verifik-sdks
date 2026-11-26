import { createHmac, timingSafeEqual } from 'node:crypto';

export function verifyWebhookSignature(
  payload: string | Uint8Array,
  signatureHeader: string,
  secret: string
): boolean {
  if (!secret || !signatureHeader) return false;

  const cleanSig = signatureHeader.trim().replace(/^sha256=/i, '');
  if (!/^[a-f0-9]+$/i.test(cleanSig)) return false;

  const encoder = new TextEncoder();
  const rawBytes = typeof payload === 'string' ? encoder.encode(payload) : payload;
  const expectedHex = createHmac('sha256', secret).update(rawBytes).digest('hex');

  const actualBuf = encoder.encode(cleanSig.toLowerCase());
  const expectedBuf = encoder.encode(expectedHex.toLowerCase());
  if (actualBuf.length !== expectedBuf.length) return false;

  return timingSafeEqual(actualBuf, expectedBuf);
}

export const webhooks = {
  verifySignature: verifyWebhookSignature,
};
