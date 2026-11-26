import type { VerifikOpenOptions } from './types.js';

export const DEFAULT_VERIFIK_ACCESS_URL = 'https://access.verifik.co';

export const IFRAME_ALLOW_PERMISSIONS =
  'camera; microphone; publickey-credentials-get; publickey-credentials-create; clipboard-write';

export function buildVerifikFlowUrl(options: VerifikOpenOptions, parentOrigin?: string): { url: string; origin: string } {
  const rawBase = (options.baseUrl || DEFAULT_VERIFIK_ACCESS_URL).trim().replace(/\/+$/, '');
  const parsedBase = new URL(rawBase);

  let targetPath: string;
  if (options.sessionToken) {
    targetPath = `/s/${encodeURIComponent(options.sessionToken.trim())}`;
  } else {
    const targetId = (options.projectId || options.projectFlowId || '').trim();
    if (!targetId) {
      throw new Error('Verifik.open requires either sessionToken or projectId / projectFlowId.');
    }
    const flowType = options.flowType || 'kyc';
    if (flowType === 'kyb') {
      targetPath = `/verify-business/${encodeURIComponent(targetId)}`;
    } else if (flowType === 'auth') {
      targetPath = `/sign-in/${encodeURIComponent(targetId)}`;
    } else if (flowType === 'human_authn') {
      targetPath = `/sign-in/${encodeURIComponent(targetId)}/human-id`;
    } else {
      targetPath = options.useV3Verify
        ? `/verify/${encodeURIComponent(targetId)}`
        : `/sign-up/${encodeURIComponent(targetId)}`;
    }
  }

  const finalUrl = new URL(`${parsedBase.origin}${targetPath}`);
  const mode = options.mode || 'modal';

  if (mode !== 'redirect') {
    finalUrl.searchParams.set('embed', mode);
    if (parentOrigin) {
      finalUrl.searchParams.set('parentOrigin', parentOrigin);
    }
  }
  if (options.sessionToken) {
    finalUrl.searchParams.set('sessionToken', options.sessionToken);
  }
  if (options.locale) {
    finalUrl.searchParams.set('locale', options.locale);
  }
  if (options.style) {
    finalUrl.searchParams.set('style', options.style);
  }
  if (options.vendorData) {
    finalUrl.searchParams.set('vendorData', options.vendorData);
  }

  return {
    url: finalUrl.toString(),
    origin: parsedBase.origin,
  };
}
