/**
 * Typed error thrown by `@verifik/access` for HTTP, OAuth2, JWT, WebAuthn, and validation failures.
 */
export class VerifikAccessError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;
  readonly actionType?: string;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: unknown,
    actionType?: string
  ) {
    super(message);
    this.name = 'VerifikAccessError';
    this.status = status;
    this.code = code;
    this.details = details;
    const inferredAction =
      actionType ??
      (details && typeof details === 'object'
        ? ((details as Record<string, unknown>).action_type ??
          (details as Record<string, unknown>).actionType)
        : undefined);
    this.actionType = typeof inferredAction === 'string' && inferredAction ? inferredAction : undefined;
  }
}

/**
 * Extracts a structured `VerifikAccessError` from a non-OK HTTP `Response`.
 */
export async function parseHttpError(response: Response): Promise<VerifikAccessError> {
  const text = await response.text().catch(() => '');
  let parsed: Record<string, unknown> | null = null;
  try {
    parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  } catch {
    parsed = text ? { message: text } : null;
  }

  const rawCode = parsed?.code ?? parsed?.error ?? `HTTP_${response.status}`;
  const rawMessage =
    parsed?.error_description ?? parsed?.message ?? parsed?.error ?? response.statusText ?? 'Verifik Access request failed';
  const rawActionType = parsed?.action_type ?? parsed?.actionType;

  return new VerifikAccessError(
    response.status,
    String(rawCode),
    String(rawMessage),
    parsed ?? undefined,
    typeof rawActionType === 'string' && rawActionType ? rawActionType : undefined
  );
}
