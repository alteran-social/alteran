import type { PdsLocals } from '../../../env';
import { InvalidRequest, PayloadTooLarge } from '../../../lib/errors';
import { requireJsonContentType } from '../../../lib/util';

export const DEFAULT_SPACE_JSON_LIMIT_BYTES = 256 * 1024;

export function extractPdsLocals(locals: unknown): PdsLocals {
  return locals as PdsLocals;
}

export function isPlainJsonObject(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export async function readBoundedBytesWithSignal(
  request: Request,
  maxBytes: number,
): Promise<Uint8Array> {
  const contentLength = request.headers.get('content-length');
  if (contentLength !== null) {
    const parsedLength = Number(contentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new PayloadTooLarge();
    }
  }

  request.signal.throwIfAborted();
  const stream = request.body;
  if (stream === null) {
    return new Uint8Array();
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  const onAbort = (): void => {
    void reader.cancel(request.signal.reason).catch(() => {
      // Stream may already be closed or locked by cancellation; ignore cleanup errors.
    });
  };
  request.signal.addEventListener('abort', onAbort, { once: true });

  try {
    while (true) {
      request.signal.throwIfAborted();
      const readResult = await reader.read();
      request.signal.throwIfAborted();
      if (readResult.done) break;
      const chunk =
        readResult.value instanceof Uint8Array
          ? readResult.value
          : new Uint8Array(readResult.value);
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLarge();
      }
      chunks.push(chunk);
    }
  } finally {
    request.signal.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }

  const output = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

export async function readSpaceJsonBody(
  request: Request,
  maxBytes = DEFAULT_SPACE_JSON_LIMIT_BYTES,
): Promise<Readonly<Record<string, unknown>>> {
  try {
    requireJsonContentType(request);
  } catch {
    throw new InvalidRequest('Content-Type must be application/json');
  }

  const bytes = await readBoundedBytesWithSignal(request, maxBytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes) || '{}');
  } catch {
    throw new InvalidRequest('Request body must be valid JSON');
  }

  if (!isPlainJsonObject(parsed)) {
    throw new InvalidRequest('Request body must be a JSON object');
  }
  return parsed;
}

export function parseOptionalLimitParameter(
  rawValue: string | null,
  defaultLimit: number,
  minimumLimit: number,
  maximumLimit: number,
): number {
  if (rawValue === null) {
    return defaultLimit;
  }
  if (!/^\d+$/.test(rawValue)) {
    throw new InvalidRequest(
      `limit must be an integer between ${minimumLimit} and ${maximumLimit}`,
    );
  }
  const parsed = Number(rawValue);
  if (
    !Number.isSafeInteger(parsed) ||
    parsed < minimumLimit ||
    parsed > maximumLimit
  ) {
    throw new InvalidRequest(
      `limit must be an integer between ${minimumLimit} and ${maximumLimit}`,
    );
  }
  return parsed;
}

export function extractRequestClientIp(request: Request): string {
  const cfConnectingIp = request.headers.get('cf-connecting-ip');
  if (cfConnectingIp !== null && cfConnectingIp.trim().length > 0) {
    return cfConnectingIp.trim();
  }
  const forwardedFor = request.headers.get('x-forwarded-for');
  if (forwardedFor !== null && forwardedFor.trim().length > 0) {
    const firstIp = forwardedFor.split(',')[0]?.trim();
    if (firstIp) {
      return firstIp;
    }
  }
  return '127.0.0.1';
}

export function withPrivateNoStoreHeaders(
  response: Response,
  requestId?: string,
): Response {
  const headers = new Headers(response.headers);
  headers.set('Cache-Control', 'private, no-store');
  headers.set('Vary', 'Authorization');
  if (requestId) {
    headers.set('X-Request-ID', requestId);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonOkResponse(
  body: unknown,
  requestId?: string,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
    Vary: 'Authorization',
    ...extraHeaders,
  });
  if (requestId) {
    headers.set('X-Request-ID', requestId);
  }
  return new Response(JSON.stringify(body), { status: 200, headers });
}

export function emptyOkResponse(
  requestId?: string,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers = new Headers({
    'Cache-Control': 'private, no-store',
    Vary: 'Authorization',
    ...extraHeaders,
  });
  if (requestId) {
    headers.set('X-Request-ID', requestId);
  }
  return new Response(null, { status: 200, headers });
}
