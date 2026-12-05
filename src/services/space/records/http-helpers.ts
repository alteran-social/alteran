import {
  type DidString,
  type NsidString,
  type RecordKeyString,
  type SpaceRef,
  isValidDid,
  isValidNsid,
  isValidRecordKey,
  isValidTid,
} from '@atproto/syntax';
import type { PdsLocals } from '../../../env';
import { InvalidRequest, PayloadTooLarge } from '../../../lib/errors';
import type { SpaceAuthPrincipal } from '../../../lib/space/http-auth';
import { parseSpaceRef } from '../../../lib/space/uri';

export const SPACE_JSON_LIMIT_BYTES = 1_048_576;
const SMALL_SPACE_JSON_LIMIT_BYTES = 65_536;

export function extractPdsLocals(locals: unknown): PdsLocals {
  return locals as PdsLocals;
}

export function isPlainObject(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function isSpaceOwner(
  principal: SpaceAuthPrincipal,
  repoDid: DidString,
): boolean {
  return principal.tag !== 'spaceCredential' && principal.did === repoDid;
}

export async function readSpaceJsonBody(
  request: Request,
  maxBytes = SPACE_JSON_LIMIT_BYTES,
): Promise<Readonly<Record<string, unknown>>> {
  const rawContentType = request.headers.get('content-type') ?? '';
  const mediaType = rawContentType.split(';', 1)[0]?.trim().toLowerCase();
  if (mediaType !== 'application/json') {
    throw new InvalidRequest('Content-Type must be application/json');
  }

  const rawContentLength = request.headers.get('content-length');
  if (rawContentLength !== null) {
    const parsedLength = Number(rawContentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      throw new PayloadTooLarge('Request body exceeds maximum size');
    }
  }

  if (!request.body) {
    throw new InvalidRequest('Request body is required');
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      request.signal.throwIfAborted();
      const step = await reader.read();
      if (step.done) {
        break;
      }
      const chunk =
        step.value instanceof Uint8Array
          ? step.value
          : new Uint8Array(step.value);
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLarge('Request body exceeds maximum size');
      }
      chunks.push(chunk);
    }
  } finally {
    reader.releaseLock();
  }

  const buffer = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    buffer.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let parsed: unknown;
  try {
    const text = new TextDecoder().decode(buffer);
    parsed = JSON.parse(text);
  } catch {
    throw new InvalidRequest('Request body must be valid JSON');
  }

  if (!isPlainObject(parsed)) {
    throw new InvalidRequest('Request body must be a JSON object');
  }
  return parsed;
}

export function readSmallSpaceJsonBody(
  request: Request,
): Promise<Readonly<Record<string, unknown>>> {
  return readSpaceJsonBody(request, SMALL_SPACE_JSON_LIMIT_BYTES);
}

export function requireBodySpaceRef(
  body: Readonly<Record<string, unknown>>,
  fieldName = 'space',
): SpaceRef {
  return parseSpaceRef(body[fieldName]);
}

export function requireBodyDid(
  body: Readonly<Record<string, unknown>>,
  fieldName = 'repo',
): DidString {
  const value = body[fieldName];
  if (typeof value !== 'string' || !isValidDid(value)) {
    throw new InvalidRequest(`${fieldName} must be a valid DID`);
  }
  return value;
}

export function requireBodyNsid(
  body: Readonly<Record<string, unknown>>,
  fieldName = 'collection',
): NsidString {
  const value = body[fieldName];
  if (typeof value !== 'string' || !isValidNsid(value)) {
    throw new InvalidRequest(`${fieldName} must be a valid NSID`);
  }
  return value;
}

export function requireBodyRecordKey(
  body: Readonly<Record<string, unknown>>,
  fieldName = 'rkey',
): RecordKeyString {
  const value = body[fieldName];
  if (typeof value !== 'string' || !isValidRecordKey(value)) {
    throw new InvalidRequest(`${fieldName} must be a valid record key`);
  }
  return value;
}

export function optionalBodyRecordKey(
  body: Readonly<Record<string, unknown>>,
  fieldName = 'rkey',
): RecordKeyString | undefined {
  const value = body[fieldName];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string' || !isValidRecordKey(value)) {
    throw new InvalidRequest(`${fieldName} must be a valid record key`);
  }
  return value;
}

export function optionalBodyBoolean(
  body: Readonly<Record<string, unknown>>,
  fieldName: string,
): boolean | undefined {
  const value = body[fieldName];
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'boolean') {
    throw new InvalidRequest(`${fieldName} must be a boolean`);
  }
  return value;
}

export function requireQuerySpaceRef(url: URL, name = 'space'): SpaceRef {
  const value = url.searchParams.get(name);
  if (value === null) {
    throw new InvalidRequest(`${name} parameter is required`);
  }
  return parseSpaceRef(value);
}

export function requireQueryDid(url: URL, name = 'repo'): DidString {
  const value = url.searchParams.get(name);
  if (value === null || !isValidDid(value)) {
    throw new InvalidRequest(`${name} must be a valid DID`);
  }
  return value;
}

export function optionalQueryDid(url: URL, name: string): DidString | undefined {
  const value = url.searchParams.get(name);
  if (value === null) {
    return undefined;
  }
  if (!isValidDid(value)) {
    throw new InvalidRequest(`${name} must be a valid DID`);
  }
  return value;
}

export function requireQueryNsid(url: URL, name = 'collection'): NsidString {
  const value = url.searchParams.get(name);
  if (value === null || !isValidNsid(value)) {
    throw new InvalidRequest(`${name} must be a valid NSID`);
  }
  return value;
}

export function optionalQueryNsid(url: URL, name: string): NsidString | undefined {
  const value = url.searchParams.get(name);
  if (value === null) {
    return undefined;
  }
  if (!isValidNsid(value)) {
    throw new InvalidRequest(`${name} must be a valid NSID`);
  }
  return value;
}

export function requireQueryRecordKey(url: URL, name = 'rkey'): RecordKeyString {
  const value = url.searchParams.get(name);
  if (value === null || !isValidRecordKey(value)) {
    throw new InvalidRequest(`${name} must be a valid record key`);
  }
  return value;
}

export function optionalQueryTid(url: URL, name: string): string | undefined {
  const value = url.searchParams.get(name);
  if (value === null) {
    return undefined;
  }
  if (!isValidTid(value)) {
    throw new InvalidRequest(`${name} must be a valid TID`);
  }
  return value;
}

export function optionalQueryString(url: URL, name: string): string | undefined {
  const value = url.searchParams.get(name);
  return value === null ? undefined : value;
}

export function parseQueryBoolean(
  url: URL,
  name: string,
  defaultValue = false,
): boolean {
  const raw = url.searchParams.get(name);
  if (raw === null) {
    return defaultValue;
  }
  if (raw === 'true' || raw === '1') {
    return true;
  }
  if (raw === 'false' || raw === '0') {
    return false;
  }
  throw new InvalidRequest(`${name} must be a boolean`);
}

export function parseQueryLimit(
  url: URL,
  bounds: { readonly min: number; readonly max: number; readonly defaultValue: number },
): number {
  const raw = url.searchParams.get('limit');
  if (raw === null) {
    return bounds.defaultValue;
  }
  if (!/^-?\d+$/.test(raw)) {
    throw new InvalidRequest('limit must be an integer');
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < bounds.min || parsed > bounds.max) {
    throw new InvalidRequest(
      `limit must be between ${bounds.min} and ${bounds.max}`,
    );
  }
  return parsed;
}

export function spaceJsonResponse(
  body: unknown,
  options?: {
    readonly status?: number;
    readonly headers?: Readonly<Record<string, string>>;
    readonly requestId?: string;
  },
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
    Vary: 'Authorization',
  });
  if (options?.headers) {
    for (const [key, value] of Object.entries(options.headers)) {
      headers.set(key, value);
    }
  }
  if (options?.requestId) {
    headers.set('X-Request-ID', options.requestId);
  }
  return new Response(JSON.stringify(body), {
    status: options?.status ?? 200,
    headers,
  });
}

export async function buildAbortableR2ResponseBody(
  object: {
    readonly body: unknown;
    arrayBuffer(): Promise<ArrayBuffer>;
  },
  signal: AbortSignal,
): Promise<BodyInit> {
  signal.throwIfAborted();
  try {
    const source = object.body as ReadableStream<Uint8Array>;
    const reader = source.getReader();
    return new ReadableStream<Uint8Array>({
      start(controller) {
        if (signal.aborted) {
          controller.error(signal.reason ?? new DOMException('Aborted', 'AbortError'));
          void reader.cancel().catch(() => {
            // Ignore cancel failures during abort cleanup.
          });
          return;
        }
        signal.addEventListener(
          'abort',
          () => {
            try {
              controller.error(signal.reason ?? new DOMException('Aborted', 'AbortError'));
            } catch {
              // Controller may already be closed.
            }
            void reader.cancel().catch(() => {
              // Ignore cancel failures during abort cleanup.
            });
          },
          { once: true },
        );
      },
      async pull(controller) {
        try {
          signal.throwIfAborted();
          const step = await reader.read();
          if (step.done) {
            controller.close();
            return;
          }
          controller.enqueue(new Uint8Array(step.value));
        } catch (error) {
          controller.error(error);
        }
      },
      cancel(reason) {
        return reader.cancel(reason);
      },
    });
  } catch (error) {
    // Miniflare exposes R2 bodies via a workerd object that cannot be cloned
    // across the worker boundary; fall back to a buffered read in local tests.
    if (error instanceof Error && error.message.includes('can not be cloned')) {
      const arrayBuffer = await object.arrayBuffer();
      signal.throwIfAborted();
      return arrayBuffer;
    }
    throw error;
  }
}
