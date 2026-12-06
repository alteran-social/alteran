import type { Env } from '../../env';
import { resolveSecret } from '../secrets';
import {
  cancelResponseBody,
  isRedirectResponse,
  readBoundedResponseBytes,
  resetDnsAddressCacheForTests,
  resolveDnsTxtRecords,
  resolvePublicDnsAddresses,
} from './doh-dns';
import { isBlockedExternalHostname, normalizeHostname } from './ip-address';

export { resolveDnsTxtRecords, resolvePublicDnsAddresses };

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;

export type SafeFetchOptions = {
  readonly method?: 'GET' | 'POST';
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Uint8Array;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly environment?: Env;
  readonly allowSelfOrigin?: boolean;
  readonly fetchImplementation?: typeof fetch;
};

export function resetSafeClientCachesForTests(): void {
  resetDnsAddressCacheForTests();
}

function extractConfiguredHostname(rawValue: string | undefined): string | null {
  if (!rawValue) return null;
  const trimmed = rawValue.trim();
  if (trimmed.length === 0) return null;
  if (trimmed.includes('://')) {
    try {
      return normalizeHostname(new URL(trimmed).hostname);
    } catch {
      return null;
    }
  }
  const hostWithoutPort = trimmed.split('/')[0]?.split(':')[0] ?? '';
  return normalizeHostname(hostWithoutPort);
}

function extractDidWebHostname(rawDid: string | undefined): string | null {
  if (!rawDid) return null;
  const trimmed = rawDid.trim();
  if (!trimmed.startsWith('did:web:')) return null;
  const hostSegment = trimmed.slice('did:web:'.length).split(':')[0] ?? '';
  if (hostSegment.length === 0) return null;
  try {
    const decoded = decodeURIComponent(hostSegment);
    return extractConfiguredHostname(decoded);
  } catch {
    return null;
  }
}

function collectSyncSelfHostnames(environment: Env | undefined): ReadonlySet<string> {
  const hosts = new Set<string>();
  if (!environment) return hosts;
  const configuredHostname = extractConfiguredHostname(environment.PDS_HOSTNAME);
  if (configuredHostname !== null) hosts.add(configuredHostname);
  if (typeof environment.PDS_HANDLE === 'string') {
    const configuredHandle = extractConfiguredHostname(environment.PDS_HANDLE);
    if (configuredHandle !== null) hosts.add(configuredHandle);
  }
  if (typeof environment.PDS_DID === 'string') {
    const didWebHost = extractDidWebHostname(environment.PDS_DID);
    if (didWebHost !== null) hosts.add(didWebHost);
  }
  return hosts;
}

async function collectAsyncSelfHostnames(
  environment: Env | undefined,
): Promise<ReadonlySet<string>> {
  const hosts = new Set<string>(collectSyncSelfHostnames(environment));
  if (!environment) return hosts;
  const [resolvedHandle, resolvedDid] = await Promise.all([
    resolveSecret(environment.PDS_HANDLE),
    resolveSecret(environment.PDS_DID),
  ]);
  const configuredHandle = extractConfiguredHostname(resolvedHandle);
  if (configuredHandle !== null) hosts.add(configuredHandle);
  const didWebHost = extractDidWebHostname(resolvedDid);
  if (didWebHost !== null) hosts.add(didWebHost);
  return hosts;
}

export function isSafeExternalUrlWithPolicy(
  rawUrl: string,
  environment?: Env,
  options?: {
    readonly allowSelfOrigin?: boolean;
    readonly allowExampleTld?: boolean;
  },
): boolean {
  if (
    rawUrl.length === 0 ||
    rawUrl.trim() !== rawUrl ||
    CONTROL_CHAR_PATTERN.test(rawUrl)
  ) {
    return false;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsedUrl.protocol !== 'https:') return false;
  if (parsedUrl.username || parsedUrl.password || parsedUrl.hash) return false;
  if (parsedUrl.port && parsedUrl.port !== '443') return false;

  if (
    isBlockedExternalHostname(parsedUrl.hostname, {
      allowExampleTld: options?.allowExampleTld,
    })
  ) {
    return false;
  }

  if (!options?.allowSelfOrigin) {
    const normalized = normalizeHostname(parsedUrl.hostname);
    const selfHosts = collectSyncSelfHostnames(environment);
    if (normalized !== null && selfHosts.has(normalized)) {
      return false;
    }
  }

  return true;
}

export function isSafeExternalUrl(
  rawUrl: string,
  environment?: Env,
  options?: { readonly allowSelfOrigin?: boolean },
): boolean {
  return isSafeExternalUrlWithPolicy(rawUrl, environment, options);
}

export function isSafeXrpcBaseUrl(
  rawUrl: string,
  environment?: Env,
  options?: { readonly allowSelfOrigin?: boolean },
): boolean {
  if (!isSafeExternalUrl(rawUrl, environment, options)) return false;
  if (rawUrl.includes('?') || rawUrl.includes('#')) return false;
  try {
    const parsedUrl = new URL(rawUrl);
    return parsedUrl.pathname === '/' && parsedUrl.search === '';
  } catch {
    return false;
  }
}

function createTimedSignal(
  parentSignal: AbortSignal | undefined,
  timeoutMs: number,
): { readonly signal: AbortSignal; readonly cleanup: () => void } {
  const controller = new AbortController();
  const onParentAbort = (): void => {
    controller.abort(parentSignal?.reason);
  };

  if (parentSignal) {
    if (parentSignal.aborted) {
      controller.abort(parentSignal.reason);
    } else {
      parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }
  }

  const timerId = setTimeout(() => {
    controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));
  }, timeoutMs);

  return {
    signal: controller.signal,
    cleanup(): void {
      clearTimeout(timerId);
      if (parentSignal) {
        parentSignal.removeEventListener('abort', onParentAbort);
      }
    },
  };
}

function toFetchBody(body: string | Uint8Array | undefined): BodyInit | undefined {
  if (body === undefined || typeof body === 'string') return body;
  const copy = new Uint8Array(body.byteLength);
  copy.set(body);
  return copy;
}

export async function safeFetchBytesWithPolicy(
  url: string,
  options: SafeFetchOptions & {
    readonly allowExampleTld?: boolean;
    readonly label?: string;
  } = {},
): Promise<{
  readonly status: number;
  readonly headers: Headers;
  readonly bytes: Uint8Array;
}> {
  const label = options.label ?? 'External request';
  if (
    !isSafeExternalUrlWithPolicy(url, options.environment, {
      allowSelfOrigin: options.allowSelfOrigin,
      allowExampleTld: options.allowExampleTld,
    })
  ) {
    throw new Error(`${label} URL is not safe to fetch`);
  }

  const parsedUrl = new URL(url);
  if (!options.allowSelfOrigin && options.environment) {
    const normalized = normalizeHostname(parsedUrl.hostname);
    const selfHosts = await collectAsyncSelfHostnames(options.environment);
    if (normalized !== null && selfHosts.has(normalized)) {
      throw new Error(`${label} URL targets local PDS host`);
    }
  }

  const fetchImplementation = options.fetchImplementation ?? fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const { signal, cleanup } = createTimedSignal(options.signal, timeoutMs);

  try {
    const addresses = await resolvePublicDnsAddresses(
      parsedUrl.hostname,
      signal,
      fetchImplementation,
    );
    if (addresses.length === 0) {
      throw new Error(`${label} hostname has no public address records`);
    }

    // Cloudflare Workers fetch rejects redirect: 'error' at runtime; use 'manual'
    // and refuse any 3xx / opaqueredirect response after cancelling its body.
    const response = await fetchImplementation(url, {
      method: options.method ?? 'GET',
      headers: new Headers(options.headers),
      body: toFetchBody(options.body),
      signal,
      redirect: 'manual',
    });

    if (isRedirectResponse(response)) {
      await cancelResponseBody(response);
      const redirectError = new Error(
        `${label} fetch failed: redirected (status ${response.status})`,
      );
      Object.assign(redirectError, {
        metadataStatus: response.status,
        metadataContentType: response.headers.get('content-type'),
        metadataRedirected: true,
      });
      throw redirectError;
    }

    const bytes = await readBoundedResponseBytes(response, maxResponseBytes, label);
    return {
      status: response.status,
      headers: response.headers,
      bytes,
    };
  } finally {
    cleanup();
  }
}

export async function safeFetchBytes(
  url: string,
  options?: SafeFetchOptions,
): Promise<{
  readonly status: number;
  readonly headers: Headers;
  readonly bytes: Uint8Array;
}> {
  return safeFetchBytesWithPolicy(url, options);
}

export async function safeFetchJson<T = unknown>(
  url: string,
  options?: SafeFetchOptions,
): Promise<{
  readonly status: number;
  readonly headers: Headers;
  readonly data: T;
}> {
  const existingHeaders = options?.headers ?? {};
  const hasAcceptHeader = Object.keys(existingHeaders).some(
    (headerName) => headerName.toLowerCase() === 'accept',
  );
  const headers: Record<string, string> = hasAcceptHeader
    ? { ...existingHeaders }
    : { accept: 'application/json', ...existingHeaders };

  const result = await safeFetchBytes(url, {
    ...options,
    headers,
  });

  if (result.status < 200 || result.status >= 300) {
    const httpError = new Error(`External request fetch failed: ${result.status}`);
    Object.assign(httpError, {
      status: result.status,
      metadataStatus: result.status,
      metadataContentType: result.headers.get('content-type'),
      metadataRedirected: false,
    });
    throw httpError;
  }

  const contentType = result.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('json')) {
    const contentTypeError = new Error('External request must be JSON');
    Object.assign(contentTypeError, {
      status: result.status,
      metadataStatus: result.status,
      metadataContentType: contentType,
      metadataRedirected: false,
    });
    throw contentTypeError;
  }

  const decodedText = new TextDecoder().decode(result.bytes);
  const data = JSON.parse(decodedText || '{}') as T;
  return {
    status: result.status,
    headers: result.headers,
    data,
  };
}
