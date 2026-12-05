import type { Env } from '../../env';
import { isBlockedExternalHostname } from '../space/ip-address';
import {
  isSafeExternalUrlWithPolicy,
  safeFetchBytesWithPolicy,
} from '../space/safe-client';

const MAX_CLIENT_JSON_BYTES = 128 * 1024;
const OAUTH_FETCH_TIMEOUT_MS = 3_000;

export function isBlockedHost(hostname: string): boolean {
  return isBlockedExternalHostname(hostname, { allowExampleTld: true });
}

export function isSafeFetchUrl(rawUrl: string): boolean {
  return isSafeExternalUrlWithPolicy(rawUrl, undefined, {
    allowExampleTld: true,
  });
}

export async function safeFetchJson(
  environment: Env,
  url: string,
  label: string,
): Promise<unknown> {
  const result = await safeFetchBytesWithPolicy(url, {
    environment,
    allowExampleTld: true,
    label,
    timeoutMs: OAUTH_FETCH_TIMEOUT_MS,
    maxResponseBytes: MAX_CLIENT_JSON_BYTES,
    headers: { accept: 'application/json' },
  });

  if (result.status < 200 || result.status >= 300) {
    const httpError = new Error(`${label} fetch failed: ${result.status}`);
    Object.assign(httpError, {
      metadataStatus: result.status,
      metadataContentType: result.headers.get('content-type'),
      metadataRedirected: false,
    });
    throw httpError;
  }

  const contentType = result.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('json')) {
    const contentTypeError = new Error(`${label} must be JSON`);
    Object.assign(contentTypeError, {
      metadataStatus: result.status,
      metadataContentType: contentType,
      metadataRedirected: false,
    });
    throw contentTypeError;
  }

  const text = new TextDecoder().decode(result.bytes);
  return JSON.parse(text || '{}') as unknown;
}
