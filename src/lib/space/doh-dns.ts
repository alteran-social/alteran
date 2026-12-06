import { isBlockedIpAddress, normalizeHostname } from './ip-address';

const CLOUDFLARE_DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const MAX_DOH_RESPONSE_BYTES = 64 * 1024;
const DNS_CACHE_MAX_ENTRIES = 512;
const DNS_CACHE_MIN_TTL_MS = 60_000;
const DNS_CACHE_MAX_TTL_MS = 300_000;
const DNS_TXT_LABEL_PATTERN = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/;

type DnsCacheEntry = {
  readonly addresses: readonly string[];
  readonly expiresAtMs: number;
};

type DohAnswerRecord = {
  readonly type?: unknown;
  readonly TTL?: unknown;
  readonly data?: unknown;
};

type DohResponsePayload = {
  readonly Status?: unknown;
  readonly TC?: unknown;
  readonly Answer?: unknown;
};

const publicDnsAddressCache = new Map<string, DnsCacheEntry>();

function readCachedDnsAddresses(hostname: string): readonly string[] | null {
  const entry = publicDnsAddressCache.get(hostname);
  if (!entry) return null;
  if (entry.expiresAtMs <= Date.now()) {
    publicDnsAddressCache.delete(hostname);
    return null;
  }
  publicDnsAddressCache.delete(hostname);
  publicDnsAddressCache.set(hostname, entry);
  return entry.addresses;
}

function writeCachedDnsAddresses(
  hostname: string,
  addresses: readonly string[],
  ttlMs: number,
): void {
  if (addresses.length === 0) return;
  if (
    !publicDnsAddressCache.has(hostname) &&
    publicDnsAddressCache.size >= DNS_CACHE_MAX_ENTRIES
  ) {
    const oldestKey = publicDnsAddressCache.keys().next().value;
    if (oldestKey !== undefined) publicDnsAddressCache.delete(oldestKey);
  }
  publicDnsAddressCache.delete(hostname);
  publicDnsAddressCache.set(hostname, {
    addresses,
    expiresAtMs: Date.now() + ttlMs,
  });
}

export function resetDnsAddressCacheForTests(): void {
  publicDnsAddressCache.clear();
}

export function isRedirectResponse(response: Response): boolean {
  return (
    response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400)
  );
}

export async function cancelResponseBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Response stream was already consumed, closed, or aborted.
  }
}

export async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  label: string,
): Promise<Uint8Array> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      await cancelResponseBody(response);
      throw new Error(`${label} response too large`);
    }
  }

  if (!response.body) {
    const buffer = new Uint8Array(await response.arrayBuffer());
    if (buffer.byteLength > maxBytes) {
      throw new Error(`${label} response too large`);
    }
    return buffer;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // Stream already closed during size-limit abort.
        }
        throw new Error(`${label} response too large`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function queryDohJson(
  hostname: string,
  recordType: 'A' | 'AAAA' | 'TXT',
  signal: AbortSignal | undefined,
  fetchImplementation: typeof fetch,
): Promise<readonly DohAnswerRecord[]> {
  const queryUrl = new URL(CLOUDFLARE_DOH_ENDPOINT);
  queryUrl.searchParams.set('name', hostname);
  queryUrl.searchParams.set('type', recordType);

  // Cloudflare Workers fetch rejects redirect: 'error' at runtime; use 'manual'
  // and explicitly fail closed on any 3xx / opaqueredirect response.
  const response = await fetchImplementation(queryUrl.toString(), {
    method: 'GET',
    headers: { accept: 'application/dns-json' },
    redirect: 'manual',
    ...(signal ? { signal } : {}),
  });

  if (isRedirectResponse(response) || response.status !== 200) {
    await cancelResponseBody(response);
    throw new Error(`DNS lookup failed with HTTP ${response.status}`);
  }

  const bytes = await readBoundedResponseBytes(response, MAX_DOH_RESPONSE_BYTES, 'DoH');
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error('DNS lookup returned invalid JSON');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('DNS lookup returned malformed payload');
  }

  const payload = parsed as DohResponsePayload;
  if (payload.TC === true) {
    throw new Error('DNS lookup returned truncated response');
  }
  if (payload.Status !== undefined) {
    if (typeof payload.Status !== 'number' || payload.Status !== 0) {
      throw new Error(`DNS lookup returned error status ${String(payload.Status)}`);
    }
  } else if (!Array.isArray(payload.Answer)) {
    throw new Error('DNS lookup missing status and answer');
  }

  if (payload.Answer === undefined) return [];
  if (!Array.isArray(payload.Answer)) {
    throw new Error('DNS lookup returned non-array answers');
  }

  return payload.Answer.filter(
    (entry): entry is DohAnswerRecord =>
      entry !== null && typeof entry === 'object' && !Array.isArray(entry),
  );
}

function clampDnsTtlMs(minTtlSeconds: number | null): number {
  if (minTtlSeconds === null || !Number.isFinite(minTtlSeconds)) {
    return DNS_CACHE_MIN_TTL_MS;
  }
  const rawMs = Math.floor(minTtlSeconds * 1000);
  return Math.min(DNS_CACHE_MAX_TTL_MS, Math.max(DNS_CACHE_MIN_TTL_MS, rawMs));
}

export async function resolvePublicDnsAddresses(
  hostname: string,
  signal?: AbortSignal,
  fetchImplementation: typeof fetch = fetch,
): Promise<readonly string[]> {
  const normalized = normalizeHostname(hostname);
  if (normalized === null) {
    throw new Error(`Invalid hostname for DNS lookup: ${hostname}`);
  }

  const cached = readCachedDnsAddresses(normalized);
  if (cached !== null) return cached;

  const [ipv4Answers, ipv6Answers] = await Promise.all([
    queryDohJson(normalized, 'A', signal, fetchImplementation),
    queryDohJson(normalized, 'AAAA', signal, fetchImplementation),
  ]);

  const addresses: string[] = [];
  const seen = new Set<string>();
  let minTtlSeconds: number | null = null;

  for (const answer of [...ipv4Answers, ...ipv6Answers]) {
    if ((answer.type === 1 || answer.type === 28) && typeof answer.data === 'string') {
      const candidate = answer.data.trim();
      if (isBlockedIpAddress(candidate)) {
        throw new Error(`${normalized} resolves to blocked address`);
      }
      if (!seen.has(candidate)) {
        seen.add(candidate);
        addresses.push(candidate);
      }
      if (typeof answer.TTL === 'number' && Number.isFinite(answer.TTL)) {
        minTtlSeconds =
          minTtlSeconds === null ? answer.TTL : Math.min(minTtlSeconds, answer.TTL);
      }
    }
  }

  if (addresses.length > 0) {
    writeCachedDnsAddresses(normalized, addresses, clampDnsTtlMs(minTtlSeconds));
  }

  return addresses;
}

function decodeDnsTxtData(rawData: string): string {
  const trimmed = rawData.trim();
  if (!trimmed.startsWith('"')) return trimmed;

  let result = '';
  let insideQuotes = false;
  let escaping = false;
  for (let index = 0; index < trimmed.length; index += 1) {
    const character = trimmed[index];
    if (character === undefined) break;
    if (!insideQuotes) {
      if (character === '"') insideQuotes = true;
      continue;
    }
    if (escaping) {
      result += character;
      escaping = false;
      continue;
    }
    if (character === '\\') {
      escaping = true;
      continue;
    }
    if (character === '"') {
      insideQuotes = false;
      continue;
    }
    result += character;
  }
  return result;
}

export async function resolveDnsTxtRecords(
  hostname: string,
  signal?: AbortSignal,
  fetchImplementation: typeof fetch = fetch,
): Promise<readonly string[]> {
  const normalized = normalizeHostname(hostname);
  if (normalized === null) {
    throw new Error(`Invalid hostname for TXT lookup: ${hostname}`);
  }
  const labels = normalized.split('.');
  if (labels.length < 2 || labels.some((label) => !DNS_TXT_LABEL_PATTERN.test(label))) {
    throw new Error(`Invalid hostname for TXT lookup: ${hostname}`);
  }

  const answers = await queryDohJson(normalized, 'TXT', signal, fetchImplementation);
  const records: string[] = [];
  for (const answer of answers) {
    if (answer.type === 16 && typeof answer.data === 'string') {
      records.push(decodeDnsTxtData(answer.data));
    }
  }
  return records;
}
