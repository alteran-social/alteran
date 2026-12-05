import type { Env } from '../../env';
import { InvalidProxyHeader, UpstreamProxyFailure } from '../errors';
import {
  buildDidDocumentFetchUrl,
  resolveDidDocument as resolveSpaceDidDocument,
} from '../space/did-resolution';
import { isSafeExternalUrlWithPolicy } from '../space/safe-client';
import type { ProxyTarget, ServiceConfig, ServiceId } from './types';

type DidService = {
  readonly id?: unknown;
  readonly serviceEndpoint?: unknown;
};

type DidDocument = {
  readonly id?: unknown;
  readonly service?: unknown;
};

// The cache key is derived from a user-supplied `atproto-proxy` header. Without
// bounds, a noisy or hostile client can grow this map without limit. Cap the
// entry count and expire entries after a fixed TTL so memory stays predictable
// across long-lived isolates.
const CACHE_MAX = 1024;
const CACHE_TTL_MS = 10 * 60 * 1000;

type CacheEntry = {
  readonly doc: Promise<DidDocument>;
  readonly expiresAt: number;
};
const didDocumentCache = new Map<string, CacheEntry>();

let clock: () => number = () => Date.now();
let fetchOverride: ((did: string) => Promise<DidDocument>) | null = null;

function getCached(did: string): Promise<DidDocument> | null {
  const entry = didDocumentCache.get(did);
  if (!entry) return null;
  if (entry.expiresAt <= clock()) {
    didDocumentCache.delete(did);
    return null;
  }
  // Re-insert to mark as most recently used. Map preserves insertion order, so
  // the oldest entry is whatever keys().next() returns when we evict.
  didDocumentCache.delete(did);
  didDocumentCache.set(did, entry);
  return entry.doc;
}

function setCached(did: string, doc: Promise<DidDocument>): void {
  if (didDocumentCache.size >= CACHE_MAX) {
    const oldest = didDocumentCache.keys().next().value;
    if (oldest !== undefined) didDocumentCache.delete(oldest);
  }
  didDocumentCache.set(did, { doc, expiresAt: clock() + CACHE_TTL_MS });
}

export function parseProxyHeader(header: string): { did: string; serviceId: string } {
  const value = header.trim();
  const hashIndex = value.indexOf('#');

  if (hashIndex <= 0 || hashIndex === value.length - 1) {
    throw new InvalidProxyHeader('invalid format');
  }

  if (value.indexOf('#', hashIndex + 1) !== -1) {
    throw new InvalidProxyHeader('invalid format');
  }

  const did = value.slice(0, hashIndex);
  const serviceId = value.slice(hashIndex);

  if (!did.startsWith('did:')) {
    throw new InvalidProxyHeader('invalid DID');
  }

  if (!serviceId.startsWith('#')) {
    throw new InvalidProxyHeader('invalid service id');
  }

  if (value.includes(' ')) {
    throw new InvalidProxyHeader('invalid format');
  }

  return { did, serviceId };
}

export async function resolveProxyTargetWithRegistry(
  environment: Env,
  proxyHeader: string,
  registry: Record<ServiceId, ServiceConfig>,
): Promise<ProxyTarget> {
  const { did, serviceId } = parseProxyHeader(proxyHeader);

  const trimmedServiceId = serviceId.startsWith('#') ? serviceId.slice(1) : serviceId;
  const known = registry[trimmedServiceId as ServiceId];
  if (known && did === known.did) {
    return { did, url: known.url };
  }

  const didDoc = await resolveDidDocument(environment, did);
  const endpoint = getServiceEndpointFromDidDoc(didDoc, serviceId);
  if (!endpoint) {
    throw new InvalidProxyHeader('service id not found in DID document');
  }
  if (!isSafeExternalUrlWithPolicy(endpoint, environment, { allowExampleTld: true })) {
    throw new InvalidProxyHeader('service endpoint URL is not safe');
  }
  return { did, url: endpoint };
}

async function resolveDidDocument(environment: Env, did: string): Promise<DidDocument> {
  const existing = getCached(did);
  if (existing) return existing;

  const loader = fetchDidDocument(environment, did).catch((error) => {
    didDocumentCache.delete(did);
    throw error;
  });

  setCached(did, loader);
  return loader;
}

async function fetchDidDocument(environment: Env, did: string): Promise<DidDocument> {
  if (fetchOverride) return fetchOverride(did);

  if (!did.startsWith('did:web:') && !did.startsWith('did:plc:')) {
    throw new InvalidProxyHeader('unsupported DID method');
  }

  const targetUrl = buildDidDocumentFetchUrl(did, environment);
  if (targetUrl === null) {
    throw new InvalidProxyHeader('invalid DID document URL');
  }

  const resolved = await resolveSpaceDidDocument(did, {
    environment,
    forceRefresh: true,
  });
  if (resolved === null) {
    throw new UpstreamProxyFailure('failed to resolve DID document');
  }

  const services: DidService[] = Object.entries(resolved.services).map(
    ([fragment, service]) => ({
      id: `#${fragment}`,
      serviceEndpoint: service.serviceEndpoint,
    }),
  );

  return {
    id: resolved.id,
    service: services,
  };
}

function getServiceEndpointFromDidDoc(didDoc: DidDocument, serviceId: string): string | null {
  if (!didDoc || typeof didDoc !== 'object') return null;
  const services = Array.isArray(didDoc.service) ? (didDoc.service as DidService[]) : [];
  if (!services.length) return null;

  const targets = new Set<string>([serviceId]);
  const docId = typeof didDoc.id === 'string' ? didDoc.id : undefined;
  if (docId && !serviceId.startsWith(docId)) {
    targets.add(`${docId}${serviceId}`);
  }

  for (const service of services) {
    if (!service || typeof service !== 'object') continue;
    const id = typeof service.id === 'string' ? service.id : undefined;
    if (!id || !targets.has(id)) continue;

    const endpoint = extractServiceEndpoint(service);
    if (endpoint) return endpoint;
  }

  return null;
}

function extractServiceEndpoint(service: DidService): string | null {
  const endpoint = service.serviceEndpoint;
  if (typeof endpoint === 'string') return endpoint;
  if (endpoint && typeof endpoint === 'object') {
    const objectValue = endpoint as { uri?: unknown; urls?: unknown };
    if (typeof objectValue.uri === 'string') return objectValue.uri;
    if (Array.isArray(objectValue.urls)) {
      const first = objectValue.urls.find((value: unknown) => typeof value === 'string');
      if (typeof first === 'string') return first;
    }
  }
  return null;
}

// Test seam — exercised only by tests/did-resolver-cache.test.ts. Production
// code does not import this object.
export const __testHooks = {
  reset(): void {
    didDocumentCache.clear();
    clock = () => Date.now();
    fetchOverride = null;
  },
  setClock(fn: () => number): void {
    clock = fn;
  },
  setFetcher(fn: (did: string) => Promise<DidDocument>): void {
    fetchOverride = fn;
  },
  cacheSize(): number {
    return didDocumentCache.size;
  },
  async resolve(did: string): Promise<DidDocument> {
    return resolveDidDocument({} as Env, did);
  },
};
