import { formatDidVerificationMethod } from '@atproto/crypto';
import { isValidHandle } from '@atproto/syntax';
import type { Env } from '../../env';
import { isBlockedExternalHostname } from './ip-address';
import {
  isSafeExternalUrl,
  resolveDnsTxtRecords,
  safeFetchBytes,
} from './safe-client';

const DID_PLC_PATTERN = /^did:plc:[a-z2-7]{24}$/;
const UNSAFE_DID_WEB_HOST_PATTERN = /[:%/\\@?#\s]/;
const DID_CACHE_MAX_ENTRIES = 1024;
const DID_CACHE_TTL_MS = 10 * 60 * 1000;
const MAX_DID_DOCUMENT_BYTES = 256 * 1024;
const MAX_ATPROTO_DID_TEXT_BYTES = 4 * 1024;
const FORBIDDEN_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export type ResolvedDidService = {
  readonly type: string;
  readonly serviceEndpoint: string;
};

export type ResolvedDidDocument = {
  readonly id: string;
  readonly alsoKnownAs: readonly string[];
  readonly verificationMethods: Readonly<Record<string, string>>;
  readonly services: Readonly<Record<string, ResolvedDidService>>;
};

export type DidResolutionOptions = {
  readonly forceRefresh?: boolean;
  readonly signal?: AbortSignal;
  readonly environment?: Env;
  readonly fetchImplementation?: typeof fetch;
};

type DidCacheEntry = {
  readonly documentPromise: Promise<ResolvedDidDocument | null>;
  readonly expiresAtMs: number;
};

const resolvedDidCache = new Map<string, DidCacheEntry>();

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function readCachedDid(did: string): Promise<ResolvedDidDocument | null> | null {
  const entry = resolvedDidCache.get(did);
  if (!entry) {
    return null;
  }
  if (entry.expiresAtMs <= Date.now()) {
    resolvedDidCache.delete(did);
    return null;
  }
  resolvedDidCache.delete(did);
  resolvedDidCache.set(did, entry);
  return entry.documentPromise;
}

function writeCachedDid(
  did: string,
  documentPromise: Promise<ResolvedDidDocument | null>,
): void {
  if (
    !resolvedDidCache.has(did) &&
    resolvedDidCache.size >= DID_CACHE_MAX_ENTRIES
  ) {
    const oldestKey = resolvedDidCache.keys().next().value;
    if (oldestKey !== undefined) {
      resolvedDidCache.delete(oldestKey);
    }
  }
  resolvedDidCache.delete(did);
  resolvedDidCache.set(did, {
    documentPromise,
    expiresAtMs: Date.now() + DID_CACHE_TTL_MS,
  });
}

export function invalidateDidCache(did: string): void {
  resolvedDidCache.delete(did);
}

export function resetDidCacheForTests(): void {
  resolvedDidCache.clear();
}

export function buildDidDocumentFetchUrl(
  did: string,
  environment?: Env,
): string | null {
  if (DID_PLC_PATTERN.test(did)) {
    return `https://plc.directory/${did}`;
  }

  if (did.startsWith('did:web:')) {
    const hostname = did.slice('did:web:'.length);
    if (hostname.length === 0 || UNSAFE_DID_WEB_HOST_PATTERN.test(hostname)) {
      return null;
    }
    const candidateUrl = `https://${hostname}/.well-known/did.json`;
    return isSafeExternalUrl(candidateUrl, environment) ? candidateUrl : null;
  }

  return null;
}

function extractDocumentFragment(entryId: string, did: string): string | null {
  let fragment: string | null = null;
  if (entryId.startsWith('#')) {
    fragment = entryId.slice(1);
  } else if (entryId.startsWith(`${did}#`)) {
    fragment = entryId.slice(did.length + 1);
  }

  if (
    fragment === null ||
    fragment.length === 0 ||
    fragment.includes('#') ||
    FORBIDDEN_OBJECT_KEYS.has(fragment)
  ) {
    return null;
  }
  return fragment;
}

function extractServiceEndpointString(rawEndpoint: unknown): string | null {
  if (typeof rawEndpoint === 'string' && rawEndpoint.length > 0) {
    return rawEndpoint;
  }
  if (isPlainRecord(rawEndpoint)) {
    if (typeof rawEndpoint.uri === 'string' && rawEndpoint.uri.length > 0) {
      return rawEndpoint.uri;
    }
    if (Array.isArray(rawEndpoint.urls)) {
      const first = rawEndpoint.urls.find(
        (candidate): candidate is string =>
          typeof candidate === 'string' && candidate.length > 0,
      );
      if (first !== undefined) {
        return first;
      }
    }
  }
  return null;
}

function parseResolvedDidDocument(
  rawDocument: unknown,
  expectedDid: string,
): ResolvedDidDocument | null {
  if (!isPlainRecord(rawDocument) || rawDocument.id !== expectedDid) {
    return null;
  }

  const alsoKnownAs: string[] = [];
  if (Array.isArray(rawDocument.alsoKnownAs)) {
    for (const alias of rawDocument.alsoKnownAs) {
      if (typeof alias === 'string') {
        alsoKnownAs.push(alias);
      }
    }
  }

  const verificationMethods: Record<string, string> = Object.create(null);
  if (Array.isArray(rawDocument.verificationMethod)) {
    for (const entry of rawDocument.verificationMethod) {
      if (!isPlainRecord(entry)) {
        continue;
      }
      if (
        typeof entry.id !== 'string' ||
        entry.controller !== expectedDid ||
        typeof entry.type !== 'string' ||
        typeof entry.publicKeyMultibase !== 'string'
      ) {
        continue;
      }
      const fragment = extractDocumentFragment(entry.id, expectedDid);
      if (fragment === null || Object.hasOwn(verificationMethods, fragment)) {
        continue;
      }
      try {
        verificationMethods[fragment] = formatDidVerificationMethod({
          type: entry.type,
          publicKeyMultibase: entry.publicKeyMultibase,
        });
      } catch {
        // Skip unsupported or malformed verification method entries.
      }
    }
  }

  const services: Record<string, ResolvedDidService> = Object.create(null);
  if (Array.isArray(rawDocument.service)) {
    for (const entry of rawDocument.service) {
      if (!isPlainRecord(entry)) {
        continue;
      }
      if (typeof entry.id !== 'string' || typeof entry.type !== 'string') {
        continue;
      }
      const fragment = extractDocumentFragment(entry.id, expectedDid);
      const serviceEndpoint = extractServiceEndpointString(entry.serviceEndpoint);
      if (
        fragment === null ||
        serviceEndpoint === null ||
        Object.hasOwn(services, fragment)
      ) {
        continue;
      }
      services[fragment] = {
        type: entry.type,
        serviceEndpoint,
      };
    }
  }

  return {
    id: expectedDid,
    alsoKnownAs,
    verificationMethods,
    services,
  };
}

async function fetchAndParseDidDocument(
  did: string,
  options: DidResolutionOptions,
): Promise<ResolvedDidDocument | null> {
  const documentUrl = buildDidDocumentFetchUrl(did, options.environment);
  if (documentUrl === null) {
    return null;
  }

  try {
    const response = await safeFetchBytes(documentUrl, {
      method: 'GET',
      headers: {
        accept: 'application/did+json, application/json;q=0.9',
      },
      maxResponseBytes: MAX_DID_DOCUMENT_BYTES,
      signal: options.signal,
      environment: options.environment,
      fetchImplementation: options.fetchImplementation,
    });
    if (response.status !== 200) {
      return null;
    }
    const decoded = new TextDecoder().decode(response.bytes);
    const parsed: unknown = JSON.parse(decoded);
    return parseResolvedDidDocument(parsed, did);
  } catch {
    return null;
  }
}

export async function resolveDidDocument(
  did: string,
  options: DidResolutionOptions = {},
): Promise<ResolvedDidDocument | null> {
  if (!options.forceRefresh) {
    const cached = readCachedDid(did);
    if (cached !== null) {
      return cached;
    }
  } else {
    resolvedDidCache.delete(did);
  }

  const documentPromise = fetchAndParseDidDocument(did, options).then(
    (resolved) => {
      if (resolved === null) {
        // Evict failed or missing DID resolutions so transient failures retry.
        const current = resolvedDidCache.get(did);
        if (current?.documentPromise === documentPromise) {
          resolvedDidCache.delete(did);
        }
      }
      return resolved;
    },
    () => {
      const current = resolvedDidCache.get(did);
      if (current?.documentPromise === documentPromise) {
        resolvedDidCache.delete(did);
      }
      return null;
    },
  );

  writeCachedDid(did, documentPromise);
  return documentPromise;
}

export async function resolveAtprotoSigningKey(
  did: string,
  options?: DidResolutionOptions,
): Promise<string | null> {
  const document = await resolveDidDocument(did, options);
  return document?.verificationMethods.atproto ?? null;
}

export async function resolveAtprotoKemKey(
  did: string,
  options?: DidResolutionOptions,
): Promise<string | null> {
  const document = await resolveDidDocument(did, options);
  return document?.verificationMethods.atproto_kem ?? null;
}

export async function resolveDidServiceEndpoint(
  didReference: string,
  options?: DidResolutionOptions,
): Promise<string | null> {
  const hashIndex = didReference.indexOf('#');
  if (
    hashIndex <= 0 ||
    hashIndex === didReference.length - 1 ||
    didReference.indexOf('#', hashIndex + 1) !== -1
  ) {
    return null;
  }

  const did = didReference.slice(0, hashIndex);
  const serviceId = didReference.slice(hashIndex + 1);
  if (FORBIDDEN_OBJECT_KEYS.has(serviceId)) {
    return null;
  }

  const document = await resolveDidDocument(did, options);
  return document?.services[serviceId]?.serviceEndpoint ?? null;
}

async function verifyHandleViaDns(
  handle: string,
  expectedDid: string,
  options: Omit<DidResolutionOptions, 'forceRefresh'>,
): Promise<boolean> {
  try {
    const txtRecords = await resolveDnsTxtRecords(
      `_atproto.${handle}`,
      options.signal,
      options.fetchImplementation,
    );
    const didEntries = txtRecords
      .map((record) => record.trim())
      .filter((record) => record.startsWith('did='));
    if (didEntries.length !== 1) {
      return false;
    }
    return didEntries[0]?.slice('did='.length) === expectedDid;
  } catch {
    return false;
  }
}

async function verifyHandleViaWellKnown(
  handle: string,
  expectedDid: string,
  options: Omit<DidResolutionOptions, 'forceRefresh'>,
): Promise<boolean> {
  const wellKnownUrl = `https://${handle}/.well-known/atproto-did`;
  if (!isSafeExternalUrl(wellKnownUrl, options.environment)) {
    return false;
  }

  try {
    const response = await safeFetchBytes(wellKnownUrl, {
      method: 'GET',
      maxResponseBytes: MAX_ATPROTO_DID_TEXT_BYTES,
      signal: options.signal,
      environment: options.environment,
      fetchImplementation: options.fetchImplementation,
    });
    if (response.status !== 200) {
      return false;
    }
    const text = new TextDecoder().decode(response.bytes).trim();
    return text === expectedDid;
  } catch {
    return false;
  }
}

export async function resolveVerifiedHandle(
  did: string,
  options: {
    readonly signal?: AbortSignal;
    readonly environment?: Env;
    readonly fetchImplementation?: typeof fetch;
  } = {},
): Promise<string | null> {
  const document = await resolveDidDocument(did, options);
  if (document === null) {
    return null;
  }

  const atAlias = document.alsoKnownAs.find((alias) => alias.startsWith('at://'));
  if (!atAlias) {
    return null;
  }

  const candidateHandle = atAlias.slice('at://'.length).toLowerCase();
  if (!isValidHandle(candidateHandle) || isBlockedExternalHostname(candidateHandle)) {
    return null;
  }

  if (await verifyHandleViaDns(candidateHandle, did, options)) {
    return candidateHandle;
  }

  if (await verifyHandleViaWellKnown(candidateHandle, did, options)) {
    return candidateHandle;
  }

  return null;
}
