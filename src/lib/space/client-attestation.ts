import {
  CLIENT_ATTESTATION_TYP,
  CLOCK_SKEW_SEC,
  parseSpaceToken,
} from '@atproto/space';
import { createLocalJWKSet, jwtVerify, type JWK as JoseJWK } from 'jose';
import type { Env } from '../../env';
import { InvalidClientAttestation } from './errors';
import { consumeReplayNonce } from './replay-nonce';
import { isSafeExternalUrl, safeFetchJson } from './safe-client';

const CLIENT_ATTESTATION_CACHE_TTL_MS = 60 * 60 * 1000;
const CLIENT_ATTESTATION_CACHE_MAX_ENTRIES = 500;
const MAX_CLIENT_METADATA_BYTES = 128 * 1024;
const CLIENT_ATTESTATION_MAX_LIFETIME_SECONDS = 300;

const ALLOWED_ATTESTATION_ALGORITHMS = [
  'ES256',
  'ES256K',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
  'RS256',
  'RS384',
  'RS512',
  'EdDSA',
] as const;

const ALLOWED_ATTESTATION_ALGORITHM_SET = new Set<string>(
  ALLOWED_ATTESTATION_ALGORITHMS,
);

type CacheEntry<T> = {
  readonly value: T;
  readonly expiresAtMs: number;
};

type CachedClientMetadata = {
  readonly clientId: string;
  readonly jwks?: readonly JoseJWK[];
  readonly jwksUri?: string;
};

export type ClientAttestationVerificationOptions = {
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
};

export type VerifiedClientAttestation = {
  readonly clientId: string;
  readonly jti: string;
  readonly exp: number;
};

const clientMetadataCache = new Map<string, CacheEntry<CachedClientMetadata>>();
const clientJwksCache = new Map<string, CacheEntry<readonly JoseJWK[]>>();

function readLruCache<T>(cache: Map<string, CacheEntry<T>>, key: string): T | null {
  const entry = cache.get(key);
  if (!entry) return null;
  if (entry.expiresAtMs <= Date.now()) {
    cache.delete(key);
    return null;
  }
  cache.delete(key);
  cache.set(key, entry);
  return entry.value;
}

function writeLruCache<T>(
  cache: Map<string, CacheEntry<T>>,
  key: string,
  value: T,
): void {
  if (!cache.has(key) && cache.size >= CLIENT_ATTESTATION_CACHE_MAX_ENTRIES) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) cache.delete(oldestKey);
  }
  cache.delete(key);
  cache.set(key, {
    value,
    expiresAtMs: Date.now() + CLIENT_ATTESTATION_CACHE_TTL_MS,
  });
}

export function resetClientAttestationCachesForTests(): void {
  clientMetadataCache.clear();
  clientJwksCache.clear();
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parsePublicAsymmetricJwks(rawJwks: unknown): readonly JoseJWK[] {
  if (!isPlainRecord(rawJwks) || !Array.isArray(rawJwks.keys)) {
    throw new InvalidClientAttestation('Client JWKS must contain a keys array');
  }

  const keys: JoseJWK[] = [];
  for (const entry of rawJwks.keys) {
    if (!isPlainRecord(entry) || typeof entry.kty !== 'string') {
      throw new InvalidClientAttestation('Client JWKS contains malformed key');
    }
    const kty = entry.kty;
    if (kty === 'oct' || 'k' in entry || 'd' in entry) {
      throw new InvalidClientAttestation(
        'Client JWKS must contain public asymmetric keys only',
      );
    }
    if (
      typeof entry.alg === 'string' &&
      !ALLOWED_ATTESTATION_ALGORITHM_SET.has(entry.alg)
    ) {
      continue;
    }
    keys.push({ ...entry, kty });
  }

  if (keys.length === 0) {
    throw new InvalidClientAttestation(
      'Client JWKS publishes no usable asymmetric keys',
    );
  }
  return keys;
}

async function resolveAttestationClientMetadata(
  environment: Env,
  clientId: string,
  options: ClientAttestationVerificationOptions,
): Promise<CachedClientMetadata> {
  const cached = readLruCache(clientMetadataCache, clientId);
  if (cached !== null) return cached;

  const response = await safeFetchJson<unknown>(clientId, {
    signal: options.signal,
    environment,
    maxResponseBytes: MAX_CLIENT_METADATA_BYTES,
    fetchImplementation: options.fetchImplementation,
  });

  if (!isPlainRecord(response.data) || response.data.client_id !== clientId) {
    throw new InvalidClientAttestation('Client metadata client_id mismatch');
  }

  const hasInlineJwks = response.data.jwks !== undefined;
  const hasJwksUri = response.data.jwks_uri !== undefined;
  if (hasInlineJwks && hasJwksUri) {
    throw new InvalidClientAttestation(
      'Client metadata must not define both jwks and jwks_uri',
    );
  }
  if (!hasInlineJwks && !hasJwksUri) {
    throw new InvalidClientAttestation(
      'Client metadata publishes no verification keys',
    );
  }

  let parsedMetadata: CachedClientMetadata;
  if (hasInlineJwks) {
    parsedMetadata = {
      clientId,
      jwks: parsePublicAsymmetricJwks(response.data.jwks),
    };
  } else {
    const jwksUri = response.data.jwks_uri;
    if (typeof jwksUri !== 'string' || !isSafeExternalUrl(jwksUri, environment)) {
      throw new InvalidClientAttestation(
        'Client jwks_uri is not a safe external HTTPS URL',
      );
    }
    parsedMetadata = { clientId, jwksUri };
  }

  writeLruCache(clientMetadataCache, clientId, parsedMetadata);
  return parsedMetadata;
}

async function resolveAttestationClientJwks(
  environment: Env,
  metadata: CachedClientMetadata,
  options: ClientAttestationVerificationOptions,
): Promise<readonly JoseJWK[]> {
  if (metadata.jwks !== undefined) return metadata.jwks;
  const jwksUri = metadata.jwksUri;
  if (!jwksUri) {
    throw new InvalidClientAttestation('Client publishes no verification keys');
  }

  const cached = readLruCache(clientJwksCache, jwksUri);
  if (cached !== null) return cached;

  const response = await safeFetchJson<unknown>(jwksUri, {
    signal: options.signal,
    environment,
    maxResponseBytes: MAX_CLIENT_METADATA_BYTES,
    fetchImplementation: options.fetchImplementation,
  });

  const keys = parsePublicAsymmetricJwks(response.data);
  writeLruCache(clientJwksCache, jwksUri, keys);
  return keys;
}

export async function verifyClientAttestation(
  environment: Env,
  token: string,
  expectedAudience: string,
  options: ClientAttestationVerificationOptions = {},
): Promise<VerifiedClientAttestation> {
  let parsed: ReturnType<typeof parseSpaceToken<'clientAttestation'>>;
  try {
    parsed = parseSpaceToken('clientAttestation', token);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new InvalidClientAttestation(`Malformed client attestation: ${message}`);
  }

  const { header, payload } = parsed;
  if (header.typ !== CLIENT_ATTESTATION_TYP) {
    throw new InvalidClientAttestation('Invalid client attestation typ');
  }
  if (!ALLOWED_ATTESTATION_ALGORITHM_SET.has(header.alg)) {
    throw new InvalidClientAttestation(
      `Unsupported client attestation algorithm: ${header.alg}`,
    );
  }

  const clientId = payload.iss;
  if (payload.sub !== clientId || !isSafeExternalUrl(clientId, environment)) {
    throw new InvalidClientAttestation(
      `Client attestation issuer is not a valid safe client_id: ${clientId}`,
    );
  }
  if (payload.aud !== expectedAudience) {
    throw new InvalidClientAttestation('Client attestation audience mismatch');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (
    payload.jti.trim().length === 0 ||
    !Number.isFinite(payload.exp) ||
    payload.exp <= nowSeconds - CLOCK_SKEW_SEC ||
    payload.exp > nowSeconds + CLIENT_ATTESTATION_MAX_LIFETIME_SECONDS + CLOCK_SKEW_SEC
  ) {
    throw new InvalidClientAttestation('Client attestation timestamps are invalid');
  }
  if (payload.iat !== undefined) {
    if (
      !Number.isFinite(payload.iat) ||
      payload.exp <= payload.iat ||
      payload.exp - payload.iat > CLIENT_ATTESTATION_MAX_LIFETIME_SECONDS ||
      payload.iat > nowSeconds + CLOCK_SKEW_SEC
    ) {
      throw new InvalidClientAttestation('Client attestation timestamps are invalid');
    }
  }

  let keys: readonly JoseJWK[];
  try {
    const metadata = await resolveAttestationClientMetadata(
      environment,
      clientId,
      options,
    );
    keys = await resolveAttestationClientJwks(environment, metadata, options);
  } catch (error) {
    if (error instanceof InvalidClientAttestation) throw error;
    const message = error instanceof Error ? error.message : String(error);
    throw new InvalidClientAttestation(
      `Could not resolve verification keys for "${clientId}": ${message}`,
    );
  }

  try {
    await jwtVerify(token, createLocalJWKSet({ keys: [...keys] }), {
      algorithms: [...ALLOWED_ATTESTATION_ALGORITHMS],
      issuer: clientId,
      subject: clientId,
      audience: expectedAudience,
      typ: CLIENT_ATTESTATION_TYP,
      requiredClaims: ['jti', 'exp'],
      clockTolerance: CLOCK_SKEW_SEC,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new InvalidClientAttestation(
      `Invalid client attestation for "${clientId}": ${message}`,
    );
  }

  // Consume single-use jti ONLY after valid signature verification.
  // Keep the nonce well past exp + clock skew so pruning cannot reopen a replay window.
  const unique = await consumeReplayNonce(
    environment,
    'space-attestation',
    clientId,
    payload.jti,
    (payload.exp + 2 * CLOCK_SKEW_SEC) * 1000,
  );
  if (!unique) {
    throw new InvalidClientAttestation(
      `Client attestation for "${clientId}" has already been used`,
    );
  }

  return {
    clientId,
    jti: payload.jti,
    exp: payload.exp,
  };
}
