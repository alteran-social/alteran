import { formatDidVerificationMethod } from '@atproto/crypto';
import type { Env } from '../env';
import { errorMessage } from './errors';
import { logger } from './logger';
import { isSafeFetchUrl } from './oauth/safe-fetch';
import { canonicalPdsOrigin, validAtprotoHandle } from './public-host';
import {
  formatVerificationMethodMultikey,
  loadKemKeypair,
  loadPlcRotationKeypair,
  loadSigningKeypair,
} from './space/keys';

const DID_CONTEXT_V1 = 'https://www.w3.org/ns/did/v1';
const MULTIKEY_CONTEXT_V1 = 'https://w3id.org/security/multikey/v1';
const UNSAFE_DID_WEB_SEGMENT_CHARS = /[\/\\@?#\s]/;

export type DidVerificationMethod = {
  readonly id: string;
  readonly type: 'Multikey';
  readonly controller: string;
  readonly publicKeyMultibase: string;
};

export type DidService = {
  readonly id: string;
  readonly type: string;
  readonly serviceEndpoint: string;
};

export type DidDocument = {
  readonly '@context': readonly string[];
  readonly id: string;
  readonly alsoKnownAs: readonly string[];
  readonly verificationMethod: readonly DidVerificationMethod[];
  readonly service: readonly DidService[];
};

export async function buildDidDocument(
  environment: Env,
  did: string,
  handle: string,
): Promise<DidDocument> {
  const claimedHandle = validAtprotoHandle(handle);
  const serviceEndpoint = await canonicalPdsOrigin(environment);
  const verificationMethods: DidVerificationMethod[] = [];

  try {
    const signingKeypair = await loadSigningKeypair(environment);
    if (signingKeypair) {
      verificationMethods.push({
        id: `${did}#atproto`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: formatVerificationMethodMultikey(signingKeypair),
      });
    }
  } catch (error) {
    logger.error('did_document_signing_key_invalid', {
      did,
      error: errorMessage(error),
    });
  }

  try {
    const kemKeypair = await loadKemKeypair(environment);
    if (kemKeypair) {
      verificationMethods.push({
        id: `${did}#atproto_kem`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: formatVerificationMethodMultikey(kemKeypair),
      });
    }
  } catch (error) {
    logger.error('did_document_kem_key_invalid', {
      did,
      error: errorMessage(error),
    });
  }

  const context = verificationMethods.length > 0
    ? [DID_CONTEXT_V1, MULTIKEY_CONTEXT_V1]
    : [DID_CONTEXT_V1];

  return {
    '@context': context,
    id: did,
    alsoKnownAs: claimedHandle ? [`at://${claimedHandle}`] : [],
    verificationMethod: verificationMethods,
    service: [
      {
        id: '#atproto_pds',
        type: 'AtprotoPersonalDataServer',
        serviceEndpoint,
      },
    ],
  };
}

type ResolvedDidContents = {
  readonly pdsEndpoint?: string;
  readonly signingKey?: string;
  readonly kemKey?: string;
  readonly allowMissingKemKey?: boolean;
  readonly rotationKeys?: readonly string[];
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function getOwnProperty(
  record: Record<string, unknown>,
  key: string,
): unknown {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

function isRedirectResponse(response: Response): boolean {
  return response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400);
}

export function buildDidWebDocumentUrl(did: string): string | null {
  if (!did.startsWith('did:web:')) return null;
  const suffix = did.slice('did:web:'.length);
  const rawSegments = suffix.split(':');
  const decodedSegments: string[] = [];

  for (const segment of rawSegments) {
    if (segment.length === 0) return null;
    try {
      const decoded = decodeURIComponent(segment);
      if (
        decoded.length === 0 ||
        decoded === '.' ||
        decoded === '..' ||
        UNSAFE_DID_WEB_SEGMENT_CHARS.test(decoded)
      ) {
        return null;
      }
      decodedSegments.push(decoded);
    } catch {
      return null;
    }
  }

  const [host, ...pathSegments] = decodedSegments;
  if (!host) return null;
  const candidateUrl = pathSegments.length === 0
    ? `https://${host}/.well-known/did.json`
    : `https://${host}/${pathSegments.map(encodeURIComponent).join('/')}/did.json`;

  return isSafeFetchUrl(candidateUrl) ? candidateUrl : null;
}

function findMatchingFragmentEntry(
  entries: readonly unknown[],
  did: string,
  fragment: string,
): Record<string, unknown> | null {
  const fullId = `${did}${fragment}`;
  for (const entry of entries) {
    if (!isRecord(entry) || typeof entry.id !== 'string') continue;
    if (entry.id === fragment || entry.id === fullId) {
      return entry;
    }
  }
  return null;
}

function extractVerificationDidKey(
  entries: readonly unknown[],
  did: string,
  fragment: string,
): string | undefined {
  const entry = findMatchingFragmentEntry(entries, did, fragment);
  if (
    !entry ||
    typeof entry.type !== 'string' ||
    typeof entry.publicKeyMultibase !== 'string'
  ) {
    return undefined;
  }
  try {
    return formatDidVerificationMethod({
      type: entry.type,
      publicKeyMultibase: entry.publicKeyMultibase,
    });
  } catch {
    return undefined;
  }
}

async function hasValidServiceDidContents(
  environment: Env,
  contents: ResolvedDidContents,
): Promise<boolean> {
  const rotationKeypair = await loadPlcRotationKeypair(environment);
  if (
    contents.rotationKeys !== undefined &&
    rotationKeypair !== null &&
    !contents.rotationKeys.includes(rotationKeypair.did())
  ) {
    return false;
  }

  const expectedOrigin = await canonicalPdsOrigin(environment);
  if (!contents.pdsEndpoint || contents.pdsEndpoint !== expectedOrigin) {
    return false;
  }

  const signingKeypair = await loadSigningKeypair(environment);
  if (!signingKeypair || !contents.signingKey || contents.signingKey !== signingKeypair.did()) {
    return false;
  }

  const kemKeypair = await loadKemKeypair(environment);
  if (kemKeypair && !contents.allowMissingKemKey && contents.kemKey !== kemKeypair.did()) {
    return false;
  }

  return true;
}

export async function isValidDidDocumentForService(
  environment: Env,
  did: string,
  signal?: AbortSignal,
): Promise<boolean> {
  try {
    if (did.startsWith('did:plc:')) {
      const response = await fetch(
        `https://plc.directory/${encodeURIComponent(did)}/data`,
        {
          redirect: 'manual',
          ...(signal ? { signal } : {}),
        },
      );
      if (isRedirectResponse(response) || !response.ok) return false;
      const data: unknown = await response.json();
      if (!isRecord(data)) return false;

      const rawRotationKeys = getOwnProperty(data, 'rotationKeys');
      if (
        !Array.isArray(rawRotationKeys) ||
        !rawRotationKeys.every((entry): entry is string => typeof entry === 'string')
      ) {
        return false;
      }

      const rawServices = getOwnProperty(data, 'services');
      const services = isRecord(rawServices) ? rawServices : {};
      const rawPdsService = getOwnProperty(services, 'atproto_pds');
      const pdsService = isRecord(rawPdsService) ? rawPdsService : null;
      const pdsEndpoint = pdsService &&
          pdsService.type === 'AtprotoPersonalDataServer' &&
          typeof pdsService.endpoint === 'string'
        ? pdsService.endpoint
        : undefined;

      const rawVerificationMethods = getOwnProperty(data, 'verificationMethods');
      const verificationMethods = isRecord(rawVerificationMethods)
        ? rawVerificationMethods
        : {};
      const rawSigningKey = getOwnProperty(verificationMethods, 'atproto');
      const rawKemKey = getOwnProperty(verificationMethods, 'atproto_kem');
      const signingKey = typeof rawSigningKey === 'string' ? rawSigningKey : undefined;
      const kemKey = typeof rawKemKey === 'string' ? rawKemKey : undefined;

      return await hasValidServiceDidContents(environment, {
        pdsEndpoint,
        signingKey,
        kemKey,
        rotationKeys: rawRotationKeys,
      });
    }

    if (did.startsWith('did:web:')) {
      const documentUrl = buildDidWebDocumentUrl(did);
      if (!documentUrl) return false;
      const response = await fetch(documentUrl, {
        headers: { accept: 'application/did+json, application/json;q=0.9' },
        redirect: 'manual',
        ...(signal ? { signal } : {}),
      });
      if (isRedirectResponse(response) || !response.ok) return false;
      const document: unknown = await response.json();
      if (!isRecord(document) || document.id !== did) return false;

      const services = Array.isArray(document.service) ? document.service : [];
      const pdsService = findMatchingFragmentEntry(services, did, '#atproto_pds');
      const pdsEndpoint = pdsService &&
          pdsService.type === 'AtprotoPersonalDataServer' &&
          typeof pdsService.serviceEndpoint === 'string'
        ? pdsService.serviceEndpoint
        : undefined;

      const verificationMethods = Array.isArray(document.verificationMethod)
        ? document.verificationMethod
        : [];
      const signingKey = extractVerificationDidKey(verificationMethods, did, '#atproto');
      const hasKemEntry = findMatchingFragmentEntry(verificationMethods, did, '#atproto_kem') !== null;
      const kemKey = extractVerificationDidKey(verificationMethods, did, '#atproto_kem');

      // Match upstream PDS behavior: did:web owners publish their own documents,
      // so missing #atproto_kem is allowed, while a published mismatched key fails.
      return await hasValidServiceDidContents(environment, {
        pdsEndpoint,
        signingKey,
        kemKey,
        allowMissingKemKey: !hasKemEntry,
      });
    }

    return false;
  } catch (error) {
    logger.warn('did_document_validation_failed', {
      did,
      error: errorMessage(error),
    });
    return false;
  }
}
