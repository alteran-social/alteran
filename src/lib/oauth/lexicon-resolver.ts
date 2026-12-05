import { NSID, type NsidString, isValidDid, isValidNsid } from '@atproto/syntax';
import { and, eq, isNull, lte } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/d1';
import { lexicon_cache } from '../../db/schema';
import type { Env } from '../../env';
import { RepoManager } from '../../services/repo-manager';
import { getRuntimeString, resolveSecret } from '../secrets';
import { resolveDidDocument } from '../space/did-resolution';
import {
  isSafeXrpcBaseUrl,
  resolveDnsTxtRecords,
  safeFetchBytes,
} from '../space/safe-client';
import type { PermissionSetDefinition } from './permission-set';
import { verifyLexiconRecordCarProof } from './lexicon-proof';
import {
  LEXICON_SCHEMA_COLLECTION,
  type LexiconResolutionError,
  type PermissionSetLexiconDocument,
  type SpaceLexiconDefinition,
  type SpaceLexiconDocument,
  type SupportedLexiconDocument,
  createLexiconResolutionError,
  isLexiconResolutionError,
  parseLexiconDocument,
} from './lexicon-schema';

export {
  type LexiconResolutionError,
  type PermissionSetLexiconDocument,
  type SpaceLexiconDefinition,
  type SpaceLexiconDocument,
  type SupportedLexiconDocument,
  createLexiconResolutionError,
  isLexiconResolutionError,
};

export const LEXICON_REFRESH_WINDOW_MS = 5 * 60 * 1000;
export const LEXICON_MAX_STALE_MS = 7 * 24 * 60 * 60 * 1000;

const MAX_LEXICON_CAR_BYTES = 1024 * 1024;
const LEXICON_DNS_SUBDOMAIN = '_lexicon';
const DNS_DID_PREFIX = 'did=';

export type ResolveLexiconOptions = {
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
  readonly nowMs?: number;
};

export type ResolvedLexicon<Document extends SupportedLexiconDocument = SupportedLexiconDocument> = {
  readonly nsid: NsidString;
  readonly uri: string;
  readonly lexicon: Document;
};

type CachedLexiconRow = {
  readonly nsid: string;
  readonly uri: string | null;
  readonly lexiconJson: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly lastSucceededAt: number | null;
};

function parseCachedLexiconRow(
  row: CachedLexiconRow,
  nsid: NsidString,
): ResolvedLexicon | null {
  if (row.lexiconJson === null || row.uri === null) return null;
  try {
    const parsedJson: unknown = JSON.parse(row.lexiconJson);
    const lexicon = parseLexiconDocument(parsedJson, nsid, { requireRecordType: false });
    if (lexicon === null) return null;
    return { nsid, uri: row.uri, lexicon };
  } catch {
    return null;
  }
}

async function readLexiconCacheRow(
  environment: Env,
  nsid: NsidString,
): Promise<CachedLexiconRow | null> {
  const database = drizzle(environment.ALTERAN_DB);
  const row = await database
    .select()
    .from(lexicon_cache)
    .where(eq(lexicon_cache.nsid, nsid))
    .get();
  return row ?? null;
}

async function upsertLexiconCacheRow(
  environment: Env,
  row: CachedLexiconRow,
): Promise<void> {
  const database = drizzle(environment.ALTERAN_DB);
  await database
    .insert(lexicon_cache)
    .values({
      nsid: row.nsid,
      uri: row.uri,
      lexiconJson: row.lexiconJson,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
      lastSucceededAt: row.lastSucceededAt,
    })
    .onConflictDoUpdate({
      target: lexicon_cache.nsid,
      set: {
        uri: row.uri,
        lexiconJson: row.lexiconJson,
        updatedAt: row.updatedAt,
        lastSucceededAt: row.lastSucceededAt,
      },
    })
    .run();
}

async function resolveAuthorityDidFromDns(
  nsid: NsidString,
  options: ResolveLexiconOptions,
): Promise<string> {
  const parsedNsid = NSID.parse(nsid);
  const txtHostname = `${LEXICON_DNS_SUBDOMAIN}.${parsedNsid.authority}`;
  let txtRecords: readonly string[];
  try {
    txtRecords = await resolveDnsTxtRecords(
      txtHostname,
      options.signal,
      options.fetchImplementation,
    );
  } catch (error) {
    throw createLexiconResolutionError(
      nsid,
      `Failed to resolve DNS TXT authority for ${nsid}`,
      error,
    );
  }

  const didRecords = txtRecords
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith(DNS_DID_PREFIX));

  if (didRecords.length !== 1) {
    throw createLexiconResolutionError(
      nsid,
      `Expected exactly one lexicon authority DID TXT record for ${nsid}, found ${didRecords.length}`,
    );
  }

  const authorityDid = didRecords[0].slice(DNS_DID_PREFIX.length);
  if (!isValidDid(authorityDid)) {
    throw createLexiconResolutionError(
      nsid,
      `Invalid lexicon authority DID "${authorityDid}" for ${nsid}`,
    );
  }
  return authorityDid;
}

async function resolveConfiguredDid(environment: Env): Promise<string> {
  const fromSecret = await resolveSecret(environment.PDS_DID);
  if (fromSecret) return fromSecret;
  return (await getRuntimeString(environment, 'PDS_DID', '')) ?? '';
}

async function fetchVerifiedLexiconRecord(
  environment: Env,
  nsid: NsidString,
  authorityDid: string,
  options: ResolveLexiconOptions,
): Promise<ResolvedLexicon> {
  const uri = `at://${authorityDid}/${LEXICON_SCHEMA_COLLECTION}/${nsid}`;
  const configuredDid = await resolveConfiguredDid(environment);

  if (configuredDid !== '' && authorityDid === configuredDid) {
    const repoManager = new RepoManager(environment);
    const localRecord = await repoManager.getRecord(LEXICON_SCHEMA_COLLECTION, nsid);
    if (localRecord === null) {
      throw createLexiconResolutionError(nsid, `Local lexicon record not found for ${nsid}`);
    }
    const lexicon = parseLexiconDocument(localRecord, nsid, { requireRecordType: true });
    if (lexicon === null) {
      throw createLexiconResolutionError(nsid, `Invalid local lexicon schema for ${nsid}`);
    }
    return { nsid, uri, lexicon };
  }

  const didDocument = await resolveDidDocument(authorityDid, {
    signal: options.signal,
    environment,
    fetchImplementation: options.fetchImplementation,
  });
  if (didDocument === null) {
    throw createLexiconResolutionError(
      nsid,
      `Could not resolve authority DID document ${authorityDid}`,
    );
  }

  const pdsEndpoint = didDocument.services.atproto_pds?.serviceEndpoint;
  const signingKey = didDocument.verificationMethods.atproto;
  if (!pdsEndpoint || !isSafeXrpcBaseUrl(pdsEndpoint, environment)) {
    throw createLexiconResolutionError(
      nsid,
      `Authority DID document ${authorityDid} has no safe atproto_pds endpoint`,
    );
  }
  if (!signingKey) {
    throw createLexiconResolutionError(
      nsid,
      `Authority DID document ${authorityDid} is missing #atproto signing key`,
    );
  }

  const recordUrl = new URL('/xrpc/com.atproto.sync.getRecord', pdsEndpoint);
  recordUrl.searchParams.set('did', authorityDid);
  recordUrl.searchParams.set('collection', LEXICON_SCHEMA_COLLECTION);
  recordUrl.searchParams.set('rkey', nsid);

  let response: { readonly status: number; readonly bytes: Uint8Array };
  try {
    response = await safeFetchBytes(recordUrl.toString(), {
      method: 'GET',
      headers: { accept: 'application/vnd.ipld.car' },
      maxResponseBytes: MAX_LEXICON_CAR_BYTES,
      signal: options.signal,
      environment,
      fetchImplementation: options.fetchImplementation,
    });
  } catch (error) {
    throw createLexiconResolutionError(
      nsid,
      `Failed to fetch lexicon record proof for ${nsid}`,
      error,
    );
  }

  if (response.status !== 200) {
    throw createLexiconResolutionError(
      nsid,
      `Lexicon record proof fetch returned HTTP ${response.status} for ${nsid}`,
    );
  }

  const verified = await verifyLexiconRecordCarProof(response.bytes, {
    expectedDid: authorityDid,
    nsid,
    signingKey,
    refreshSigningKey: async () => {
      const refreshed = await resolveDidDocument(authorityDid, {
        forceRefresh: true,
        signal: options.signal,
        environment,
        fetchImplementation: options.fetchImplementation,
      });
      return refreshed?.verificationMethods.atproto ?? null;
    },
  });

  const lexicon = parseLexiconDocument(verified.record, nsid, { requireRecordType: true });
  if (lexicon === null) {
    throw createLexiconResolutionError(nsid, `Invalid lexicon schema document for ${nsid}`);
  }
  return { nsid, uri, lexicon };
}

export async function resolveLexiconSchema(
  environment: Env,
  nsid: string,
  options: ResolveLexiconOptions = {},
): Promise<ResolvedLexicon> {
  if (!isValidNsid(nsid)) {
    throw createLexiconResolutionError(nsid, `Invalid lexicon NSID "${nsid}"`);
  }
  const nowMs = options.nowMs ?? Date.now();
  const cachedRow = await readLexiconCacheRow(environment, nsid);

  if (cachedRow !== null && nowMs - cachedRow.updatedAt < LEXICON_REFRESH_WINDOW_MS) {
    const cachedLexicon = parseCachedLexiconRow(cachedRow, nsid);
    if (cachedLexicon !== null) {
      return cachedLexicon;
    }
    throw createLexiconResolutionError(nsid, `Lexicon "${nsid}" unavailable (cached)`);
  }

  if (options.signal?.aborted) {
    throw createLexiconResolutionError(nsid, `Lexicon resolution aborted for ${nsid}`, options.signal.reason);
  }

  try {
    const authorityDid = await resolveAuthorityDidFromDns(nsid, options);
    const resolved = await fetchVerifiedLexiconRecord(environment, nsid, authorityDid, options);
    await upsertLexiconCacheRow(environment, {
      nsid,
      uri: resolved.uri,
      lexiconJson: JSON.stringify(resolved.lexicon),
      createdAt: cachedRow?.createdAt ?? nowMs,
      updatedAt: nowMs,
      lastSucceededAt: nowMs,
    });
    return resolved;
  } catch (error) {
    // Do not poison the negative cache if the caller aborted the request.
    if (options.signal?.aborted) {
      throw isLexiconResolutionError(error)
        ? error
        : createLexiconResolutionError(nsid, `Lexicon resolution aborted for ${nsid}`, error);
    }

    const staleLexicon = cachedRow !== null ? parseCachedLexiconRow(cachedRow, nsid) : null;
    if (
      cachedRow !== null &&
      staleLexicon !== null &&
      cachedRow.lastSucceededAt !== null &&
      nowMs - cachedRow.lastSucceededAt <= LEXICON_MAX_STALE_MS
    ) {
      await upsertLexiconCacheRow(environment, {
        nsid,
        uri: cachedRow.uri,
        lexiconJson: cachedRow.lexiconJson,
        createdAt: cachedRow.createdAt,
        updatedAt: nowMs,
        lastSucceededAt: cachedRow.lastSucceededAt,
      });
      return staleLexicon;
    }

    await upsertLexiconCacheRow(environment, {
      nsid,
      uri: null,
      lexiconJson: null,
      createdAt: cachedRow?.createdAt ?? nowMs,
      updatedAt: nowMs,
      lastSucceededAt: cachedRow?.lastSucceededAt ?? null,
    });

    throw isLexiconResolutionError(error)
      ? error
      : createLexiconResolutionError(nsid, `Could not resolve lexicon "${nsid}"`, error);
  }
}

export async function resolveSpaceLexicon(
  environment: Env,
  nsid: string,
  options: ResolveLexiconOptions = {},
): Promise<{ readonly nsid: NsidString; readonly uri: string; readonly space: SpaceLexiconDefinition }> {
  const resolved = await resolveLexiconSchema(environment, nsid, options);
  if (resolved.lexicon.defs.main.type !== 'space') {
    throw createLexiconResolutionError(
      nsid,
      `Lexicon "${nsid}" is not a space type declaration`,
    );
  }
  return {
    nsid: resolved.nsid,
    uri: resolved.uri,
    space: resolved.lexicon.defs.main,
  };
}

export async function resolvePermissionSetLexicon(
  environment: Env,
  nsid: string,
  options: ResolveLexiconOptions = {},
): Promise<{ readonly nsid: NsidString; readonly uri: string; readonly permissionSet: PermissionSetDefinition }> {
  const resolved = await resolveLexiconSchema(environment, nsid, options);
  if (resolved.lexicon.defs.main.type !== 'permission-set') {
    throw createLexiconResolutionError(
      nsid,
      `Lexicon "${nsid}" is not a permission set`,
    );
  }
  return {
    nsid: resolved.nsid,
    uri: resolved.uri,
    permissionSet: resolved.lexicon.defs.main,
  };
}

export async function pruneExpiredNegativeLexiconCache(
  environment: Env,
  nowMs = Date.now(),
): Promise<number> {
  const cutoff = nowMs - LEXICON_REFRESH_WINDOW_MS;
  const database = drizzle(environment.ALTERAN_DB);
  const result = await database
    .delete(lexicon_cache)
    .where(and(isNull(lexicon_cache.lexiconJson), lte(lexicon_cache.updatedAt, cutoff)))
    .run();
  const meta = (result as { readonly meta?: Readonly<Record<string, unknown>> } | undefined)?.meta;
  const changes = meta?.changes ?? meta?.rows_written ?? meta?.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}
