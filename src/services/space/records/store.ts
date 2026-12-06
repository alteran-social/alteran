import { type Cid, fromBase64, parseCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import type {
  DidString,
  NsidString,
  RecordKeyString,
  SpaceAtUriString,
  SpaceRef,
  SpaceRefString,
} from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import type { AuthAccessContext } from '../../../lib/auth-scope';
import {
  BlobNotFound,
  RecordAlreadyExists,
  RecordNotFound,
  SpaceConflictError,
  SpaceNotFound,
} from '../../../lib/space/errors';
import {
  type CrossSpaceBlobPolicy,
  assertCrossSpaceBlobLinksAllowed,
  resolveCrossSpaceBlobPolicy,
} from './blob-access';
import {
  type FinalRecordOutcome,
  MAX_IN_CLAUSE_PARAMETERS,
  type OplogInsertEntry,
  buildApplySpaceWritesBatch,
  buildClearSpaceRecordsBatch,
  chunkArray,
  extractChangedRows,
} from './store-batch';
import { nextTidAfter } from './tid';
import { type PreparedSpaceWrite, assertNotPolicyRecord } from './validation';

const MAX_CAS_ATTEMPTS = 5;
const MIN_CAS_BACKOFF_MS = 5;
const MAX_CAS_BACKOFF_MS = 50;

export type SpaceCommitResult = {
  readonly rev: string;
  readonly setHash: Uint8Array;
  readonly data: Uint8Array;
};

export type ExtraBatchStatementContext = {
  readonly rev: string;
  readonly setHash: Uint8Array;
  readonly data: Uint8Array;
  readonly nowIso: string;
  readonly nowMs: number;
};

export type ApplySpaceWritesOptions = {
  readonly allowPublishedCollections?: boolean;
  readonly extraBatchStatements?: (
    context: ExtraBatchStatementContext,
  ) => readonly D1PreparedStatement[];
  readonly includeRemoteNotifyOutbox?: boolean;
  readonly access?: AuthAccessContext;
  readonly signal?: AbortSignal;
  readonly nowMs?: number;
};

export type ClearSpaceRecordsOptions = {
  readonly keepCollections?: readonly string[];
  readonly assertAuthorizedCollections?: (
    collections: readonly NsidString[],
  ) => void;
  readonly nowMs?: number;
};

type SpaceLookupRow = {
  readonly uri: string;
  readonly deleted_at: string | null;
};

type SpaceRepoLookupRow = {
  readonly space: string;
  readonly set_hash: string | null;
  readonly rev: string | null;
  readonly emptied_at: number | null;
};

type ExistingRecordCidRow = {
  readonly uri: SpaceAtUriString;
  readonly cid: string;
};

type KeptRecordRow = {
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string;
};

function jitteredBackoffMs(): number {
  return (
    MIN_CAS_BACKOFF_MS +
    Math.floor(Math.random() * (MAX_CAS_BACKOFF_MS - MIN_CAS_BACKOFF_MS + 1))
  );
}

function delayMs(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

async function readExistingRecordCids(
  environment: Env,
  uris: readonly SpaceAtUriString[],
): Promise<Map<SpaceAtUriString, Cid>> {
  const existingCids = new Map<SpaceAtUriString, Cid>();
  for (const uriChunk of chunkArray(uris, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = uriChunk.map(() => '?').join(', ');
    const result = await environment.ALTERAN_DB.prepare(
      `SELECT uri, cid FROM space_record WHERE uri IN (${placeholders})`,
    )
      .bind(...uriChunk)
      .all<ExistingRecordCidRow>();
    for (const row of result.results ?? []) {
      existingCids.set(row.uri, parseCid(row.cid, { flavor: 'cbor' }));
    }
  }
  return existingCids;
}

async function assertAllBlobsStillPresent(
  environment: Env,
  did: DidString,
  blobCids: readonly string[],
): Promise<void> {
  if (blobCids.length === 0) {
    return;
  }
  const present = new Set<string>();
  for (const cidChunk of chunkArray(blobCids, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = cidChunk.map(() => '?').join(', ');
    const result = await environment.ALTERAN_DB.prepare(
      `SELECT cid FROM blob WHERE did = ? AND cid IN (${placeholders})`,
    )
      .bind(did, ...cidChunk)
      .all<{ readonly cid: string }>();
    for (const row of result.results ?? []) {
      present.add(row.cid);
    }
  }
  for (const blobCid of blobCids) {
    if (!present.has(blobCid)) {
      throw new BlobNotFound(`Could not find blob: ${blobCid}`);
    }
  }
}

function collectWriteBlobCids(writes: readonly PreparedSpaceWrite[]): readonly string[] {
  const uniqueCids = new Set<string>();
  for (const write of writes) {
    if (write.action === 'delete') {
      continue;
    }
    for (const blob of write.blobs) {
      uniqueCids.add(blob.cid);
    }
  }
  return Array.from(uniqueCids);
}

function resolveWritesCrossSpacePolicy(
  writes: readonly PreparedSpaceWrite[],
  targetSpace: SpaceRefString,
  explicitAccess?: AuthAccessContext,
): CrossSpaceBlobPolicy {
  if (explicitAccess?.isFullAccess) {
    return { tag: 'unrestricted' };
  }
  let boundedAccess: AuthAccessContext | undefined =
    explicitAccess && !explicitAccess.isFullAccess ? explicitAccess : undefined;
  const observedSpaces = new Set<string>();

  for (const write of writes) {
    if (write.action === 'delete') continue;
    for (const blob of write.blobs) {
      if (blob.crossSpacePolicy?.tag === 'bounded') {
        boundedAccess ??= blob.crossSpacePolicy.access;
        for (const allowedSpace of blob.crossSpacePolicy.allowedSourceSpaces) {
          observedSpaces.add(allowedSpace);
        }
      }
    }
  }
  return resolveCrossSpaceBlobPolicy(boundedAccess, targetSpace, Array.from(observedSpaces));
}

export async function applySpaceWrites(
  environment: Env,
  did: DidString,
  spaceReference: SpaceRef,
  writes: readonly PreparedSpaceWrite[],
  options: ApplySpaceWritesOptions = {},
): Promise<SpaceCommitResult | null> {
  if (writes.length === 0) {
    return null;
  }

  if (!options.allowPublishedCollections) {
    for (const write of writes) {
      assertNotPolicyRecord(write.collection);
    }
  }

  const spaceUri = spaceReference.toString();
  const isAuthoritySpace = spaceReference.spaceDid === did;
  const includeRemoteNotifyOutbox =
    options.includeRemoteNotifyOutbox ?? !isAuthoritySpace;
  const uniqueTargetUris = Array.from(new Set(writes.map((write) => write.uri)));
  const referencedBlobCids = collectWriteBlobCids(writes);
  let crossSpacePolicy = resolveWritesCrossSpacePolicy(writes, spaceUri, options.access);
  if (options.access && !options.access.isFullAccess && referencedBlobCids.length > 0) {
    crossSpacePolicy = await assertCrossSpaceBlobLinksAllowed(environment, {
      did,
      targetSpace: spaceUri,
      blobCids: referencedBlobCids,
      access: options.access,
      onDenied: 'notFound',
      signal: options.signal,
    });
  }

  for (let attempt = 0; attempt < MAX_CAS_ATTEMPTS; attempt += 1) {
    const [spaceResult, repoResult] = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'SELECT uri, deleted_at FROM space WHERE uri = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT space, set_hash, rev, emptied_at FROM space_repo WHERE space = ? LIMIT 1',
      ).bind(spaceUri),
    ]);

    const spaceRow = ((spaceResult.results ?? []) as readonly SpaceLookupRow[])[0] ?? null;
    const spaceRepoRow =
      ((repoResult.results ?? []) as readonly SpaceRepoLookupRow[])[0] ?? null;

    if (isAuthoritySpace && (!spaceRow || spaceRow.deleted_at !== null)) {
      throw new SpaceNotFound('Space not found');
    }

    const initialCids = await readExistingRecordCids(environment, uniqueTargetUris);
    const simulatedState = new Map<SpaceAtUriString, Cid | null>();
    for (const [uri, cid] of initialCids.entries()) {
      simulatedState.set(uri, cid);
    }

    const existingSetHash = spaceRepoRow?.set_hash
      ? fromBase64(spaceRepoRow.set_hash)
      : null;
    const repoCommit = RepoCommit.fromState(existingSetHash);
    const expectedPrevRev = spaceRepoRow?.rev ?? null;
    const nextRev = nextTidAfter(expectedPrevRev);

    const oplogEntries: OplogInsertEntry[] = [];
    const finalRecordOutcomes = new Map<SpaceAtUriString, FinalRecordOutcome>();

    for (const write of writes) {
      const previousCid = simulatedState.get(write.uri) ?? null;

      if (write.action === 'delete') {
        if (!previousCid) {
          throw new RecordNotFound(
            `Record not found: ${write.collection}/${write.rkey}`,
          );
        }
        simulatedState.set(write.uri, null);
        finalRecordOutcomes.set(write.uri, 'deleted');
        repoCommit.applyOp({
          collection: write.collection,
          rkey: write.rkey,
          cid: null,
          prev: previousCid,
        });
        oplogEntries.push({
          operationIndex: oplogEntries.length,
          collection: write.collection,
          rkey: write.rkey,
          cid: null,
          prev: previousCid.toString(),
        });
        continue;
      }

      if (write.action === 'create' && previousCid) {
        throw new RecordAlreadyExists(
          `Record already exists: ${write.collection}/${write.rkey}`,
        );
      }
      if (write.action === 'update' && !previousCid) {
        throw new RecordNotFound(
          `Record not found: ${write.collection}/${write.rkey}`,
        );
      }

      simulatedState.set(write.uri, write.cid);
      finalRecordOutcomes.set(write.uri, write);
      repoCommit.applyOp({
        collection: write.collection,
        rkey: write.rkey,
        cid: write.cid,
        prev: previousCid,
      });
      oplogEntries.push({
        operationIndex: oplogEntries.length,
        collection: write.collection,
        rkey: write.rkey,
        cid: write.cid.toString(),
        prev: previousCid?.toString() ?? null,
      });
    }

    const nowMs = Math.floor(options.nowMs ?? Date.now());
    const nowIso = new Date(nowMs).toISOString();
    const nextSetHash = repoCommit.setHash.state();
    const nextSetHashBase64 = toBase64(nextSetHash);
    const nextData = repoCommit.setHash.digest();
    const emptiedAt = repoCommit.setHash.isEmpty() ? nowMs : null;

    const urisToClearBlobs: SpaceAtUriString[] = [];
    for (const uri of finalRecordOutcomes.keys()) {
      if (initialCids.has(uri)) {
        urisToClearBlobs.push(uri);
      }
    }

    const extraStatements = options.extraBatchStatements
      ? options.extraBatchStatements({
          rev: nextRev,
          setHash: nextSetHash,
          data: nextData,
          nowIso,
          nowMs,
        })
      : [];

    const { statements, casStatementIndex } = buildApplySpaceWritesBatch(
      environment,
      {
        did,
        spaceReference,
        isAuthoritySpace,
        spaceRepoExists: spaceRepoRow !== null,
        expectedPrevRev,
        nextRev,
        nextSetHashBase64,
        nextData,
        emptiedAt,
        nowIso,
        nowMs,
        finalRecordOutcomes,
        urisToClearBlobs,
        oplogEntries,
        extraStatements,
        includeRemoteNotifyOutbox,
        allowedCrossSpaceSources:
          crossSpacePolicy.tag === 'bounded'
            ? crossSpacePolicy.allowedSourceSpaces
            : null,
      },
    );

    const results = await environment.ALTERAN_DB.batch([...statements]);
    if (extractChangedRows(results[casStatementIndex]) === 1) {
      return { rev: nextRev, setHash: nextSetHash, data: nextData };
    }

    if (referencedBlobCids.length > 0) {
      await assertAllBlobsStillPresent(environment, did, referencedBlobCids);
      if (crossSpacePolicy.tag === 'bounded') {
        crossSpacePolicy = await assertCrossSpaceBlobLinksAllowed(environment, {
          did,
          targetSpace: spaceUri,
          blobCids: referencedBlobCids,
          access: crossSpacePolicy.access,
          onDenied: 'notFound',
          signal: options.signal,
        });
      }
    }

    if (attempt < MAX_CAS_ATTEMPTS - 1) {
      await delayMs(jitteredBackoffMs());
    }
  }

  throw new SpaceConflictError(
    `Space repo write conflicted after ${MAX_CAS_ATTEMPTS} attempts`,
  );
}

export async function clearSpaceRecords(
  environment: Env,
  did: DidString,
  spaceReference: SpaceRef,
  options: ClearSpaceRecordsOptions = {},
): Promise<SpaceCommitResult | null> {
  const spaceUri = spaceReference.toString();
  const isAuthoritySpace = spaceReference.spaceDid === did;
  const keepCollections = options.keepCollections ?? [];

  for (let attempt = 0; attempt < MAX_CAS_ATTEMPTS; attempt += 1) {
    const readStatements: D1PreparedStatement[] = [
      environment.ALTERAN_DB.prepare(
        'SELECT space, set_hash, rev, emptied_at FROM space_repo WHERE space = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT DISTINCT collection FROM space_record WHERE space = ? ORDER BY collection ASC',
      ).bind(spaceUri),
    ];
    if (keepCollections.length > 0) {
      const keptPlaceholders = keepCollections.map(() => '?').join(', ');
      readStatements.push(
        environment.ALTERAN_DB.prepare(
          `SELECT collection, rkey, cid
           FROM space_record
           WHERE space = ? AND collection IN (${keptPlaceholders})`,
        ).bind(spaceUri, ...keepCollections),
      );
    }

    const readResults = await environment.ALTERAN_DB.batch(readStatements);
    const spaceRepoRow =
      ((readResults[0]?.results ?? []) as readonly SpaceRepoLookupRow[])[0] ?? null;
    const presentCollections = (
      (readResults[1]?.results ?? []) as ReadonlyArray<{ readonly collection: NsidString }>
    ).map((row) => row.collection);
    const keptRows =
      keepCollections.length > 0
        ? ((readResults[2]?.results ?? []) as readonly KeptRecordRow[])
        : [];

    const deletableCollections = spaceRepoRow
      ? presentCollections.filter((collection) => !keepCollections.includes(collection))
      : [];

    // Authorize against this exact CAS snapshot before revealing emptiness or
    // committing any deletes so concurrent writes into unauthorized collections
    // force a CAS retry and re-check.
    options.assertAuthorizedCollections?.(deletableCollections);

    if (!spaceRepoRow || deletableCollections.length === 0) {
      return null;
    }

    const repoCommit = new RepoCommit();
    for (const row of keptRows) {
      repoCommit.add(row.collection, row.rkey, parseCid(row.cid, { flavor: 'cbor' }));
    }

    const nowMs = Math.floor(options.nowMs ?? Date.now());
    const nextRev = nextTidAfter(spaceRepoRow.rev);
    const nextSetHash = repoCommit.setHash.state();
    const nextSetHashBase64 = toBase64(nextSetHash);
    const nextData = repoCommit.setHash.digest();
    const emptiedAt = repoCommit.setHash.isEmpty() ? nowMs : null;

    const { statements, casStatementIndex } = buildClearSpaceRecordsBatch(
      environment,
      {
        did,
        spaceUri,
        isAuthoritySpace,
        expectedPrevRev: spaceRepoRow.rev,
        nextRev,
        nextSetHashBase64,
        nextData,
        emptiedAt,
        nowMs,
        keepCollections,
      },
    );

    const results = await environment.ALTERAN_DB.batch([...statements]);
    if (extractChangedRows(results[casStatementIndex]) === 1) {
      return {
        rev: nextRev,
        setHash: nextSetHash,
        data: nextData,
      };
    }

    if (attempt < MAX_CAS_ATTEMPTS - 1) {
      await delayMs(jitteredBackoffMs());
    }
  }

  throw new SpaceConflictError(
    `Space repo clear conflicted after ${MAX_CAS_ATTEMPTS} attempts`,
  );
}
