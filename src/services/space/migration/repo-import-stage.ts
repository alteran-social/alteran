import { toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import type { DidString, NsidString, RecordKeyString, SpaceAtUriString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import type { AuthAccessContext } from '../../../lib/auth-scope';
import { SpaceConflictError, SpaceNotFound } from '../../../lib/space/errors';
import { buildMemberSnapshotGuard } from '../lifecycle/update-batch';
import {
  type SnapshotMemberRow,
  preparePolicyUpdateWritesFromSnapshot,
  serializeMemberSnapshotDigest,
} from '../lifecycle/update-writes';
import { areMembersPublished, normalizeSpacePolicy } from '../policies/policy';
import {
  type CrossSpaceBlobPolicy,
  assertCrossSpaceBlobLinksAllowed,
  buildCrossSpaceBlobSqlGuard,
} from '../records/blob-access';
import {
  MAX_IN_CLAUSE_PARAMETERS,
  chunkArray,
  extractChangedRows,
} from '../records/store-batch';
import { nextTidAfter } from '../records/tid';
import { PUBLISHED_COLLECTIONS, type PreparedSpaceWrite } from '../records/validation';

const MAX_STAGING_ROWS_PER_STATEMENT = 10;
const MAX_STAGING_STATEMENTS_PER_BATCH = 25;
const MAX_SWAP_CAS_ATTEMPTS = 5;
const MIN_CAS_BACKOFF_MS = 5;
const MAX_CAS_BACKOFF_MS = 50;

export type StagedImportRecordRow = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string;
  readonly valueBase64: string;
};

export type StagedImportBlobRow = {
  readonly did: DidString;
  readonly blobCid: string;
  readonly recordUri: SpaceAtUriString;
  readonly defaultBlobKey: string;
  readonly space: SpaceRefString;
};

export type StageImportBlobsResult = {
  readonly stagedBlobCount: number;
  readonly crossSpacePolicy: CrossSpaceBlobPolicy;
};

type ExistingBlobKeyRow = { readonly cid: string; readonly key: string };
type SpaceLookupRow = { readonly uri: string; readonly deleted_at: string | null };
type SpaceRepoRevRow = { readonly rev: string | null };
type SpacePolicyJsonRow = { readonly policy_json: string };
type CountRow = { readonly count: number };

function delayMs(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function jitteredBackoffMs(): number {
  return (
    MIN_CAS_BACKOFF_MS +
    Math.floor(Math.random() * (MAX_CAS_BACKOFF_MS - MIN_CAS_BACKOFF_MS + 1))
  );
}

async function executeBoundedStatementBatches(
  environment: Env,
  statements: readonly D1PreparedStatement[],
  signal?: AbortSignal,
): Promise<void> {
  for (const statementBatch of chunkArray(statements, MAX_STAGING_STATEMENTS_PER_BATCH)) {
    signal?.throwIfAborted();
    await environment.ALTERAN_DB.batch([...statementBatch]);
  }
}

export async function flushRecordStagingChunk(
  environment: Env,
  importId: string,
  records: readonly StagedImportRecordRow[],
  createdAtMs: number,
  signal?: AbortSignal,
): Promise<void> {
  if (records.length === 0) {
    return;
  }
  const statements: D1PreparedStatement[] = [];
  for (const chunk of chunkArray(records, MAX_STAGING_ROWS_PER_STATEMENT)) {
    const placeholders = chunk.map(() => '(?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
    const parameters: unknown[] = [];
    for (const row of chunk) {
      parameters.push(
        importId, row.uri, row.space, row.collection,
        row.rkey, row.cid, row.valueBase64, createdAtMs,
      );
    }
    statements.push(
      environment.ALTERAN_DB.prepare(
        `INSERT INTO space_import_staging (
           import_id, uri, space, collection, rkey, cid, value, created_at
         ) VALUES ${placeholders}`,
      ).bind(...parameters),
    );
  }
  await executeBoundedStatementBatches(environment, statements, signal);
}

export async function verifyAndStageImportBlobs(
  environment: Env,
  input: {
    readonly importId: string;
    readonly did: DidString;
    readonly targetSpace: SpaceRefString;
    readonly blobRows: readonly StagedImportBlobRow[];
    readonly access: AuthAccessContext;
    readonly createdAtMs: number;
    readonly signal?: AbortSignal;
  },
): Promise<StageImportBlobsResult> {
  if (input.blobRows.length === 0) {
    return { stagedBlobCount: 0, crossSpacePolicy: { tag: 'unrestricted' } };
  }

  // Deduplicate by primary key (did, blob_cid, record_uri) so stagedBlobCount
  // matches COUNT(*) in space_import_blob_staging even when a record repeats a CID.
  const deduplicatedMap = new Map<string, StagedImportBlobRow>();
  for (const row of input.blobRows) {
    const dedupeKey = `${row.did}\0${row.blobCid}\0${row.recordUri}`;
    if (!deduplicatedMap.has(dedupeKey)) {
      deduplicatedMap.set(dedupeKey, row);
    }
  }
  const uniqueBlobRows = Array.from(deduplicatedMap.values());
  const uniqueCids = Array.from(new Set(uniqueBlobRows.map((row) => row.blobCid)));
  const existingBlobKeys = new Map<string, string>();

  for (const cidChunk of chunkArray(uniqueCids, MAX_IN_CLAUSE_PARAMETERS)) {
    input.signal?.throwIfAborted();
    const placeholders = cidChunk.map(() => '?').join(', ');
    const result = await environment.ALTERAN_DB.prepare(
      `SELECT cid, key FROM blob WHERE did = ? AND cid IN (${placeholders})`,
    )
      .bind(input.did, ...cidChunk)
      .all<ExistingBlobKeyRow>();
    for (const row of (result.results ?? []) as readonly ExistingBlobKeyRow[]) {
      existingBlobKeys.set(row.cid, row.key);
    }
  }

  // Verify cross-space isolation across ALL referenced CIDs (including CIDs
  // not yet present in `blob`) in chunked queries to block blind pre-linking.
  const crossSpacePolicy = await assertCrossSpaceBlobLinksAllowed(environment, {
    did: input.did,
    targetSpace: input.targetSpace,
    blobCids: uniqueCids,
    access: input.access,
    onDenied: 'forbidden',
    signal: input.signal,
  });

  const statements: D1PreparedStatement[] = [];
  for (const chunk of chunkArray(uniqueBlobRows, MAX_STAGING_ROWS_PER_STATEMENT)) {
    const placeholders = chunk.map(() => '(?, ?, ?, ?, ?, ?, ?)').join(', ');
    const parameters: unknown[] = [];
    for (const row of chunk) {
      const resolvedKey = existingBlobKeys.get(row.blobCid) ?? row.defaultBlobKey;
      parameters.push(
        input.importId, row.did, row.blobCid, row.recordUri,
        resolvedKey, row.space, input.createdAtMs,
      );
    }
    statements.push(
      environment.ALTERAN_DB.prepare(
        `INSERT OR IGNORE INTO space_import_blob_staging (
           import_id, did, blob_cid, record_uri, blob_key, space, created_at
         ) VALUES ${placeholders}`,
      ).bind(...parameters),
    );
  }
  await executeBoundedStatementBatches(environment, statements, input.signal);

  return { stagedBlobCount: uniqueBlobRows.length, crossSpacePolicy };
}

export async function cleanupImportStaging(
  environment: Env,
  importId: string,
): Promise<void> {
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      'DELETE FROM space_import_blob_staging WHERE import_id = ?',
    ).bind(importId),
    environment.ALTERAN_DB.prepare(
      'DELETE FROM space_import_staging WHERE import_id = ?',
    ).bind(importId),
  ]);
}

function readCountFromBatchResult(
  result: { readonly results?: unknown[] } | undefined,
): number {
  const row = ((result?.results ?? []) as readonly CountRow[])[0];
  return Number(row?.count ?? 0);
}

function toStagedRecordRow(
  write: Exclude<PreparedSpaceWrite, { readonly action: 'delete' }>,
): StagedImportRecordRow {
  return {
    uri: write.uri,
    space: write.space,
    collection: write.collection,
    rkey: write.rkey,
    cid: write.cid.toString(),
    valueBase64: write.encodedBase64,
  };
}

export async function commitStagedImportSwap(
  environment: Env,
  input: {
    readonly importId: string;
    readonly did: DidString;
    readonly spaceReference: SpaceRef;
    readonly baseSetHash: Uint8Array;
    readonly expectedRecordStagingCount: number;
    readonly expectedBlobStagingCount: number;
    readonly crossSpacePolicy?: CrossSpaceBlobPolicy;
    readonly createdAtMs: number;
    readonly onStagedRows?: () => void;
    readonly signal?: AbortSignal;
  },
): Promise<string> {
  const database = environment.ALTERAN_DB;
  const spaceUri = input.spaceReference.toString();
  const isAuthoritySpace = input.spaceReference.spaceDid === input.did;
  const publishedPlaceholders = PUBLISHED_COLLECTIONS.map(() => '?').join(', ');
  const revGuard = 'EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)';
  let crossSpacePolicy: CrossSpaceBlobPolicy =
    input.crossSpacePolicy ?? { tag: 'unrestricted' };

  for (let attempt = 0; attempt < MAX_SWAP_CAS_ATTEMPTS; attempt += 1) {
    input.signal?.throwIfAborted();

    const readStatements: D1PreparedStatement[] = [
      database.prepare('SELECT uri, deleted_at FROM space WHERE uri = ? LIMIT 1').bind(spaceUri),
      database.prepare('SELECT rev FROM space_repo WHERE space = ? LIMIT 1').bind(spaceUri),
      database
        .prepare(
          `SELECT COUNT(*) AS count FROM space_import_staging
           WHERE import_id = ? AND collection NOT IN (${publishedPlaceholders})`,
        )
        .bind(input.importId, ...PUBLISHED_COLLECTIONS),
      database
        .prepare('SELECT COUNT(*) AS count FROM space_import_blob_staging WHERE import_id = ?')
        .bind(input.importId),
    ];
    if (isAuthoritySpace) {
      readStatements.push(
        database.prepare('SELECT policy_json FROM space_policy WHERE uri = ? LIMIT 1').bind(spaceUri),
        database
          .prepare('SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did ASC')
          .bind(spaceUri),
      );
    }

    const readResults = await database.batch(readStatements);
    const spaceRow = ((readResults[0]?.results ?? []) as readonly SpaceLookupRow[])[0] ?? null;
    const repoRow = ((readResults[1]?.results ?? []) as readonly SpaceRepoRevRow[])[0] ?? null;
    const stagedUserCount = readCountFromBatchResult(readResults[2]);
    const stagedBlobCount = readCountFromBatchResult(readResults[3]);
    const policyRow = isAuthoritySpace
      ? ((readResults[4]?.results ?? []) as readonly SpacePolicyJsonRow[])[0] ?? null
      : null;
    const memberRows = isAuthoritySpace
      ? ((readResults[5]?.results ?? []) as readonly SnapshotMemberRow[])
      : [];

    if (isAuthoritySpace && (!spaceRow || spaceRow.deleted_at !== null || !policyRow)) {
      throw new SpaceNotFound('Space not found');
    }
    if (
      stagedUserCount !== input.expectedRecordStagingCount ||
      stagedBlobCount !== input.expectedBlobStagingCount
    ) {
      throw new SpaceConflictError('Space repo import staging expired before commit');
    }

    const finalCommit = RepoCommit.fromState(input.baseSetHash);
    let publishedRecordCount = 0;
    let guardMemberSnapshot = false;
    let memberSnapshotDigest = '';

    if (isAuthoritySpace && policyRow !== null) {
      const parsedPolicy = normalizeSpacePolicy(JSON.parse(policyRow.policy_json));
      guardMemberSnapshot = areMembersPublished(parsedPolicy);
      memberSnapshotDigest = guardMemberSnapshot
        ? serializeMemberSnapshotDigest(memberRows)
        : '';
      if (attempt > 0) {
        await database
          .prepare(
            `DELETE FROM space_import_staging
             WHERE import_id = ? AND collection IN (${publishedPlaceholders})`,
          )
          .bind(input.importId, ...PUBLISHED_COLLECTIONS)
          .run();
      }
      const publishedWrites = (
        await preparePolicyUpdateWritesFromSnapshot(input.spaceReference, {
          nextPolicy: parsedPolicy,
          discardMembers: false,
          memberPublishChanged: true,
          memberRows,
          existingRecords: [],
        })
      ).filter(
        (write): write is Exclude<PreparedSpaceWrite, { readonly action: 'delete' }> =>
          write.action !== 'delete',
      );
      input.signal?.throwIfAborted();
      publishedRecordCount = publishedWrites.length;
      if (publishedWrites.length > 0) {
        input.onStagedRows?.();
        await flushRecordStagingChunk(
          environment,
          input.importId,
          publishedWrites.map(toStagedRecordRow),
          input.createdAtMs,
          input.signal,
        );
        for (const write of publishedWrites) {
          finalCommit.add(write.collection, write.rkey, write.cid);
        }
      }
    }

    const totalExpectedRecordStagingCount =
      input.expectedRecordStagingCount + publishedRecordCount;
    const setHashBase64 = toBase64(finalCommit.setHash.state());
    const expectedPrevRev = repoRow?.rev ?? null;
    const nextRev = nextTidAfter(expectedPrevRev);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const emptiedAt = finalCommit.setHash.isEmpty() ? nowMs : null;

    const stagingAndBlobConditions: string[] = [
      '(SELECT COUNT(*) FROM space_import_staging WHERE import_id = ?) = ?',
      '(SELECT COUNT(*) FROM space_import_blob_staging WHERE import_id = ?) = ?',
    ];
    const stagingAndBlobParameters: unknown[] = [
      input.importId,
      totalExpectedRecordStagingCount,
      input.importId,
      input.expectedBlobStagingCount,
    ];
    if (crossSpacePolicy.tag === 'bounded' && input.expectedBlobStagingCount > 0) {
      const crossSpaceGuard = buildCrossSpaceBlobSqlGuard({
        did: input.did,
        allowedSourceSpaces: crossSpacePolicy.allowedSourceSpaces,
        blobCidSource: { tag: 'importStaging', importId: input.importId },
      });
      stagingAndBlobConditions.push(crossSpaceGuard.clause);
      stagingAndBlobParameters.push(...crossSpaceGuard.parameters);
    }
    const stagingAndBlobClause = stagingAndBlobConditions.join(' AND ');

    const statements: D1PreparedStatement[] = [];
    if (repoRow === null) {
      if (!isAuthoritySpace) {
        statements.push(
          database
            .prepare(
              `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
               SELECT ?, ?, NULL, ?, NULL WHERE ${stagingAndBlobClause}`,
            )
            .bind(spaceUri, input.spaceReference.spaceType, nowIso, ...stagingAndBlobParameters),
        );
      }
      statements.push(
        database
          .prepare(
            `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
             SELECT ?, NULL, NULL, NULL
             WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
               AND ${stagingAndBlobClause}`,
          )
          .bind(spaceUri, spaceUri, ...stagingAndBlobParameters),
      );
    }

    const casStatementIndex = statements.length;
    const casConditions: string[] = ['space = ?', 'rev IS ?'];
    const casParameters: unknown[] = [setHashBase64, nextRev, emptiedAt, spaceUri, expectedPrevRev];
    if (isAuthoritySpace && policyRow !== null) {
      casConditions.push(
        'EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)',
        'EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)',
      );
      casParameters.push(spaceUri, spaceUri, policyRow.policy_json);
      if (guardMemberSnapshot) {
        const memberGuard = buildMemberSnapshotGuard(spaceUri, memberSnapshotDigest);
        casConditions.push(memberGuard.clause);
        casParameters.push(...memberGuard.parameters);
      }
    }
    casConditions.push(...stagingAndBlobConditions);
    casParameters.push(...stagingAndBlobParameters);

    statements.push(
      database
        .prepare(`UPDATE space_repo SET set_hash = ?, rev = ?, emptied_at = ? WHERE ${casConditions.join(' AND ')}`)
        .bind(...casParameters),
      database.prepare(`DELETE FROM space_record_blob WHERE did = ? AND space = ? AND ${revGuard}`).bind(input.did, spaceUri, spaceUri, nextRev),
      database.prepare(`DELETE FROM space_record WHERE space = ? AND ${revGuard}`).bind(spaceUri, spaceUri, nextRev),
      database
        .prepare(
          `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
           SELECT uri, space, collection, rkey, cid, value, ?, ?
           FROM space_import_staging WHERE import_id = ? AND ${revGuard}`,
        )
        .bind(nextRev, nowIso, input.importId, spaceUri, nextRev),
      database
        .prepare(
          `INSERT OR IGNORE INTO space_record_blob (did, blob_cid, record_uri, blob_key, space)
           SELECT did, blob_cid, record_uri, blob_key, space
           FROM space_import_blob_staging WHERE import_id = ? AND ${revGuard}`,
        )
        .bind(input.importId, spaceUri, nextRev),
      database
        .prepare(
          `UPDATE blob SET public_eligible = 0
           WHERE did = ? AND public_eligible = 1
             AND cid IN (SELECT DISTINCT blob_cid FROM space_import_blob_staging WHERE import_id = ?)
             AND NOT EXISTS (SELECT 1 FROM blob_usage WHERE did = blob.did AND cid = blob.cid)
             AND ${revGuard}`,
        )
        .bind(input.did, input.importId, spaceUri, nextRev),
      database.prepare(`DELETE FROM space_record_oplog WHERE space = ? AND ${revGuard}`).bind(spaceUri, spaceUri, nextRev),
      database.prepare(`DELETE FROM space_import_blob_staging WHERE import_id = ? AND ${revGuard}`).bind(input.importId, spaceUri, nextRev),
      database.prepare(`DELETE FROM space_import_staging WHERE import_id = ? AND ${revGuard}`).bind(input.importId, spaceUri, nextRev),
    );

    const results = await database.batch(statements);
    if (extractChangedRows(results[casStatementIndex]) === 1) {
      return nextRev;
    }

    const postMissChecks = await database.batch([
      database.prepare('SELECT COUNT(*) AS count FROM space_import_staging WHERE import_id = ?').bind(input.importId),
      database.prepare('SELECT COUNT(*) AS count FROM space_import_blob_staging WHERE import_id = ?').bind(input.importId),
    ]);
    if (
      readCountFromBatchResult(postMissChecks[0]) !== totalExpectedRecordStagingCount ||
      readCountFromBatchResult(postMissChecks[1]) !== input.expectedBlobStagingCount
    ) {
      throw new SpaceConflictError('Space repo import staging expired before commit');
    }

    if (crossSpacePolicy.tag === 'bounded' && input.expectedBlobStagingCount > 0) {
      const stagedCidsResult = await database
        .prepare('SELECT DISTINCT blob_cid FROM space_import_blob_staging WHERE import_id = ?')
        .bind(input.importId)
        .all<{ readonly blob_cid: string }>();
      const stagedCids = (
        (stagedCidsResult.results ?? []) as ReadonlyArray<{ readonly blob_cid: string }>
      ).map((row) => row.blob_cid);
      crossSpacePolicy = await assertCrossSpaceBlobLinksAllowed(environment, {
        did: input.did,
        targetSpace: spaceUri,
        blobCids: stagedCids,
        access: crossSpacePolicy.access,
        onDenied: 'forbidden',
        signal: input.signal,
      });
    }

    if (attempt < MAX_SWAP_CAS_ATTEMPTS - 1) {
      await delayMs(jitteredBackoffMs());
    }
  }

  throw new SpaceConflictError(
    `Space repo import conflicted after ${MAX_SWAP_CAS_ATTEMPTS} attempts`,
  );
}
