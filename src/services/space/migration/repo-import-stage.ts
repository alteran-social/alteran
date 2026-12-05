import { type CborCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import type { DidString, NsidString, RecordKeyString, SpaceAtUriString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import type { AuthAccessContext } from '../../../lib/auth-scope';
import {
  SpaceConflictError,
  SpaceNotFound,
} from '../../../lib/space/errors';
import {
  assertCrossSpaceBlobLinksAllowed,
} from '../records/blob-access';
import {
  MAX_IN_CLAUSE_PARAMETERS,
  chunkArray,
  extractChangedRows,
} from '../records/store-batch';
import { nextTidAfter } from '../records/tid';
import { PUBLISHED_COLLECTIONS } from '../records/validation';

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

export type PreparedAuthorityImportRecord = {
  readonly row: StagedImportRecordRow;
  readonly cid: CborCid;
};

export type StagedImportBlobRow = {
  readonly did: DidString;
  readonly blobCid: string;
  readonly recordUri: SpaceAtUriString;
  readonly defaultBlobKey: string;
  readonly space: SpaceRefString;
};

type ExistingBlobKeyRow = {
  readonly cid: string;
  readonly key: string;
};

type SpaceLookupRow = {
  readonly uri: string;
  readonly deleted_at: string | null;
};

type SpaceRepoRevRow = {
  readonly rev: string | null;
};

type SpacePolicyJsonRow = {
  readonly policy_json: string;
};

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
        importId,
        row.uri,
        row.space,
        row.collection,
        row.rkey,
        row.cid,
        row.valueBase64,
        createdAtMs,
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
): Promise<void> {
  if (input.blobRows.length === 0) {
    return;
  }

  const uniqueCids = Array.from(new Set(input.blobRows.map((row) => row.blobCid)));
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
  await assertCrossSpaceBlobLinksAllowed(environment, {
    did: input.did,
    targetSpace: input.targetSpace,
    blobCids: uniqueCids,
    access: input.access,
    onDenied: 'forbidden',
    signal: input.signal,
  });

  const statements: D1PreparedStatement[] = [];
  for (const chunk of chunkArray(input.blobRows, MAX_STAGING_ROWS_PER_STATEMENT)) {
    const placeholders = chunk.map(() => '(?, ?, ?, ?, ?, ?, ?)').join(', ');
    const parameters: unknown[] = [];
    for (const row of chunk) {
      const resolvedKey = existingBlobKeys.get(row.blobCid) ?? row.defaultBlobKey;
      parameters.push(
        input.importId,
        row.did,
        row.blobCid,
        row.recordUri,
        resolvedKey,
        row.space,
        input.createdAtMs,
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

export async function commitStagedImportSwap(
  environment: Env,
  input: {
    readonly importId: string;
    readonly did: DidString;
    readonly spaceReference: SpaceRef;
    readonly baseSetHash: Uint8Array;
    readonly createdAtMs: number;
    readonly prepareAuthorityPublishedRecords?: () => Promise<
      readonly PreparedAuthorityImportRecord[]
    >;
    readonly onStagedRows?: () => void;
    readonly signal?: AbortSignal;
  },
): Promise<string> {
  const database = environment.ALTERAN_DB;
  const spaceUri = input.spaceReference.toString();
  const isAuthoritySpace = input.spaceReference.spaceDid === input.did;
  const publishedPlaceholders = PUBLISHED_COLLECTIONS.map(() => '?').join(', ');

  for (let attempt = 0; attempt < MAX_SWAP_CAS_ATTEMPTS; attempt += 1) {
    input.signal?.throwIfAborted();

    const readStatements: D1PreparedStatement[] = [
      database
        .prepare('SELECT uri, deleted_at FROM space WHERE uri = ? LIMIT 1')
        .bind(spaceUri),
      database
        .prepare('SELECT rev FROM space_repo WHERE space = ? LIMIT 1')
        .bind(spaceUri),
    ];
    if (isAuthoritySpace) {
      readStatements.push(
        database
          .prepare('SELECT policy_json FROM space_policy WHERE uri = ? LIMIT 1')
          .bind(spaceUri),
      );
    }

    const readResults = await database.batch(readStatements);
    const spaceRow = ((readResults[0]?.results ?? []) as readonly SpaceLookupRow[])[0] ?? null;
    const repoRow = ((readResults[1]?.results ?? []) as readonly SpaceRepoRevRow[])[0] ?? null;
    const policyRow = isAuthoritySpace
      ? ((readResults[2]?.results ?? []) as readonly SpacePolicyJsonRow[])[0] ?? null
      : null;

    if (isAuthoritySpace && (!spaceRow || spaceRow.deleted_at !== null || !policyRow)) {
      throw new SpaceNotFound('Space not found');
    }

    const finalCommit = RepoCommit.fromState(input.baseSetHash);
    if (isAuthoritySpace && input.prepareAuthorityPublishedRecords) {
      if (attempt > 0) {
        await database
          .prepare(
            `DELETE FROM space_import_staging
             WHERE import_id = ? AND collection IN (${publishedPlaceholders})`,
          )
          .bind(input.importId, ...PUBLISHED_COLLECTIONS)
          .run();
      }
      const publishedRecords = await input.prepareAuthorityPublishedRecords();
      input.signal?.throwIfAborted();
      if (publishedRecords.length > 0) {
        input.onStagedRows?.();
        await flushRecordStagingChunk(
          environment,
          input.importId,
          publishedRecords.map((item) => item.row),
          input.createdAtMs,
          input.signal,
        );
        for (const item of publishedRecords) {
          finalCommit.add(item.row.collection, item.row.rkey, item.cid);
        }
      }
    }

    const setHashBase64 = toBase64(finalCommit.setHash.state());
    const expectedPrevRev = repoRow?.rev ?? null;
    const nextRev = nextTidAfter(expectedPrevRev);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const emptiedAt = finalCommit.setHash.isEmpty() ? nowMs : null;

    const statements: D1PreparedStatement[] = [];
    if (repoRow === null) {
      if (isAuthoritySpace) {
        statements.push(
          database
            .prepare(
              `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
               SELECT ?, NULL, NULL, NULL
               WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)`,
            )
            .bind(spaceUri, spaceUri),
        );
      } else {
        statements.push(
          database
            .prepare(
              `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
               VALUES (?, ?, NULL, ?, NULL)`,
            )
            .bind(spaceUri, input.spaceReference.spaceType, nowIso),
          database
            .prepare(
              `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
               VALUES (?, NULL, NULL, NULL)`,
            )
            .bind(spaceUri),
        );
      }
    }

    const casStatementIndex = statements.length;
    statements.push(
      isAuthoritySpace && policyRow
        ? database
            .prepare(
              `UPDATE space_repo
               SET set_hash = ?, rev = ?, emptied_at = ?
               WHERE space = ?
                 AND rev IS ?
                 AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
                 AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)`,
            )
            .bind(
              setHashBase64,
              nextRev,
              emptiedAt,
              spaceUri,
              expectedPrevRev,
              spaceUri,
              spaceUri,
              policyRow.policy_json,
            )
        : database
            .prepare(
              `UPDATE space_repo
               SET set_hash = ?, rev = ?, emptied_at = ?
               WHERE space = ?
                 AND rev IS ?`,
            )
            .bind(setHashBase64, nextRev, emptiedAt, spaceUri, expectedPrevRev),
    );

    statements.push(
      database
        .prepare(
          `DELETE FROM space_record_blob
           WHERE did = ?
             AND space = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.did, spaceUri, spaceUri, nextRev),
      database
        .prepare(
          `DELETE FROM space_record
           WHERE space = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(spaceUri, spaceUri, nextRev),
      database
        .prepare(
          `INSERT INTO space_record (
             uri, space, collection, rkey, cid, value, repo_rev, indexed_at
           )
           SELECT uri, space, collection, rkey, cid, value, ?, ?
           FROM space_import_staging
           WHERE import_id = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(nextRev, nowIso, input.importId, spaceUri, nextRev),
      database
        .prepare(
          `INSERT OR IGNORE INTO space_record_blob (
             did, blob_cid, record_uri, blob_key, space
           )
           SELECT did, blob_cid, record_uri, blob_key, space
           FROM space_import_blob_staging
           WHERE import_id = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.importId, spaceUri, nextRev),
      database
        .prepare(
          `UPDATE blob
           SET public_eligible = 0
           WHERE did = ?
             AND public_eligible = 1
             AND cid IN (
               SELECT DISTINCT blob_cid FROM space_import_blob_staging WHERE import_id = ?
             )
             AND NOT EXISTS (
               SELECT 1 FROM blob_usage WHERE did = blob.did AND cid = blob.cid
             )
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.did, input.importId, spaceUri, nextRev),
      database
        .prepare(
          `DELETE FROM space_record_oplog
           WHERE space = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(spaceUri, spaceUri, nextRev),
      database
        .prepare(
          `DELETE FROM space_import_blob_staging
           WHERE import_id = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.importId, spaceUri, nextRev),
      database
        .prepare(
          `DELETE FROM space_import_staging
           WHERE import_id = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.importId, spaceUri, nextRev),
    );

    const results = await database.batch(statements);
    if (extractChangedRows(results[casStatementIndex]) === 1) {
      return nextRev;
    }

    if (attempt < MAX_SWAP_CAS_ATTEMPTS - 1) {
      await delayMs(jitteredBackoffMs());
    }
  }

  throw new SpaceConflictError(
    `Space repo import conflicted after ${MAX_SWAP_CAS_ATTEMPTS} attempts`,
  );
}
