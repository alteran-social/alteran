import type { DidString, NsidString, RecordKeyString, SpaceAtUriString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { buildRemoteNotifyOutboxStatements } from '../notifications/outbox';
import { buildCrossSpaceBlobSqlGuard } from './blob-access';
import type { PreparedSpaceCreate, PreparedSpaceUpdate, ResolvedSpaceBlobReference } from './validation';

export const MAX_IN_CLAUSE_PARAMETERS = 80;
export const MAX_OPLOG_ROWS_PER_STATEMENT = 10;

export type OplogInsertEntry = {
  readonly operationIndex: number;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string | null;
  readonly prev: string | null;
};

export type FinalRecordOutcome = PreparedSpaceCreate | PreparedSpaceUpdate | 'deleted';

export type BuildApplyBatchInput = {
  readonly did: DidString;
  readonly spaceReference: SpaceRef;
  readonly isAuthoritySpace: boolean;
  readonly spaceRepoExists: boolean;
  readonly expectedPrevRev: string | null;
  readonly nextRev: string;
  readonly nextSetHashBase64: string;
  readonly nextData: Uint8Array;
  readonly emptiedAt: number | null;
  readonly nowIso: string;
  readonly nowMs: number;
  readonly finalRecordOutcomes: ReadonlyMap<SpaceAtUriString, FinalRecordOutcome>;
  readonly urisToClearBlobs: readonly SpaceAtUriString[];
  readonly oplogEntries: readonly OplogInsertEntry[];
  readonly extraStatements: readonly D1PreparedStatement[];
  readonly includeRemoteNotifyOutbox: boolean;
  readonly allowedCrossSpaceSources?: readonly string[] | null;
};

export type BuiltCasBatch = {
  readonly statements: readonly D1PreparedStatement[];
  readonly casStatementIndex: number;
};

export function chunkArray<T>(items: readonly T[], chunkSize: number): readonly (readonly T[])[] {
  const chunks: (readonly T[])[] = [];
  for (let index = 0; index < items.length; index += chunkSize) {
    chunks.push(items.slice(index, index + chunkSize));
  }
  return chunks;
}

export function extractChangedRows(result: unknown): number {
  const meta = (result as { readonly meta?: Readonly<Record<string, unknown>> } | undefined)?.meta;
  const changes = meta?.changes ?? meta?.rows_written ?? meta?.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}

function collectUniqueReferencedBlobCids(
  finalRecordOutcomes: ReadonlyMap<SpaceAtUriString, FinalRecordOutcome>,
): readonly string[] {
  const uniqueCids = new Set<string>();
  for (const outcome of finalRecordOutcomes.values()) {
    if (outcome === 'deleted') {
      continue;
    }
    for (const blob of outcome.blobs) {
      uniqueCids.add(blob.cid);
    }
  }
  return Array.from(uniqueCids);
}

function collectFinalBlobLinks(
  finalRecordOutcomes: ReadonlyMap<SpaceAtUriString, FinalRecordOutcome>,
): readonly { readonly recordUri: SpaceAtUriString; readonly blob: ResolvedSpaceBlobReference }[] {
  const links: Array<{ readonly recordUri: SpaceAtUriString; readonly blob: ResolvedSpaceBlobReference }> = [];
  for (const [recordUri, outcome] of finalRecordOutcomes.entries()) {
    if (outcome === 'deleted') {
      continue;
    }
    for (const blob of outcome.blobs) {
      links.push({ recordUri, blob });
    }
  }
  return links;
}

export function buildApplySpaceWritesBatch(
  environment: Env,
  input: BuildApplyBatchInput,
): BuiltCasBatch {
  const database = environment.ALTERAN_DB;
  const spaceUri = input.spaceReference.toString();
  const statements: D1PreparedStatement[] = [];

  const uniqueBlobCids = collectUniqueReferencedBlobCids(input.finalRecordOutcomes);
  const uniqueBlobCidsJson =
    uniqueBlobCids.length > 0 ? JSON.stringify(uniqueBlobCids) : null;
  const blobConditions: string[] = [];
  const blobParameters: unknown[] = [];
  if (uniqueBlobCidsJson !== null) {
    // Use json_each(?) so atomic blob preconditions stay bounded in parameter
    // count regardless of how many blobs a batch references.
    blobConditions.push(
      '(SELECT COUNT(DISTINCT cid) FROM blob WHERE did = ? AND cid IN (SELECT value FROM json_each(?))) = ?',
    );
    blobParameters.push(input.did, uniqueBlobCidsJson, uniqueBlobCids.length);
    if (input.allowedCrossSpaceSources != null) {
      const crossSpaceGuard = buildCrossSpaceBlobSqlGuard({
        did: input.did,
        allowedSourceSpaces: input.allowedCrossSpaceSources,
        blobCidSource: { tag: 'jsonArray', blobCidsJson: uniqueBlobCidsJson },
      });
      blobConditions.push(crossSpaceGuard.clause);
      blobParameters.push(...crossSpaceGuard.parameters);
    }
  }
  const blobWhereSuffix =
    blobConditions.length > 0 ? ` AND ${blobConditions.join(' AND ')}` : '';

  if (!input.spaceRepoExists) {
    if (input.isAuthoritySpace) {
      statements.push(
        database
          .prepare(
            `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
             SELECT ?, NULL, NULL, NULL
             WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)${blobWhereSuffix}`,
          )
          .bind(spaceUri, spaceUri, ...blobParameters),
      );
    } else if (blobConditions.length > 0) {
      statements.push(
        database
          .prepare(
            `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
             SELECT ?, ?, NULL, ?, NULL
             WHERE ${blobConditions.join(' AND ')}`,
          )
          .bind(spaceUri, input.spaceReference.spaceType, input.nowIso, ...blobParameters),
        database
          .prepare(
            `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
             SELECT ?, NULL, NULL, NULL
             WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)${blobWhereSuffix}`,
          )
          .bind(spaceUri, spaceUri, ...blobParameters),
      );
    } else {
      statements.push(
        database
          .prepare(
            `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
             VALUES (?, ?, NULL, ?, NULL)`,
          )
          .bind(spaceUri, input.spaceReference.spaceType, input.nowIso),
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
  const casConditions: string[] = ['space = ?', 'rev IS ?'];
  const casParameters: unknown[] = [
    input.nextSetHashBase64,
    input.nextRev,
    input.emptiedAt,
    spaceUri,
    input.expectedPrevRev,
  ];
  if (input.isAuthoritySpace) {
    casConditions.push('EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)');
    casParameters.push(spaceUri);
  }
  if (blobConditions.length > 0) {
    casConditions.push(...blobConditions);
    casParameters.push(...blobParameters);
  }
  statements.push(
    database
      .prepare(
        `UPDATE space_repo
         SET set_hash = ?, rev = ?, emptied_at = ?
         WHERE ${casConditions.join(' AND ')}`,
      )
      .bind(...casParameters),
  );

  // Record deletes (chunked <= 80 URIs per statement).
  const deletedUris: SpaceAtUriString[] = [];
  for (const [uri, outcome] of input.finalRecordOutcomes.entries()) {
    if (outcome === 'deleted') {
      deletedUris.push(uri);
      continue;
    }
    statements.push(
      database
        .prepare(
          `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)
           ON CONFLICT(uri) DO UPDATE SET
             cid = excluded.cid,
             value = excluded.value,
             repo_rev = excluded.repo_rev,
             indexed_at = excluded.indexed_at`,
        )
        .bind(
          uri,
          spaceUri,
          outcome.collection,
          outcome.rkey,
          outcome.cid.toString(),
          outcome.encodedBase64,
          input.nextRev,
          input.nowIso,
          spaceUri,
          input.nextRev,
        ),
    );
  }

  for (const uriChunk of chunkArray(deletedUris, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = uriChunk.map(() => '?').join(', ');
    statements.push(
      database
        .prepare(
          `DELETE FROM space_record
           WHERE uri IN (${placeholders})
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(...uriChunk, spaceUri, input.nextRev),
    );
  }

  // Multi-row oplog inserts chunked <= 10 rows per statement (<= 72 bound params).
  for (const oplogChunk of chunkArray(input.oplogEntries, MAX_OPLOG_ROWS_PER_STATEMENT)) {
    const rowPlaceholders = oplogChunk.map(() => '(?, ?, ?, ?, ?, ?, ?)').join(', ');
    const rowParameters: unknown[] = [];
    for (const entry of oplogChunk) {
      rowParameters.push(
        spaceUri,
        input.nextRev,
        entry.operationIndex,
        entry.collection,
        entry.rkey,
        entry.cid,
        entry.prev,
      );
    }
    statements.push(
      database
        .prepare(
          `WITH pending(space, rev, operation_index, collection, rkey, cid, prev) AS (
             VALUES ${rowPlaceholders}
           )
           INSERT INTO space_record_oplog (space, rev, operation_index, collection, rkey, cid, prev)
           SELECT pending.space, pending.rev, pending.operation_index, pending.collection, pending.rkey, pending.cid, pending.prev
           FROM pending
           WHERE EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(...rowParameters, spaceUri, input.nextRev),
    );
  }

  // Clear old blob links for updated/deleted records (chunked <= 80 URIs).
  for (const uriChunk of chunkArray(input.urisToClearBlobs, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = uriChunk.map(() => '?').join(', ');
    statements.push(
      database
        .prepare(
          `DELETE FROM space_record_blob
           WHERE did = ?
             AND record_uri IN (${placeholders})
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.did, ...uriChunk, spaceUri, input.nextRev),
    );
  }

  // Insert final blob links joined against `blob` for existence safety.
  for (const link of collectFinalBlobLinks(input.finalRecordOutcomes)) {
    statements.push(
      database
        .prepare(
          `INSERT OR IGNORE INTO space_record_blob (did, blob_cid, record_uri, blob_key, space)
           SELECT b.did, b.cid, ?, b.key, ?
           FROM blob b
           WHERE b.did = ?
             AND b.cid = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(
          link.recordUri,
          spaceUri,
          input.did,
          link.blob.cid,
          spaceUri,
          input.nextRev,
        ),
    );
  }

  // Mark space-only blobs ineligible for public repo attachment.
  if (uniqueBlobCidsJson !== null) {
    statements.push(
      database
        .prepare(
          `UPDATE blob
           SET public_eligible = 0
           WHERE did = ?
             AND public_eligible = 1
             AND cid IN (SELECT value FROM json_each(?))
             AND NOT EXISTS (SELECT 1 FROM blob_usage WHERE did = blob.did AND cid = blob.cid)
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.did, uniqueBlobCidsJson, spaceUri, input.nextRev),
    );
  }

  for (const extraStatement of input.extraStatements) {
    statements.push(extraStatement);
  }

  if (input.includeRemoteNotifyOutbox) {
    const outboxStatements = buildRemoteNotifyOutboxStatements(environment, {
      repo: input.did,
      space: spaceUri,
      repoRev: input.nextRev,
      data: input.nextData,
      nowMs: input.nowMs,
    });
    for (const outboxStatement of outboxStatements) {
      statements.push(outboxStatement);
    }
  }

  return { statements, casStatementIndex };
}

export function buildClearSpaceRecordsBatch(
  environment: Env,
  input: {
    readonly did: DidString;
    readonly spaceUri: SpaceRefString;
    readonly isAuthoritySpace: boolean;
    readonly expectedPrevRev: string | null;
    readonly nextRev: string;
    readonly nextSetHashBase64: string;
    readonly nextData: Uint8Array;
    readonly emptiedAt: number | null;
    readonly nowMs: number;
    readonly keepCollections: readonly string[];
  },
): BuiltCasBatch {
  const database = environment.ALTERAN_DB;
  const statements: D1PreparedStatement[] = [];

  const casStatement = input.isAuthoritySpace
    ? database
        .prepare(
          `UPDATE space_repo
           SET set_hash = ?, rev = ?, emptied_at = ?
           WHERE space = ?
             AND rev IS ?
             AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)`,
        )
        .bind(
          input.nextSetHashBase64,
          input.nextRev,
          input.emptiedAt,
          input.spaceUri,
          input.expectedPrevRev,
          input.spaceUri,
        )
    : database
        .prepare(
          `UPDATE space_repo
           SET set_hash = ?, rev = ?, emptied_at = ?
           WHERE space = ?
             AND rev IS ?`,
        )
        .bind(
          input.nextSetHashBase64,
          input.nextRev,
          input.emptiedAt,
          input.spaceUri,
          input.expectedPrevRev,
        );
  statements.push(casStatement);

  if (input.keepCollections.length > 0) {
    const keepPlaceholders = input.keepCollections.map(() => '?').join(', ');
    statements.push(
      database
        .prepare(
          `DELETE FROM space_record_blob
           WHERE did = ?
             AND space = ?
             AND record_uri IN (
               SELECT uri FROM space_record
               WHERE space = ? AND collection NOT IN (${keepPlaceholders})
             )
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(
          input.did,
          input.spaceUri,
          input.spaceUri,
          ...input.keepCollections,
          input.spaceUri,
          input.nextRev,
        ),
      database
        .prepare(
          `DELETE FROM space_record
           WHERE space = ?
             AND collection NOT IN (${keepPlaceholders})
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.spaceUri, ...input.keepCollections, input.spaceUri, input.nextRev),
    );
  } else {
    statements.push(
      database
        .prepare(
          `DELETE FROM space_record_blob
           WHERE did = ?
             AND space = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.did, input.spaceUri, input.spaceUri, input.nextRev),
      database
        .prepare(
          `DELETE FROM space_record
           WHERE space = ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
        )
        .bind(input.spaceUri, input.spaceUri, input.nextRev),
    );
  }

  statements.push(
    database
      .prepare(
        `DELETE FROM space_record_oplog
         WHERE space = ?
           AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)`,
      )
      .bind(input.spaceUri, input.spaceUri, input.nextRev),
  );

  if (!input.isAuthoritySpace) {
    const outboxStatements = buildRemoteNotifyOutboxStatements(environment, {
      repo: input.did,
      space: input.spaceUri,
      repoRev: input.nextRev,
      data: input.nextData,
      nowMs: input.nowMs,
    });
    for (const outboxStatement of outboxStatements) {
      statements.push(outboxStatement);
    }
  }

  return { statements, casStatementIndex: 0 };
}
