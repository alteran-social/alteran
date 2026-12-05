import { purgeTombstonedBlobsFromR2 } from '../../../db/dal';
import type { Env } from '../../../env';
import { pruneExpiredNegativeLexiconCache } from '../../../lib/oauth/lexicon-resolver';
import { pruneExpiredRateLimitWindows } from '../../../lib/ratelimit';
import { pruneExpiredReplayNonces } from '../../../lib/space/replay-nonce';
import { pruneExpiredRevokedSpaceCredentials } from '../../../lib/space/revocation';
import { extractChangedRows } from './retry-store';
import { resolveConfiguredAuthorityDid } from './transport';

export const ABANDONED_IMPORT_STAGING_TTL_MS = 60 * 60 * 1000;
export const EMPTY_REPO_AND_REMOVED_WRITER_RETENTION_MS = 72 * 60 * 60 * 1000;
const DEFAULT_MAX_PURGED_BLOBS = 25;

export type SpaceMaintenanceOptions = {
  readonly nowMs?: number;
  readonly maxPurgedBlobs?: number;
  readonly blobGracePeriodMs?: number;
};

export type SpaceMaintenanceResult = {
  readonly prunedRevokedCredentials: number;
  readonly prunedReplayNonces: number;
  readonly prunedRateLimitWindows: number;
  readonly prunedImportStagingRows: number;
  readonly prunedImportBlobStagingRows: number;
  readonly prunedNegativeLexiconCache: number;
  readonly purgedTombstonedBlobs: number;
  readonly prunedEmptySpaceRepos: number;
  readonly prunedOrphanedRemoteSpaces: number;
  readonly prunedRemovedSpaceWriters: number;
};

async function pruneAbandonedImportStaging(
  environment: Env,
  nowMs: number,
): Promise<{
  readonly stagingRows: number;
  readonly blobStagingRows: number;
}> {
  const cutoffMs = Math.floor(nowMs - ABANDONED_IMPORT_STAGING_TTL_MS);
  const [stagingResult, blobStagingResult] = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      'DELETE FROM space_import_staging WHERE created_at <= ?',
    ).bind(cutoffMs),
    environment.ALTERAN_DB.prepare(
      'DELETE FROM space_import_blob_staging WHERE created_at <= ?',
    ).bind(cutoffMs),
  ]);
  return {
    stagingRows: extractChangedRows(stagingResult),
    blobStagingRows: extractChangedRows(blobStagingResult),
  };
}

async function pruneEmptySpaceRepos(
  environment: Env,
  nowMs: number,
): Promise<{
  readonly prunedEmptySpaceRepos: number;
  readonly prunedOrphanedRemoteSpaces: number;
}> {
  const cutoffMs = Math.floor(
    nowMs - EMPTY_REPO_AND_REMOVED_WRITER_RETENTION_MS,
  );
  const configuredDid = await resolveConfiguredAuthorityDid(environment);
  const authorityPrefix =
    configuredDid !== null ? `at:space/${configuredDid}/` : null;

  // Delete space_repo rows empty for >=72h with zero space_record rows, then
  // prune any orphaned remote space rows (no space_policy, no space_repo).
  // Never delete authority space rows or deleted_at IS NOT NULL tombstones,
  // and never emit any notification on GC.
  const orphanSpaceStatement =
    authorityPrefix !== null
      ? environment.ALTERAN_DB.prepare(
          `DELETE FROM space
           WHERE deleted_at IS NULL
             AND substr(uri, 1, ?) != ?
             AND NOT EXISTS (
               SELECT 1 FROM space_policy WHERE space_policy.uri = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_repo WHERE space_repo.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_record WHERE space_record.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_writer WHERE space_writer.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_notify_registration WHERE space_notify_registration.space = space.uri
             )`,
        ).bind(authorityPrefix.length, authorityPrefix)
      : environment.ALTERAN_DB.prepare(
          `DELETE FROM space
           WHERE deleted_at IS NULL
             AND NOT EXISTS (
               SELECT 1 FROM space_policy WHERE space_policy.uri = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_repo WHERE space_repo.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_record WHERE space_record.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_writer WHERE space_writer.space = space.uri
             )
             AND NOT EXISTS (
               SELECT 1 FROM space_notify_registration WHERE space_notify_registration.space = space.uri
             )`,
        );

  const [, repoDeleteResult, orphanSpaceDeleteResult] =
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        `DELETE FROM space_record_oplog
         WHERE space IN (
           SELECT space
           FROM space_repo
           WHERE emptied_at IS NOT NULL
             AND emptied_at <= ?
             AND NOT EXISTS (
               SELECT 1
               FROM space_record
               WHERE space_record.space = space_repo.space
             )
         )`,
      ).bind(cutoffMs),
      environment.ALTERAN_DB.prepare(
        `DELETE FROM space_repo
         WHERE emptied_at IS NOT NULL
           AND emptied_at <= ?
           AND NOT EXISTS (
             SELECT 1
             FROM space_record
             WHERE space_record.space = space_repo.space
           )`,
      ).bind(cutoffMs),
      orphanSpaceStatement,
    ]);
  return {
    prunedEmptySpaceRepos: extractChangedRows(repoDeleteResult),
    prunedOrphanedRemoteSpaces: extractChangedRows(orphanSpaceDeleteResult),
  };
}

async function pruneRemovedSpaceWriters(
  environment: Env,
  nowMs: number,
): Promise<number> {
  const cutoffIso = new Date(
    Math.floor(nowMs - EMPTY_REPO_AND_REMOVED_WRITER_RETENTION_MS),
  ).toISOString();
  const result = await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_writer
     WHERE removed_at IS NOT NULL
       AND removed_at <= ?`,
  )
    .bind(cutoffIso)
    .run();
  return extractChangedRows(result);
}

export async function runPeriodicSpaceMaintenance(
  environment: Env,
  options?: SpaceMaintenanceOptions,
): Promise<SpaceMaintenanceResult> {
  const nowMs = Math.floor(options?.nowMs ?? Date.now());
  const prunedRevokedCredentials = await pruneExpiredRevokedSpaceCredentials(
    environment,
    nowMs,
  );
  const prunedReplayNonces = await pruneExpiredReplayNonces(environment, nowMs);
  const prunedRateLimitWindows = await pruneExpiredRateLimitWindows(
    environment,
    nowMs,
  );
  const stagingPrune = await pruneAbandonedImportStaging(environment, nowMs);
  const prunedNegativeLexiconCache = await pruneExpiredNegativeLexiconCache(
    environment,
    nowMs,
  );
  const purgedTombstonedBlobs = await purgeTombstonedBlobsFromR2(environment, {
    now: nowMs,
    limit: options?.maxPurgedBlobs ?? DEFAULT_MAX_PURGED_BLOBS,
    gracePeriodMs: options?.blobGracePeriodMs,
  });
  const emptyRepoPrune = await pruneEmptySpaceRepos(environment, nowMs);
  const prunedRemovedSpaceWriters = await pruneRemovedSpaceWriters(
    environment,
    nowMs,
  );

  return {
    prunedRevokedCredentials,
    prunedReplayNonces,
    prunedRateLimitWindows,
    prunedImportStagingRows: stagingPrune.stagingRows,
    prunedImportBlobStagingRows: stagingPrune.blobStagingRows,
    prunedNegativeLexiconCache,
    purgedTombstonedBlobs,
    prunedEmptySpaceRepos: emptyRepoPrune.prunedEmptySpaceRepos,
    prunedOrphanedRemoteSpaces: emptyRepoPrune.prunedOrphanedRemoteSpaces,
    prunedRemovedSpaceWriters,
  };
}
