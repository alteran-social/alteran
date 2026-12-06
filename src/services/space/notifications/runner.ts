import type { Env } from '../../../env';
import { errorMessage } from '../../../lib/errors';
import { logger } from '../../../lib/logger';
import {
  type SpaceMaintenanceOptions,
  type SpaceMaintenanceResult,
  runPeriodicSpaceMaintenance,
} from './maintenance';
import {
  type StoredRepoUpdateRetryRow,
  type StoredSyncerNoticeRetryRow,
  extractChangedRows,
} from './retry-store';
import {
  isSyncerNoticeOwed,
  processDueRepoRetry,
  processDueSyncerRetry,
} from './retry-workers';
import {
  resolveConfiguredAuthorityDid,
  runWithBoundedConcurrency,
} from './transport';

export {
  isSyncerNoticeOwed,
  runPeriodicSpaceMaintenance,
  type SpaceMaintenanceOptions,
  type SpaceMaintenanceResult,
};

export const DEFAULT_MAX_REPO_RETRIES_PER_TICK = 5;
export const DEFAULT_MAX_SYNCER_RETRIES_PER_TICK = 5;
export const DEFAULT_NOTIFICATION_LEASE_DURATION_MS = 60_000;
const RETRY_DRAIN_CONCURRENCY = 4;

export type DrainSpaceNotificationRetriesOptions = {
  readonly nowMs?: number;
  readonly owner?: string;
  readonly maxRepoRetries?: number;
  readonly maxSyncerRetries?: number;
  readonly leaseDurationMs?: number;
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
};

export type DrainSpaceNotificationRetriesResult = {
  readonly idle: boolean;
  readonly leaseAcquired: boolean;
  readonly processedRepoRetries: number;
  readonly processedSyncerRetries: number;
};

async function hasDueNotifications(
  environment: Env,
  nowMs: number,
): Promise<{ readonly hasRepoDue: boolean; readonly hasSyncerDue: boolean }> {
  const row = await environment.ALTERAN_DB.prepare(
    `SELECT
       EXISTS(SELECT 1 FROM space_notification_retry WHERE retry_at <= ?) AS hasRepoDue,
       EXISTS(SELECT 1 FROM space_syncer_notification_retry WHERE retry_at <= ?) AS hasSyncerDue`,
  )
    .bind(nowMs, nowMs)
    .first<{ readonly hasRepoDue: number; readonly hasSyncerDue: number }>();
  return {
    hasRepoDue: row?.hasRepoDue === 1,
    hasSyncerDue: row?.hasSyncerDue === 1,
  };
}

async function acquireNotificationLease(
  environment: Env,
  owner: string,
  nowMs: number,
  leaseDurationMs: number,
): Promise<boolean> {
  const expiresAtMs = nowMs + leaseDurationMs;
  const result = await environment.ALTERAN_DB.prepare(
    `INSERT INTO space_notification_lease (id, owner, expires_at)
     VALUES (1, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       owner = excluded.owner,
       expires_at = excluded.expires_at
     WHERE space_notification_lease.owner = excluded.owner
        OR space_notification_lease.expires_at <= ?`,
  )
    .bind(owner, expiresAtMs, nowMs)
    .run();
  return extractChangedRows(result) === 1;
}

async function releaseNotificationLease(
  environment: Env,
  owner: string,
): Promise<void> {
  try {
    await environment.ALTERAN_DB.prepare(
      `UPDATE space_notification_lease
       SET expires_at = 0
       WHERE id = 1 AND owner = ?`,
    )
      .bind(owner)
      .run();
  } catch (error) {
    logger.warn('space_notification_lease_release_failed', {
      owner,
      error: errorMessage(error),
    });
  }
}

export async function drainSpaceNotificationRetries(
  environment: Env,
  options: DrainSpaceNotificationRetriesOptions = {},
): Promise<DrainSpaceNotificationRetriesResult> {
  if (options.signal?.aborted) {
    return {
      idle: true,
      leaseAcquired: false,
      processedRepoRetries: 0,
      processedSyncerRetries: 0,
    };
  }

  const nowMs = Math.floor(options.nowMs ?? Date.now());
  const dueStatus = await hasDueNotifications(environment, nowMs);
  if (!dueStatus.hasRepoDue && !dueStatus.hasSyncerDue) {
    return {
      idle: true,
      leaseAcquired: false,
      processedRepoRetries: 0,
      processedSyncerRetries: 0,
    };
  }

  const owner = options.owner ?? crypto.randomUUID();
  const leaseDurationMs = Math.max(
    1_000,
    Math.floor(options.leaseDurationMs ?? DEFAULT_NOTIFICATION_LEASE_DURATION_MS),
  );
  const leaseAcquired = await acquireNotificationLease(
    environment,
    owner,
    nowMs,
    leaseDurationMs,
  );
  if (!leaseAcquired) {
    return {
      idle: false,
      leaseAcquired: false,
      processedRepoRetries: 0,
      processedSyncerRetries: 0,
    };
  }

  try {
    const maxRepoRetries = Math.max(
      0,
      Math.floor(options.maxRepoRetries ?? DEFAULT_MAX_REPO_RETRIES_PER_TICK),
    );
    const maxSyncerRetries = Math.max(
      0,
      Math.floor(
        options.maxSyncerRetries ?? DEFAULT_MAX_SYNCER_RETRIES_PER_TICK,
      ),
    );

    const [repoRowsResult, syncerRowsResult, configuredDid] = await Promise.all([
      dueStatus.hasRepoDue && maxRepoRetries > 0
        ? environment.ALTERAN_DB.prepare(
            `SELECT repo, space, repo_rev AS repoRev, data AS dataBase64,
                    attempts, retry_at AS retryAt, expires_at AS expiresAt
             FROM space_notification_retry
             WHERE retry_at <= ?
             ORDER BY retry_at ASC
             LIMIT ?`,
          )
            .bind(nowMs, maxRepoRetries)
            .all<StoredRepoUpdateRetryRow>()
        : Promise.resolve({ results: [] as StoredRepoUpdateRetryRow[] }),
      dueStatus.hasSyncerDue && maxSyncerRetries > 0
        ? environment.ALTERAN_DB.prepare(
            `SELECT space, endpoint, token, notice_json AS noticeJson,
                    attempts, retry_at AS retryAt, expires_at AS expiresAt
             FROM space_syncer_notification_retry
             WHERE retry_at <= ?
             ORDER BY retry_at ASC
             LIMIT ?`,
          )
            .bind(nowMs, maxSyncerRetries)
            .all<StoredSyncerNoticeRetryRow>()
        : Promise.resolve({ results: [] as StoredSyncerNoticeRetryRow[] }),
      resolveConfiguredAuthorityDid(environment),
    ]);

    const repoRetries: readonly StoredRepoUpdateRetryRow[] =
      repoRowsResult.results ?? [];
    const syncerRetries: readonly StoredSyncerNoticeRetryRow[] =
      syncerRowsResult.results ?? [];

    await runWithBoundedConcurrency(
      repoRetries,
      RETRY_DRAIN_CONCURRENCY,
      async (retry) => {
        if (options.signal?.aborted) return;
        await processDueRepoRetry(
          environment,
          configuredDid,
          retry,
          nowMs,
          options,
        );
      },
    );

    await runWithBoundedConcurrency(
      syncerRetries,
      RETRY_DRAIN_CONCURRENCY,
      async (retry) => {
        if (options.signal?.aborted) return;
        await processDueSyncerRetry(
          environment,
          configuredDid,
          retry,
          nowMs,
          options,
        );
      },
    );

    return {
      idle: false,
      leaseAcquired: true,
      processedRepoRetries: repoRetries.length,
      processedSyncerRetries: syncerRetries.length,
    };
  } finally {
    await releaseNotificationLease(environment, owner);
  }
}
