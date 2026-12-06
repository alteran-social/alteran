import type { DidString, SpaceRef } from '@atproto/syntax';
import type { ExecutionContext } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { errorMessage } from '../../../lib/errors';
import { logger } from '../../../lib/logger';
import {
  claimLapsedSyncerNotifyRegistrations,
  listSyncerNotifyRegistrations,
  removeLapsedSyncerNotifyRegistration,
} from './registration-store';
import {
  SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS,
  SYNCER_NOTICE_RETRY_WINDOW_MS,
  isRetryableNotificationError,
  transitionNotificationRetry,
} from './retry-fsm';
import {
  type RegistrationExpiredNotice,
  type SyncerRecipient,
  buildRegistrationExpiredNotice,
  buildSpaceDeletedNotice,
  clearSyncerNoticeRetry,
  rescheduleSyncerNoticeRetry,
} from './retry-store';
import {
  type RepoRemovedUpdatePayload,
  SYNCER_NOTICE_TIMEOUT_MS,
  SYNCER_NOTIFY_CONCURRENCY,
  SYNCER_UPDATE_TIMEOUT_MS,
  type WriterSetUpdatePayload,
  deliverSyncerUpdateHttp,
  isAuthorityAccountActive,
  runWithBoundedConcurrency,
} from './transport';

export function scheduleBackgroundTask(
  executionContext: ExecutionContext | undefined,
  task: Promise<void>,
  label: string,
): void {
  const safeTask = task.catch((error) => {
    logger.warn(label, { error: errorMessage(error) });
  });
  if (executionContext !== undefined) {
    executionContext.waitUntil(safeTask);
  }
}

async function deliverLapsedRegistrationExpiryNotice(
  environment: Env,
  recipient: SyncerRecipient,
  enqueued: {
    readonly notice: RegistrationExpiredNotice;
    readonly noticeJson: string;
    readonly retryAtMs: number;
    readonly expiresAtMs: number;
  },
  options?: {
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  const { notice, noticeJson, retryAtMs, expiresAtMs } = enqueued;

  try {
    await deliverSyncerUpdateHttp(environment, recipient, notice, {
      timeoutMs: SYNCER_NOTICE_TIMEOUT_MS,
      fetchImplementation: options?.fetchImplementation,
    });
    await clearSyncerNoticeRetry(environment, recipient, {
      retryAtMs,
      noticeJson,
      attempts: 0,
    });
  } catch (error) {
    if (!isRetryableNotificationError(error)) {
      const cleared = await clearSyncerNoticeRetry(environment, recipient, {
        retryAtMs,
        noticeJson,
        attempts: 0,
      });
      if (cleared) {
        await removeLapsedSyncerNotifyRegistration(
          environment,
          recipient.space,
          recipient,
          new Date().toISOString(),
        );
      }
      logger.warn('space_syncer_expiry_notice_abandoned', {
        space: recipient.space,
        endpoint: recipient.endpoint,
        error: errorMessage(error),
      });
      return;
    }

    const nextState = transitionNotificationRetry(
      { tag: 'delivering', attempts: 0, expiresAtMs },
      {
        tag: 'deliveryFailedRetryable',
        schedule: 'syncerNotice',
        nowMs: Date.now(),
      },
    );
    if (nextState.tag === 'scheduledForRetry') {
      await rescheduleSyncerNoticeRetry(environment, recipient, {
        expectedRetryAtMs: retryAtMs,
        expectedNoticeJson: noticeJson,
        expectedAttempts: 0,
        nextAttempts: nextState.attempts,
        nextRetryAtMs: nextState.retryAtMs,
      });
    }
    logger.warn('space_syncer_expiry_notice_queued_for_retry', {
      space: recipient.space,
      endpoint: recipient.endpoint,
      error: errorMessage(error),
    });
  }
}

export async function deliverSpaceUpdate(
  environment: Env,
  spaceReference: SpaceRef,
  update: WriterSetUpdatePayload,
  options?: {
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  // Suppress all syncer delivery while authority is deactivated, takendown,
  // suspended, or deleted so lapsed notices wait until the space resumes.
  if (!(await isAuthorityAccountActive(environment, spaceReference.spaceDid))) {
    return;
  }

  const spaceUri = spaceReference.toString();
  const registrations = await listSyncerNotifyRegistrations(environment, spaceUri);
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const activeRegistrations = registrations.filter(
    (registration) => registration.expiresAt > nowIso,
  );

  await runWithBoundedConcurrency(
    activeRegistrations,
    SYNCER_NOTIFY_CONCURRENCY,
    async (registration) => {
      try {
        await deliverSyncerUpdateHttp(
          environment,
          {
            space: spaceUri,
            endpoint: registration.endpoint,
            token: registration.token,
          },
          update,
          {
            timeoutMs: SYNCER_UPDATE_TIMEOUT_MS,
            fetchImplementation: options?.fetchImplementation,
          },
        );
      } catch (error) {
        logger.warn('space_syncer_update_delivery_failed', {
          space: spaceUri,
          endpoint: registration.endpoint,
          error: errorMessage(error),
        });
      }
    },
  );

  const claimNowMs = Date.now();
  const retryAtMs = claimNowMs + SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS;
  const expiresAtMs = claimNowMs + SYNCER_NOTICE_RETRY_WINDOW_MS;
  const expiryNotice = buildRegistrationExpiredNotice(update.spaceRev);
  const expiryNoticeJson = JSON.stringify(expiryNotice);

  const lapsedRegistrations = await claimLapsedSyncerNotifyRegistrations(
    environment,
    {
      space: spaceUri,
      nowIso,
      noticeJson: expiryNoticeJson,
      retryAtMs,
      expiresAtMs,
    },
  );
  if (lapsedRegistrations.length === 0) {
    return;
  }

  await runWithBoundedConcurrency(
    lapsedRegistrations,
    SYNCER_NOTIFY_CONCURRENCY,
    async (registration) => {
      await deliverLapsedRegistrationExpiryNotice(
        environment,
        {
          space: spaceUri,
          endpoint: registration.endpoint,
          token: registration.token,
        },
        {
          notice: expiryNotice,
          noticeJson: expiryNoticeJson,
          retryAtMs,
          expiresAtMs,
        },
        options,
      );
    },
  );
}

export function dispatchWriterRemovedNotifications(
  environment: Env,
  executionContext: ExecutionContext | undefined,
  spaceReference: SpaceRef,
  removedWriters: readonly {
    readonly repo: DidString;
    readonly spaceRev: string;
    readonly prevSpaceRev?: string;
  }[],
  options?: {
    readonly fetchImplementation?: typeof fetch;
  },
): void {
  if (removedWriters.length === 0) {
    return;
  }

  // Deliver removal updates sequentially inside one waitUntil task so bulk
  // member removals preserve prevSpaceRev -> spaceRev ordering and never fan
  // out 100 concurrent Worker subrequest storms simultaneously.
  const task = async (): Promise<void> => {
    for (const removed of removedWriters) {
      const update: RepoRemovedUpdatePayload = {
        $type: 'com.atproto.space.defs#repoRemoved',
        repo: removed.repo,
        spaceRev: removed.spaceRev,
        ...(removed.prevSpaceRev !== undefined
          ? { prevSpaceRev: removed.prevSpaceRev }
          : {}),
      };
      await deliverSpaceUpdate(environment, spaceReference, update, options);
    }
  };

  scheduleBackgroundTask(
    executionContext,
    task(),
    'space_writer_removed_fanout_failed',
  );
}

export function dispatchWriterRemovedNotification(
  environment: Env,
  executionContext: ExecutionContext | undefined,
  spaceReference: SpaceRef,
  removed: {
    readonly repo: DidString;
    readonly spaceRev: string;
    readonly prevSpaceRev?: string;
  },
  options?: {
    readonly fetchImplementation?: typeof fetch;
  },
): void {
  dispatchWriterRemovedNotifications(
    environment,
    executionContext,
    spaceReference,
    [removed],
    options,
  );
}

export function dispatchSpaceDeletedNotices(
  environment: Env,
  executionContext: ExecutionContext | undefined,
  spaceReference: SpaceRef,
  registrations: readonly {
    readonly endpoint: string;
    readonly token: string;
  }[],
  options?: {
    readonly retryAtMs?: number;
    readonly fetchImplementation?: typeof fetch;
  },
): void {
  if (registrations.length === 0) {
    return;
  }

  const spaceUri = spaceReference.toString();
  const notice = buildSpaceDeletedNotice();
  const noticeJson = JSON.stringify(notice);
  const clearMatch = {
    noticeJson,
    attempts: 0,
    ...(options?.retryAtMs !== undefined ? { retryAtMs: options.retryAtMs } : {}),
  } as const;
  const rescheduleGuard = {
    expectedNoticeJson: noticeJson,
    expectedAttempts: 0,
    ...(options?.retryAtMs !== undefined ? { expectedRetryAtMs: options.retryAtMs } : {}),
  } as const;

  const task = async (): Promise<void> => {
    if (!(await isAuthorityAccountActive(environment, spaceReference.spaceDid))) {
      return;
    }

    await runWithBoundedConcurrency(
      registrations,
      SYNCER_NOTIFY_CONCURRENCY,
      async (registration) => {
        const recipient: SyncerRecipient = {
          space: spaceUri,
          endpoint: registration.endpoint,
          token: registration.token,
        };
        try {
          await deliverSyncerUpdateHttp(environment, recipient, notice, {
            timeoutMs: SYNCER_NOTICE_TIMEOUT_MS,
            fetchImplementation: options?.fetchImplementation,
          });
          await clearSyncerNoticeRetry(environment, recipient, clearMatch);
        } catch (error) {
          if (!isRetryableNotificationError(error)) {
            await clearSyncerNoticeRetry(environment, recipient, clearMatch);
            logger.warn('space_deleted_notice_not_retried', {
              space: spaceUri,
              endpoint: registration.endpoint,
              error: errorMessage(error),
            });
            return;
          }

          const nowMs = Date.now();
          const expiresAtMs = nowMs + SYNCER_NOTICE_RETRY_WINDOW_MS;
          const nextState = transitionNotificationRetry(
            { tag: 'delivering', attempts: 0, expiresAtMs },
            {
              tag: 'deliveryFailedRetryable',
              schedule: 'syncerNotice',
              nowMs,
            },
          );
          if (nextState.tag === 'scheduledForRetry') {
            // Update only the pre-inserted outbox row while attempts = 0. Never
            // re-insert if cron already delivered and deleted it during a slow
            // immediate attempt.
            await rescheduleSyncerNoticeRetry(environment, recipient, {
              ...rescheduleGuard,
              nextAttempts: nextState.attempts,
              nextRetryAtMs: nextState.retryAtMs,
            });
          }
          logger.warn('space_deleted_notice_queued_for_retry', {
            space: spaceUri,
            endpoint: registration.endpoint,
            error: errorMessage(error),
          });
        }
      },
    );
  };

  scheduleBackgroundTask(
    executionContext,
    task(),
    'space_deleted_notices_task_failed',
  );
}
