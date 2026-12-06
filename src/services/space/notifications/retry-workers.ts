import type { DidString } from '@atproto/syntax';
import { getAccountState } from '../../../db/dal';
import type { Env } from '../../../env';
import { errorMessage } from '../../../lib/errors';
import { logger } from '../../../lib/logger';
import { tryParseSpaceRef } from '../../../lib/space/uri';
import { processInboundRepoUpdate } from './delivery';
import {
  getSyncerNotifyRegistration,
  removeLapsedSyncerNotifyRegistration,
} from './registration-store';
import {
  isRetryableNotificationError,
  notificationRetryStateFromRow,
  transitionNotificationRetry,
} from './retry-fsm';
import {
  REGISTRATION_EXPIRED_NOTICE_TYPE,
  type StoredRepoUpdateRetryRow,
  type StoredSyncerNoticeRetryRow,
  type SyncerNotice,
  type SyncerRecipient,
  clearRepoUpdateRetry,
  clearSyncerNoticeRetry,
  decodeStoredDigestBytes,
  expireRepoUpdateRetry,
  parseSyncerNotice,
  rescheduleRepoUpdateRetry,
  rescheduleSyncerNoticeRetry,
} from './retry-store';
import {
  SYNCER_NOTICE_TIMEOUT_MS,
  deliverRemoteRepoUpdateHttp,
  deliverSyncerUpdateHttp,
} from './transport';

export type RetryWorkerOptions = {
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
};

export async function isSyncerNoticeOwed(
  environment: Env,
  recipient: SyncerRecipient,
  notice: SyncerNotice,
  nowIso: string,
): Promise<boolean> {
  if (notice.$type === REGISTRATION_EXPIRED_NOTICE_TYPE) {
    const registration = await getSyncerNotifyRegistration(
      environment,
      recipient.space,
      recipient,
    );
    return registration !== null && registration.expiresAt <= nowIso;
  }

  const spaceRow = await environment.ALTERAN_DB.prepare(
    'SELECT deleted_at AS deletedAt FROM space WHERE uri = ? LIMIT 1',
  )
    .bind(recipient.space)
    .first<{ readonly deletedAt: string | null }>();
  return spaceRow !== null && spaceRow.deletedAt !== null;
}

export async function processDueRepoRetry(
  environment: Env,
  configuredDid: DidString | null,
  retry: StoredRepoUpdateRetryRow,
  nowMs: number,
  options: RetryWorkerOptions,
): Promise<void> {
  const currentState = notificationRetryStateFromRow(retry);
  const deliveryState = transitionNotificationRetry(currentState, {
    tag: 'beginDelivery',
    schedule: 'repoUpdate',
    nowMs,
  });

  if (deliveryState.tag === 'expired') {
    const deleted = await expireRepoUpdateRetry(environment, {
      repo: retry.repo,
      space: retry.space,
      nowMs,
    });
    if (deleted) {
      logger.warn('space_notification_expired', {
        repo: retry.repo,
        space: retry.space,
      });
    }
    return;
  }

  if (configuredDid === null || retry.repo !== configuredDid) {
    await clearRepoUpdateRetry(environment, {
      repo: retry.repo,
      space: retry.space,
      repoRev: retry.repoRev,
    });
    return;
  }

  const accountState = await getAccountState(environment, retry.repo);
  if (accountState?.tag === 'deleted') {
    await clearRepoUpdateRetry(environment, {
      repo: retry.repo,
      space: retry.space,
      repoRev: retry.repoRev,
    });
    return;
  }
  if (accountState !== null && accountState.tag !== 'active') {
    const deferred = transitionNotificationRetry(deliveryState, {
      tag: 'deferredInactiveAccount',
      schedule: 'repoUpdate',
      nowMs,
    });
    if (deferred.tag === 'scheduledForRetry') {
      await rescheduleRepoUpdateRetry(environment, {
        repo: retry.repo,
        space: retry.space,
        repoRev: retry.repoRev,
        expectedAttempts: retry.attempts,
        expectedExpiresAtMs: retry.expiresAt,
        nextAttempts: deferred.attempts,
        nextRetryAtMs: deferred.retryAtMs,
      });
    } else if (deferred.tag === 'expired') {
      await expireRepoUpdateRetry(environment, {
        repo: retry.repo,
        space: retry.space,
        nowMs,
      });
    }
    return;
  }

  const spaceReference = tryParseSpaceRef(retry.space);
  if (spaceReference === null) {
    await clearRepoUpdateRetry(environment, {
      repo: retry.repo,
      space: retry.space,
      repoRev: retry.repoRev,
    });
    return;
  }

  const data = decodeStoredDigestBytes(retry.dataBase64);
  try {
    if (spaceReference.spaceDid === configuredDid) {
      await processInboundRepoUpdate(
        environment,
        undefined,
        spaceReference,
        {
          repo: retry.repo,
          repoRev: retry.repoRev,
          data,
        },
        {
          signal: options.signal,
          fetchImplementation: options.fetchImplementation,
        },
      );
    } else {
      await deliverRemoteRepoUpdateHttp(
        environment,
        spaceReference,
        {
          repo: retry.repo,
          repoRev: retry.repoRev,
          data,
        },
        {
          signal: options.signal,
          fetchImplementation: options.fetchImplementation,
        },
      );
    }
    transitionNotificationRetry(deliveryState, { tag: 'deliverySucceeded' });
    await clearRepoUpdateRetry(environment, {
      repo: retry.repo,
      space: retry.space,
      repoRev: retry.repoRev,
    });
  } catch (error) {
    if (!isRetryableNotificationError(error)) {
      transitionNotificationRetry(deliveryState, {
        tag: 'deliveryFailedPermanent',
        reason: 'permanentError',
      });
      await clearRepoUpdateRetry(environment, {
        repo: retry.repo,
        space: retry.space,
        repoRev: retry.repoRev,
      });
      logger.warn('space_notification_retry_abandoned', {
        repo: retry.repo,
        space: retry.space,
        error: errorMessage(error),
      });
      return;
    }

    const nextState = transitionNotificationRetry(deliveryState, {
      tag: 'deliveryFailedRetryable',
      schedule: 'repoUpdate',
      nowMs,
    });
    if (nextState.tag === 'scheduledForRetry') {
      await rescheduleRepoUpdateRetry(environment, {
        repo: retry.repo,
        space: retry.space,
        repoRev: retry.repoRev,
        expectedAttempts: retry.attempts,
        expectedExpiresAtMs: retry.expiresAt,
        nextAttempts: nextState.attempts,
        nextRetryAtMs: nextState.retryAtMs,
      });
    } else if (nextState.tag === 'expired') {
      await expireRepoUpdateRetry(environment, {
        repo: retry.repo,
        space: retry.space,
        nowMs,
      });
    }
    logger.warn('space_notification_retry_failed', {
      repo: retry.repo,
      space: retry.space,
      error: errorMessage(error),
    });
  }
}

async function abandonExpiredSyncerNotice(
  environment: Env,
  recipient: SyncerRecipient,
  notice: SyncerNotice,
  nowIso: string,
): Promise<void> {
  if (notice.$type !== REGISTRATION_EXPIRED_NOTICE_TYPE) {
    return;
  }
  await removeLapsedSyncerNotifyRegistration(
    environment,
    recipient.space,
    recipient,
    nowIso,
  );
}

export async function processDueSyncerRetry(
  environment: Env,
  configuredDid: DidString | null,
  retry: StoredSyncerNoticeRetryRow,
  nowMs: number,
  options: RetryWorkerOptions,
): Promise<void> {
  const recipient: SyncerRecipient = {
    space: retry.space,
    endpoint: retry.endpoint,
    token: retry.token,
  };
  const nowIso = new Date(nowMs).toISOString();
  const notice = parseSyncerNotice(retry.noticeJson);
  const spaceReference = tryParseSpaceRef(retry.space);

  const clearMatch = {
    retryAtMs: retry.retryAt,
    noticeJson: retry.noticeJson,
    attempts: retry.attempts,
  } as const;
  const rescheduleGuard = {
    expectedRetryAtMs: retry.retryAt,
    expectedNoticeJson: retry.noticeJson,
    expectedAttempts: retry.attempts,
  } as const;

  if (
    notice === null ||
    spaceReference === null ||
    configuredDid === null ||
    spaceReference.spaceDid !== configuredDid
  ) {
    await clearSyncerNoticeRetry(environment, recipient, clearMatch);
    return;
  }

  const authorityState = await getAccountState(
    environment,
    spaceReference.spaceDid,
  );
  if (authorityState?.tag === 'deleted') {
    await clearSyncerNoticeRetry(environment, recipient, clearMatch);
    return;
  }

  const currentState = notificationRetryStateFromRow(retry);
  if (authorityState !== null && authorityState.tag !== 'active') {
    const deferred = transitionNotificationRetry(currentState, {
      tag: 'deferredInactiveAccount',
      schedule: 'syncerNotice',
      nowMs,
    });
    if (deferred.tag === 'expired') {
      const cleared = await clearSyncerNoticeRetry(
        environment,
        recipient,
        clearMatch,
      );
      if (cleared) {
        await abandonExpiredSyncerNotice(environment, recipient, notice, nowIso);
      }
    } else if (deferred.tag === 'scheduledForRetry') {
      await rescheduleSyncerNoticeRetry(environment, recipient, {
        ...rescheduleGuard,
        nextAttempts: deferred.attempts,
        nextRetryAtMs: deferred.retryAtMs,
      });
    }
    return;
  }

  if (!(await isSyncerNoticeOwed(environment, recipient, notice, nowIso))) {
    await clearSyncerNoticeRetry(environment, recipient, clearMatch);
    return;
  }

  const deliveryState = transitionNotificationRetry(currentState, {
    tag: 'beginDelivery',
    schedule: 'syncerNotice',
    nowMs,
  });

  try {
    await deliverSyncerUpdateHttp(environment, recipient, notice, {
      timeoutMs: SYNCER_NOTICE_TIMEOUT_MS,
      signal: options.signal,
      fetchImplementation: options.fetchImplementation,
    });
    transitionNotificationRetry(deliveryState, { tag: 'deliverySucceeded' });
    await clearSyncerNoticeRetry(environment, recipient, clearMatch);
  } catch (error) {
    if (!isRetryableNotificationError(error)) {
      transitionNotificationRetry(deliveryState, {
        tag: 'deliveryFailedPermanent',
        reason: 'permanentError',
      });
      const cleared = await clearSyncerNoticeRetry(
        environment,
        recipient,
        clearMatch,
      );
      if (cleared) {
        await abandonExpiredSyncerNotice(environment, recipient, notice, nowIso);
      }
      logger.warn('space_syncer_notice_retry_abandoned', {
        space: retry.space,
        endpoint: retry.endpoint,
        error: errorMessage(error),
      });
      return;
    }

    const nextState = transitionNotificationRetry(deliveryState, {
      tag: 'deliveryFailedRetryable',
      schedule: 'syncerNotice',
      nowMs,
    });
    if (nextState.tag === 'expired') {
      const cleared = await clearSyncerNoticeRetry(
        environment,
        recipient,
        clearMatch,
      );
      if (cleared) {
        await abandonExpiredSyncerNotice(environment, recipient, notice, nowIso);
      }
      logger.warn('space_syncer_notice_expired', {
        space: retry.space,
        endpoint: retry.endpoint,
      });
      return;
    }

    if (nextState.tag === 'scheduledForRetry') {
      await rescheduleSyncerNoticeRetry(environment, recipient, {
        ...rescheduleGuard,
        nextAttempts: nextState.attempts,
        nextRetryAtMs: nextState.retryAtMs,
      });
    }
    logger.warn('space_syncer_notice_retry_failed', {
      space: retry.space,
      endpoint: retry.endpoint,
      error: errorMessage(error),
    });
  }
}
