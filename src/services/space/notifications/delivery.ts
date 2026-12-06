import { LtHash } from '@atproto/space';
import type { DidString, SpaceRef } from '@atproto/syntax';
import type { ExecutionContext } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { Forbidden, errorMessage } from '../../../lib/errors';
import { logger } from '../../../lib/logger';
import { FutureRev, SpaceNotFound } from '../../../lib/space/errors';
import { assertSpaceHost } from '../../../lib/space/host-availability';
import { authorizeSpaceWriterRepo, getSpacePolicy } from '../policies/policy';
import { encodeDagJsonBytes } from '../records/dag-json';
import { recordSpaceWriter } from '../writers/writer-set';
import {
  createInitialNotificationRetryState,
  isRetryableNotificationError,
  transitionNotificationRetry,
} from './retry-fsm';
import {
  clearRepoUpdateRetry,
  markImmediateRepoUpdateRetryFailed,
  upsertRepoUpdateRetry,
} from './retry-store';
import {
  deliverSpaceUpdate,
  dispatchSpaceDeletedNotices,
  dispatchWriterRemovedNotification,
  dispatchWriterRemovedNotifications,
  scheduleBackgroundTask,
} from './syncer-fanout';
import {
  type RepoWriteUpdatePayload,
  decodeTidTimestampMicros,
  deliverRemoteRepoUpdateHttp,
  resolveConfiguredAuthorityDid,
} from './transport';

export {
  dispatchSpaceDeletedNotices,
  dispatchWriterRemovedNotification,
  dispatchWriterRemovedNotifications,
};

const FUTURE_REV_SKEW_MICROS = BigInt(5 * 60 * 1000) * 1000n;

export async function processInboundRepoUpdate(
  environment: Env,
  executionContext: ExecutionContext | undefined,
  spaceReference: SpaceRef,
  input: {
    readonly repo: DidString;
    readonly repoRev: string;
    readonly data: Uint8Array;
  },
  options?: {
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  await assertSpaceHost(environment, spaceReference);

  const nowMicros = BigInt(Date.now()) * 1000n;
  if (
    decodeTidTimestampMicros(input.repoRev) >
    nowMicros + FUTURE_REV_SKEW_MICROS
  ) {
    throw new FutureRev('Repo revision is in the future');
  }

  const spaceUri = spaceReference.toString();
  const [spaceRow, policy] = await Promise.all([
    environment.ALTERAN_DB.prepare(
      'SELECT deleted_at AS deletedAt FROM space WHERE uri = ? LIMIT 1',
    )
      .bind(spaceUri)
      .first<{ readonly deletedAt: string | null }>(),
    getSpacePolicy(environment, spaceUri),
  ]);

  if (spaceRow === null || spaceRow.deletedAt !== null || policy === null) {
    // Return uniform 403 Forbidden so nonexistent/deleted spaces and
    // unauthorized writers are indistinguishable on notifyRepoUpdate.
    throw new Forbidden('Repo is not authorized to write to the space');
  }

  const authorized = await authorizeSpaceWriterRepo(environment, {
    spaceReference,
    policy,
    repoDid: input.repo,
    signal: options?.signal,
    fetchImplementation: options?.fetchImplementation,
  });
  if (!authorized) {
    throw new Forbidden('Repo is not authorized to write to the space');
  }

  let sequence: { readonly spaceRev: string; readonly prevSpaceRev?: string } | null;
  try {
    sequence = await recordSpaceWriter(
      environment,
      spaceReference,
      input.repo,
      input.repoRev,
      input.data,
    );
  } catch (error) {
    if (error instanceof SpaceNotFound) {
      throw new Forbidden('Repo is not authorized to write to the space');
    }
    throw error;
  }
  if (sequence === null) {
    return;
  }

  const update: RepoWriteUpdatePayload = {
    $type: 'com.atproto.space.defs#repoWrite',
    repo: input.repo,
    repoRev: input.repoRev,
    data: encodeDagJsonBytes(input.data),
    spaceRev: sequence.spaceRev,
    ...(sequence.prevSpaceRev !== undefined
      ? { prevSpaceRev: sequence.prevSpaceRev }
      : {}),
  };

  // Do not pass the inbound HTTP request.signal to background waitUntil fan-out,
  // because Cloudflare aborts request.signal as soon as the response finishes.
  const fanoutPromise = deliverSpaceUpdate(environment, spaceReference, update, {
    fetchImplementation: options?.fetchImplementation,
  });
  if (executionContext !== undefined) {
    scheduleBackgroundTask(
      executionContext,
      fanoutPromise,
      'space_syncer_fanout_failed',
    );
  } else {
    try {
      await fanoutPromise;
    } catch (error) {
      logger.warn('space_syncer_fanout_failed', {
        space: spaceUri,
        error: errorMessage(error),
      });
    }
  }
}

export async function dispatchRepoUpdateNotification(
  environment: Env,
  executionContext: ExecutionContext | undefined,
  input: {
    readonly spaceReference: SpaceRef;
    readonly writerDid: DidString;
    readonly commit: {
      readonly rev: string;
      readonly setHash: Uint8Array;
      readonly data: Uint8Array;
    };
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  const spaceUri = input.spaceReference.toString();
  const dataDigest =
    input.commit.data.byteLength === 32
      ? input.commit.data
      : new LtHash(input.commit.setHash).digest();
  const configuredDid = await resolveConfiguredAuthorityDid(environment);

  if (configuredDid !== null && input.spaceReference.spaceDid === configuredDid) {
    try {
      await processInboundRepoUpdate(
        environment,
        executionContext,
        input.spaceReference,
        {
          repo: input.writerDid,
          repoRev: input.commit.rev,
          data: dataDigest,
        },
        { fetchImplementation: input.fetchImplementation },
      );
      await clearRepoUpdateRetry(environment, {
        repo: input.writerDid,
        space: spaceUri,
        repoRev: input.commit.rev,
      });
    } catch (error) {
      if (!isRetryableNotificationError(error)) {
        await clearRepoUpdateRetry(environment, {
          repo: input.writerDid,
          space: spaceUri,
          repoRev: input.commit.rev,
        });
        logger.warn('space_local_notification_not_retried', {
          space: spaceUri,
          repo: input.writerDid,
          error: errorMessage(error),
        });
        return;
      }

      const nowMs = Date.now();
      const initial = createInitialNotificationRetryState('repoUpdate', nowMs);
      const nextState = transitionNotificationRetry(
        {
          tag: 'delivering',
          attempts: 0,
          expiresAtMs: initial.tag === 'pending' ? initial.expiresAtMs : nowMs,
        },
        {
          tag: 'deliveryFailedRetryable',
          schedule: 'repoUpdate',
          nowMs,
        },
      );
      let queued = false;
      if (nextState.tag === 'scheduledForRetry') {
        queued = await upsertRepoUpdateRetry(environment, {
          repo: input.writerDid,
          space: spaceUri,
          repoRev: input.commit.rev,
          data: dataDigest,
          attempts: nextState.attempts,
          retryAtMs: nextState.retryAtMs,
          expiresAtMs: nextState.expiresAtMs,
        });
      }
      if (queued) {
        logger.warn('space_local_notification_queued_for_retry', {
          space: spaceUri,
          repo: input.writerDid,
          error: errorMessage(error),
        });
      }
    }
    return;
  }

  const remoteDeliveryTask = async (): Promise<void> => {
    try {
      await deliverRemoteRepoUpdateHttp(
        environment,
        input.spaceReference,
        {
          repo: input.writerDid,
          repoRev: input.commit.rev,
          data: dataDigest,
        },
        { fetchImplementation: input.fetchImplementation },
      );
      await clearRepoUpdateRetry(environment, {
        repo: input.writerDid,
        space: spaceUri,
        repoRev: input.commit.rev,
      });
    } catch (error) {
      if (!isRetryableNotificationError(error)) {
        await clearRepoUpdateRetry(environment, {
          repo: input.writerDid,
          space: spaceUri,
          repoRev: input.commit.rev,
        });
        logger.warn('space_remote_notification_not_retried', {
          space: spaceUri,
          repo: input.writerDid,
          error: errorMessage(error),
        });
        return;
      }

      const nowMs = Date.now();
      const initial = createInitialNotificationRetryState('repoUpdate', nowMs);
      const nextState = transitionNotificationRetry(
        {
          tag: 'delivering',
          attempts: 0,
          expiresAtMs: initial.tag === 'pending' ? initial.expiresAtMs : nowMs,
        },
        {
          tag: 'deliveryFailedRetryable',
          schedule: 'repoUpdate',
          nowMs,
        },
      );
      if (nextState.tag === 'scheduledForRetry') {
        await markImmediateRepoUpdateRetryFailed(environment, {
          repo: input.writerDid,
          space: spaceUri,
          repoRev: input.commit.rev,
          nextRetryAtMs: nextState.retryAtMs,
        });
      }
      logger.warn('space_remote_notification_queued_for_retry', {
        space: spaceUri,
        repo: input.writerDid,
        error: errorMessage(error),
      });
    }
  };

  if (executionContext !== undefined) {
    scheduleBackgroundTask(
      executionContext,
      remoteDeliveryTask(),
      'space_remote_notification_task_failed',
    );
  } else {
    await remoteDeliveryTask();
  }
}
