import type {
  ExecutionContext,
  ScheduledController,
} from '@cloudflare/workers-types';
import type { Env } from '../env';
import { errorMessage } from '../lib/errors';
import { logger } from '../lib/logger';
import { resolveEnvSecrets } from '../lib/secrets';
import {
  drainSpaceNotificationRetries,
  runPeriodicSpaceMaintenance,
} from '../services/space/notifications/runner';

const MAINTENANCE_CADENCE_MINUTES = 15;
const OPPORTUNISTIC_DRAIN_INTERVAL_MS = 5 * 60 * 1000;

let lastOpportunisticDrainAtMs = 0;

export type PdsScheduledHandler = (
  controller: ScheduledController,
  environment: Env,
  executionContext: ExecutionContext,
) => Promise<void>;

export function resetOpportunisticDrainThrottleForTests(): void {
  lastOpportunisticDrainAtMs = 0;
}

export function createPdsScheduledHandler(): PdsScheduledHandler {
  return async function scheduled(
    controller: ScheduledController,
    environment: Env,
    _executionContext: ExecutionContext,
  ): Promise<void> {
    const resolvedEnvironment = await resolveEnvSecrets(environment);
    const scheduledTimeMs = Number.isFinite(controller.scheduledTime)
      ? Math.floor(controller.scheduledTime)
      : Date.now();

    try {
      await drainSpaceNotificationRetries(resolvedEnvironment, {
        nowMs: scheduledTimeMs,
      });
    } catch (error) {
      logger.error('space_scheduled_retry_drain_failed', error, {
        scheduledTimeMs,
      });
    }

    if (
      Math.floor(scheduledTimeMs / 60_000) % MAINTENANCE_CADENCE_MINUTES === 0
    ) {
      try {
        await runPeriodicSpaceMaintenance(resolvedEnvironment, {
          nowMs: scheduledTimeMs,
        });
      } catch (error) {
        logger.error('space_scheduled_maintenance_failed', error, {
          scheduledTimeMs,
        });
      }
    }
  };
}

/**
 * Fallback opportunistic retry drain for downstream Astro apps deployed
 * without a Cloudflare Cron Trigger. Throttled per isolate to every 5 minutes
 * and performs zero D1 writes when the retry queues are idle.
 */
export function maybeDrainSpaceNotificationsOpportunistically(
  environment: Env,
  executionContext: ExecutionContext,
  nowMs: number = Date.now(),
): void {
  if (nowMs - lastOpportunisticDrainAtMs < OPPORTUNISTIC_DRAIN_INTERVAL_MS) {
    return;
  }
  lastOpportunisticDrainAtMs = nowMs;

  executionContext.waitUntil(
    drainSpaceNotificationRetries(environment, { nowMs }).catch((error) => {
      logger.warn('space_opportunistic_retry_drain_failed', {
        error: errorMessage(error),
      });
    }),
  );
}
