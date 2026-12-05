import { XRPCError } from '../../../lib/errors';

export {
  type SyncerRegistrationEvent,
  type SyncerRegistrationRemovalReason,
  type SyncerRegistrationState,
  syncerRegistrationStateFromRow,
  transitionSyncerRegistration,
} from './registration-fsm';

export const REPO_UPDATE_OUTBOX_INITIAL_DELAY_MS = 30_000;
export const REPO_UPDATE_RETRY_WINDOW_MS = 24 * 60 * 60 * 1000;
export const REPO_UPDATE_BASE_DELAY_MS = 60_000;
export const REPO_UPDATE_MAX_DELAY_MS = 60 * 60 * 1000;

export const SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS = 30_000;
export const SYNCER_NOTICE_RETRY_WINDOW_MS = 72 * 60 * 60 * 1000;
export const SYNCER_NOTICE_RETRY_DELAYS_MS = [
  60_000,
  10 * 60_000,
  60 * 60_000,
  6 * 60 * 60_000,
  12 * 60 * 60_000,
] as const;

export type NotificationRetrySchedule = 'repoUpdate' | 'syncerNotice';

export type NotificationAbandonReason =
  | 'permanentError'
  | 'accountDeleted'
  | 'superseded'
  | 'noLongerOwed';

export type NotificationRetryState =
  | {
      readonly tag: 'pending';
      readonly attempts: 0;
      readonly retryAtMs: number;
      readonly expiresAtMs: number;
    }
  | {
      readonly tag: 'delivering';
      readonly attempts: number;
      readonly expiresAtMs: number;
    }
  | {
      readonly tag: 'scheduledForRetry';
      readonly attempts: number;
      readonly retryAtMs: number;
      readonly expiresAtMs: number;
    }
  | { readonly tag: 'delivered'; readonly attempts: number }
  | {
      readonly tag: 'abandoned';
      readonly attempts: number;
      readonly reason: NotificationAbandonReason;
    }
  | { readonly tag: 'expired'; readonly attempts: number };

export type NotificationRetryEvent =
  | {
      readonly tag: 'beginDelivery';
      readonly schedule: NotificationRetrySchedule;
      readonly nowMs: number;
    }
  | { readonly tag: 'deliverySucceeded' }
  | {
      readonly tag: 'deliveryFailedRetryable';
      readonly schedule: NotificationRetrySchedule;
      readonly nowMs: number;
      readonly randomUnit?: number;
    }
  | {
      readonly tag: 'deferredInactiveAccount';
      readonly schedule: NotificationRetrySchedule;
      readonly nowMs: number;
      readonly randomUnit?: number;
    }
  | {
      readonly tag: 'deliveryFailedPermanent';
      readonly reason?: NotificationAbandonReason;
    }
  | { readonly tag: 'windowExpired' };

function clampRandomUnit(rawUnit: number | undefined): number {
  const value = rawUnit ?? Math.random();
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  if (value >= 1) {
    return 1 - Number.EPSILON;
  }
  return value;
}

export function computeNotificationRetryDelayMs(
  schedule: NotificationRetrySchedule,
  attempts: number,
  randomUnit?: number,
): number {
  const normalizedAttempts = Math.max(1, Math.floor(attempts));
  const jitterMultiplier = 0.5 + clampRandomUnit(randomUnit) * 0.5;

  if (schedule === 'repoUpdate') {
    const exponent = Math.min(normalizedAttempts - 1, 6);
    const baseDelayMs = Math.min(
      REPO_UPDATE_BASE_DELAY_MS * 2 ** exponent,
      REPO_UPDATE_MAX_DELAY_MS,
    );
    return Math.floor(baseDelayMs * jitterMultiplier);
  }

  const delayIndex =
    Math.min(normalizedAttempts, SYNCER_NOTICE_RETRY_DELAYS_MS.length) - 1;
  const baseDelayMs =
    SYNCER_NOTICE_RETRY_DELAYS_MS[delayIndex] ??
    SYNCER_NOTICE_RETRY_DELAYS_MS[SYNCER_NOTICE_RETRY_DELAYS_MS.length - 1];
  return Math.floor(baseDelayMs * jitterMultiplier);
}

export function createInitialNotificationRetryState(
  schedule: NotificationRetrySchedule,
  nowMs: number,
  initialDelayMs?: number,
): NotificationRetryState {
  const flooredNowMs = Math.floor(nowMs);
  const defaultDelay =
    schedule === 'repoUpdate'
      ? REPO_UPDATE_OUTBOX_INITIAL_DELAY_MS
      : SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS;
  const windowMs =
    schedule === 'repoUpdate'
      ? REPO_UPDATE_RETRY_WINDOW_MS
      : SYNCER_NOTICE_RETRY_WINDOW_MS;

  return {
    tag: 'pending',
    attempts: 0,
    retryAtMs: flooredNowMs + Math.max(0, Math.floor(initialDelayMs ?? defaultDelay)),
    expiresAtMs: flooredNowMs + windowMs,
  };
}

export function notificationRetryStateFromRow(row: {
  readonly attempts: number;
  readonly retryAt: number;
  readonly expiresAt: number;
}): NotificationRetryState {
  if (row.attempts <= 0) {
    return {
      tag: 'pending',
      attempts: 0,
      retryAtMs: row.retryAt,
      expiresAtMs: row.expiresAt,
    };
  }
  return {
    tag: 'scheduledForRetry',
    attempts: row.attempts,
    retryAtMs: row.retryAt,
    expiresAtMs: row.expiresAt,
  };
}

function scheduleNextRetry(
  attempts: number,
  expiresAtMs: number,
  schedule: NotificationRetrySchedule,
  nowMs: number,
  randomUnit?: number,
): NotificationRetryState {
  const flooredNowMs = Math.floor(nowMs);
  if (expiresAtMs <= flooredNowMs) {
    return { tag: 'expired', attempts };
  }
  const nextAttempts = attempts + 1;
  const delayMs = computeNotificationRetryDelayMs(
    schedule,
    nextAttempts,
    randomUnit,
  );
  // Repo updates cap the final retry at the 24h deadline so the row expires on
  // time; syncer notices let the final retry land past 72h before expiring.
  const retryAtMs =
    schedule === 'repoUpdate'
      ? Math.min(flooredNowMs + delayMs, expiresAtMs)
      : flooredNowMs + delayMs;
  return {
    tag: 'scheduledForRetry',
    attempts: nextAttempts,
    retryAtMs,
    expiresAtMs,
  };
}

export function transitionNotificationRetry(
  state: NotificationRetryState,
  event: NotificationRetryEvent,
): NotificationRetryState {
  switch (state.tag) {
    case 'pending':
    case 'scheduledForRetry':
      switch (event.tag) {
        case 'beginDelivery':
          if (
            event.schedule === 'repoUpdate' &&
            state.expiresAtMs <= Math.floor(event.nowMs)
          ) {
            return { tag: 'expired', attempts: state.attempts };
          }
          return {
            tag: 'delivering',
            attempts: state.attempts,
            expiresAtMs: state.expiresAtMs,
          };
        case 'deferredInactiveAccount':
          return scheduleNextRetry(
            state.attempts,
            state.expiresAtMs,
            event.schedule,
            event.nowMs,
            event.randomUnit,
          );
        case 'deliveryFailedPermanent':
          return {
            tag: 'abandoned',
            attempts: state.attempts,
            reason: event.reason ?? 'permanentError',
          };
        case 'windowExpired':
          return { tag: 'expired', attempts: state.attempts };
        case 'deliverySucceeded':
        case 'deliveryFailedRetryable':
          throw new Error(
            `Cannot apply "${event.tag}" to notification retry state "${state.tag}"`,
          );
      }

    case 'delivering':
      switch (event.tag) {
        case 'deliverySucceeded':
          return { tag: 'delivered', attempts: state.attempts + 1 };
        case 'deliveryFailedRetryable':
        case 'deferredInactiveAccount':
          return scheduleNextRetry(
            state.attempts,
            state.expiresAtMs,
            event.schedule,
            event.nowMs,
            event.randomUnit,
          );
        case 'deliveryFailedPermanent':
          return {
            tag: 'abandoned',
            attempts: state.attempts + 1,
            reason: event.reason ?? 'permanentError',
          };
        case 'windowExpired':
          return { tag: 'expired', attempts: state.attempts };
        case 'beginDelivery':
          throw new Error(
            'Cannot apply "beginDelivery" while notification is already delivering',
          );
      }

    case 'delivered':
    case 'abandoned':
    case 'expired':
      throw new Error(
        `Notification retry is in terminal state "${state.tag}"; cannot apply "${event.tag}"`,
      );
  }
}

export function isRetryableHttpStatus(status: number): boolean {
  return (
    status === 408 ||
    status === 425 ||
    status === 429 ||
    (status >= 500 && status < 600)
  );
}

export function isRetryableNotificationError(error: unknown): boolean {
  if (error instanceof XRPCError) {
    return isRetryableHttpStatus(error.status);
  }
  if (error !== null && typeof error === 'object') {
    const candidate = error as Readonly<Record<string, unknown>>;
    if (candidate.nonRetryable === true) {
      return false;
    }
    const status =
      typeof candidate.status === 'number'
        ? candidate.status
        : typeof candidate.metadataStatus === 'number'
          ? candidate.metadataStatus
          : undefined;
    if (status !== undefined) {
      if (status >= 300 && status < 400) {
        return false;
      }
      if (status >= 400) {
        return isRetryableHttpStatus(status);
      }
    }
  }
  return true;
}
