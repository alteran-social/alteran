import { fromBase64, toBase64 } from '@atproto/lex-data';
import { type DidString, type SpaceRefString, isValidTid } from '@atproto/syntax';
import type { Env } from '../../../env';

export const SPACE_DELETED_NOTICE_TYPE =
  'com.atproto.space.notifySpaceUpdate#spaceDeleted' as const;
export const REGISTRATION_EXPIRED_NOTICE_TYPE =
  'com.atproto.space.notifySpaceUpdate#registrationExpired' as const;

export type SpaceDeletedNotice = {
  readonly $type: typeof SPACE_DELETED_NOTICE_TYPE;
};

export type RegistrationExpiredNotice = {
  readonly $type: typeof REGISTRATION_EXPIRED_NOTICE_TYPE;
  readonly spaceRev: string;
};

export type SyncerNotice = SpaceDeletedNotice | RegistrationExpiredNotice;

export type SyncerRecipient = {
  readonly space: SpaceRefString;
  readonly endpoint: string;
  readonly token: string;
};

export type StoredRepoUpdateRetryRow = {
  readonly repo: DidString;
  readonly space: SpaceRefString;
  readonly repoRev: string;
  readonly dataBase64: string;
  readonly attempts: number;
  readonly retryAt: number;
  readonly expiresAt: number;
};

export type StoredSyncerNoticeRetryRow = {
  readonly space: SpaceRefString;
  readonly endpoint: string;
  readonly token: string;
  readonly noticeJson: string;
  readonly attempts: number;
  readonly retryAt: number;
  readonly expiresAt: number;
};

export function buildSpaceDeletedNotice(): SpaceDeletedNotice {
  return { $type: SPACE_DELETED_NOTICE_TYPE };
}

export function buildRegistrationExpiredNotice(
  spaceRev: string,
): RegistrationExpiredNotice {
  return {
    $type: REGISTRATION_EXPIRED_NOTICE_TYPE,
    spaceRev,
  };
}

export function parseSyncerNotice(noticeJson: string): SyncerNotice | null {
  try {
    const parsed: unknown = JSON.parse(noticeJson);
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    const record = parsed as Readonly<Record<string, unknown>>;
    if (record.$type === SPACE_DELETED_NOTICE_TYPE) {
      return { $type: SPACE_DELETED_NOTICE_TYPE };
    }
    if (
      record.$type === REGISTRATION_EXPIRED_NOTICE_TYPE &&
      typeof record.spaceRev === 'string' &&
      isValidTid(record.spaceRev)
    ) {
      return {
        $type: REGISTRATION_EXPIRED_NOTICE_TYPE,
        spaceRev: record.spaceRev,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function decodeStoredDigestBytes(dataBase64: string): Uint8Array {
  return fromBase64(dataBase64, 'base64');
}

export function extractChangedRows(result: unknown): number {
  const meta = (result as { readonly meta?: Readonly<Record<string, unknown>> } | undefined)?.meta;
  const changes = meta?.changes ?? meta?.rows_written ?? meta?.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}

export async function upsertRepoUpdateRetry(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly repoRev: string;
    readonly data: Uint8Array;
    readonly attempts: number;
    readonly retryAtMs: number;
    readonly expiresAtMs: number;
  },
): Promise<boolean> {
  const dataBase64 = toBase64(input.data, 'base64');
  // Skip inserting when space_writer already holds an equal or newer repo_rev
  // so a slower local write hitting a retryable error after a superseding write
  // succeeded and cleared the queue cannot resurrect a stale retry row.
  const result = await environment.ALTERAN_DB.prepare(
    `INSERT INTO space_notification_retry (
       repo, space, repo_rev, data, attempts, retry_at, expires_at
     )
     SELECT ?, ?, ?, ?, ?, ?, ?
     WHERE NOT EXISTS (
       SELECT 1
       FROM space_writer
       WHERE space = ?
         AND did = ?
         AND repo_rev >= ?
     )
     ON CONFLICT(repo, space) DO UPDATE SET
       repo_rev = excluded.repo_rev,
       data = excluded.data,
       attempts = excluded.attempts,
       retry_at = excluded.retry_at,
       expires_at = excluded.expires_at
     WHERE space_notification_retry.repo_rev < excluded.repo_rev`,
  )
    .bind(
      input.repo,
      input.space,
      input.repoRev,
      dataBase64,
      input.attempts,
      Math.floor(input.retryAtMs),
      Math.floor(input.expiresAtMs),
      input.space,
      input.repo,
      input.repoRev,
    )
    .run();
  return extractChangedRows(result) === 1;
}

export async function rescheduleRepoUpdateRetry(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly repoRev: string;
    readonly expectedAttempts: number;
    readonly expectedExpiresAtMs: number;
    readonly nextAttempts: number;
    readonly nextRetryAtMs: number;
  },
): Promise<boolean> {
  const result = await environment.ALTERAN_DB.prepare(
    `UPDATE space_notification_retry
     SET attempts = ?, retry_at = ?
     WHERE repo = ?
       AND space = ?
       AND repo_rev = ?
       AND attempts = ?
       AND expires_at = ?`,
  )
    .bind(
      input.nextAttempts,
      Math.floor(input.nextRetryAtMs),
      input.repo,
      input.space,
      input.repoRev,
      input.expectedAttempts,
      Math.floor(input.expectedExpiresAtMs),
    )
    .run();
  return extractChangedRows(result) === 1;
}

export async function markImmediateRepoUpdateRetryFailed(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly repoRev: string;
    readonly nextRetryAtMs: number;
  },
): Promise<boolean> {
  // Update only an existing outbox row still at attempts = 0 for this exact
  // repo_rev. Never fall back to INSERT/UPSERT: if cron already delivered and
  // deleted (or superseded) this row while the immediate attempt took >30s,
  // re-inserting would resurrect a completed notification.
  const updated = await environment.ALTERAN_DB.prepare(
    `UPDATE space_notification_retry
     SET attempts = 1, retry_at = ?
     WHERE repo = ?
       AND space = ?
       AND repo_rev = ?
       AND attempts = 0`,
  )
    .bind(Math.floor(input.nextRetryAtMs), input.repo, input.space, input.repoRev)
    .run();
  return extractChangedRows(updated) === 1;
}

export async function clearRepoUpdateRetry(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly repoRev: string;
  },
): Promise<void> {
  await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_notification_retry
     WHERE repo = ?
       AND space = ?
       AND repo_rev <= ?`,
  )
    .bind(input.repo, input.space, input.repoRev)
    .run();
}

export async function expireRepoUpdateRetry(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly nowMs: number;
  },
): Promise<boolean> {
  const result = await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_notification_retry
     WHERE repo = ?
       AND space = ?
       AND expires_at <= ?`,
  )
    .bind(input.repo, input.space, Math.floor(input.nowMs))
    .run();
  return extractChangedRows(result) > 0;
}

export async function clearSyncerNoticeRetry(
  environment: Env,
  recipient: SyncerRecipient,
  match: {
    readonly retryAtMs?: number;
    readonly noticeJson?: string;
    readonly attempts?: number;
  },
): Promise<boolean> {
  const conditions: string[] = ['space = ?', 'endpoint = ?', 'token = ?'];
  const bindings: Array<string | number> = [
    recipient.space,
    recipient.endpoint,
    recipient.token,
  ];
  if (match.retryAtMs !== undefined) {
    conditions.push('retry_at = ?');
    bindings.push(Math.floor(match.retryAtMs));
  }
  if (match.noticeJson !== undefined) {
    conditions.push('notice_json = ?');
    bindings.push(match.noticeJson);
  }
  if (match.attempts !== undefined) {
    conditions.push('attempts = ?');
    bindings.push(match.attempts);
  }
  const result = await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_syncer_notification_retry WHERE ${conditions.join(' AND ')}`,
  )
    .bind(...bindings)
    .run();
  return extractChangedRows(result) > 0;
}

export async function rescheduleSyncerNoticeRetry(
  environment: Env,
  recipient: SyncerRecipient,
  input: {
    readonly expectedRetryAtMs?: number;
    readonly expectedNoticeJson?: string;
    readonly expectedAttempts?: number;
    readonly nextAttempts: number;
    readonly nextRetryAtMs: number;
  },
): Promise<boolean> {
  const conditions: string[] = ['space = ?', 'endpoint = ?', 'token = ?'];
  const bindings: Array<string | number> = [
    input.nextAttempts,
    Math.floor(input.nextRetryAtMs),
    recipient.space,
    recipient.endpoint,
    recipient.token,
  ];
  if (input.expectedRetryAtMs !== undefined) {
    conditions.push('retry_at = ?');
    bindings.push(Math.floor(input.expectedRetryAtMs));
  }
  if (input.expectedNoticeJson !== undefined) {
    conditions.push('notice_json = ?');
    bindings.push(input.expectedNoticeJson);
  }
  if (input.expectedAttempts !== undefined) {
    conditions.push('attempts = ?');
    bindings.push(input.expectedAttempts);
  }
  const result = await environment.ALTERAN_DB.prepare(
    `UPDATE space_syncer_notification_retry
     SET attempts = ?, retry_at = ?
     WHERE ${conditions.join(' AND ')}`,
  )
    .bind(...bindings)
    .run();
  return extractChangedRows(result) === 1;
}
