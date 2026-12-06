import type { SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import { SpaceDeleted, SpaceNotFound } from '../../../lib/space/errors';
import { extractChangedRows } from './retry-store';

export const MAX_SYNCER_REGISTRATIONS_PER_SPACE = 50;
export const MAX_SYNCER_REGISTRATIONS_PER_ORIGIN = 5;
export const MAX_NOTIFY_TOKEN_LENGTH = 512;

type RegistrationCandidateRow = {
  readonly endpoint: string;
  readonly token: string;
  readonly expiresAt: string;
  readonly expiryNotified: number;
};

function parseEndpointOrigin(endpoint: string): string | null {
  try {
    return new URL(endpoint).origin;
  } catch {
    return null;
  }
}

function escapeLikeLiteral(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function buildOriginMatchBindings(
  origin: string,
): readonly [string, string, string, string] {
  const normalizedOrigin = origin.toLowerCase();
  const escapedOrigin = escapeLikeLiteral(normalizedOrigin);
  const defaultPortOrigin = normalizedOrigin.startsWith('https://')
    ? `${normalizedOrigin}:443`
    : normalizedOrigin.startsWith('http://')
      ? `${normalizedOrigin}:80`
      : normalizedOrigin;
  const escapedDefaultPortOrigin = escapeLikeLiteral(defaultPortOrigin);
  return [
    normalizedOrigin,
    `${escapedOrigin}/%`,
    defaultPortOrigin,
    `${escapedDefaultPortOrigin}/%`,
  ];
}

const SAME_ORIGIN_ENDPOINT_PREDICATE = `(
  LOWER(endpoint) = ?
  OR LOWER(endpoint) LIKE ? ESCAPE '\\'
  OR LOWER(endpoint) = ?
  OR LOWER(endpoint) LIKE ? ESCAPE '\\'
)`;

function selectLapsedEvictions(
  otherRows: readonly RegistrationCandidateRow[],
  targetOrigin: string,
  nowIso: string,
): readonly RegistrationCandidateRow[] {
  const evictedKeys = new Set<string>();
  const evictions: RegistrationCandidateRow[] = [];
  const rowKey = (row: RegistrationCandidateRow): string =>
    `${row.endpoint}\u0000${row.token}`;

  const sameOriginRows = otherRows.filter(
    (row) => parseEndpointOrigin(row.endpoint) === targetOrigin,
  );
  const sameOriginActiveCount = sameOriginRows.filter(
    (row) => row.expiresAt > nowIso,
  ).length;
  if (sameOriginActiveCount >= MAX_SYNCER_REGISTRATIONS_PER_ORIGIN) {
    throw new InvalidRequest(
      'Maximum active notification registrations per endpoint origin reached',
    );
  }

  const sameOriginExcess =
    sameOriginRows.length - MAX_SYNCER_REGISTRATIONS_PER_ORIGIN + 1;
  if (sameOriginExcess > 0) {
    let remainingToEvict = sameOriginExcess;
    for (const row of sameOriginRows) {
      if (remainingToEvict <= 0) break;
      if (row.expiresAt <= nowIso) {
        evictedKeys.add(rowKey(row));
        evictions.push(row);
        remainingToEvict -= 1;
      }
    }
  }

  const spaceActiveCount = otherRows.filter(
    (row) => row.expiresAt > nowIso,
  ).length;
  if (spaceActiveCount >= MAX_SYNCER_REGISTRATIONS_PER_SPACE) {
    throw new InvalidRequest(
      'Maximum active notification registrations for space reached',
    );
  }

  const remainingTotal = otherRows.length - evictions.length;
  const spaceExcess = remainingTotal - MAX_SYNCER_REGISTRATIONS_PER_SPACE + 1;
  if (spaceExcess > 0) {
    let remainingToEvict = spaceExcess;
    for (const row of otherRows) {
      if (remainingToEvict <= 0) break;
      const key = rowKey(row);
      if (evictedKeys.has(key) || row.expiresAt > nowIso) continue;
      evictedKeys.add(key);
      evictions.push(row);
      remainingToEvict -= 1;
    }
  }

  return evictions;
}

export async function putSyncerNotifyRegistration(
  environment: Env,
  registration: {
    readonly space: SpaceRefString;
    readonly endpoint: string;
    readonly token: string;
    readonly expiresAt: string;
  },
): Promise<void> {
  const targetOrigin = parseEndpointOrigin(registration.endpoint);
  if (
    targetOrigin === null ||
    registration.token.length === 0 ||
    registration.token.length > MAX_NOTIFY_TOKEN_LENGTH
  ) {
    throw new InvalidRequest('Invalid notification registration parameters');
  }

  const nowIso = new Date().toISOString();
  const originMatchBindings = buildOriginMatchBindings(targetOrigin);
  const [spaceRow, existingResult] = await Promise.all([
    environment.ALTERAN_DB.prepare(
      'SELECT deleted_at AS deletedAt FROM space WHERE uri = ? LIMIT 1',
    )
      .bind(registration.space)
      .first<{ readonly deletedAt: string | null }>(),
    environment.ALTERAN_DB.prepare(
      `SELECT endpoint, token, expires_at AS expiresAt, expiry_notified AS expiryNotified
       FROM space_notify_registration
       WHERE space = ?
       ORDER BY expiry_notified DESC, expires_at ASC`,
    )
      .bind(registration.space)
      .all<RegistrationCandidateRow>(),
  ]);

  if (spaceRow === null) {
    throw new SpaceNotFound('Space not found');
  }
  if (spaceRow.deletedAt !== null) {
    throw new SpaceDeleted('Space has been deleted');
  }

  const existingRows: readonly RegistrationCandidateRow[] =
    existingResult.results ?? [];
  const otherRows = existingRows.filter(
    (row: RegistrationCandidateRow) =>
      !(row.endpoint === registration.endpoint && row.token === registration.token),
  );
  const evictions = selectLapsedEvictions(otherRows, targetOrigin, nowIso);

  const statements: D1PreparedStatement[] = evictions.map((evictedRow) =>
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_notify_registration
       WHERE space = ?
         AND endpoint = ?
         AND token = ?
         AND expires_at <= ?`,
    ).bind(
      registration.space,
      evictedRow.endpoint,
      evictedRow.token,
      nowIso,
    ),
  );

  // Atomically check space.deleted_at IS NULL, the per-space 50 ceiling, and
  // the per-origin 5 ceiling inside the upsert statement so concurrent calls
  // cannot exceed either limit or leave a zombie registration after deletion.
  const upsertStatementIndex = statements.length;
  statements.push(
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space_notify_registration (
         space, endpoint, token, expires_at, expiry_notified
       )
       SELECT ?, ?, ?, ?, 0
       WHERE EXISTS (
         SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL
       )
         AND (
           SELECT COUNT(*)
           FROM space_notify_registration
           WHERE space = ?
             AND expires_at > ?
             AND NOT (endpoint = ? AND token = ?)
         ) < ?
         AND (
           SELECT COUNT(*)
           FROM space_notify_registration
           WHERE space = ?
             AND expires_at > ?
             AND NOT (endpoint = ? AND token = ?)
             AND ${SAME_ORIGIN_ENDPOINT_PREDICATE}
         ) < ?
       ON CONFLICT(space, endpoint, token) DO UPDATE SET
         expires_at = excluded.expires_at,
         expiry_notified = 0`,
    ).bind(
      registration.space,
      registration.endpoint,
      registration.token,
      registration.expiresAt,
      registration.space,
      registration.space,
      nowIso,
      registration.endpoint,
      registration.token,
      MAX_SYNCER_REGISTRATIONS_PER_SPACE,
      registration.space,
      nowIso,
      registration.endpoint,
      registration.token,
      ...originMatchBindings,
      MAX_SYNCER_REGISTRATIONS_PER_ORIGIN,
    ),
  );

  // Atomically drop stale #registrationExpired/#spaceDeleted retries for this
  // recipient when the registration/renewal commits, gated on active space and
  // the committed registration row so raced deletions keep #spaceDeleted intact.
  statements.push(
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_syncer_notification_retry
       WHERE space = ?
         AND endpoint = ?
         AND token = ?
         AND EXISTS (
           SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL
         )
         AND EXISTS (
           SELECT 1
           FROM space_notify_registration
           WHERE space = ?
             AND endpoint = ?
             AND token = ?
             AND expires_at = ?
             AND expiry_notified = 0
         )`,
    ).bind(
      registration.space,
      registration.endpoint,
      registration.token,
      registration.space,
      registration.space,
      registration.endpoint,
      registration.token,
      registration.expiresAt,
    ),
  );

  const batchResults = await environment.ALTERAN_DB.batch(statements);
  const upsertResult = batchResults[upsertStatementIndex];
  if (extractChangedRows(upsertResult) === 1) {
    return;
  }

  const [latestSpace, originCountRow] = await Promise.all([
    environment.ALTERAN_DB.prepare(
      'SELECT deleted_at AS deletedAt FROM space WHERE uri = ? LIMIT 1',
    )
      .bind(registration.space)
      .first<{ readonly deletedAt: string | null }>(),
    environment.ALTERAN_DB.prepare(
      `SELECT COUNT(*) AS count
       FROM space_notify_registration
       WHERE space = ?
         AND expires_at > ?
         AND NOT (endpoint = ? AND token = ?)
         AND ${SAME_ORIGIN_ENDPOINT_PREDICATE}`,
    )
      .bind(
        registration.space,
        nowIso,
        registration.endpoint,
        registration.token,
        ...originMatchBindings,
      )
      .first<{ readonly count: number }>(),
  ]);
  if (latestSpace === null) {
    throw new SpaceNotFound('Space not found');
  }
  if (latestSpace.deletedAt !== null) {
    throw new SpaceDeleted('Space has been deleted');
  }
  if ((originCountRow?.count ?? 0) >= MAX_SYNCER_REGISTRATIONS_PER_ORIGIN) {
    throw new InvalidRequest(
      'Maximum active notification registrations per endpoint origin reached',
    );
  }
  throw new InvalidRequest(
    'Maximum active notification registrations for space reached',
  );
}

export async function removeSyncerNotifyRegistration(
  environment: Env,
  space: SpaceRefString,
  registration: {
    readonly endpoint: string;
    readonly token: string;
  },
): Promise<void> {
  await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_notify_registration
     WHERE space = ?
       AND endpoint = ?
       AND token = ?`,
  )
    .bind(space, registration.endpoint, registration.token)
    .run();
}

export async function removeLapsedSyncerNotifyRegistration(
  environment: Env,
  space: SpaceRefString,
  registration: {
    readonly endpoint: string;
    readonly token: string;
  },
  lapsedByIso: string,
): Promise<void> {
  await environment.ALTERAN_DB.prepare(
    `DELETE FROM space_notify_registration
     WHERE space = ?
       AND endpoint = ?
       AND token = ?
       AND expires_at <= ?`,
  )
    .bind(space, registration.endpoint, registration.token, lapsedByIso)
    .run();
}

export async function getSyncerNotifyRegistration(
  environment: Env,
  space: SpaceRefString,
  registration: {
    readonly endpoint: string;
    readonly token: string;
  },
): Promise<{ readonly expiresAt: string } | null> {
  const row = await environment.ALTERAN_DB.prepare(
    `SELECT expires_at AS expiresAt
     FROM space_notify_registration
     WHERE space = ?
       AND endpoint = ?
       AND token = ?
     LIMIT 1`,
  )
    .bind(space, registration.endpoint, registration.token)
    .first<{ readonly expiresAt: string }>();
  return row ?? null;
}

export async function listSyncerNotifyRegistrations(
  environment: Env,
  space: SpaceRefString,
): Promise<
  readonly {
    readonly endpoint: string;
    readonly token: string;
    readonly expiresAt: string;
  }[]
> {
  const result = await environment.ALTERAN_DB.prepare(
    `SELECT endpoint, token, expires_at AS expiresAt
     FROM space_notify_registration
     WHERE space = ?`,
  )
    .bind(space)
    .all<{
      readonly endpoint: string;
      readonly token: string;
      readonly expiresAt: string;
    }>();
  return result.results ?? [];
}

export async function claimLapsedSyncerNotifyRegistrations(
  environment: Env,
  input: {
    readonly space: SpaceRefString;
    readonly nowIso: string;
    readonly noticeJson: string;
    readonly retryAtMs: number;
    readonly expiresAtMs: number;
  },
): Promise<readonly { readonly endpoint: string; readonly token: string }[]> {
  // Atomically persist #registrationExpired outbox rows BEFORE flipping
  // expiry_notified = 1 in a single D1 batch so a crash between claim and
  // outbox insert can never drop the single-shot expiry notice. ON CONFLICT
  // DO NOTHING preserves any higher-priority #spaceDeleted notice in the slot,
  // and Statement 1 checks matching notice_json so a conflicted slot never
  // flips expiry_notified = 1 and silently drops #registrationExpired.
  const [insertResult, updateResult] = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space_syncer_notification_retry (
         space, endpoint, token, notice_json, attempts, retry_at, expires_at
       )
       SELECT space, endpoint, token, ?, 0, ?, ?
       FROM space_notify_registration
       WHERE space = ?
         AND expires_at <= ?
         AND expiry_notified = 0
       ON CONFLICT(space, endpoint, token) DO NOTHING
       RETURNING endpoint, token`,
    ).bind(
      input.noticeJson,
      Math.floor(input.retryAtMs),
      Math.floor(input.expiresAtMs),
      input.space,
      input.nowIso,
    ),
    environment.ALTERAN_DB.prepare(
      `UPDATE space_notify_registration
       SET expiry_notified = 1
       WHERE space = ?
         AND expires_at <= ?
         AND expiry_notified = 0
         AND EXISTS (
           SELECT 1
           FROM space_syncer_notification_retry AS retry
           WHERE retry.space = space_notify_registration.space
             AND retry.endpoint = space_notify_registration.endpoint
             AND retry.token = space_notify_registration.token
             AND retry.notice_json = ?
         )
       RETURNING endpoint, token`,
    ).bind(input.space, input.nowIso, input.noticeJson),
  ]);

  const insertedRows = (insertResult?.results ?? []) as readonly {
    readonly endpoint: string;
    readonly token: string;
  }[];
  const claimedRows = (updateResult?.results ?? []) as readonly {
    readonly endpoint: string;
    readonly token: string;
  }[];
  const insertedKeys = new Set(
    insertedRows.map((row) => `${row.endpoint}\u0000${row.token}`),
  );
  return claimedRows.filter((row) =>
    insertedKeys.has(`${row.endpoint}\u0000${row.token}`),
  );
}
