import { randomStr } from '@atproto/crypto';
import { toBase64 } from '@atproto/lex-data';
import type { DidString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { errorMessage } from '../../../lib/errors';
import { logger } from '../../../lib/logger';
import { RegistrationNotConfirmed } from '../../../lib/space/errors';
import { isSafeXrpcBaseUrl, safeFetchJson } from '../../../lib/space/safe-client';
import {
  MAX_NOTIFY_TOKEN_LENGTH,
  MAX_SYNCER_REGISTRATIONS_PER_ORIGIN,
  MAX_SYNCER_REGISTRATIONS_PER_SPACE,
  claimLapsedSyncerNotifyRegistrations,
  getSyncerNotifyRegistration,
  listSyncerNotifyRegistrations,
  putSyncerNotifyRegistration,
  removeLapsedSyncerNotifyRegistration,
  removeSyncerNotifyRegistration,
} from './registration-store';
import {
  REPO_UPDATE_OUTBOX_INITIAL_DELAY_MS,
  REPO_UPDATE_RETRY_WINDOW_MS,
  SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS,
  SYNCER_NOTICE_RETRY_WINDOW_MS,
  transitionSyncerRegistration,
} from './retry-fsm';
import { buildSpaceDeletedNotice } from './retry-store';

export {
  MAX_SYNCER_REGISTRATIONS_PER_ORIGIN,
  MAX_SYNCER_REGISTRATIONS_PER_SPACE,
  claimLapsedSyncerNotifyRegistrations,
  getSyncerNotifyRegistration,
  listSyncerNotifyRegistrations,
  putSyncerNotifyRegistration,
  removeLapsedSyncerNotifyRegistration,
  removeSyncerNotifyRegistration,
};

const CONFIRM_REGISTRATION_TIMEOUT_MS = 10_000;
const CONFIRM_REGISTRATION_MAX_RESPONSE_BYTES = 64 * 1024;

function isPlainRecord(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function stripTrailingSlash(url: string): string {
  return url.endsWith('/') ? url.slice(0, -1) : url;
}

export function buildRemoteNotifyOutboxStatements(
  environment: Env,
  input: {
    readonly repo: DidString;
    readonly space: SpaceRefString;
    readonly repoRev: string;
    readonly data: Uint8Array;
    readonly nowMs?: number;
  },
): readonly D1PreparedStatement[] {
  const nowMs = Math.floor(input.nowMs ?? Date.now());
  const retryAtMs = nowMs + REPO_UPDATE_OUTBOX_INITIAL_DELAY_MS;
  const expiresAtMs = nowMs + REPO_UPDATE_RETRY_WINDOW_MS;
  const dataBase64 = toBase64(input.data, 'base64');

  // Gate the outbox upsert on the committed space_repo rev so an aborted
  // compare-and-swap batch never leaks an uncommitted revision into the queue.
  return [
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space_notification_retry (
         repo, space, repo_rev, data, attempts, retry_at, expires_at
       )
       SELECT ?, ?, ?, ?, 0, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM space_repo WHERE space = ? AND rev = ?
       )
       ON CONFLICT(repo, space) DO UPDATE SET
         repo_rev = excluded.repo_rev,
         data = excluded.data,
         attempts = 0,
         retry_at = excluded.retry_at,
         expires_at = excluded.expires_at
       WHERE space_notification_retry.repo_rev < excluded.repo_rev`,
    ).bind(
      input.repo,
      input.space,
      input.repoRev,
      dataBase64,
      retryAtMs,
      expiresAtMs,
      input.space,
      input.repoRev,
    ),
  ];
}

export function buildSpaceDeletedOutboxStatements(
  environment: Env,
  input: {
    readonly space: SpaceRefString;
    readonly deletedAt: string;
    readonly nowMs?: number;
  },
): readonly D1PreparedStatement[] {
  const nowMs = Math.floor(input.nowMs ?? Date.now());
  const retryAtMs = nowMs + SYNCER_NOTICE_OUTBOX_INITIAL_DELAY_MS;
  const expiresAtMs = nowMs + SYNCER_NOTICE_RETRY_WINDOW_MS;
  const noticeJson = JSON.stringify(buildSpaceDeletedNotice());

  return [
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space_syncer_notification_retry (
         space, endpoint, token, notice_json, attempts, retry_at, expires_at
       )
       SELECT space, endpoint, token, ?, 0, ?, ?
       FROM space_notify_registration
       WHERE space = ?
         AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at = ?)
       ON CONFLICT(space, endpoint, token) DO UPDATE SET
         notice_json = excluded.notice_json,
         attempts = 0,
         retry_at = excluded.retry_at,
         expires_at = excluded.expires_at`,
    ).bind(
      noticeJson,
      retryAtMs,
      expiresAtMs,
      input.space,
      input.space,
      input.deletedAt,
    ),
  ];
}

export async function confirmSyncerRegistration(
  environment: Env,
  spaceReference: SpaceRef,
  registration: {
    readonly endpoint: string;
    readonly token: string;
  },
  options?: {
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  if (
    !isSafeXrpcBaseUrl(registration.endpoint, environment) ||
    typeof registration.token !== 'string' ||
    registration.token.length === 0 ||
    registration.token.length > MAX_NOTIFY_TOKEN_LENGTH
  ) {
    throw new RegistrationNotConfirmed(
      'Notify endpoint did not confirm the registration',
    );
  }

  const challenge = randomStr(16, 'base32');
  const confirmingState = transitionSyncerRegistration(
    { tag: 'unregistered' },
    {
      tag: 'beginConfirmation',
      endpoint: registration.endpoint,
      token: registration.token,
      challenge,
    },
  );
  if (confirmingState.tag !== 'confirming') {
    throw new RegistrationNotConfirmed();
  }

  const confirmUrl = `${stripTrailingSlash(registration.endpoint)}/xrpc/com.atproto.space.confirmRegistration`;
  try {
    const response = await safeFetchJson<unknown>(confirmUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        space: spaceReference.toString(),
        token: registration.token,
        challenge: confirmingState.challenge,
      }),
      signal: options?.signal,
      timeoutMs: CONFIRM_REGISTRATION_TIMEOUT_MS,
      maxResponseBytes: CONFIRM_REGISTRATION_MAX_RESPONSE_BYTES,
      environment,
      fetchImplementation: options?.fetchImplementation,
    });
    if (
      isPlainRecord(response.data) &&
      response.data.challenge === confirmingState.challenge
    ) {
      return;
    }
  } catch (error) {
    logger.warn('space_registration_not_confirmed', {
      space: spaceReference.toString(),
      endpoint: registration.endpoint,
      error: errorMessage(error),
    });
  }

  transitionSyncerRegistration(confirmingState, { tag: 'confirmationFailed' });
  throw new RegistrationNotConfirmed(
    'Notify endpoint did not confirm the registration',
  );
}
