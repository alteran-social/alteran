import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { SpaceRef } from '@atproto/syntax';
import { setAccountState } from '../src/db/dal';
import { generateTid } from '../src/lib/commit';
import { InvalidRequest } from '../src/lib/errors';
import { FutureRev, RegistrationNotConfirmed, SpaceDeleted } from '../src/lib/space/errors';
import { dispatchRepoUpdateNotification, dispatchWriterRemovedNotification } from '../src/services/space/notifications/delivery';
import {
  MAX_SYNCER_REGISTRATIONS_PER_ORIGIN,
  MAX_SYNCER_REGISTRATIONS_PER_SPACE,
  buildRemoteNotifyOutboxStatements,
  buildSpaceDeletedOutboxStatements,
  claimLapsedSyncerNotifyRegistrations,
  confirmSyncerRegistration,
  getSyncerNotifyRegistration,
  putSyncerNotifyRegistration,
} from '../src/services/space/notifications/outbox';
import {
  REPO_UPDATE_MAX_DELAY_MS,
  REPO_UPDATE_RETRY_WINDOW_MS,
  SYNCER_NOTICE_RETRY_DELAYS_MS,
  SYNCER_NOTICE_RETRY_WINDOW_MS,
  computeNotificationRetryDelayMs,
  createInitialNotificationRetryState,
  isRetryableNotificationError,
  transitionNotificationRetry,
  transitionSyncerRegistration,
} from '../src/services/space/notifications/retry-fsm';
import {
  REGISTRATION_EXPIRED_NOTICE_TYPE,
  SPACE_DELETED_NOTICE_TYPE,
  buildRegistrationExpiredNotice,
  buildSpaceDeletedNotice,
} from '../src/services/space/notifications/retry-store';
import { drainSpaceNotificationRetries } from '../src/services/space/notifications/runner';
import {
  AUTHORITY_DID, LOCAL_SPACE_URI, REMOTE_AUTHORITY_DID, REMOTE_HOST_ORIGIN,
  REMOTE_SPACE_URI, SYNCER_ORIGIN, WRITER_DID, WRITER_KEY_HEX,
  createCapturingExecutionContext, createNotificationTestEnv,
  createRoutedPublicFetch, jsonResponse, makeDigest, makeMockDidDocument,
  seedActiveMemberspace,
} from './helpers/space-notifications';

describe('space notification retry and registration FSMs', () => {
  it('enforces 24h repo-update exponential backoff and 72h syncer-notice stepped backoff', () => {
    expect(computeNotificationRetryDelayMs('repoUpdate', 1, 0)).toBe(30_000);
    expect(computeNotificationRetryDelayMs('repoUpdate', 1, 0.999999)).toBe(59_999);
    expect(computeNotificationRetryDelayMs('repoUpdate', 2, 0)).toBe(60_000);
    expect(computeNotificationRetryDelayMs('repoUpdate', 20, 0)).toBe(REPO_UPDATE_MAX_DELAY_MS / 2);

    SYNCER_NOTICE_RETRY_DELAYS_MS.forEach((delayMs, index) => {
      expect(computeNotificationRetryDelayMs('syncerNotice', index + 1, 0)).toBe(delayMs / 2);
    });
    expect(computeNotificationRetryDelayMs('syncerNotice', 99, 0)).toBe((12 * 60 * 60 * 1000) / 2);

    const nowMs = 1_700_000_000_000;
    const repoInitial = createInitialNotificationRetryState('repoUpdate', nowMs);
    expect(repoInitial).toEqual({
      tag: 'pending', attempts: 0, retryAtMs: nowMs + 30_000, expiresAtMs: nowMs + REPO_UPDATE_RETRY_WINDOW_MS,
    });
    const delivering = transitionNotificationRetry(repoInitial, {
      tag: 'beginDelivery', schedule: 'repoUpdate', nowMs: nowMs + 30_000,
    });
    expect(delivering.tag).toBe('delivering');
    const scheduled = transitionNotificationRetry(delivering, {
      tag: 'deliveryFailedRetryable', schedule: 'repoUpdate', nowMs: nowMs + REPO_UPDATE_RETRY_WINDOW_MS - 1_000, randomUnit: 0.5,
    });
    expect(scheduled.tag).toBe('scheduledForRetry');
    if (scheduled.tag === 'scheduledForRetry') {
      expect(scheduled.retryAtMs).toBe(nowMs + REPO_UPDATE_RETRY_WINDOW_MS);
    }
    const expired = transitionNotificationRetry(scheduled, {
      tag: 'beginDelivery', schedule: 'repoUpdate', nowMs: nowMs + REPO_UPDATE_RETRY_WINDOW_MS,
    });
    expect(expired).toEqual({ tag: 'expired', attempts: 1 });
    expect(() => transitionNotificationRetry(expired, { tag: 'deliverySucceeded' })).toThrow();

    // Syncer notices attempt one final delivery past 72h before expiring.
    const syncerInitial = createInitialNotificationRetryState('syncerNotice', nowMs);
    const pastWindow = nowMs + SYNCER_NOTICE_RETRY_WINDOW_MS + 1_000;
    const syncerDelivering = transitionNotificationRetry(syncerInitial, {
      tag: 'beginDelivery', schedule: 'syncerNotice', nowMs: pastWindow,
    });
    expect(syncerDelivering.tag).toBe('delivering');
    expect(
      transitionNotificationRetry(syncerDelivering, {
        tag: 'deliveryFailedRetryable', schedule: 'syncerNotice', nowMs: pastWindow,
      }),
    ).toEqual({ tag: 'expired', attempts: 0 });

    expect(isRetryableNotificationError(Object.assign(new Error('r'), { status: 429 }))).toBe(true);
    expect(isRetryableNotificationError(Object.assign(new Error('t'), { status: 408 }))).toBe(true);
    expect(isRetryableNotificationError(Object.assign(new Error('e'), { status: 425 }))).toBe(true);
    expect(isRetryableNotificationError(Object.assign(new Error('s'), { status: 503 }))).toBe(true);
    expect(isRetryableNotificationError(Object.assign(new Error('f'), { status: 403 }))).toBe(false);
    expect(isRetryableNotificationError(Object.assign(new Error('x'), { metadataStatus: 302 }))).toBe(false);
    expect(isRetryableNotificationError(new FutureRev())).toBe(false);
  });

  it('models syncer registration lifecycle transitions exhaustively', () => {
    const confirming = transitionSyncerRegistration(
      { tag: 'unregistered' },
      { tag: 'beginConfirmation', endpoint: SYNCER_ORIGIN, token: 't', challenge: 'c' },
    );
    const active = transitionSyncerRegistration(confirming, {
      tag: 'confirmationSucceeded', expiresAt: '2026-01-01T00:00:00.000Z',
    });
    const lapsed = transitionSyncerRegistration(active, {
      tag: 'lapsed', nowIso: '2026-01-01T00:00:01.000Z',
    });
    expect(lapsed.tag).toBe('lapsedPendingNotice');
    const notified = transitionSyncerRegistration(lapsed, { tag: 'expiryNoticeClaimed' });
    expect(notified.tag).toBe('expiryNotified');
    const renewed = transitionSyncerRegistration(notified, {
      tag: 'renewed', expiresAt: '2026-01-02T00:00:00.000Z',
    });
    expect(renewed.tag).toBe('active');
    const removed = transitionSyncerRegistration(renewed, { tag: 'removed', reason: 'spaceDeleted' });
    expect(removed).toEqual({ tag: 'removed', reason: 'spaceDeleted' });
    expect(() => transitionSyncerRegistration(removed, { tag: 'expiryNoticeClaimed' })).toThrow();
  });
});

describe('space transactional outbox, confirmRegistration, and registration caps', () => {
  it('gates remote outbox on committed space_repo rev and coalesces strictly newer revisions', async () => {
    const environment = await createNotificationTestEnv();
    const rev1 = generateTid();
    const rev2 = generateTid();
    const nowMs = 1_700_000_000_000;
    const buildOutbox = (repoRev: string, digestFill: number, atMs = nowMs) =>
      buildRemoteNotifyOutboxStatements(environment, {
        repo: AUTHORITY_DID, space: REMOTE_SPACE_URI, repoRev, data: makeDigest(digestFill), nowMs: atMs,
      });

    await environment.ALTERAN_DB.batch([...buildOutbox(rev1, 1)]);
    const emptyCheck = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_notification_retry',
    ).first<{ readonly count: number }>();
    expect(emptyCheck?.count).toBe(0);

    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, ?, ?, NULL)',
      ).bind(REMOTE_SPACE_URI, 'hash1', rev1),
      ...buildOutbox(rev1, 1),
    ]);
    const row1 = await environment.ALTERAN_DB.prepare(
      'SELECT repo_rev AS repoRev, attempts, retry_at AS retryAt, expires_at AS expiresAt FROM space_notification_retry',
    ).first<{ readonly repoRev: string; readonly attempts: number; readonly retryAt: number; readonly expiresAt: number }>();
    expect(row1).toEqual({
      repoRev: rev1, attempts: 0, retryAt: nowMs + 30_000, expiresAt: nowMs + REPO_UPDATE_RETRY_WINDOW_MS,
    });

    await environment.ALTERAN_DB.prepare(
      'UPDATE space_notification_retry SET attempts = 4 WHERE repo = ? AND space = ?',
    ).bind(AUTHORITY_DID, REMOTE_SPACE_URI).run();
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare('UPDATE space_repo SET rev = ? WHERE space = ?').bind(rev2, REMOTE_SPACE_URI),
      ...buildOutbox(rev2, 2, nowMs + 10_000),
    ]);
    const row2 = await environment.ALTERAN_DB.prepare(
      'SELECT repo_rev AS repoRev, attempts FROM space_notification_retry',
    ).first<{ readonly repoRev: string; readonly attempts: number }>();
    expect(row2).toEqual({ repoRev: rev2, attempts: 0 });
  });

  it('confirms challenge echo, enforces 50/space and 5/origin caps evicting lapsed first, and rejects deleted spaces', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const spaceRef = SpaceRef.parse(LOCAL_SPACE_URI);

    const confirmingFetch = createRoutedPublicFetch((url, init) => {
      if (url.pathname === '/xrpc/com.atproto.space.confirmRegistration') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { readonly challenge: string; readonly token: string };
        return jsonResponse({ challenge: body.token === 'wrong-echo' ? 'mismatch' : body.challenge });
      }
      return new Response(null, { status: 404 });
    });
    const confirm = (endpoint: string, token: string) =>
      confirmSyncerRegistration(environment, spaceRef, { endpoint, token }, { fetchImplementation: confirmingFetch });

    await confirm(SYNCER_ORIGIN, 'ok-token');
    await expect(confirm(SYNCER_ORIGIN, 'wrong-echo')).rejects.toThrow(RegistrationNotConfirmed);
    await expect(confirm('http://127.0.0.1:8080', 'ok-token')).rejects.toThrow(RegistrationNotConfirmed);

    const futureIso = new Date(Date.now() + 3_600_000).toISOString();
    const pastIso = new Date(Date.now() - 60_000).toISOString();
    const putRegistration = (endpoint: string, token: string, expiresAt: string) =>
      putSyncerNotifyRegistration(environment, { space: LOCAL_SPACE_URI, endpoint, token, expiresAt });

    for (let index = 0; index < MAX_SYNCER_REGISTRATIONS_PER_ORIGIN - 1; index += 1) {
      await putRegistration(SYNCER_ORIGIN, `tok-active-${index}`, futureIso);
    }
    await putRegistration(SYNCER_ORIGIN, 'tok-lapsed', pastIso);
    await putRegistration(SYNCER_ORIGIN, 'tok-active-4', futureIso);
    expect(
      await getSyncerNotifyRegistration(environment, LOCAL_SPACE_URI, {
        endpoint: SYNCER_ORIGIN,
        token: 'tok-lapsed',
      }),
    ).toBeNull();
    await expect(putRegistration(SYNCER_ORIGIN, 'tok-overflow-origin', futureIso)).rejects.toThrow(
      InvalidRequest,
    );

    for (let originIndex = 1; originIndex < 10; originIndex += 1) {
      for (let tokenIndex = 0; tokenIndex < 5; tokenIndex += 1) {
        await putRegistration(
          `https://syncer-${originIndex}.public-host.org`,
          `tok-${tokenIndex}`,
          futureIso,
        );
      }
    }
    const activeCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_notify_registration WHERE space = ?',
    ).bind(LOCAL_SPACE_URI).first<{ readonly count: number }>();
    expect(activeCount?.count).toBe(MAX_SYNCER_REGISTRATIONS_PER_SPACE);
    await expect(
      putRegistration('https://syncer-extra.public-host.org', 'tok-51', futureIso),
    ).rejects.toThrow(InvalidRequest);

    await environment.ALTERAN_DB.prepare('UPDATE space SET deleted_at = ? WHERE uri = ?')
      .bind(new Date().toISOString(), LOCAL_SPACE_URI).run();
    await expect(
      putRegistration('https://syncer-extra.public-host.org', 'tok-after-delete', futureIso),
    ).rejects.toThrow(SpaceDeleted);
  });

  it('lets #spaceDeleted supersede #registrationExpired, preserves expiry_notified=0 on conflict, and clears stale retries on renewal', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const readNoticeType = async () => {
      const row = await environment.ALTERAN_DB.prepare(
        'SELECT notice_json AS noticeJson FROM space_syncer_notification_retry WHERE space = ?',
      ).bind(LOCAL_SPACE_URI).first<{ readonly noticeJson: string }>();
      return row ? JSON.parse(row.noticeJson).$type : null;
    };
    const readExpiryNotified = async (token: string) => {
      const row = await environment.ALTERAN_DB.prepare(
        'SELECT expiry_notified AS expiryNotified FROM space_notify_registration WHERE space = ? AND token = ?',
      ).bind(LOCAL_SPACE_URI, token).first<{ readonly expiryNotified: number }>();
      return row?.expiryNotified ?? null;
    };
    const claimExpired = () =>
      claimLapsedSyncerNotifyRegistrations(environment, {
        space: LOCAL_SPACE_URI,
        nowIso,
        noticeJson: JSON.stringify(buildRegistrationExpiredNotice(generateTid())),
        retryAtMs: nowMs + 30_000,
        expiresAtMs: nowMs + SYNCER_NOTICE_RETRY_WINDOW_MS,
      });

    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'tok-1',
      expiresAt: new Date(nowMs - 10_000).toISOString(),
    });
    expect(await claimExpired()).toEqual([{ endpoint: SYNCER_ORIGIN, token: 'tok-1' }]);
    expect(await readNoticeType()).toBe(REGISTRATION_EXPIRED_NOTICE_TYPE);

    // Renewing atomically deletes stale #registrationExpired retries.
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'tok-1',
      expiresAt: new Date(nowMs + 60_000).toISOString(),
    });
    expect(await readNoticeType()).toBeNull();
    expect(await readExpiryNotified('tok-1')).toBe(0);

    // Re-lapse and verify #spaceDeleted supersedes #registrationExpired cleanly.
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'tok-1',
      expiresAt: new Date(nowMs - 10_000).toISOString(),
    });
    expect(await claimExpired()).toEqual([{ endpoint: SYNCER_ORIGIN, token: 'tok-1' }]);
    await environment.ALTERAN_DB.batch([
      ...buildSpaceDeletedOutboxStatements(environment, { space: LOCAL_SPACE_URI, deletedAt: nowIso, nowMs }),
    ]);
    expect(await readNoticeType()).toBe(REGISTRATION_EXPIRED_NOTICE_TYPE);
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare('UPDATE space SET deleted_at = ? WHERE uri = ? AND deleted_at IS NULL').bind(nowIso, LOCAL_SPACE_URI),
      ...buildSpaceDeletedOutboxStatements(environment, { space: LOCAL_SPACE_URI, deletedAt: nowIso, nowMs }),
    ]);
    expect(await readNoticeType()).toBe(SPACE_DELETED_NOTICE_TYPE);

    // Failed renewal against a deleted space preserves #spaceDeleted in the outbox.
    await expect(
      putSyncerNotifyRegistration(environment, {
        space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'tok-1',
        expiresAt: new Date(nowMs + 60_000).toISOString(),
      }),
    ).rejects.toThrow(SpaceDeleted);
    expect(await readNoticeType()).toBe(SPACE_DELETED_NOTICE_TYPE);

    // Conflicting slot leaves expiry_notified = 0 so #registrationExpired succeeds once cleared.
    await environment.ALTERAN_DB.prepare('UPDATE space_notify_registration SET expiry_notified = 0 WHERE space = ?').bind(LOCAL_SPACE_URI).run();
    expect(await claimExpired()).toEqual([]);
    expect(await readNoticeType()).toBe(SPACE_DELETED_NOTICE_TYPE);
    expect(await readExpiryNotified('tok-1')).toBe(0);

    await environment.ALTERAN_DB.prepare('DELETE FROM space_syncer_notification_retry WHERE space = ?').bind(LOCAL_SPACE_URI).run();
    expect(await claimExpired()).toEqual([{ endpoint: SYNCER_ORIGIN, token: 'tok-1' }]);
    expect(await readNoticeType()).toBe(REGISTRATION_EXPIRED_NOTICE_TYPE);
    expect(await readExpiryNotified('tok-1')).toBe(1);
  });
});

describe('space notification delivery, syncer fan-out, and XRPC endpoints', () => {
  it('short-circuits local authority even while deactivated, suppresses syncer fan-out while inactive, and sends single-shot expiry after resume', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI, [
      { did: WRITER_DID, read: true, write: true },
    ]);
    const spaceRef = SpaceRef.parse(LOCAL_SPACE_URI);

    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'active-tok',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    });
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: 'lapsed-tok',
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });

    const delivered: Array<{ readonly token: string; readonly type: string }> = [];
    const mockFetch = createRoutedPublicFetch((url, init) => {
      if (url.pathname === '/xrpc/com.atproto.space.notifySpaceUpdate') {
        const body = JSON.parse(String(init?.body ?? '{}')) as {
          readonly token: string;
          readonly update: { readonly $type: string };
        };
        delivered.push({ token: body.token, type: body.update.$type });
        return new Response(null, { status: 200 });
      }
      return new Response(null, { status: 404 });
    });

    await setAccountState(environment, AUTHORITY_DID, { tag: 'deactivated' });
    const deactivatedContext = createCapturingExecutionContext();
    await dispatchRepoUpdateNotification(environment, deactivatedContext.executionContext, {
      spaceReference: spaceRef,
      writerDid: WRITER_DID,
      commit: { rev: generateTid(), setHash: new Uint8Array(2048), data: makeDigest(7) },
      fetchImplementation: mockFetch,
    });
    await deactivatedContext.flush();
    expect(delivered).toEqual([]);
    const writerRow = await environment.ALTERAN_DB.prepare(
      'SELECT did FROM space_writer WHERE space = ? AND did = ?',
    ).bind(LOCAL_SPACE_URI, WRITER_DID).first<{ readonly did: string }>();
    expect(writerRow?.did).toBe(WRITER_DID);

    await setAccountState(environment, AUTHORITY_DID, { tag: 'active' });
    const activeContext = createCapturingExecutionContext();
    await dispatchRepoUpdateNotification(environment, activeContext.executionContext, {
      spaceReference: spaceRef,
      writerDid: AUTHORITY_DID,
      commit: { rev: generateTid(), setHash: new Uint8Array(2048), data: makeDigest(8) },
      fetchImplementation: mockFetch,
    });
    await activeContext.flush();
    expect(delivered).toContainEqual({ token: 'active-tok', type: 'com.atproto.space.defs#repoWrite' });
    expect(delivered).toContainEqual({ token: 'lapsed-tok', type: REGISTRATION_EXPIRED_NOTICE_TYPE });

    delivered.length = 0;
    dispatchWriterRemovedNotification(
      environment,
      activeContext.executionContext,
      spaceRef,
      { repo: WRITER_DID, spaceRev: generateTid() },
      { fetchImplementation: mockFetch },
    );
    await activeContext.flush();
    expect(delivered).toEqual([{ token: 'active-tok', type: 'com.atproto.space.defs#repoRemoved' }]);
  });

  it('delivers remote repo updates with service auth, retries 503 via cron, and clears permanent 4xx', async () => {
    const environment = await createNotificationTestEnv();
    const spaceRef = SpaceRef.parse(REMOTE_SPACE_URI);
    const rev = generateTid();
    const digest = makeDigest(9);

    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, ?, ?, NULL)',
      ).bind(REMOTE_SPACE_URI, 'state', rev),
      ...buildRemoteNotifyOutboxStatements(environment, {
        repo: AUTHORITY_DID, space: REMOTE_SPACE_URI, repoRev: rev, data: digest,
      }),
    ]);

    const remoteDoc = await makeMockDidDocument(REMOTE_AUTHORITY_DID, WRITER_KEY_HEX, REMOTE_HOST_ORIGIN);
    let remoteStatus = 503;
    const seenAuthHeaders: string[] = [];
    const mockFetch = createRoutedPublicFetch((url, init) => {
      if (url.hostname === 'plc.directory') return jsonResponse(remoteDoc);
      if (url.pathname === '/xrpc/com.atproto.space.notifyRepoUpdate') {
        seenAuthHeaders.push(new Headers(init?.headers).get('authorization') ?? '');
        return new Response(null, { status: remoteStatus });
      }
      return new Response(null, { status: 404 });
    });

    const capturing = createCapturingExecutionContext();
    await dispatchRepoUpdateNotification(environment, capturing.executionContext, {
      spaceReference: spaceRef,
      writerDid: AUTHORITY_DID,
      commit: { rev, setHash: new Uint8Array(2048), data: digest },
      fetchImplementation: mockFetch,
    });
    await capturing.flush();
    expect(seenAuthHeaders[0]?.startsWith('Bearer ')).toBe(true);
    const queued = await environment.ALTERAN_DB.prepare(
      'SELECT attempts FROM space_notification_retry WHERE repo = ? AND space = ?',
    ).bind(AUTHORITY_DID, REMOTE_SPACE_URI).first<{ readonly attempts: number }>();
    expect(queued?.attempts).toBe(1);

    await environment.ALTERAN_DB.prepare('UPDATE space_notification_retry SET retry_at = 0').run();
    remoteStatus = 403;
    const drainResult = await drainSpaceNotificationRetries(environment, { fetchImplementation: mockFetch });
    expect(drainResult.processedRepoRetries).toBe(1);
    const remaining = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_notification_retry',
    ).first<{ readonly count: number }>();
    expect(remaining?.count).toBe(0);
  });

  it('guards processDueSyncerRetry clear and reschedule with noticeJson and attempts CAS predicates', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const dueAtMs = Date.now();
    const expiredNoticeJson = JSON.stringify(buildRegistrationExpiredNotice(generateTid()));
    const deletedNoticeJson = JSON.stringify(buildSpaceDeletedNotice());

    for (const scenario of [
      { token: 'tok-cas-clear', status: 200 },
      { token: 'tok-cas-reschedule', status: 503 },
    ] as const) {
      await putSyncerNotifyRegistration(environment, {
        space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: scenario.token,
        expiresAt: new Date(dueAtMs - 10_000).toISOString(),
      });
      await environment.ALTERAN_DB.prepare(
        `INSERT INTO space_syncer_notification_retry
           (space, endpoint, token, notice_json, attempts, retry_at, expires_at)
         VALUES (?, ?, ?, ?, 1, ?, ?)`,
      ).bind(
        LOCAL_SPACE_URI, SYNCER_ORIGIN, scenario.token, expiredNoticeJson,
        dueAtMs, dueAtMs + SYNCER_NOTICE_RETRY_WINDOW_MS,
      ).run();

      const racingFetch = createRoutedPublicFetch(async (url) => {
        if (url.pathname === '/xrpc/com.atproto.space.notifySpaceUpdate') {
          // Concurrent delete overwrites slot with #spaceDeleted at the same retry_at.
          await environment.ALTERAN_DB.prepare(
            `UPDATE space_syncer_notification_retry
             SET notice_json = ?, attempts = 0, retry_at = ?
             WHERE space = ? AND endpoint = ? AND token = ?`,
          ).bind(deletedNoticeJson, dueAtMs, LOCAL_SPACE_URI, SYNCER_ORIGIN, scenario.token).run();
          return new Response(null, { status: scenario.status });
        }
        return new Response(null, { status: 404 });
      });

      await drainSpaceNotificationRetries(environment, {
        nowMs: dueAtMs,
        fetchImplementation: racingFetch,
      });

      const survivingRow = await environment.ALTERAN_DB.prepare(
        `SELECT notice_json AS noticeJson, attempts, retry_at AS retryAt
         FROM space_syncer_notification_retry
         WHERE space = ? AND endpoint = ? AND token = ?`,
      ).bind(LOCAL_SPACE_URI, SYNCER_ORIGIN, scenario.token).first<{
        readonly noticeJson: string;
        readonly attempts: number;
        readonly retryAt: number;
      }>();
      expect(survivingRow).toEqual({
        noticeJson: deletedNoticeJson,
        attempts: 0,
        retryAt: dueAtMs,
      });
      await environment.ALTERAN_DB.prepare(
        'DELETE FROM space_syncer_notification_retry WHERE space = ? AND token = ?',
      ).bind(LOCAL_SPACE_URI, scenario.token).run();
    }
  });
});
