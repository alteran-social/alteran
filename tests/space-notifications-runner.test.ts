import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { toBase64 } from '@atproto/lex-data';
import { SpaceRef, type SpaceRefString } from '@atproto/syntax';
import type { ScheduledController } from '@cloudflare/workers-types';
import { setAccountState } from '../src/db/dal';
import { generateTid } from '../src/lib/commit';
import { dispatchSpaceDeletedNotices } from '../src/services/space/notifications/delivery';
import {
  getSyncerNotifyRegistration,
  putSyncerNotifyRegistration,
} from '../src/services/space/notifications/outbox';
import {
  buildRegistrationExpiredNotice,
  buildSpaceDeletedNotice,
} from '../src/services/space/notifications/retry-store';
import {
  drainSpaceNotificationRetries,
  runPeriodicSpaceMaintenance,
} from '../src/services/space/notifications/runner';
import {
  createPdsScheduledHandler,
  maybeDrainSpaceNotificationsOpportunistically,
  resetOpportunisticDrainThrottleForTests,
} from '../src/worker/scheduled';
import {
  AUTHORITY_DID,
  LOCAL_SPACE_URI,
  REMOTE_SPACE_URI,
  SYNCER_ORIGIN,
  WRITER_DID,
  createCapturingExecutionContext,
  createNotificationTestEnv,
  createRoutedPublicFetch,
  makeDigest,
  seedActiveMemberspace,
} from './helpers/space-notifications';

describe('scheduled cron runner, zero-write idle check, lease, and >72h GC', () => {
  it('performs zero D1 writes when idle, enforces lease mutual exclusion, and handles staleness + 72h expiry abandonment', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const nowMs = 1_750_000_000_000;

    // Wrap the D1 binding in a Proxy to prove zero write statements run while idle.
    const idleStatements: string[] = [];
    const observedDatabase = new Proxy(environment.ALTERAN_DB, {
      get(target, property, receiver) {
        if (property === 'prepare') {
          return (sql: string) => {
            idleStatements.push(sql);
            return target.prepare(sql);
          };
        }
        const value = Reflect.get(target, property, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const idleResult = await drainSpaceNotificationRetries(
      { ...environment, ALTERAN_DB: observedDatabase },
      { nowMs },
    );
    expect(idleResult).toEqual({
      idle: true,
      leaseAcquired: false,
      processedRepoRetries: 0,
      processedSyncerRetries: 0,
    });
    expect(idleStatements).toHaveLength(1);
    expect(idleStatements[0]?.trim().toUpperCase().startsWith('SELECT')).toBe(true);
    const leaseSeed = await environment.ALTERAN_DB.prepare(
      'SELECT owner, expires_at AS expiresAt FROM space_notification_lease WHERE id = 1',
    ).first<{ readonly owner: string; readonly expiresAt: number }>();
    expect(leaseSeed).toEqual({ owner: '', expiresAt: 0 });

    // Queue an expired #registrationExpired notice + active lease held by another owner.
    const lapsedIso = new Date(nowMs - 10_000).toISOString();
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI,
      endpoint: SYNCER_ORIGIN,
      token: 'lapsed-72h',
      expiresAt: lapsedIso,
    });
    await environment.ALTERAN_DB.prepare(
      `INSERT INTO space_syncer_notification_retry
       (space, endpoint, token, notice_json, attempts, retry_at, expires_at)
       VALUES (?, ?, ?, ?, 4, ?, ?)`,
    )
      .bind(
        LOCAL_SPACE_URI,
        SYNCER_ORIGIN,
        'lapsed-72h',
        JSON.stringify(buildRegistrationExpiredNotice(generateTid())),
        nowMs - 1_000,
        nowMs - 500,
      )
      .run();
    await environment.ALTERAN_DB.prepare(
      'UPDATE space_notification_lease SET owner = ?, expires_at = ? WHERE id = 1',
    )
      .bind('other-worker', nowMs + 60_000)
      .run();

    const blocked = await drainSpaceNotificationRetries(environment, {
      nowMs,
      owner: 'worker-2',
    });
    expect(blocked.leaseAcquired).toBe(false);

    // After lease expires, worker-2 takes over, attempts final delivery past 72h, fails with 503, abandons and removes lapsed registration.
    let deliveryAttempts = 0;
    const failingFetch = createRoutedPublicFetch(() => {
      deliveryAttempts += 1;
      return new Response(null, { status: 503 });
    });
    const drained = await drainSpaceNotificationRetries(environment, {
      nowMs: nowMs + 60_001,
      owner: 'worker-2',
      fetchImplementation: failingFetch,
    });
    expect(drained.leaseAcquired).toBe(true);
    expect(drained.processedSyncerRetries).toBe(1);
    expect(deliveryAttempts).toBe(1);
    expect(
      await getSyncerNotifyRegistration(environment, LOCAL_SPACE_URI, {
        endpoint: SYNCER_ORIGIN,
        token: 'lapsed-72h',
      }),
    ).toBeNull();

    // Recreated space drops stale #spaceDeleted notice without HTTP call.
    await environment.ALTERAN_DB.prepare(
      `INSERT INTO space_syncer_notification_retry
       (space, endpoint, token, notice_json, attempts, retry_at, expires_at)
       VALUES (?, ?, ?, ?, 1, ?, ?)`,
    )
      .bind(
        LOCAL_SPACE_URI,
        SYNCER_ORIGIN,
        'stale-del',
        JSON.stringify(buildSpaceDeletedNotice()),
        nowMs,
        nowMs + 100_000,
      )
      .run();
    deliveryAttempts = 0;
    await drainSpaceNotificationRetries(environment, {
      nowMs: nowMs + 60_002,
      fetchImplementation: failingFetch,
    });
    expect(deliveryAttempts).toBe(0);

    // Renewed registration drops stale #registrationExpired notice; deactivated authority defers it.
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI,
      endpoint: SYNCER_ORIGIN,
      token: 'renewed-tok',
      expiresAt: new Date(nowMs + 3_600_000).toISOString(),
    });
    await environment.ALTERAN_DB.prepare(
      `INSERT INTO space_syncer_notification_retry
       (space, endpoint, token, notice_json, attempts, retry_at, expires_at)
       VALUES (?, ?, ?, ?, 1, ?, ?)`,
    )
      .bind(
        LOCAL_SPACE_URI,
        SYNCER_ORIGIN,
        'renewed-tok',
        JSON.stringify(buildRegistrationExpiredNotice(generateTid())),
        nowMs,
        nowMs + 100_000,
      )
      .run();
    await setAccountState(environment, AUTHORITY_DID, { tag: 'deactivated' });
    await drainSpaceNotificationRetries(environment, {
      nowMs: nowMs + 60_003,
      fetchImplementation: failingFetch,
    });
    const deferredRow = await environment.ALTERAN_DB.prepare(
      'SELECT attempts FROM space_syncer_notification_retry WHERE token = ?',
    )
      .bind('renewed-tok')
      .first<{ readonly attempts: number }>();
    expect(deferredRow?.attempts).toBe(2);

    await setAccountState(environment, AUTHORITY_DID, { tag: 'active' });
    await environment.ALTERAN_DB.prepare(
      'UPDATE space_syncer_notification_retry SET retry_at = 0 WHERE token = ?',
    )
      .bind('renewed-tok')
      .run();
    await drainSpaceNotificationRetries(environment, {
      nowMs: nowMs + 60_004,
      fetchImplementation: failingFetch,
    });
    expect(deliveryAttempts).toBe(0);
    const remainingSyncer = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_syncer_notification_retry',
    ).first<{ readonly count: number }>();
    expect(remainingSyncer?.count).toBe(0);

    // dispatchSpaceDeletedNotices delivers #spaceDeleted cleanly.
    const deletedCapturer = createCapturingExecutionContext();
    let deleteDelivered = 0;
    dispatchSpaceDeletedNotices(
      environment,
      deletedCapturer.executionContext,
      SpaceRef.parse(LOCAL_SPACE_URI),
      [{ endpoint: SYNCER_ORIGIN, token: 'del-tok' }],
      {
        fetchImplementation: createRoutedPublicFetch(() => {
          deleteDelivered += 1;
          return new Response(null, { status: 200 });
        }),
      },
    );
    await deletedCapturer.flush();
    expect(deleteDelivered).toBe(1);
  });

  it('prunes expired ops tables and >72h empty repos/removed writers while preserving space deletion tombstones forever', async () => {
    const environment = await createNotificationTestEnv();
    const nowMs = 1_750_000_000_000;
    const old72hMs = nowMs - 73 * 60 * 60 * 1000;
    const recent1hMs = nowMs - 60 * 60 * 1000;
    const oldStagingMs = nowMs - 2 * 60 * 60 * 1000;
    const tombstoneUri =
      `at:space/${AUTHORITY_DID}/com.example.forum/tombstone` as SpaceRefString;

    await environment.ALTERAN_BLOBS.put('blobs/by-cid/old-tombstone', new Uint8Array([1, 2, 3]));
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, ?)',
      ).bind(
        tombstoneUri,
        'com.example.forum',
        new Date(old72hMs - 10_000).toISOString(),
        new Date(old72hMs).toISOString(),
      ),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
      ).bind(
        REMOTE_SPACE_URI,
        'com.example.forum',
        new Date(old72hMs - 10_000).toISOString(),
      ),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
      ).bind(
        LOCAL_SPACE_URI,
        'com.example.forum',
        new Date(old72hMs - 10_000).toISOString(),
      ),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_policy (uri, policy_json) VALUES (?, ?)',
      ).bind(LOCAL_SPACE_URI, JSON.stringify({ $type: 'com.atproto.personalspace.policy' })),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, NULL, ?, ?)',
      ).bind(REMOTE_SPACE_URI, generateTid(), old72hMs),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, NULL, ?, ?)',
      ).bind(LOCAL_SPACE_URI, generateTid(), recent1hMs),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_writer (space, did, space_rev, repo_rev, data, removed_at) VALUES (?, ?, ?, ?, ?, ?)',
      ).bind(
        LOCAL_SPACE_URI,
        WRITER_DID,
        generateTid(),
        generateTid(),
        toBase64(makeDigest(1)),
        new Date(old72hMs).toISOString(),
      ),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO revoked_space_credential (space, jti, expires_at) VALUES (?, ?, ?)',
      ).bind(LOCAL_SPACE_URI, 'expired-jti', nowMs - 1),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)',
      ).bind('space-service-auth', WRITER_DID, 'expired-nonce', nowMs - 1),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO rate_limit (bucket, key, window_start, count) VALUES (?, ?, ?, 1)',
      ).bind('space_notify', WRITER_DID, nowMs - 120_000),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_import_staging (import_id, uri, space, collection, rkey, cid, value, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind('imp-1', 'at:space/u', LOCAL_SPACE_URI, 'c', 'r', 'cid', 'val', oldStagingMs),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_import_blob_staging (import_id, did, blob_cid, record_uri, blob_key, space, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      ).bind('imp-1', AUTHORITY_DID, 'cid', 'at:space/u', 'k', LOCAL_SPACE_URI, oldStagingMs),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO lexicon_cache (nsid, uri, lexicon_json, created_at, updated_at, last_succeeded_at) VALUES (?, NULL, NULL, ?, ?, NULL)',
      ).bind('com.example.missing', nowMs - 600_000, nowMs - 600_000),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO blob_tombstone (key, deleted_at) VALUES (?, ?)',
      ).bind('blobs/by-cid/old-tombstone', nowMs + 60_000),
    ]);

    const result = await runPeriodicSpaceMaintenance(environment, {
      nowMs,
      blobGracePeriodMs: 0,
    });
    expect(result.prunedRevokedCredentials).toBe(1);
    expect(result.prunedReplayNonces).toBe(1);
    expect(result.prunedRateLimitWindows).toBe(1);
    expect(result.prunedImportStagingRows).toBe(1);
    expect(result.prunedImportBlobStagingRows).toBe(1);
    expect(result.prunedNegativeLexiconCache).toBe(1);
    expect(result.prunedEmptySpaceRepos).toBe(1);
    expect(result.prunedOrphanedRemoteSpaces).toBe(1);
    expect(result.prunedRemovedSpaceWriters).toBe(1);

    const prunedRemoteSpace = await environment.ALTERAN_DB.prepare(
      'SELECT uri FROM space WHERE uri = ?',
    ).bind(REMOTE_SPACE_URI).first<{ readonly uri: string }>();
    expect(prunedRemoteSpace).toBeNull();

    const keptAuthoritySpace = await environment.ALTERAN_DB.prepare(
      'SELECT uri FROM space WHERE uri = ?',
    ).bind(LOCAL_SPACE_URI).first<{ readonly uri: string }>();
    expect(keptAuthoritySpace?.uri).toBe(LOCAL_SPACE_URI);

    const keptRepo = await environment.ALTERAN_DB.prepare(
      'SELECT space FROM space_repo WHERE space = ?',
    ).bind(LOCAL_SPACE_URI).first<{ readonly space: string }>();
    expect(keptRepo?.space).toBe(LOCAL_SPACE_URI);

    const tombstone = await environment.ALTERAN_DB.prepare(
      'SELECT uri, deleted_at AS deletedAt FROM space WHERE uri = ?',
    ).bind(tombstoneUri).first<{ readonly uri: string; readonly deletedAt: string | null }>();
    expect(tombstone?.uri).toBe(tombstoneUri);
    expect(tombstone?.deletedAt).not.toBeNull();

    // Verify scheduled() runs maintenance on 15-minute cadence only, and opportunistic fallback throttles to 5m.
    const scheduled = createPdsScheduledHandler();
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)',
    ).bind('space-service-auth', WRITER_DID, 'cadence-nonce', nowMs - 1).run();
    const baseMinute = Math.floor(nowMs / 60_000) * 60_000;
    const minuteMod = Math.floor(baseMinute / 60_000) % 15;
    const offCadenceMs = baseMinute + (minuteMod === 0 ? 60_000 : 0);
    const onCadenceMs = baseMinute + (((15 - minuteMod) % 15) * 60_000);

    const capturing = createCapturingExecutionContext();
    await scheduled(
      { cron: '* * * * *', scheduledTime: offCadenceMs } as ScheduledController,
      environment,
      capturing.executionContext,
    );
    const stillThere = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM replay_nonce WHERE jti = ?',
    ).bind('cadence-nonce').first<{ readonly count: number }>();
    expect(stillThere?.count).toBe(1);

    await scheduled(
      { cron: '* * * * *', scheduledTime: onCadenceMs } as ScheduledController,
      environment,
      capturing.executionContext,
    );
    const prunedOnCadence = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM replay_nonce WHERE jti = ?',
    ).bind('cadence-nonce').first<{ readonly count: number }>();
    expect(prunedOnCadence?.count).toBe(0);

    resetOpportunisticDrainThrottleForTests();
    let waitUntilCalls = 0;
    const countingContext = {
      waitUntil(promise: Promise<unknown>): void {
        waitUntilCalls += 1;
        capturing.executionContext.waitUntil(promise);
      },
      passThroughOnException(): void {},
    } as unknown as Parameters<typeof maybeDrainSpaceNotificationsOpportunistically>[1];
    maybeDrainSpaceNotificationsOpportunistically(environment, countingContext, nowMs);
    maybeDrainSpaceNotificationsOpportunistically(environment, countingContext, nowMs + 60_000);
    maybeDrainSpaceNotificationsOpportunistically(environment, countingContext, nowMs + 5 * 60_000);
    await capturing.flush();
    expect(waitUntilCalls).toBe(2);
  });
});
