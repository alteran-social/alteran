import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { type DidString, SpaceRef } from '@atproto/syntax';
import { generateTid } from '../src/lib/commit';
import {
  createHostedSpace,
  deleteHostedSpace,
  updateHostedSpace,
} from '../src/services/space/lifecycle/manager';
import {
  putSpaceMembers,
  removeSpaceMembers,
} from '../src/services/space/members/manager';
import {
  MAX_SYNCER_REGISTRATIONS_PER_ORIGIN,
  claimLapsedSyncerNotifyRegistrations,
  putSyncerNotifyRegistration,
} from '../src/services/space/notifications/outbox';
import {
  buildRegistrationExpiredNotice,
  markImmediateRepoUpdateRetryFailed,
} from '../src/services/space/notifications/retry-store';
import { dispatchSpaceDeletedNotices } from '../src/services/space/notifications/syncer-fanout';
import {
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
} from '../src/services/space/policies/policy';
import { MEMBER_RECORD_COLLECTION } from '../src/services/space/policies/publish';
import { recordSpaceWriter } from '../src/services/space/writers/writer-set';
import { nextSpaceTid } from '../src/services/space/writers/tid';
import {
  AUTHORITY_DID,
  BOB_DID,
  CAROL_DID,
  SPACE_TYPE,
  setupSpaceTestEnv,
} from './helpers/space-policies';
import {
  LOCAL_SPACE_URI,
  REMOTE_SPACE_URI,
  SYNCER_ORIGIN,
  createCapturingExecutionContext,
  createNotificationTestEnv,
  createRoutedPublicFetch,
  makeDigest,
  seedActiveMemberspace,
} from './helpers/space-notifications';

const DAVE_DID = 'did:plc:7x6n4w2q8v5t9r3m1k2j4h6g' as DidString;

function interceptFirstBatch(
  database: Awaited<ReturnType<typeof setupSpaceTestEnv>>['env']['ALTERAN_DB'],
  shouldTrigger: (batchIndex: number) => boolean,
  beforeBatch: () => Promise<void>,
) {
  let batchCount = 0;
  let triggered = false;
  return new Proxy(database, {
    get(target, property, receiver) {
      if (property === 'batch') {
        return async (statements: Parameters<typeof target.batch>[0]) => {
          batchCount += 1;
          if (!triggered && shouldTrigger(batchCount)) {
            triggered = true;
            await beforeBatch();
          }
          return target.batch(statements);
        };
      }
      const value = Reflect.get(target, property, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

describe('space policy, member, and deletion CAS atomicity', () => {
  it('retries updateHostedSpace cleanly under concurrent publishMembers toggle and putMembers races', async () => {
    const { env } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'cas-update-race',
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publishPolicy: false,
        publishMembers: false,
      },
    });
    const spaceRef = SpaceRef.parse(space);
    await putSpaceMembers(env, {
      spaceReference: spaceRef,
      members: [{ did: BOB_DID, read: true, write: true }],
    });

    // Race 1: While updateHostedSpace switches publishMembers: false -> true,
    // a concurrent putSpaceMembers adds CAROL_DID before the write batch runs.
    const racingEnv1 = {
      ...env,
      ALTERAN_DB: interceptFirstBatch(
        env.ALTERAN_DB,
        (batchIndex) => batchIndex === 2,
        async () => {
          await putSpaceMembers(env, {
            spaceReference: spaceRef,
            members: [{ did: CAROL_DID, read: true, write: false }],
          });
        },
      ),
    };
    await updateHostedSpace(racingEnv1, {
      spaceReference: spaceRef,
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publishPolicy: false,
        publishMembers: true,
      },
    });

    const publishedAfterEnable = await env.ALTERAN_DB.prepare(
      'SELECT rkey FROM space_record WHERE space = ? AND collection = ? ORDER BY rkey ASC',
    ).bind(space, MEMBER_RECORD_COLLECTION).all<{ readonly rkey: string }>();
    const publishedRows = (publishedAfterEnable.results ?? []) as ReadonlyArray<{ readonly rkey: string }>;
    expect(publishedRows.map((row) => row.rkey)).toEqual([BOB_DID, CAROL_DID].sort());

    // Race 2: Revert publishMembers: false, then race personalspace update
    // (initially writes.length === 0) against a concurrent publishMembers: true.
    await updateHostedSpace(env, {
      spaceReference: spaceRef,
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: false, publishMembers: false },
    });
    const racingEnv2 = {
      ...env,
      ALTERAN_DB: interceptFirstBatch(env.ALTERAN_DB, (batchIndex) => batchIndex === 2, async () => {
        await updateHostedSpace(env, {
          spaceReference: spaceRef,
          policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: false, publishMembers: true },
        });
      }),
    };
    await updateHostedSpace(racingEnv2, {
      spaceReference: spaceRef,
      policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
    });

    const orphanedRecords = await env.ALTERAN_DB.prepare('SELECT uri FROM space_record WHERE space = ?').bind(space).all();
    expect(orphanedRecords.results).toEqual([]);
    const leftoverMembers = await env.ALTERAN_DB.prepare('SELECT did FROM memberspace_member WHERE space = ?').bind(space).all();
    expect(leftoverMembers.results).toEqual([]);
  });

  it('guards putMembers and removeMembers on space.space_rev in all branches and serializes writer-removed fan-out', async () => {
    const { env } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'cas-member-rev',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishMembers: false },
    });
    const spaceRef = SpaceRef.parse(space);
    await putSpaceMembers(env, {
      spaceReference: spaceRef,
      members: [{ did: BOB_DID, read: true, write: true }],
    });

    // Simulate Bob becoming an active writer right before putMembers(write:false)'s
    // Branch 4 batch executes; space_rev CAS must retry and remove Bob from space_writer.
    const racingEnv = {
      ...env,
      ALTERAN_DB: interceptFirstBatch(env.ALTERAN_DB, (batchIndex) => batchIndex === 2, async () => {
        await recordSpaceWriter(env, spaceRef, BOB_DID, nextSpaceTid(), makeDigest(4));
      }),
    };
    const revoked = await putSpaceMembers(racingEnv, {
      spaceReference: spaceRef,
      members: [{ did: BOB_DID, read: true, write: false }],
    });
    expect(revoked.removedWriters.map((entry) => entry.repo)).toEqual([BOB_DID]);
    const bobWriter = await env.ALTERAN_DB.prepare('SELECT removed_at FROM space_writer WHERE space = ? AND did = ?')
      .bind(space, BOB_DID).first<{ readonly removed_at: string | null }>();
    expect(bobWriter?.removed_at).not.toBeNull();

    // Removing 3 active writers must schedule ONE waitUntil task and deliver sequentially.
    await putSpaceMembers(env, {
      spaceReference: spaceRef,
      members: [
        { did: BOB_DID, read: true, write: true },
        { did: CAROL_DID, read: true, write: true },
        { did: DAVE_DID, read: true, write: true },
      ],
    });
    await recordSpaceWriter(env, spaceRef, BOB_DID, nextSpaceTid(), makeDigest(5));
    await recordSpaceWriter(env, spaceRef, CAROL_DID, nextSpaceTid(), makeDigest(6));
    await recordSpaceWriter(env, spaceRef, DAVE_DID, nextSpaceTid(), makeDigest(7));
    await putSyncerNotifyRegistration(env, {
      space,
      endpoint: SYNCER_ORIGIN,
      token: 'seq-tok',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    });

    let waitUntilTaskCount = 0;
    let currentInFlight = 0;
    let maxInFlight = 0;
    const deliveredRepos: string[] = [];
    const capturing = createCapturingExecutionContext();
    const countingContext = {
      waitUntil(promise: Promise<unknown>): void {
        waitUntilTaskCount += 1;
        capturing.executionContext.waitUntil(promise);
      },
      passThroughOnException(): void {},
    } as unknown as Parameters<typeof removeSpaceMembers>[1]['executionContext'];

    const sequentialFetch = createRoutedPublicFetch(async (url, init) => {
      if (url.pathname === '/xrpc/com.atproto.space.notifySpaceUpdate') {
        currentInFlight += 1;
        maxInFlight = Math.max(maxInFlight, currentInFlight);
        const body = JSON.parse(String(init?.body ?? '{}')) as { readonly update: { readonly repo: string } };
        await new Promise((resolve) => setTimeout(resolve, 10));
        deliveredRepos.push(body.update.repo);
        currentInFlight -= 1;
        return new Response(null, { status: 200 });
      }
      return new Response(null, { status: 404 });
    });

    await removeSpaceMembers(env, {
      spaceReference: spaceRef,
      dids: [BOB_DID, CAROL_DID, DAVE_DID],
      executionContext: countingContext,
      fetchImplementation: sequentialFetch,
    });
    await capturing.flush();
    expect(waitUntilTaskCount).toBe(1);
    expect(maxInFlight).toBe(1);
    expect(deliveredRepos).toEqual([BOB_DID, CAROL_DID, DAVE_DID]);
  });

  it('keeps deleteHostedSpace Statements 2..N as no-ops if Statement 0 loses a delete+recreate race', async () => {
    const { env } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'delete-guard-race',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
    });
    const spaceRef = SpaceRef.parse(space);
    await putSpaceMembers(env, {
      spaceReference: spaceRef,
      members: [{ did: BOB_DID, read: true, write: true }],
    });

    const racingEnv = {
      ...env,
      ALTERAN_DB: interceptFirstBatch(env.ALTERAN_DB, (batchIndex) => batchIndex === 2, async () => {
        await env.ALTERAN_DB.prepare('UPDATE space SET deleted_at = ? WHERE uri = ?')
          .bind('2020-01-01T00:00:00.000Z', space).run();
      }),
    };
    expect(await deleteHostedSpace(racingEnv, { spaceReference: spaceRef })).toEqual({
      deleted: false,
      notifiedCount: 0,
    });
    const survivingPolicy = await env.ALTERAN_DB.prepare('SELECT uri FROM space_policy WHERE uri = ?')
      .bind(space).first<{ readonly uri: string }>();
    expect(survivingPolicy?.uri).toBe(space);
    const survivingMember = await env.ALTERAN_DB.prepare('SELECT did FROM memberspace_member WHERE space = ?')
      .bind(space).first<{ readonly did: string }>();
    expect(survivingMember?.did).toBe(BOB_DID);
  });

  it('publishes initial policy record atomically in createHostedSpace Batch 1 and clears stale syncer retries on recreate', async () => {
    const { env } = await setupSpaceTestEnv();
    const observedBatchSizes: number[] = [];
    const trackedDatabase = new Proxy(env.ALTERAN_DB, {
      get(target, property, receiver) {
        if (property === 'batch') {
          return (statements: Parameters<typeof target.batch>[0]) => {
            observedBatchSizes.push(statements.length);
            return target.batch(statements);
          };
        }
        const value = Reflect.get(target, property, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const created = await createHostedSpace(
      { ...env, ALTERAN_DB: trackedDatabase },
      {
        authorityDid: AUTHORITY_DID,
        spaceType: SPACE_TYPE,
        skey: 'atomic-create-pub',
        policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
      },
    );
    expect(created.commit?.rev).toBeTruthy();
    // Batch 1 = read (2 stmts), Batch 2 = atomic create+policy publish (5 stmts).
    expect(observedBatchSizes.slice(0, 2)).toEqual([2, 5]);

    const spaceRef = SpaceRef.parse(created.space);
    await updateHostedSpace(env, {
      spaceReference: spaceRef,
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: false },
    });
    expect(
      (await env.ALTERAN_DB.prepare('SELECT uri FROM space_record WHERE space = ?').bind(created.space).all()).results,
    ).toEqual([]);

    await putSyncerNotifyRegistration(env, {
      space: created.space,
      endpoint: SYNCER_ORIGIN,
      token: 'stale-recreate-tok',
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    });
    await deleteHostedSpace(env, {
      spaceReference: spaceRef,
      fetchImplementation: createRoutedPublicFetch(() => new Response(null, { status: 503 })),
    });
    const retriesBeforeRecreate = await env.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_syncer_notification_retry WHERE space = ?',
    ).bind(created.space).first<{ readonly count: number }>();
    expect(retriesBeforeRecreate?.count).toBe(1);

    // Winning recreate clears stale retries in Batch 1; losing recreate preserves winner's fresh retry row.
    const racingRecreateEnv = {
      ...env,
      ALTERAN_DB: interceptFirstBatch(env.ALTERAN_DB, (batchIndex) => batchIndex === 2, async () => {
        await createHostedSpace(env, {
          authorityDid: AUTHORITY_DID,
          spaceType: SPACE_TYPE,
          skey: 'atomic-create-pub',
          policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
        });
        const afterWinner = await env.ALTERAN_DB.prepare(
          'SELECT COUNT(*) AS count FROM space_syncer_notification_retry WHERE space = ?',
        ).bind(created.space).first<{ readonly count: number }>();
        expect(afterWinner?.count).toBe(0);
        await env.ALTERAN_DB.prepare(
          `INSERT INTO space_syncer_notification_retry
             (space, endpoint, token, notice_json, attempts, retry_at, expires_at)
           VALUES (?, ?, ?, ?, 0, ?, ?)`,
        ).bind(created.space, SYNCER_ORIGIN, 'winner-tok', '{"$type":"fresh"}', Date.now(), Date.now() + 60_000).run();
      }),
    };
    await expect(
      createHostedSpace(racingRecreateEnv, {
        authorityDid: AUTHORITY_DID,
        spaceType: SPACE_TYPE,
        skey: 'atomic-create-pub',
        policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: false },
      }),
    ).rejects.toThrow(/Space already exists/);

    const survivingRetries = await env.ALTERAN_DB.prepare(
      'SELECT token FROM space_syncer_notification_retry WHERE space = ?',
    ).bind(created.space).all<{ readonly token: string }>();
    expect(survivingRetries.results).toEqual([{ token: 'winner-tok' }]);
    const publishedPolicy = await env.ALTERAN_DB.prepare(
      'SELECT collection, rkey FROM space_record WHERE space = ?',
    ).bind(created.space).all<{ readonly collection: string; readonly rkey: string }>();
    expect(publishedPolicy.results).toEqual([{ collection: 'com.atproto.space.policy', rkey: 'self' }]);
  });
});

describe('notification registration cap, atomic expiry claim, and outbox non-resurrection', () => {
  it('enforces the 5-per-origin registration cap atomically under concurrent origin-variant writes', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const futureIso = new Date(Date.now() + 3_600_000).toISOString();
    const endpoints = [
      'https://syncer.public-host.org',
      'https://syncer.public-host.org/',
      'https://SYNCER.PUBLIC-HOST.ORG',
      'https://syncer.public-host.org:443',
      'https://syncer.public-host.org:443/',
      'https://syncer.public-host.org',
      'https://syncer.public-host.org/',
      'https://SYNCER.PUBLIC-HOST.ORG/',
    ];

    const settled = await Promise.allSettled(
      endpoints.map((endpoint, index) =>
        putSyncerNotifyRegistration(environment, {
          space: LOCAL_SPACE_URI,
          endpoint,
          token: `concurrent-tok-${index}`,
          expiresAt: futureIso,
        }),
      ),
    );
    expect(settled.filter((item) => item.status === 'fulfilled').length).toBe(MAX_SYNCER_REGISTRATIONS_PER_ORIGIN);
    const stored = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_notify_registration WHERE space = ?',
    ).bind(LOCAL_SPACE_URI).first<{ readonly count: number }>();
    expect(stored?.count).toBe(MAX_SYNCER_REGISTRATIONS_PER_ORIGIN);
  });

  it('claims lapsed registrations and enqueues #registrationExpired in one atomic D1 batch and never resurrects cleared outbox rows', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const nowMs = Date.now();
    await putSyncerNotifyRegistration(environment, {
      space: LOCAL_SPACE_URI,
      endpoint: SYNCER_ORIGIN,
      token: 'atomic-lapsed',
      expiresAt: new Date(nowMs - 5_000).toISOString(),
    });

    let batchCalls = 0;
    let statementCount = 0;
    const observedDatabase = new Proxy(environment.ALTERAN_DB, {
      get(target, property, receiver) {
        if (property === 'batch') {
          return (statements: Parameters<typeof target.batch>[0]) => {
            batchCalls += 1;
            statementCount = statements.length;
            return target.batch(statements);
          };
        }
        const value = Reflect.get(target, property, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    const claimed = await claimLapsedSyncerNotifyRegistrations(
      { ...environment, ALTERAN_DB: observedDatabase },
      {
        space: LOCAL_SPACE_URI,
        nowIso: new Date(nowMs).toISOString(),
        noticeJson: JSON.stringify(buildRegistrationExpiredNotice(generateTid())),
        retryAtMs: nowMs + 30_000,
        expiresAtMs: nowMs + 72 * 60 * 60 * 1000,
      },
    );
    expect(batchCalls).toBe(1);
    expect(statementCount).toBe(2);
    expect(claimed).toEqual([{ endpoint: SYNCER_ORIGIN, token: 'atomic-lapsed' }]);

    const updatedRepoRetry = await markImmediateRepoUpdateRetryFailed(environment, {
      repo: AUTHORITY_DID,
      space: REMOTE_SPACE_URI,
      repoRev: generateTid(),
      nextRetryAtMs: nowMs + 60_000,
    });
    expect(updatedRepoRetry).toBe(false);
    expect(
      (await environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_notification_retry').first<{ readonly count: number }>())?.count,
    ).toBe(0);

    await environment.ALTERAN_DB.prepare('DELETE FROM space_syncer_notification_retry').run();
    const capturing = createCapturingExecutionContext();
    dispatchSpaceDeletedNotices(
      environment,
      capturing.executionContext,
      SpaceRef.parse(LOCAL_SPACE_URI),
      [{ endpoint: SYNCER_ORIGIN, token: 'already-cleared' }],
      { fetchImplementation: createRoutedPublicFetch(() => new Response(null, { status: 503 })) },
    );
    await capturing.flush();
    expect(
      (await environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_syncer_notification_retry').first<{ readonly count: number }>())?.count,
    ).toBe(0);
  });
});
