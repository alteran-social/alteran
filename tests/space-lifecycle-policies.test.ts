import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import {
  type RecordKeyString,
  SpaceRef,
  type SpaceRefString,
  isValidTid,
} from '@atproto/syntax';
import { setAccountState } from '../src/db/dal';
import {
  SpaceAlreadyExists,
  SpaceNotFound,
  UnsupportedPolicy,
} from '../src/lib/space/errors';
import { didToRecordKey } from '../src/lib/space/uri';
import { POST as createSpacePost } from '../src/pages/xrpc/com.atproto.space.createSpace';
import { POST as deleteSpacePost } from '../src/pages/xrpc/com.atproto.space.deleteSpace';
import { GET as getSpaceGet } from '../src/pages/xrpc/com.atproto.space.getSpace';
import { POST as updateSpacePost } from '../src/pages/xrpc/com.atproto.space.updateSpace';
import { GET as listMembersGet } from '../src/pages/xrpc/com.atproto.memberspace.listMembers';
import { POST as putMembersPost } from '../src/pages/xrpc/com.atproto.memberspace.putMembers';
import { POST as removeMembersPost } from '../src/pages/xrpc/com.atproto.memberspace.removeMembers';
import { transitionSpaceLifecycle } from '../src/services/space/lifecycle/fsm';
import {
  MANAGED_SPACE_POLICY_TYPE,
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
  authorizeSpaceWriterRepo,
  normalizeSpacePolicy,
} from '../src/services/space/policies/policy';
import {
  MEMBER_RECORD_COLLECTION,
  POLICY_RECORD_COLLECTION,
} from '../src/services/space/policies/publish';
import { applySpaceWrites } from '../src/services/space/records/store';
import { prepareSpaceCreate } from '../src/services/space/records/validation';
import { recordSpaceWriter } from '../src/services/space/writers/writer-set';
import { nextSpaceTid } from '../src/services/space/writers/tid';
import {
  AUTHORITY_DID,
  BOB_DID,
  CAROL_DID,
  SPACE_TYPE,
  getContext,
  postContext,
  setupSpaceTestEnv,
} from './helpers/space-policies';

const DIGEST_A = new Uint8Array(32).fill(7);

describe('space lifecycle FSM and policy normalization', () => {
  it('enforces all legal and illegal SpaceLifecycleState transitions', () => {
    const personal = normalizeSpacePolicy({ $type: PERSONAL_SPACE_POLICY_TYPE });
    const members = normalizeSpacePolicy({
      $type: MEMBER_SPACE_POLICY_TYPE,
      publishMembers: true,
    });

    const created = transitionSpaceLifecycle(
      { tag: 'nonexistent' },
      { tag: 'create', policy: members },
    );
    expect(created.state).toEqual({ tag: 'active', policy: members });
    expect(created.effect).toEqual({
      tag: 'created',
      recreatedFromDeleted: false,
      policy: members,
    });

    expect(() =>
      transitionSpaceLifecycle(created.state, { tag: 'create', policy: personal }),
    ).toThrow(SpaceAlreadyExists);

    const migrated = transitionSpaceLifecycle(created.state, {
      tag: 'updatePolicy',
      policy: personal,
    });
    expect(migrated.effect).toEqual({
      tag: 'policyUpdated',
      previousPolicy: members,
      nextPolicy: personal,
      discardMembers: true,
      memberPublishChanged: true,
    });

    const deleted = transitionSpaceLifecycle(migrated.state, {
      tag: 'delete',
      deletedAt: '2026-01-01T00:00:00.000Z',
    });
    expect(deleted.state).toEqual({
      tag: 'deleted',
      deletedAt: '2026-01-01T00:00:00.000Z',
    });
    expect(deleted.effect.tag).toBe('deleted');

    const repeatedDelete = transitionSpaceLifecycle(deleted.state, {
      tag: 'delete',
      deletedAt: '2026-01-02T00:00:00.000Z',
    });
    expect(repeatedDelete.effect.tag).toBe('alreadyDeleted');

    expect(() =>
      transitionSpaceLifecycle(deleted.state, {
        tag: 'updatePolicy',
        policy: personal,
      }),
    ).toThrow(SpaceNotFound);
    expect(() =>
      transitionSpaceLifecycle(
        { tag: 'nonexistent' },
        { tag: 'delete', deletedAt: '2026-01-01T00:00:00.000Z' },
      ),
    ).toThrow(SpaceNotFound);

    const recreated = transitionSpaceLifecycle(deleted.state, {
      tag: 'create',
      policy: personal,
    });
    expect(recreated.effect).toEqual({
      tag: 'created',
      recreatedFromDeleted: true,
      policy: personal,
    });
  });

  it('normalizes baseline policies with defaults and rejects unsupported or malformed policies', () => {
    expect(
      normalizeSpacePolicy({ $type: PERSONAL_SPACE_POLICY_TYPE, extra: 123 }),
    ).toEqual({ $type: PERSONAL_SPACE_POLICY_TYPE });

    expect(
      normalizeSpacePolicy({ $type: MEMBER_SPACE_POLICY_TYPE, extra: 'ignored' }),
    ).toEqual({
      $type: MEMBER_SPACE_POLICY_TYPE,
      publicRead: false,
      publicWrite: false,
      publishPolicy: false,
      publishMembers: false,
    });

    expect(
      normalizeSpacePolicy({
        $type: MANAGED_SPACE_POLICY_TYPE,
        managingApp: 'did:web:forum.example.com#app',
      }),
    ).toEqual({
      $type: MANAGED_SPACE_POLICY_TYPE,
      managingApp: 'did:web:forum.example.com#app',
      publishPolicy: false,
    });

    expect(() =>
      normalizeSpacePolicy({ $type: 'com.example.unknownPolicy' }),
    ).toThrow(UnsupportedPolicy);
    expect(() =>
      normalizeSpacePolicy({
        $type: MANAGED_SPACE_POLICY_TYPE,
        managingApp: 'did:web:forum.example.com',
      }),
    ).toThrow('did#serviceId');
    expect(() =>
      normalizeSpacePolicy({
        $type: MANAGED_SPACE_POLICY_TYPE,
        managingApp: 'did:web:forum.example.com:path#app',
      }),
    ).toThrow('did#serviceId');
    expect(() =>
      normalizeSpacePolicy({
        $type: MEMBER_SPACE_POLICY_TYPE,
        allowedApps: ['not a uri'],
      }),
    ).toThrow('Invalid URI');
  });
});

describe('space lifecycle endpoints, publishing, and tombstone deletion', () => {
  async function createTestSpace(
    env: Awaited<ReturnType<typeof setupSpaceTestEnv>>['env'],
    token: string,
    payload: Readonly<Record<string, unknown>>,
  ): Promise<Response> {
    return createSpacePost(
      postContext(env, 'com.atproto.space.createSpace', payload, { token }),
    );
  }

  it('creates a space with default TID skey, publishes policy, and rejects duplicates', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
    });
    expect(createResponse.status).toBe(200);
    const created = (await createResponse.json()) as { space: SpaceRefString };
    const parsedRef = SpaceRef.parse(created.space);
    expect(parsedRef.spaceDid).toBe(AUTHORITY_DID);
    expect(parsedRef.spaceType).toBe(SPACE_TYPE);
    expect(isValidTid(parsedRef.skey)).toBe(true);

    const getResponse = await getSpaceGet(
      getContext(env, 'com.atproto.space.getSpace', { space: created.space }, token),
    );
    expect(getResponse.status).toBe(200);
    expect(await getResponse.json()).toEqual({
      space: created.space,
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publicRead: false,
        publicWrite: false,
        publishPolicy: true,
        publishMembers: false,
      },
    });

    const policyRecords = await env.ALTERAN_DB.prepare(
      'SELECT collection, rkey FROM space_record WHERE space = ?',
    )
      .bind(created.space)
      .all<{ collection: string; rkey: string }>();
    expect(policyRecords.results).toEqual([
      { collection: POLICY_RECORD_COLLECTION, rkey: 'self' },
    ]);

    const writerRow = await env.ALTERAN_DB.prepare(
      'SELECT did FROM space_writer WHERE space = ?',
    )
      .bind(created.space)
      .first<{ did: string }>();
    expect(writerRow?.did).toBe(AUTHORITY_DID);

    const duplicate = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      skey: parsedRef.skey,
      policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
    });
    expect(duplicate.status).toBe(400);
    expect((await duplicate.json()).error).toBe('SpaceAlreadyExists');
  });

  it('rejects direct writes to protected policy and member collections', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      skey: 'protected-check',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
    });
    const { space } = (await createResponse.json()) as { space: SpaceRefString };
    const spaceRef = SpaceRef.parse(space);

    const directWrite = await prepareSpaceCreate({
      did: AUTHORITY_DID,
      space: spaceRef,
      collection: POLICY_RECORD_COLLECTION,
      rkey: 'self' as RecordKeyString,
      record: {
        $type: POLICY_RECORD_COLLECTION,
        policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
      },
      validate: false,
    });
    await expect(
      applySpaceWrites(env, AUTHORITY_DID, spaceRef, [directWrite]),
    ).rejects.toThrow('cannot be written directly');
  });

  it('discards member list and withdraws published records when migrating policy $type', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      skey: 'migrate-policy',
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publishPolicy: true,
        publishMembers: true,
      },
    });
    const { space } = (await createResponse.json()) as { space: SpaceRefString };

    const putRes = await putMembersPost(
      postContext(env, 'com.atproto.memberspace.putMembers', {
        space,
        members: [{ did: BOB_DID, read: true, write: true }],
      }, { token }),
    );
    expect(putRes.status).toBe(200);

    const updateRes = await updateSpacePost(
      postContext(env, 'com.atproto.space.updateSpace', {
        space,
        policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
      }, { token }),
    );
    expect(updateRes.status).toBe(200);

    const remainingRecords = await env.ALTERAN_DB.prepare(
      'SELECT collection FROM space_record WHERE space = ?',
    ).bind(space).all();
    expect(remainingRecords.results).toEqual([]);

    const memberRows = await env.ALTERAN_DB.prepare(
      'SELECT did FROM memberspace_member WHERE space = ?',
    ).bind(space).all();
    expect(memberRows.results).toEqual([]);

    const mismatch = await listMembersGet(
      getContext(env, 'com.atproto.memberspace.listMembers', { space }, token),
    );
    expect(mismatch.status).toBe(400);
    expect((await mismatch.json()).error).toBe('PolicyMismatch');
  });

  it('retains deletion tombstone, queues #spaceDeleted outbox before deleting registrations, and supports clean recreation', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      skey: 'tombstone-test',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publishPolicy: true },
    });
    const { space } = (await createResponse.json()) as { space: SpaceRefString };

    await env.ALTERAN_DB.batch([
      env.ALTERAN_DB.prepare(
        'INSERT INTO space_notify_registration (space, endpoint, token, expires_at, expiry_notified) VALUES (?, ?, ?, ?, 0)',
      ).bind(space, 'https://syncer-a.example.org', 'tok-active', '2099-01-01T00:00:00.000Z'),
      env.ALTERAN_DB.prepare(
        'INSERT INTO space_notify_registration (space, endpoint, token, expires_at, expiry_notified) VALUES (?, ?, ?, ?, 1)',
      ).bind(space, 'https://syncer-b.example.org', 'tok-lapsed', '2020-01-01T00:00:00.000Z'),
    ]);

    const deleteCall = (targetSpace: string) =>
      deleteSpacePost(
        postContext(env, 'com.atproto.space.deleteSpace', { space: targetSpace }, { token }),
      );
    expect((await deleteCall(space)).status).toBe(200);

    const spaceRow = await env.ALTERAN_DB.prepare(
      'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
    ).bind(space).first<{ deleted_at: string | null; space_rev: string | null }>();
    expect(spaceRow?.deleted_at).not.toBeNull();
    expect(spaceRow?.space_rev).toBeNull();

    const outboxRows = await env.ALTERAN_DB.prepare(
      'SELECT notice_json FROM space_syncer_notification_retry WHERE space = ?',
    ).bind(space).all<{ notice_json: string }>();
    expect(outboxRows.results?.length).toBe(2);
    expect(JSON.parse(outboxRows.results?.[0]?.notice_json ?? '{}')).toEqual({
      $type: 'com.atproto.space.notifySpaceUpdate#spaceDeleted',
    });

    const regsAfter = await env.ALTERAN_DB.prepare(
      'SELECT endpoint FROM space_notify_registration WHERE space = ?',
    ).bind(space).all();
    expect(regsAfter.results).toEqual([]);

    expect((await deleteCall(space)).status).toBe(200);

    const unknownDelete = await deleteCall(`at:space/${AUTHORITY_DID}/${SPACE_TYPE}/never-created`);
    expect(unknownDelete.status).toBe(400);
    expect((await unknownDelete.json()).error).toBe('SpaceNotFound');

    const remoteDelete = await deleteCall(`at:space/${BOB_DID}/${SPACE_TYPE}/remote`);
    expect(remoteDelete.status).toBe(400);
    expect((await remoteDelete.json()).error).toBe('NotAuthorized');

    const recreated = await createTestSpace(env, token, {
      spaceType: SPACE_TYPE,
      skey: 'tombstone-test',
      policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
    });
    expect(recreated.status).toBe(200);
    const recreatedRow = await env.ALTERAN_DB.prepare(
      'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
    ).bind(space).first<{ deleted_at: string | null; space_rev: string | null }>();
    expect(recreatedRow?.deleted_at).toBeNull();
    expect(recreatedRow?.space_rev).toBeNull();
  });
});

describe('memberspace operations and writer-set synchronization', () => {
  it('deduplicates putMembers with last-entry-wins, removes revoked writers, and preserves non-member publicWrite writers on removeMembers', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createSpacePost(
      postContext(env, 'com.atproto.space.createSpace', {
        spaceType: SPACE_TYPE,
        skey: 'member-edges',
        policy: { $type: MEMBER_SPACE_POLICY_TYPE, publicWrite: true, publishMembers: true },
      }, { token }),
    );
    const { space } = (await createResponse.json()) as { space: SpaceRefString };
    const spaceRef = SpaceRef.parse(space);

    await recordSpaceWriter(env, spaceRef, BOB_DID, nextSpaceTid(), DIGEST_A);
    await recordSpaceWriter(env, spaceRef, CAROL_DID, nextSpaceTid(), DIGEST_A);

    const putRes = await putMembersPost(
      postContext(env, 'com.atproto.memberspace.putMembers', {
        space,
        members: [
          { did: BOB_DID, read: true, write: true },
          { did: BOB_DID, read: true, write: false },
        ],
      }, { token }),
    );
    expect(putRes.status).toBe(200);

    const policy = normalizeSpacePolicy({
      $type: MEMBER_SPACE_POLICY_TYPE,
      publicWrite: true,
      publishMembers: true,
    });
    expect(
      await authorizeSpaceWriterRepo(env, { spaceReference: spaceRef, policy, repoDid: BOB_DID }),
    ).toBe(false);
    expect(
      await authorizeSpaceWriterRepo(env, { spaceReference: spaceRef, policy, repoDid: CAROL_DID }),
    ).toBe(true);

    const bobWriter = await env.ALTERAN_DB.prepare(
      'SELECT removed_at FROM space_writer WHERE space = ? AND did = ?',
    ).bind(space, BOB_DID).first<{ removed_at: string | null }>();
    expect(bobWriter?.removed_at).not.toBeNull();

    const publishedMember = await env.ALTERAN_DB.prepare(
      'SELECT rkey FROM space_record WHERE space = ? AND collection = ?',
    ).bind(space, MEMBER_RECORD_COLLECTION).all<{ rkey: string }>();
    expect(publishedMember.results).toEqual([{ rkey: didToRecordKey(BOB_DID) }]);

    const removeNonMember = await removeMembersPost(
      postContext(env, 'com.atproto.memberspace.removeMembers', { space, dids: [CAROL_DID] }, { token }),
    );
    expect(removeNonMember.status).toBe(200);
    const carolWriter = await env.ALTERAN_DB.prepare(
      'SELECT removed_at FROM space_writer WHERE space = ? AND did = ?',
    ).bind(space, CAROL_DID).first<{ removed_at: string | null }>();
    expect(carolWriter?.removed_at).toBeNull();

    const listRes = await listMembersGet(
      getContext(env, 'com.atproto.memberspace.listMembers', { space, limit: '10' }, token),
    );
    expect(listRes.status).toBe(200);
    expect(await listRes.json()).toEqual({
      members: [{ did: BOB_DID, read: true, write: false }],
      cursor: BOB_DID,
    });

    const badCursor = await listMembersGet(
      getContext(env, 'com.atproto.memberspace.listMembers', { space, cursor: 'not-a-did' }, token),
    );
    expect(badCursor.status).toBe(400);
    expect((await badCursor.json()).error).toBe('InvalidCursor');

    const removeMember = await removeMembersPost(
      postContext(env, 'com.atproto.memberspace.removeMembers', { space, dids: [BOB_DID] }, { token }),
    );
    expect(removeMember.status).toBe(200);
    const remaining = await env.ALTERAN_DB.prepare(
      'SELECT rkey FROM space_record WHERE space = ? AND collection = ?',
    ).bind(space, MEMBER_RECORD_COLLECTION).all();
    expect(remaining.results).toEqual([]);
  });

  it('rejects takendown and suspended accounts with AccountTakedown before param parsing on getSpace and listMembers while allowing deactivated', async () => {
    const { env, token } = await setupSpaceTestEnv();
    const createResponse = await createSpacePost(
      postContext(env, 'com.atproto.space.createSpace', {
        spaceType: SPACE_TYPE,
        skey: 'takedown-inspect',
        policy: { $type: MEMBER_SPACE_POLICY_TYPE },
      }, { token }),
    );
    const { space } = (await createResponse.json()) as { space: SpaceRefString };

    for (const status of ['takendown', 'suspended'] as const) {
      await setAccountState(env, AUTHORITY_DID, { tag: status });
      for (const spaceParameter of ['not-a-space-ref', space]) {
        const getSpaceResponse = await getSpaceGet(
          getContext(env, 'com.atproto.space.getSpace', { space: spaceParameter }, token),
        );
        expect(getSpaceResponse.status).toBe(401);
        expect((await getSpaceResponse.json()).error).toBe('AccountTakedown');

        const listMembersResponse = await listMembersGet(
          getContext(env, 'com.atproto.memberspace.listMembers', { space: spaceParameter }, token),
        );
        expect(listMembersResponse.status).toBe(401);
        expect((await listMembersResponse.json()).error).toBe('AccountTakedown');
      }
    }

    await setAccountState(env, AUTHORITY_DID, { tag: 'deactivated' });
    expect(
      (await getSpaceGet(getContext(env, 'com.atproto.space.getSpace', { space }, token))).status,
    ).toBe(200);
    expect(
      (await listMembersGet(getContext(env, 'com.atproto.memberspace.listMembers', { space }, token))).status,
    ).toBe(200);
  });
});
