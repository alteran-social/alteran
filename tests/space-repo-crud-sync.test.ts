import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { P256Keypair } from '@atproto/crypto';
import { encode } from '@atproto/lex-cbor';
import { cidForCbor, fromBase64, parseCid } from '@atproto/lex-data';
import {
  COMMIT_MAC_PROFILE,
  RECORD_MAC_PROFILE,
  RepoCommit,
  createSpaceSigHeaders,
  encapsulate,
  formatMacRequest,
  verifyCommitMac,
  verifyRecordMac,
  verifyRepoStarFull,
} from '@atproto/space';
import { SpaceRef, type SpaceRefString } from '@atproto/syntax';
import type { Env } from '../src/env';
import { SpaceConflictError } from '../src/lib/space/errors';
import { mintSpaceCredential, verifyDelegationToken } from '../src/lib/space/tokens';
import * as ApplyWrites from '../src/pages/xrpc/com.atproto.space.applyWrites';
import * as ClearRecords from '../src/pages/xrpc/com.atproto.space.clearRecords';
import * as CreateRecord from '../src/pages/xrpc/com.atproto.space.createRecord';
import * as DeleteRecord from '../src/pages/xrpc/com.atproto.space.deleteRecord';
import * as GetDelegationToken from '../src/pages/xrpc/com.atproto.space.getDelegationToken';
import * as GetLatestCommit from '../src/pages/xrpc/com.atproto.space.getLatestCommit';
import * as GetRecord from '../src/pages/xrpc/com.atproto.space.getRecord';
import * as GetRepo from '../src/pages/xrpc/com.atproto.space.getRepo';
import * as ListRecords from '../src/pages/xrpc/com.atproto.space.listRecords';
import * as ListRepoOps from '../src/pages/xrpc/com.atproto.space.listRepoOps';
import * as ListSpaces from '../src/pages/xrpc/com.atproto.space.listSpaces';
import * as PutRecord from '../src/pages/xrpc/com.atproto.space.putRecord';
import {
  createSpaceRepoStarStream,
  getSpaceRepoState,
  listSpaceRecords,
  listSpaceRepoOps,
} from '../src/services/space/records/read';
import { applySpaceWrites } from '../src/services/space/records/store';
import { prepareSpaceCreate } from '../src/services/space/records/validation';
import {
  SPACE_TEST_BASE_URL,
  SPACE_TEST_REMOTE_DID,
  SPACE_TEST_USER_DID,
  bearerHeaders,
  callSpaceGet,
  callSpacePost,
  collectStreamBytes,
  makeSpaceTestEnv,
  oauthSpaceHeaders,
  readJsonResponse,
  seedHostedSpace,
} from './helpers/space-test';

const SPACE_TYPE = 'com.example.forum';
const AUTH_SPACE = `at:space/${SPACE_TEST_USER_DID}/${SPACE_TYPE}/general` as SpaceRefString;
const REMOTE_SPACE = `at:space/${SPACE_TEST_REMOTE_DID}/${SPACE_TYPE}/remotea` as SpaceRefString;
const CREATE_PATH = '/xrpc/com.atproto.space.createRecord';
const PUT_PATH = '/xrpc/com.atproto.space.putRecord';
const DELETE_PATH = '/xrpc/com.atproto.space.deleteRecord';
const APPLY_PATH = '/xrpc/com.atproto.space.applyWrites';
const CLEAR_PATH = '/xrpc/com.atproto.space.clearRecords';

describe('space repo CRUD, validation, CAS retries, sync, MACs, and pagination', () => {
  it('enforces authority space existence, protected collections, label.record validation, and remote outbox creation', async () => {
    const { env } = await makeSpaceTestEnv();
    const auth = await bearerHeaders(env);

    const missingSpace = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42a', record: { text: 'hi' } },
      auth,
    );
    expect(missingSpace.status).toBe(400);
    expect((await readJsonResponse(missingSpace)).error).toBe('SpaceNotFound');

    await seedHostedSpace(env, AUTH_SPACE);
    for (const collection of ['com.atproto.space.policy', 'com.atproto.memberspace.member']) {
      const blocked = await callSpacePost(
        CreateRecord, env, CREATE_PATH,
        { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection, rkey: 'self', record: {} },
        auth,
      );
      expect(blocked.status).toBe(400);
      expect((await readJsonResponse(blocked)).error).toBe('InvalidRequest');
    }

    const wrongRepo = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_REMOTE_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42a', record: { text: 'x' } },
      auth,
    );
    expect(wrongRepo.status).toBe(403);

    const validLabel = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      {
        space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.atproto.label.record', rkey: '3kbcq3p7ad42b',
        record: {
          $type: 'com.atproto.label.record',
          uri: `${AUTH_SPACE}/${SPACE_TEST_USER_DID}/com.example.post/3kbcq3p7ad42a`,
          val: 'pinned',
          cts: '2026-05-01T00:00:00.000Z',
        },
      },
      auth,
    );
    expect(validLabel.status).toBe(200);
    expect((await readJsonResponse(validLabel)).validationStatus).toBe('valid');

    const badLabelRkey = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      {
        space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.atproto.label.record', rkey: 'not-a-tid',
        record: { $type: 'com.atproto.label.record', uri: AUTH_SPACE, val: 'pinned', cts: '2026-05-01T00:00:00.000Z' },
      },
      auth,
    );
    expect(badLabelRkey.status).toBe(400);
    expect((await readJsonResponse(badLabelRkey)).error).toBe('InvalidRecord');

    const dupLabel = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      {
        space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.atproto.label.record', rkey: '3kbcq3p7ad42b',
        record: { $type: 'com.atproto.label.record', uri: AUTH_SPACE, val: 'pinned', cts: '2026-05-01T00:00:00.000Z' },
      },
      auth,
    );
    expect(dupLabel.status).toBe(400);
    expect((await readJsonResponse(dupLabel)).error).toBe('RecordAlreadyExists');

    const remoteWrite = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.note', rkey: '3kbcq3p7ad42c', record: { text: 'remote', raw: { $bytes: 'AQID' } } },
      auth,
    );
    expect(remoteWrite.status).toBe(200);
    const outboxRow = await env.ALTERAN_DB.prepare(
      'SELECT space FROM space_notification_retry WHERE repo = ? AND space = ?',
    ).bind(SPACE_TEST_USER_DID, REMOTE_SPACE).first<{ space: string }>();
    expect(outboxRow?.space).toBe(REMOTE_SPACE);

    await env.ALTERAN_DB.prepare('UPDATE space SET deleted_at = ? WHERE uri = ?')
      .bind(new Date().toISOString(), AUTH_SPACE).run();
    const afterDelete = await callSpacePost(
      CreateRecord, env, CREATE_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42d', record: { text: 'nope' } },
      auth,
    );
    expect(afterDelete.status).toBe(400);
    expect((await readJsonResponse(afterDelete)).error).toBe('SpaceNotFound');
  });

  it('supports putRecord OAuth action distinction, idempotent deleteRecord, applyWrites within-batch state, and clearRecords', async () => {
    const { env } = await makeSpaceTestEnv();
    await seedHostedSpace(env, AUTH_SPACE);
    const auth = await bearerHeaders(env);

    const idempotentDel = await callSpacePost(
      DeleteRecord, env, DELETE_PATH,
      { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.note', rkey: '3kbcq3p7ad42a' },
      auth,
    );
    expect(idempotentDel.status).toBe(200);
    expect(await readJsonResponse(idempotentDel)).toEqual({});
    expect(await getSpaceRepoState(env, REMOTE_SPACE)).toBeNull();

    const putUrl = `${SPACE_TEST_BASE_URL}${PUT_PATH}`;
    const updateOnlyScope = `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_USER_DID}&collection=com.example.post&action=update`;
    const blockedCreate = await callSpacePost(
      PutRecord, env, PUT_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42e', record: { text: 'v1' } },
      await oauthSpaceHeaders(env, updateOnlyScope, 'POST', putUrl),
    );
    expect(blockedCreate.status).toBe(403);
    expect((await readJsonResponse(blockedCreate)).error).toBe('ScopeMissingError');

    expect((await callSpacePost(PutRecord, env, PUT_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42e', record: { text: 'v1' } }, auth)).status).toBe(200);
    expect((await callSpacePost(PutRecord, env, PUT_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42e', record: { text: 'v2' } }, await oauthSpaceHeaders(env, updateOnlyScope, 'POST', putUrl))).status).toBe(200);

    const emptyBatch = await callSpacePost(ApplyWrites, env, APPLY_PATH, { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, writes: [] }, auth);
    expect(emptyBatch.status).toBe(200);
    expect(await readJsonResponse(emptyBatch)).toEqual({ results: [] });
    expect(await getSpaceRepoState(env, REMOTE_SPACE)).toBeNull();

    const missingDelete = await callSpacePost(
      ApplyWrites, env, APPLY_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, writes: [{ $type: 'com.atproto.space.applyWrites#delete', collection: 'com.example.post', rkey: 'nonexistent' }] },
      auth,
    );
    expect(missingDelete.status).toBe(400);
    expect((await readJsonResponse(missingDelete)).error).toBe('RecordNotFound');

    const multiBatch = await callSpacePost(
      ApplyWrites, env, APPLY_PATH,
      {
        space: AUTH_SPACE, repo: SPACE_TEST_USER_DID,
        writes: [
          { $type: 'com.atproto.space.applyWrites#create', collection: 'com.example.post', rkey: '3kbcq3p7ad42f', value: { text: 'initial' } },
          { $type: 'com.atproto.space.applyWrites#update', collection: 'com.example.post', rkey: '3kbcq3p7ad42f', value: { text: 'updated' } },
        ],
      },
      auth,
    );
    expect(multiBatch.status).toBe(200);

    const expectedCommit = new RepoCommit();
    expectedCommit.add('com.example.post', '3kbcq3p7ad42e', await cidForCbor(encode({ $type: 'com.example.post', text: 'v2' })));
    expectedCommit.add('com.example.post', '3kbcq3p7ad42f', await cidForCbor(encode({ $type: 'com.example.post', text: 'updated' })));
    const repoState = await getSpaceRepoState(env, AUTH_SPACE);
    expect(RepoCommit.fromState(repoState?.setHash).setHash.equals(expectedCommit.setHash)).toBe(true);

    const policyWrite = await prepareSpaceCreate({
      did: SPACE_TEST_USER_DID, space: SpaceRef.parse(AUTH_SPACE), collection: 'com.atproto.space.policy', rkey: 'self',
      record: { policy: { $type: 'com.atproto.personalspace.policy' } }, validate: false,
    });
    await applySpaceWrites(env, SPACE_TEST_USER_DID, SpaceRef.parse(AUTH_SPACE), [policyWrite], { allowPublishedCollections: true });

    expect((await callSpacePost(ClearRecords, env, CLEAR_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID }, auth)).status).toBe(200);
    const remaining = await listSpaceRecords(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50 });
    expect(remaining.records.map((entry) => entry.collection)).toEqual(['com.atproto.space.policy']);
    expect((await getSpaceRepoState(env, AUTH_SPACE))?.emptiedAt).toBeNull();

    await callSpacePost(CreateRecord, env, CREATE_PATH, { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.note', rkey: '3kbcq3p7ad42g', record: { text: 'ephemeral' } }, auth);
    expect((await getSpaceRepoState(env, REMOTE_SPACE))?.emptiedAt).toBeNull();
    await callSpacePost(DeleteRecord, env, DELETE_PATH, { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.note', rkey: '3kbcq3p7ad42g' }, auth);
    expect((await getSpaceRepoState(env, REMOTE_SPACE))?.emptiedAt).not.toBeNull();
  });

  it('retries CAS conflicts cleanly and throws 503 SpaceConflictError on exhaustion', async () => {
    const { env } = await makeSpaceTestEnv();
    await seedHostedSpace(env, AUTH_SPACE);
    const spaceReference = SpaceRef.parse(AUTH_SPACE);

    const [writeA, writeB, writeC] = await Promise.all([
      prepareSpaceCreate({ did: SPACE_TEST_USER_DID, space: spaceReference, collection: 'com.example.post', rkey: '3kbcq3p7ad42h', record: { text: 'A' } }),
      prepareSpaceCreate({ did: SPACE_TEST_USER_DID, space: spaceReference, collection: 'com.example.post', rkey: '3kbcq3p7ad42i', record: { text: 'B' } }),
      prepareSpaceCreate({ did: SPACE_TEST_USER_DID, space: spaceReference, collection: 'com.example.post', rkey: '3kbcq3p7ad42j', record: { text: 'C' } }),
    ]);

    const [commitA, commitB] = await Promise.all([
      applySpaceWrites(env, SPACE_TEST_USER_DID, spaceReference, [writeA]),
      applySpaceWrites(env, SPACE_TEST_USER_DID, spaceReference, [writeB]),
    ]);
    expect(commitA?.rev).toBeTruthy();
    expect(commitB?.rev).toBeTruthy();
    expect(commitA?.rev).not.toBe(commitB?.rev);

    let conflictBatches = 0;
    const conflictingDatabase = {
      ...env.ALTERAN_DB,
      prepare: (sql: string) => env.ALTERAN_DB.prepare(sql),
      batch: async (statements: Parameters<typeof env.ALTERAN_DB.batch>[0]) => {
        if (statements.length > 2) {
          conflictBatches += 1;
          return statements.map(() => ({ results: [], success: true, meta: { changes: 0, rows_written: 0 } }));
        }
        return env.ALTERAN_DB.batch(statements);
      },
    };
    await expect(
      applySpaceWrites({ ...env, ALTERAN_DB: conflictingDatabase } as Env, SPACE_TEST_USER_DID, spaceReference, [writeC]),
    ).rejects.toThrow(SpaceConflictError);
    expect(conflictBatches).toBe(5);
  });

  it('serves MAC-authenticated getRecord, getLatestCommit, listRepoOps, getRepo STAR, byte-bounded pagination, listSpaces, and getDelegationToken', async () => {
    const { env, kemPublicDidKey, signingKeyDidKey } = await makeSpaceTestEnv();
    await seedHostedSpace(env, AUTH_SPACE);
    const auth = await bearerHeaders(env);
    const encodedAuthSpace = encodeURIComponent(AUTH_SPACE);

    const emptyList = await callSpaceGet(ListRecords, env, `/xrpc/com.atproto.space.listRecords?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}`, auth);
    expect(emptyList.status).toBe(200);
    expect(await readJsonResponse(emptyList)).toEqual({ records: [] });

    const missingCommit = await callSpaceGet(GetLatestCommit, env, `/xrpc/com.atproto.space.getLatestCommit?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}`, auth);
    expect(missingCommit.status).toBe(400);
    expect((await readJsonResponse(missingCommit)).error).toBe('RepoNotFound');

    await callSpacePost(CreateRecord, env, CREATE_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42k', record: { text: 'v1', payload: { $bytes: 'AQIDBA' } } }, auth);
    await callSpacePost(PutRecord, env, PUT_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42k', record: { text: 'v2', payload: { $bytes: 'BQYHCA' } } }, auth);
    await callSpacePost(CreateRecord, env, CREATE_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42l', record: { text: 'x'.repeat(200) } }, auth);
    await callSpacePost(CreateRecord, env, CREATE_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.post', rkey: '3kbcq3p7ad42m', record: { text: 'y'.repeat(200) } }, auth);

    const page1 = await listSpaceRecords(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50, maxResponseBytes: 350 });
    expect(page1.records.length).toBe(1);
    expect(page1.cursor).toBe(page1.records[0]?.uri);
    const page2 = await listSpaceRecords(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50, cursor: page1.cursor, maxResponseBytes: 350 });
    expect(page2.records.length).toBe(1);
    expect(page2.cursor).toBe(page2.records[0]?.uri);
    const page3 = await listSpaceRecords(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50, cursor: page2.cursor, maxResponseBytes: 350 });
    expect(page3.records.length).toBe(1);
    expect(page3.cursor).toBeUndefined();

    const opsPage1 = await listSpaceRepoOps(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50, maxResponseBytes: 350 });
    expect(opsPage1.ops[0]?.value).toBeUndefined();
    expect(opsPage1.ops[1]?.value).toEqual({ $type: 'com.example.post', text: 'v2', payload: fromBase64('BQYHCA') });
    expect(opsPage1.cursor).toBeTruthy();

    const recordEncap = await encapsulate(kemPublicDidKey);
    const getRecordRes = await callSpaceGet(
      GetRecord, env,
      `/xrpc/com.atproto.space.getRecord?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}&collection=com.example.post&rkey=3kbcq3p7ad42k`,
      { ...auth, 'accept-signature': formatMacRequest(RECORD_MAC_PROFILE, recordEncap.keyShare) },
    );
    expect(getRecordRes.status).toBe(200);
    const getRecordBody = await readJsonResponse(getRecordRes);
    expect(getRecordBody.value.payload).toEqual({ $bytes: 'BQYHCA' });
    verifyRecordMac(getRecordBody.uri, parseCid(getRecordBody.cid, { flavor: 'cbor' }), { headers: getRecordRes.headers, ...recordEncap });

    const commitEncap = await encapsulate(kemPublicDidKey);
    const latestCommitRes = await callSpaceGet(
      GetLatestCommit, env,
      `/xrpc/com.atproto.space.getLatestCommit?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}`,
      { ...auth, 'accept-signature': formatMacRequest(COMMIT_MAC_PROFILE, commitEncap.keyShare) },
    );
    expect(latestCommitRes.status).toBe(200);
    const latestCommitBody = await readJsonResponse(latestCommitRes);
    const decodedCommit = { ...latestCommitBody.commit, data: fromBase64(latestCommitBody.commit.data.$bytes) };
    verifyCommitMac(decodedCommit, { headers: latestCommitRes.headers, ...commitEncap });

    const opsEncap = await encapsulate(kemPublicDidKey);
    const listOpsRes = await callSpaceGet(
      ListRepoOps, env,
      `/xrpc/com.atproto.space.listRepoOps?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}&limit=10`,
      { ...auth, 'accept-signature': formatMacRequest(COMMIT_MAC_PROFILE, opsEncap.keyShare) },
    );
    expect(listOpsRes.status).toBe(200);
    const listOpsBody = await readJsonResponse(listOpsRes);
    expect(listOpsBody.ops).toHaveLength(4);
    expect(listOpsBody.ops[0].value).toBeUndefined();
    expect(listOpsBody.ops[1].value.text).toBe('v2');

    const starEncap = await encapsulate(kemPublicDidKey);
    const getRepoRes = await callSpaceGet(
      GetRepo, env,
      `/xrpc/com.atproto.space.getRepo?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}`,
      { ...auth, 'accept-signature': formatMacRequest(COMMIT_MAC_PROFILE, starEncap.keyShare) },
    );
    expect(getRepoRes.status).toBe(200);
    expect(getRepoRes.headers.get('content-type')).toBe('application/vnd.dasl.star');
    expect(getRepoRes.headers.get('cache-control')).toBe('private, no-store');
    expect(getRepoRes.headers.get('vary')).toContain('Authorization');
    expect(getRepoRes.headers.get('vary')).toContain('Accept-Signature');
    const verifiedStar = await verifyRepoStarFull([await collectStreamBytes(getRepoRes.body!)], {
      space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, headers: getRepoRes.headers, ...starEncap,
    });
    expect(verifiedStar.records).toHaveLength(3);

    // Mid-export mutation aborts the STAR stream.
    const mutatingStream = createSpaceRepoStarStream(env, decodedCommit, { pageLimit: 1 });
    const streamReader = mutatingStream.getReader();
    expect((await streamReader.read()).done).toBe(false);
    await env.ALTERAN_DB.prepare('UPDATE space_repo SET rev = ? WHERE space = ?').bind('3zzzzzzzzzzzz', AUTH_SPACE).run();
    const drainPromise = (async () => {
      while (true) {
        const next = await streamReader.read();
        if (next.done) break;
      }
    })();
    await expect(drainPromise).rejects.toThrow(/changed during export/i);

    // Invalid keyid for matching MAC profile tag returns 400 InvalidSpaceMac with private cache headers.
    const badMacRes = await callSpaceGet(
      GetLatestCommit, env,
      `/xrpc/com.atproto.space.getLatestCommit?space=${encodedAuthSpace}&repo=${SPACE_TEST_USER_DID}`,
      { ...auth, 'accept-signature': `mac=("atproto-space-commit";sf);keyid="not-a-did";tag="${COMMIT_MAC_PROFILE}"` },
    );
    expect(badMacRes.status).toBe(400);
    expect(badMacRes.headers.get('cache-control')).toBe('private, no-store');
    expect(badMacRes.headers.get('vary')).toBe('Authorization');
    expect((await readJsonResponse(badMacRes)).error).toBe('InvalidSpaceMac');

    await callSpacePost(CreateRecord, env, CREATE_PATH, { space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.note', rkey: '3kbcq3p7ad42n', record: { text: 'remote' } }, auth);
    await env.ALTERAN_DB.prepare('DELETE FROM space_writer WHERE space = ?').bind(AUTH_SPACE).run();
    await env.ALTERAN_DB.prepare('UPDATE space SET space_rev = ? WHERE uri = ?').bind('3kbcq3p7ad42z', REMOTE_SPACE).run();
    const listSpacesRes = await callSpaceGet(ListSpaces, env, '/xrpc/com.atproto.space.listSpaces', auth);
    expect(listSpacesRes.status).toBe(200);
    const listSpacesBody = await readJsonResponse(listSpacesRes);
    const authSpaceView = listSpacesBody.spaces.find((entry: { readonly space: string }) => entry.space === AUTH_SPACE);
    expect(typeof authSpaceView?.spaceRev).toBe('string');
    expect(authSpaceView?.data?.$bytes).toBeTruthy();
    expect(listSpacesBody.spaces.find((entry: { readonly space: string }) => entry.space === REMOTE_SPACE)?.spaceRev).toBeUndefined();

    const badSpacesCursor = await callSpaceGet(ListSpaces, env, '/xrpc/com.atproto.space.listSpaces?cursor=bad', auth);
    expect(badSpacesCursor.status).toBe(400);
    expect((await readJsonResponse(badSpacesCursor)).error).toBe('InvalidCursor');

    const nonexistentSpace = `at:space/${SPACE_TEST_REMOTE_DID}/${SPACE_TYPE}/unknown99` as SpaceRefString;
    const delegationPath = `/xrpc/com.atproto.space.getDelegationToken?space=${encodeURIComponent(nonexistentSpace)}`;
    const delegationUrl = `${SPACE_TEST_BASE_URL}${delegationPath}`;
    const rejectedReadSelf = await callSpaceGet(
      GetDelegationToken, env, delegationPath,
      await oauthSpaceHeaders(env, `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_REMOTE_DID}&action=read_self`, 'GET', delegationUrl),
    );
    expect(rejectedReadSelf.status).toBe(403);
    const okDelegation = await callSpaceGet(
      GetDelegationToken, env, delegationPath,
      await oauthSpaceHeaders(env, `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_REMOTE_DID}&action=read`, 'GET', delegationUrl),
    );
    expect(okDelegation.status).toBe(200);
    const verifiedDelegation = await verifyDelegationToken(env, (await readJsonResponse(okDelegation)).token, nonexistentSpace, {
      resolveSigningKey: async () => signingKeyDidKey,
    });
    expect(verifiedDelegation.repo).toBe(SPACE_TEST_USER_DID);
    expect(verifiedDelegation.space).toBe(nonexistentSpace);

    const credKey = await P256Keypair.create();
    const credential = await mintSpaceCredential(env, {
      spaceRef: AUTH_SPACE,
      credentialKey: credKey.did(),
    });
    const { headers: credHeaders } = await createSpaceSigHeaders({
      authorization: `Atproto-Space-Credential ${credential}`,
      audience: SPACE_TEST_USER_DID,
      keypair: credKey,
    });
    expect(credHeaders['signature-input']).toBeTruthy();
    expect(credHeaders.signature).toBeTruthy();
  });

  it('closes clearRecords empty-space oracle, blocks TOCTOU unauthorized collection deletes, and checks putRecord permission before rate limiting', async () => {
    const { env: environment } = await makeSpaceTestEnv();
    await seedHostedSpace(environment, AUTH_SPACE);
    const bearer = await bearerHeaders(environment);
    const clearUrl = `${SPACE_TEST_BASE_URL}${CLEAR_PATH}`;
    const putUrl = `${SPACE_TEST_BASE_URL}${PUT_PATH}`;

    // Zero-scope OAuth token gets 403 ScopeMissingError on empty space (no non-empty oracle).
    const zeroScopeClear = await callSpacePost(
      ClearRecords, environment, CLEAR_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID },
      await oauthSpaceHeaders(environment, 'atproto', 'POST', clearUrl),
    );
    expect(zeroScopeClear.status).toBe(403);
    expect(zeroScopeClear.headers.get('cache-control')).toBe('private, no-store');
    expect(zeroScopeClear.headers.get('vary')).toBe('Authorization');
    expect((await readJsonResponse(zeroScopeClear)).error).toBe('ScopeMissingError');

    // Scoped action=delete&collection=com.example.allowed succeeds on empty space.
    const scopedDelete = `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_USER_DID}&collection=com.example.allowed&action=delete`;
    const emptyScopedClear = await callSpacePost(
      ClearRecords, environment, CLEAR_PATH, { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID },
      await oauthSpaceHeaders(environment, scopedDelete, 'POST', clearUrl),
    );
    expect(emptyScopedClear.status).toBe(200);

    // Unauthorized putRecord returns 403 without charging space_writes rate limit.
    const deniedPut = await callSpacePost(
      PutRecord, environment, PUT_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.secret', rkey: '3kbcq3p7ad810', record: { text: 'no' } },
      await oauthSpaceHeaders(environment, scopedDelete, 'POST', putUrl),
    );
    expect(deniedPut.status).toBe(403);
    const chargedRow = await environment.ALTERAN_DB.prepare(
      "SELECT count FROM rate_limit WHERE bucket = 'space_writes' AND key = ?",
    ).bind(SPACE_TEST_USER_DID).first<{ readonly count: number }>();
    expect(chargedRow?.count ?? 0).toBe(1);

    // TOCTOU: concurrent write to unauthorized collection between read snapshot and CAS clear forces retry -> 403.
    await callSpacePost(
      CreateRecord, environment, CREATE_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, collection: 'com.example.allowed', rkey: '3kbcq3p7ad811', record: { text: 'a' } },
      bearer,
    );
    const spaceReference = SpaceRef.parse(AUTH_SPACE);
    const concurrentSecret = await prepareSpaceCreate({
      did: SPACE_TEST_USER_DID, space: spaceReference, collection: 'com.example.secret', rkey: '3kbcq3p7ad812', record: { text: 's' },
    });
    let injectedRace = false;
    const racingDatabase = {
      ...environment.ALTERAN_DB,
      prepare: (query: string) => environment.ALTERAN_DB.prepare(query),
      batch: async (statements: Parameters<typeof environment.ALTERAN_DB.batch>[0]) => {
        if (!injectedRace && statements.length === 4) {
          injectedRace = true;
          await applySpaceWrites(environment, SPACE_TEST_USER_DID, spaceReference, [concurrentSecret]);
        }
        return environment.ALTERAN_DB.batch(statements);
      },
    };
    const racedClear = await callSpacePost(
      ClearRecords, { ...environment, ALTERAN_DB: racingDatabase } as Env, CLEAR_PATH,
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID },
      await oauthSpaceHeaders(environment, scopedDelete, 'POST', clearUrl),
    );
    expect(injectedRace).toBe(true);
    expect(racedClear.status).toBe(403);
    expect((await readJsonResponse(racedClear)).error).toBe('ScopeMissingError');
    expect((await listSpaceRecords(environment, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 10 })).records).toHaveLength(2);
  });
});
