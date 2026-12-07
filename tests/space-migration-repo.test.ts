import { describe, it, expect } from "bun:test";
import { encode } from '@atproto/lex-cbor';
import { cidForCbor, parseCid, ui8Concat } from '@atproto/lex-data';
import {
  COMMIT_MAC_PROFILE,
  RepoCommit,
  encapsulate,
  formatMacRequest,
  verifyRepoStarFull,
  writeRepoStar,
} from '@atproto/space';
import type { DidString, SpaceAtUriString, SpaceRefString } from '@atproto/syntax';
import type { APIContext } from 'astro';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import { oauthAccessContext } from '../src/lib/auth-scope';
import { SpaceConflictError } from '../src/lib/space/errors';
import * as UploadBlob from '../src/pages/xrpc/com.atproto.repo.uploadBlob';
import * as CreateRecord from '../src/pages/xrpc/com.atproto.space.createRecord';
import * as GetSpaceBlob from '../src/pages/xrpc/com.atproto.space.getBlob';
import * as GetRepo from '../src/pages/xrpc/com.atproto.space.getRepo';
import * as ImportRepo from '../src/pages/xrpc/com.atproto.space.importRepo';
import {
  createStagedImportState,
  transitionStagedImport,
} from '../src/services/space/migration/import-fsm';
import { verifyAndStageImportBlobs } from '../src/services/space/migration/repo-import-stage';
import { runPeriodicSpaceMaintenance } from '../src/services/space/notifications/maintenance';
import { lexValueToDagJson } from '../src/services/space/records/dag-json';
import { getSpaceRepoState, listSpaceRecords } from '../src/services/space/records/read';
import {
  SPACE_TEST_BASE_URL,
  SPACE_TEST_REMOTE_DID,
  SPACE_TEST_USER_DID,
  bearerHeaders,
  buildTestRepoStar,
  callSpaceGet,
  collectStreamBytes,
  makePostContext,
  makeSpaceTestEnv,
  oauthSpaceHeaders,
  seedHostedSpace,
} from './helpers/space-test';

const MEMBER_DID = 'did:plc:memberdid234567234567234' as DidString;
const SECOND_MEMBER_DID = 'did:plc:secondmember234567234567' as DidString;
const SPACE_TYPE = 'com.example.migration';
const AUTH_SPACE = `at:space/${SPACE_TEST_USER_DID}/${SPACE_TYPE}/migrated` as SpaceRefString;
const SECRET_SPACE = `at:space/${SPACE_TEST_USER_DID}/${SPACE_TYPE}/secret` as SpaceRefString;
const REMOTE_SPACE = `at:space/${SPACE_TEST_REMOTE_DID}/${SPACE_TYPE}/remote` as SpaceRefString;

type UploadedBlobJson = {
  readonly $type: 'blob';
  readonly ref: { readonly $link: string };
  readonly mimeType: string;
  readonly size: number;
};

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function postImport(environment: Env, bytes: Uint8Array, headers: Record<string, string>): Promise<Response> {
  return ImportRepo.POST({
    locals: { env: environment },
    request: new Request(`${SPACE_TEST_BASE_URL}/xrpc/com.atproto.space.importRepo`, {
      method: 'POST',
      headers: { 'content-type': 'application/vnd.dasl.star', ...headers },
      body: toArrayBuffer(bytes),
    }),
  } as unknown as APIContext);
}

async function uploadBytes(
  environment: Env,
  bytes: Uint8Array,
  headers: Record<string, string>,
): Promise<UploadedBlobJson> {
  const response = await UploadBlob.POST({
    locals: { env: environment },
    request: new Request(`${SPACE_TEST_BASE_URL}/xrpc/com.atproto.repo.uploadBlob`, {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', ...headers },
      body: toArrayBuffer(bytes),
    }),
  } as unknown as APIContext);
  expect(response.status).toBe(200);
  return ((await response.json()) as { readonly blob: UploadedBlobJson }).blob;
}

function interceptFirstSwapBatch(
  environment: Env,
  beforeSwap: () => Promise<void>,
): Env {
  let triggered = false;
  const interceptedDatabase = {
    ...environment.ALTERAN_DB,
    prepare: (query: string) => environment.ALTERAN_DB.prepare(query),
    batch: async (statements: Parameters<typeof environment.ALTERAN_DB.batch>[0]) => {
      if (!triggered && statements.length >= 9) {
        triggered = true;
        await beforeSwap();
      }
      return environment.ALTERAN_DB.batch(statements);
    },
  };
  return { ...environment, ALTERAN_DB: interceptedDatabase } as Env;
}

describe('staged importRepo FSM, atomic swap, authority republish, and cross-space blob theft defense', () => {
  it('enforces legal transitions on StagedImportState FSM', () => {
    const initial = createStagedImportState('imp-1');
    expect(initial.tag).toBe('streaming');

    const staged = transitionStagedImport(initial, { tag: 'recordStaged', bytesRead: 256 });
    expect(staged).toEqual({ tag: 'streaming', importId: 'imp-1', bytesRead: 256, recordCount: 1 });
    expect(() =>
      transitionStagedImport(staged, { tag: 'swapCommitted', rev: '3kbcq3p7ad42b' }),
    ).toThrow(/Illegal staged import transition/);

    const verified = transitionStagedImport(staged, {
      tag: 'streamVerified',
      space: REMOTE_SPACE,
      repo: SPACE_TEST_USER_DID,
      setHash: new Uint8Array(2048),
    });
    expect(verified.tag).toBe('verified');

    const committed = transitionStagedImport(verified, { tag: 'swapCommitted', rev: '3kbcq3p7ad42c' });
    expect(committed.tag).toBe('committed');
    expect(() => transitionStagedImport(committed, { tag: 'abort', reason: 'too late' })).toThrow(
      /already committed/,
    );
  });

  it('imports authority and remote STAR archives while deactivated, filters published collections, republishes authority config, and never sends notifyRepoUpdate', async () => {
    const { env } = await makeSpaceTestEnv();
    await setAccountState(env, SPACE_TEST_USER_DID, { tag: 'deactivated' });
    const auth = await bearerHeaders(env);

    const authStar = await buildTestRepoStar(AUTH_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ad42b', [
      { collection: 'com.atproto.space.policy', rkey: 'self', record: { policy: { $type: 'com.atproto.personalspace.policy' } } },
      { collection: 'com.example.item', rkey: '3kbcq3p7ad42b', record: { title: 'imported item' } },
    ]);
    const missingAuthSpace = await postImport(env, authStar, auth);
    expect(missingAuthSpace.status).toBe(400);
    expect(((await missingAuthSpace.json()) as { readonly error: string }).error).toBe('SpaceNotFound');

    await seedHostedSpace(env, AUTH_SPACE, {
      $type: 'com.atproto.memberspace.policy',
      publishPolicy: true,
      publishMembers: true,
    });
    await env.ALTERAN_DB.prepare(
      'INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, 1, 1)',
    ).bind(AUTH_SPACE, MEMBER_DID).run();

    expect((await postImport(env, authStar, auth)).status).toBe(200);
    const listedAuth = await listSpaceRecords(env, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50 });
    expect(listedAuth.records.map((entry) => entry.collection).sort()).toEqual([
      'com.atproto.memberspace.member',
      'com.atproto.space.policy',
      'com.example.item',
    ]);
    const publishedPolicy = listedAuth.records.find((entry) => entry.collection === 'com.atproto.space.policy');
    expect((publishedPolicy?.value as { readonly policy?: { readonly $type?: string } })?.policy?.$type).toBe(
      'com.atproto.memberspace.policy',
    );

    const migrationBlobBytes = new TextEncoder().encode('migrated-blob-uploaded-later');
    const uploadedMeta = await uploadBytes(env, migrationBlobBytes, auth);
    await env.ALTERAN_DB.prepare('DELETE FROM blob WHERE did = ? AND cid = ?')
      .bind(SPACE_TEST_USER_DID, uploadedMeta.ref.$link).run();

    const remoteBlobRef = {
      $type: 'blob',
      ref: parseCid(uploadedMeta.ref.$link),
      mimeType: uploadedMeta.mimeType,
      size: uploadedMeta.size,
    };
    // Repeat the same blob CID twice inside one record to verify PK dedupe on staged blob count.
    const remoteStar = await buildTestRepoStar(REMOTE_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ad42c', [
      { collection: 'com.atproto.space.policy', rkey: 'self', record: { policy: { $type: 'com.atproto.personalspace.policy' } } },
      { collection: 'com.example.file', rkey: '3kbcq3p7ad42c', record: { primary: remoteBlobRef, thumbnail: remoteBlobRef } },
    ]);

    expect((await postImport(env, remoteStar, auth)).status).toBe(200);
    const listedRemote = await listSpaceRecords(env, SPACE_TEST_USER_DID, REMOTE_SPACE, { limit: 50 });
    expect(listedRemote.records.map((entry) => entry.collection)).toEqual(['com.example.file']);
    expect((await getSpaceRepoState(env, REMOTE_SPACE))?.emptiedAt).toBeNull();
    expect(
      (await env.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_notification_retry').first<{ readonly count: number }>())?.count,
    ).toBe(0);
    expect(
      (await env.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_staging').first<{ readonly count: number }>())?.count,
    ).toBe(0);
    expect(
      (await env.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_blob_staging').first<{ readonly count: number }>())?.count,
    ).toBe(0);

    await uploadBytes(env, migrationBlobBytes, auth);
    const blobUrl = `${SPACE_TEST_BASE_URL}/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(REMOTE_SPACE)}&repo=${SPACE_TEST_USER_DID}&cid=${uploadedMeta.ref.$link}`;
    const fetchedBlob = await GetSpaceBlob.GET({
      locals: { env },
      request: new Request(blobUrl, { headers: auth }),
      url: new URL(blobUrl),
    } as unknown as APIContext);
    expect(fetchedBlob.status).toBe(200);
    expect(new TextDecoder().decode(await fetchedBlob.arrayBuffer())).toBe('migrated-blob-uploaded-later');
  });

  it('rejects Content-Encoding, size limit, CBOR depth > 64, RepoMismatch, and blocks cross-space blob theft', async () => {
    const { env } = await makeSpaceTestEnv();
    const auth = await bearerHeaders(env);
    await seedHostedSpace(env, SECRET_SPACE);

    const secretBlob = await uploadBytes(env, new TextEncoder().encode('confidential-vault-secret'), auth);
    expect(
      (
        await CreateRecord.POST(
          makePostContext(
            env,
            '/xrpc/com.atproto.space.createRecord',
            {
              space: SECRET_SPACE,
              repo: SPACE_TEST_USER_DID,
              collection: 'com.example.secret',
              rkey: '3kbcq3p7ad42d',
              record: { file: secretBlob },
            },
            auth,
          ),
        )
      ).status,
    ).toBe(200);

    const theftStar = await buildTestRepoStar(REMOTE_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ad42e', [
      {
        collection: 'com.example.stolen',
        rkey: '3kbcq3p7ad42e',
        record: {
          stolenFile: {
            $type: 'blob',
            ref: parseCid(secretBlob.ref.$link),
            mimeType: secretBlob.mimeType,
            size: secretBlob.size,
          },
        },
      },
    ]);

    const encodedResp = await postImport(env, theftStar, { ...auth, 'content-encoding': 'gzip' });
    expect(encodedResp.status).toBe(400);
    expect(((await encodedResp.json()) as { readonly error: string }).error).toBe('InvalidRequest');

    const tightLimitEnv = { ...env, PDS_MAX_SPACE_IMPORT_BYTES: '64' } as Env;
    const tooLargeResp = await postImport(tightLimitEnv, theftStar, auth);
    expect(tooLargeResp.status).toBe(413);
    expect(((await tooLargeResp.json()) as { readonly error: string }).error).toBe('PayloadTooLarge');

    const wrongRepoStar = await buildTestRepoStar(REMOTE_SPACE, SPACE_TEST_REMOTE_DID, '3kbcq3p7ad42f', [
      { collection: 'com.example.item', rkey: '3kbcq3p7ad42f', record: { text: 'wrong owner' } },
    ]);
    const mismatchResp = await postImport(env, wrongRepoStar, auth);
    expect(mismatchResp.status).toBe(400);
    expect(((await mismatchResp.json()) as { readonly error: string }).error).toBe('RepoMismatch');

    let deepObject: Record<string, unknown> = { leaf: true };
    for (let depth = 0; depth < 68; depth += 1) {
      deepObject = { nested: deepObject };
    }
    const deepStar = await buildTestRepoStar(REMOTE_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ad42g', [
      { collection: 'com.example.deep', rkey: '3kbcq3p7ad42g', record: deepObject },
    ]);
    const deepResp = await postImport(env, deepStar, auth);
    expect(deepResp.status).toBe(400);
    expect(((await deepResp.json()) as { readonly error: string }).error).toBe('InvalidRepoFile');

    const importUrl = `${SPACE_TEST_BASE_URL}/xrpc/com.atproto.space.importRepo`;
    const remoteOnlyScope = `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_REMOTE_DID}&collection=*`;
    const blockedTheft = await postImport(
      env,
      theftStar,
      await oauthSpaceHeaders(env, remoteOnlyScope, 'POST', importUrl),
    );
    expect(blockedTheft.status).toBe(403);
    expect(((await blockedTheft.json()) as { readonly error: string }).error).toBe('Forbidden');
    expect(await getSpaceRepoState(env, REMOTE_SPACE)).toBeNull();
    expect(
      (await env.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_staging').first<{ readonly count: number }>())?.count,
    ).toBe(0);

    const dualScope = `${remoteOnlyScope} space:${SPACE_TYPE}?authority=${SPACE_TEST_USER_DID}&skey=secret&action=read_self`;
    const allowedTheftCheck = await postImport(
      env,
      theftStar,
      await oauthSpaceHeaders(env, dualScope, 'POST', importUrl),
    );
    expect(allowedTheftCheck.status).toBe(200);
    expect((await listSpaceRecords(env, SPACE_TEST_USER_DID, REMOTE_SPACE, { limit: 10 })).records).toHaveLength(1);
  });

  it('commits authority importRepo atomically, retries on concurrent member changes (Bug 9), aborts cleanly if staging is pruned (Bug 8), and blocks TOCTOU cross-space blob links (Bug 10)', async () => {
    const { env: environment, kemPublicDidKey } = await makeSpaceTestEnv();
    const auth = await bearerHeaders(environment);
    await seedHostedSpace(environment, AUTH_SPACE, {
      $type: 'com.atproto.memberspace.policy',
      publishPolicy: true,
      publishMembers: true,
    });
    await seedHostedSpace(environment, SECRET_SPACE);
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, 1, 1)',
    ).bind(AUTH_SPACE, MEMBER_DID).run();

    const archiveBytes = await buildTestRepoStar(AUTH_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ada2a', [
      { collection: 'com.example.item', rkey: '3kbcq3p7ada2a', record: { title: 'atomic-swap' } },
    ]);

    // Bug 9: Concurrent memberspace_member change under identical policy_json & space_repo.rev
    // must trigger memberSnapshotClause CAS conflict, retry, and publish BOTH members + valid LtHash.
    const racingMemberEnv = interceptFirstSwapBatch(environment, async () => {
      await environment.ALTERAN_DB.prepare(
        'INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, 1, 0)',
      ).bind(AUTH_SPACE, SECOND_MEMBER_DID).run();
    });
    expect((await postImport(racingMemberEnv, archiveBytes, auth)).status).toBe(200);
    expect(
      (await environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_record_oplog WHERE space = ?').bind(AUTH_SPACE).first<{ readonly count: number }>())?.count,
    ).toBe(0);

    const starEncap = await encapsulate(kemPublicDidKey);
    const exportedResponse = await callSpaceGet(
      GetRepo,
      environment,
      `/xrpc/com.atproto.space.getRepo?space=${encodeURIComponent(AUTH_SPACE)}&repo=${SPACE_TEST_USER_DID}`,
      { ...auth, 'accept-signature': formatMacRequest(COMMIT_MAC_PROFILE, starEncap.keyShare) },
    );
    expect(exportedResponse.status).toBe(200);
    const verified = await verifyRepoStarFull(
      [await collectStreamBytes(exportedResponse.body as ReadableStream<Uint8Array>)],
      { space: AUTH_SPACE, repo: SPACE_TEST_USER_DID, headers: exportedResponse.headers, ...starEncap },
    );
    expect(verified.records.map((entry) => `${entry.collection}/${entry.rkey}`).sort()).toEqual([
      `com.atproto.memberspace.member/${MEMBER_DID}`,
      `com.atproto.memberspace.member/${SECOND_MEMBER_DID}`,
      'com.atproto.space.policy/self',
      'com.example.item/3kbcq3p7ada2a',
    ]);

    const repoBeforePruneRace = await getSpaceRepoState(environment, AUTH_SPACE);
    // Bug 8: If maintenance prunes staging rows right before the swap batch executes,
    // CAS must fail cleanly (503) without wiping existing space_record or mutating set_hash!
    const nextArchiveBytes = await buildTestRepoStar(AUTH_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ada2b', [
      { collection: 'com.example.item', rkey: '3kbcq3p7ada2b', record: { title: 'pruned-before-swap' } },
    ]);
    const prunedBeforeSwapEnv = interceptFirstSwapBatch(environment, async () => {
      await runPeriodicSpaceMaintenance(environment, { nowMs: Date.now() + 2 * 60 * 60 * 1000 });
    });
    const prunedResponse = await postImport(prunedBeforeSwapEnv, nextArchiveBytes, auth);
    expect(prunedResponse.status).toBe(503);
    expect(((await prunedResponse.json()) as { readonly error: string }).error).toBe(
      new SpaceConflictError().code,
    );
    const repoAfterPruneRace = await getSpaceRepoState(environment, AUTH_SPACE);
    expect(repoAfterPruneRace?.rev).toBe(repoBeforePruneRace?.rev);
    expect(repoAfterPruneRace?.setHash).toEqual(repoBeforePruneRace?.setHash);
    expect(
      (await listSpaceRecords(environment, SPACE_TEST_USER_DID, AUTH_SPACE, { limit: 50 })).records
        .map((entry) => `${entry.collection}/${entry.rkey}`)
        .sort(),
    ).toEqual([
      `com.atproto.memberspace.member/${MEMBER_DID}`,
      `com.atproto.memberspace.member/${SECOND_MEMBER_DID}`,
      'com.atproto.space.policy/self',
      'com.example.item/3kbcq3p7ada2a',
    ]);

    // Bug 10: TOCTOU cross-space blob link during importRepo swap must fail with 403 Forbidden
    // and leave REMOTE_SPACE untouched with zero staging rows.
    const toctouBlob = await uploadBytes(environment, new TextEncoder().encode('toctou-import-secret'), auth);
    const toctouStar = await buildTestRepoStar(REMOTE_SPACE, SPACE_TEST_USER_DID, '3kbcq3p7ada2c', [
      {
        collection: 'com.example.stolen',
        rkey: '3kbcq3p7ada2c',
        record: {
          file: {
            $type: 'blob',
            ref: parseCid(toctouBlob.ref.$link),
            mimeType: toctouBlob.mimeType,
            size: toctouBlob.size,
          },
        },
      },
    ]);
    const importUrl = `${SPACE_TEST_BASE_URL}/xrpc/com.atproto.space.importRepo`;
    const remoteOnlyScope = `atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_REMOTE_DID}&collection=*`;
    const toctouEnv = interceptFirstSwapBatch(environment, async () => {
      const attachResponse = await CreateRecord.POST(
        makePostContext(
          environment,
          '/xrpc/com.atproto.space.createRecord',
          {
            space: SECRET_SPACE,
            repo: SPACE_TEST_USER_DID,
            collection: 'com.example.secret',
            rkey: '3kbcq3p7ada2d',
            record: { file: toctouBlob },
          },
          auth,
        ),
      );
      expect(attachResponse.status).toBe(200);
    });
    const toctouResponse = await postImport(
      toctouEnv,
      toctouStar,
      await oauthSpaceHeaders(environment, remoteOnlyScope, 'POST', importUrl),
    );
    expect(toctouResponse.status).toBe(403);
    expect(((await toctouResponse.json()) as { readonly error: string }).error).toBe('Forbidden');
    expect(await getSpaceRepoState(environment, REMOTE_SPACE)).toBeNull();
    expect(
      (await environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_staging').first<{ readonly count: number }>())?.count,
    ).toBe(0);
    expect(
      (await environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_blob_staging').first<{ readonly count: number }>())?.count,
    ).toBe(0);
  });

  it('chunks large import blob staging into bounded D1 batches and rejects CBOR __proto__ keys while keeping lexValueToDagJson prototype-safe', async () => {
    const { env: environment } = await makeSpaceTestEnv();
    const auth = await bearerHeaders(environment);

    const maxBatchLengths: number[] = [];
    const trackedDatabase = {
      ...environment.ALTERAN_DB,
      prepare: (query: string) => environment.ALTERAN_DB.prepare(query),
      batch: async (statements: Parameters<typeof environment.ALTERAN_DB.batch>[0]) => {
        maxBatchLengths.push(statements.length);
        return environment.ALTERAN_DB.batch(statements);
      },
    };
    const blobRows = Array.from({ length: 260 }, (_, index) => ({
      did: SPACE_TEST_USER_DID,
      blobCid: `bafkreistage${String(index).padStart(4, '0')}`,
      recordUri: `${REMOTE_SPACE}/${SPACE_TEST_USER_DID}/com.example.file/3kbcq3p7a${String(index).padStart(4, '0')}` as SpaceAtUriString,
      defaultBlobKey: `blobs/by-cid/stage-${index}`,
      space: REMOTE_SPACE,
    }));
    const stagedResult = await verifyAndStageImportBlobs(
      { ...environment, ALTERAN_DB: trackedDatabase } as Env,
      {
        importId: 'chunked-stage-test',
        did: SPACE_TEST_USER_DID,
        targetSpace: REMOTE_SPACE,
        blobRows,
        access: oauthAccessContext(`atproto space:${SPACE_TYPE}?authority=${SPACE_TEST_REMOTE_DID}&collection=*`),
        createdAtMs: Date.now(),
      },
    );
    expect(stagedResult.stagedBlobCount).toBe(260);
    expect(Math.max(...maxBatchLengths)).toBeLessThanOrEqual(25);
    const stagedCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_import_blob_staging WHERE import_id = ?',
    ).bind('chunked-stage-test').first<{ readonly count: number }>();
    expect(stagedCount?.count).toBe(260);

    const protoRecord: Record<string, unknown> = { $type: 'com.example.proto', safe: 'ok' };
    Object.defineProperty(protoRecord, '__proto__', { value: { polluted: true }, enumerable: true, writable: true, configurable: true });
    const encodedProto = encode(protoRecord);
    const protoEntry = { collection: 'com.example.proto' as const, rkey: '3kbcq3p7ada2b', cid: await cidForCbor(encodedProto), bytes: encodedProto };
    const protoCommit = RepoCommit.fromRecords([protoEntry]).toCommit({ space: REMOTE_SPACE, repo: SPACE_TEST_USER_DID, rev: '3kbcq3p7ada2b' });
    const starChunks: Uint8Array[] = [];
    for await (const chunk of writeRepoStar(protoCommit, [protoEntry])) starChunks.push(chunk);
    const protoResponse = await postImport(environment, ui8Concat(starChunks), auth);
    expect(protoResponse.status).toBe(400);
    const protoBody = (await protoResponse.json()) as { readonly error: string; readonly message: string };
    expect(protoBody.error).toBe('InvalidRepoFile');
    // Which layer rejects the key depends on whether the runtime keeps the
    // __proto__ accessor (Deno removes it; Bun and workerd keep it), so only
    // the rejection is asserted here. tests/space-import-value-safety.test.ts
    // covers Alteran's own guard directly.

    const dagJson = lexValueToDagJson(protoRecord) as Record<string, unknown>;
    expect(Object.getPrototypeOf(dagJson)).toBe(Object.prototype);
    expect(Object.hasOwn(dagJson, '__proto__')).toBe(true);
    expect(JSON.stringify(dagJson)).toContain('"__proto__":');
  });
});
