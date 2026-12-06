import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { parseCid } from '@atproto/lex-data';
import { type DidString, SpaceRef, type SpaceRefString } from '@atproto/syntax';
import type { APIContext } from 'astro';
import { putBlobRef, setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import { oauthAccessContext } from '../src/lib/auth-scope';
import { BlobNotFound } from '../src/lib/space/errors';
import * as PublicCreateRecord from '../src/pages/xrpc/com.atproto.repo.createRecord';
import * as UploadBlob from '../src/pages/xrpc/com.atproto.repo.uploadBlob';
import * as CreateRecord from '../src/pages/xrpc/com.atproto.space.createRecord';
import * as DeleteRecord from '../src/pages/xrpc/com.atproto.space.deleteRecord';
import * as GetSpaceBlob from '../src/pages/xrpc/com.atproto.space.getBlob';
import * as ImportRepo from '../src/pages/xrpc/com.atproto.space.importRepo';
import * as ListSpaceBlobs from '../src/pages/xrpc/com.atproto.space.listBlobs';
import * as SyncGetBlob from '../src/pages/xrpc/com.atproto.sync.getBlob';
import { canonicalBlobKeyFromCid } from '../src/services/space/records/blob-access';
import { getSpaceRepoState, listSpaceRecords } from '../src/services/space/records/read';
import { applySpaceWrites } from '../src/services/space/records/store';
import { prepareSpaceCreate } from '../src/services/space/records/validation';
import { sha256 } from 'multiformats/hashes/sha2';
import { CID } from 'multiformats/cid';
import { makeEnv } from './helpers/env';
import {
  bearerHeaders,
  buildTestRepoStar,
  oauthSpaceHeaders as oauthHeaders,
} from './helpers/space-test';

const USER_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
const SPACE_TYPE = 'com.example.files';
const SPACE_A = `at:space/${USER_DID}/${SPACE_TYPE}/vaulta` as SpaceRefString;
const SPACE_B = `at:space/${USER_DID}/${SPACE_TYPE}/vaultb` as SpaceRefString;
const BASE_URL = 'https://pds.myhost.com';

type UploadedBlob = {
  readonly $type: 'blob';
  readonly ref: { readonly $link: string };
  readonly mimeType: string;
  readonly size: number;
};

async function setupEnv(): Promise<Env> {
  const env = await makeEnv({
    PDS_DID: USER_DID,
    PDS_HANDLE: 'alice.myhost.com',
    PDS_HOSTNAME: 'pds.myhost.com',
  });
  await setAccountState(env, USER_DID, { tag: 'active' });
  for (const spaceUri of [SPACE_A, SPACE_B]) {
    const parsed = SpaceRef.parse(spaceUri);
    await env.ALTERAN_DB.batch([
      env.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
      ).bind(spaceUri, parsed.spaceType, new Date().toISOString()),
      env.ALTERAN_DB.prepare(
        'INSERT INTO space_policy (uri, policy_json) VALUES (?, ?)',
      ).bind(spaceUri, JSON.stringify({ $type: 'com.atproto.personalspace.policy' })),
      env.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, NULL, NULL, NULL)',
      ).bind(spaceUri),
    ]);
  }
  return env;
}

function postJson(
  handler: { readonly POST: (context: APIContext) => Promise<Response> },
  env: Env,
  path: string,
  body: unknown,
  headers: Record<string, string>,
): Promise<Response> {
  return handler.POST({
    locals: { env },
    request: new Request(`${BASE_URL}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }),
  } as unknown as APIContext);
}

function getEndpoint(
  handler: { readonly GET: (context: APIContext) => Promise<Response> },
  env: Env,
  path: string,
  headers: Record<string, string> = {},
): Promise<Response> {
  const fullUrl = `${BASE_URL}${path}`;
  return handler.GET({
    locals: { env },
    request: new Request(fullUrl, { headers }),
    url: new URL(fullUrl),
  } as unknown as APIContext);
}

async function uploadBlobBytes(
  env: Env,
  bytes: Uint8Array,
  mimeType: string,
): Promise<UploadedBlob> {
  const auth = await bearerHeaders(env);
  const request = new Request(`${BASE_URL}/xrpc/com.atproto.repo.uploadBlob`, {
    method: 'POST',
    headers: { 'content-type': mimeType, ...auth },
    body: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
  });
  const response = await UploadBlob.POST({ locals: { env }, request } as unknown as APIContext);
  expect(response.status).toBe(200);
  return ((await response.json()) as { readonly blob: UploadedBlob }).blob;
}

async function readPublicEligible(env: Env, cid: string): Promise<number | undefined> {
  const row = await env.ALTERAN_DB.prepare(
    'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
  ).bind(USER_DID, cid).first<{ readonly public_eligible: number }>();
  return row?.public_eligible;
}

describe('space blobs, hardened download headers, and cross-space isolation', () => {
  it('validates blob existence/mime/size, flips public_eligible=0, serves hardened headers, and isolates spaces', async () => {
    const env = await setupEnv();
    const auth = await bearerHeaders(env);

    const listAPath = `/xrpc/com.atproto.space.listBlobs?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}`;
    const emptyList = await getEndpoint(ListSpaceBlobs, env, listAPath, auth);
    expect(emptyList.status).toBe(200);
    expect(await emptyList.json()).toEqual({ cids: [] });

    const payloadBytes = new TextEncoder().encode('super-secret-space-blob-content');
    const uploadedBlob = await uploadBlobBytes(env, payloadBytes, 'application/octet-stream');
    const cid = uploadedBlob.ref.$link;

    const badMime = await postJson(
      CreateRecord,
      env,
      '/xrpc/com.atproto.space.createRecord',
      {
        space: SPACE_A,
        repo: USER_DID,
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ad801',
        record: { attachment: { ...uploadedBlob, mimeType: 'image/png' } },
      },
      auth,
    );
    expect(badMime.status).toBe(400);
    expect(((await badMime.json()) as { readonly error: string }).error).toBe('InvalidMimeType');

    const badSize = await postJson(
      CreateRecord,
      env,
      '/xrpc/com.atproto.space.createRecord',
      {
        space: SPACE_A,
        repo: USER_DID,
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ad801',
        record: { attachment: { ...uploadedBlob, size: uploadedBlob.size + 1 } },
      },
      auth,
    );
    expect(badSize.status).toBe(400);
    expect(((await badSize.json()) as { readonly error: string }).error).toBe('InvalidSize');

    const attach = await postJson(
      CreateRecord,
      env,
      '/xrpc/com.atproto.space.createRecord',
      {
        space: SPACE_A,
        repo: USER_DID,
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ad801',
        record: { attachment: uploadedBlob },
      },
      auth,
    );
    expect(attach.status).toBe(200);
    expect(await readPublicEligible(env, cid)).toBe(0);

    const publicGet = await getEndpoint(
      SyncGetBlob,
      env,
      `/xrpc/com.atproto.sync.getBlob?did=${USER_DID}&cid=${cid}`,
    );
    expect(publicGet.status).toBe(400);
    expect(((await publicGet.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    expect(await (await getEndpoint(ListSpaceBlobs, env, listAPath, auth)).json()).toEqual({ cids: [cid] });
    const listBPath = `/xrpc/com.atproto.space.listBlobs?space=${encodeURIComponent(SPACE_B)}&repo=${USER_DID}`;
    expect(await (await getEndpoint(ListSpaceBlobs, env, listBPath, auth)).json()).toEqual({ cids: [] });

    const getAPath = `/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}&cid=${cid}`;
    const getAResponse = await getEndpoint(GetSpaceBlob, env, getAPath, auth);
    expect(getAResponse.status).toBe(200);
    expect(getAResponse.headers.get('content-type')).toBe('application/octet-stream');
    expect(getAResponse.headers.get('content-length')).toBe(String(payloadBytes.byteLength));
    expect(getAResponse.headers.get('x-content-type-options')).toBe('nosniff');
    expect(getAResponse.headers.get('content-disposition')).toBe(`attachment; filename="${cid}"`);
    expect(getAResponse.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
    expect(getAResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(getAResponse.headers.get('vary')).toBe('Authorization');
    expect(new TextDecoder().decode(await getAResponse.arrayBuffer())).toBe('super-secret-space-blob-content');

    const getBPath = `/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_B)}&repo=${USER_DID}&cid=${cid}`;
    const getBResponse = await getEndpoint(GetSpaceBlob, env, getBPath, auth);
    expect(getBResponse.status).toBe(400);
    expect(((await getBResponse.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    const createUrl = `${BASE_URL}/xrpc/com.atproto.space.createRecord`;
    const spaceBOnlyScope = `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=com.example.doc&action=create`;
    const stolenAttach = await postJson(
      CreateRecord,
      env,
      '/xrpc/com.atproto.space.createRecord',
      {
        space: SPACE_B,
        repo: USER_DID,
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ad802',
        record: { attachment: uploadedBlob },
      },
      await oauthHeaders(env, spaceBOnlyScope, 'POST', createUrl),
    );
    expect(stolenAttach.status).toBe(400);
    expect(((await stolenAttach.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    const deleted = await postJson(
      DeleteRecord,
      env,
      '/xrpc/com.atproto.space.deleteRecord',
      { space: SPACE_A, repo: USER_DID, collection: 'com.example.doc', rkey: '3kbcq3p7ad801' },
      auth,
    );
    expect(deleted.status).toBe(200);
    expect((await getEndpoint(GetSpaceBlob, env, getAPath, auth)).status).toBe(400);
  });

  it('isolates migrated blobs, preserves privacy on deactivated upload retries (Bug 3a), and promotes on active re-upload', async () => {
    const environment = await setupEnv();
    await setAccountState(environment, USER_DID, { tag: 'deactivated' });
    const bearer = await bearerHeaders(environment);
    const secretBytes = new TextEncoder().encode('migrated-private-vault-a-payload');
    const cid = CID.createV1(0x55, await sha256.digest(secretBytes)).toString();
    const blobRefJson = {
      $type: 'blob' as const,
      ref: { $link: cid },
      mimeType: 'application/octet-stream',
      size: secretBytes.byteLength,
    };

    const spaceAStar = await buildTestRepoStar(SPACE_A, USER_DID, '3kbcq3p7ada2a', [
      {
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ada2a',
        record: {
          file: { $type: 'blob', ref: parseCid(cid), mimeType: 'application/octet-stream', size: secretBytes.byteLength },
        },
      },
    ]);
    const importUrl = `${BASE_URL}/xrpc/com.atproto.space.importRepo`;
    const importedA = await ImportRepo.POST({
      locals: { env: environment },
      request: new Request(importUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/vnd.dasl.star', ...bearer },
        body: spaceAStar.buffer.slice(spaceAStar.byteOffset, spaceAStar.byteOffset + spaceAStar.byteLength) as ArrayBuffer,
      }),
    } as unknown as APIContext);
    expect(importedA.status).toBe(200);

    // Blind pre-link via importRepo into Space B BEFORE uploadBlob must be blocked (403 Forbidden).
    const spaceBStar = await buildTestRepoStar(SPACE_B, USER_DID, '3kbcq3p7ada2b', [
      {
        collection: 'com.example.doc',
        rkey: '3kbcq3p7ada2b',
        record: {
          stolen: { $type: 'blob', ref: parseCid(cid), mimeType: 'application/octet-stream', size: secretBytes.byteLength },
        },
      },
    ]);
    const spaceBImportScope = `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=*`;
    const blindPrelink = await ImportRepo.POST({
      locals: { env: environment },
      request: new Request(importUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/vnd.dasl.star',
          ...(await oauthHeaders(environment, spaceBImportScope, 'POST', importUrl)),
        },
        body: spaceBStar.buffer.slice(spaceBStar.byteOffset, spaceBStar.byteOffset + spaceBStar.byteLength) as ArrayBuffer,
      }),
    } as unknown as APIContext);
    expect(blindPrelink.status).toBe(403);
    expect(((await blindPrelink.json()) as { readonly error: string }).error).toBe('Forbidden');

    // Fresh upload AND duplicate migration retry while deactivated MUST keep public_eligible = 0.
    await uploadBlobBytes(environment, secretBytes, 'application/octet-stream');
    expect(await readPublicEligible(environment, cid)).toBe(0);
    await uploadBlobBytes(environment, secretBytes, 'application/octet-stream');
    expect(await readPublicEligible(environment, cid)).toBe(0);

    // Activate account: Space A reads succeed; public & Space B attaches remain blocked.
    await setAccountState(environment, USER_DID, { tag: 'active' });
    const getAPath = `/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}&cid=${cid}`;
    expect((await getEndpoint(GetSpaceBlob, environment, getAPath, bearer)).status).toBe(200);

    const blockedPublic = await postJson(
      PublicCreateRecord,
      environment,
      '/xrpc/com.atproto.repo.createRecord',
      { repo: USER_DID, collection: 'com.example.public', rkey: '3kbcq3p7ada2c', record: { $type: 'com.example.public', attachment: blobRefJson } },
      bearer,
    );
    expect(blockedPublic.status).toBe(400);
    expect(((await blockedPublic.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    const spaceCreateUrl = `${BASE_URL}/xrpc/com.atproto.space.createRecord`;
    const spaceBOnlyScope = `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=com.example.doc&action=create`;
    const attemptSpaceBAttach = async () =>
      postJson(
        CreateRecord,
        environment,
        '/xrpc/com.atproto.space.createRecord',
        { space: SPACE_B, repo: USER_DID, collection: 'com.example.doc', rkey: '3kbcq3p7ada2d', record: { attachment: blobRefJson } },
        await oauthHeaders(environment, spaceBOnlyScope, 'POST', spaceCreateUrl),
      );

    expect((await attemptSpaceBAttach()).status).toBe(400);

    // Intentional active-account re-upload promotes public_eligible = 1, yet Space B stays
    // blocked until the blob is actually linked in public blob_usage.
    await uploadBlobBytes(environment, secretBytes, 'application/octet-stream');
    expect(await readPublicEligible(environment, cid)).toBe(1);
    expect((await attemptSpaceBAttach()).status).toBe(400);

    const allowedPublic = await postJson(
      PublicCreateRecord,
      environment,
      '/xrpc/com.atproto.repo.createRecord',
      { repo: USER_DID, collection: 'com.example.public', rkey: '3kbcq3p7ada2e', record: { $type: 'com.example.public', attachment: blobRefJson } },
      bearer,
    );
    expect(allowedPublic.status).toBe(200);
    expect((await attemptSpaceBAttach()).status).toBe(200);
  });

  it('enforces atomic cross-space blob isolation in applySpaceWrites against TOCTOU links (Bug 10)', async () => {
    const environment = await setupEnv();
    const bearer = await bearerHeaders(environment);
    const spaceBRef = SpaceRef.parse(SPACE_B);

    const racingBlob = await uploadBlobBytes(
      environment,
      new TextEncoder().encode('toctou-apply-space-writes-secret'),
      'application/octet-stream',
    );
    const spaceBOnlyAccess = oauthAccessContext(
      `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=com.example.doc&action=create`,
      'active',
    );
    // Phase 1 passes while the blob is unlinked.
    const preparedUnauthorized = await prepareSpaceCreate({
      did: USER_DID,
      space: spaceBRef,
      collection: 'com.example.doc',
      rkey: '3kbcq3p7ada3a',
      record: { attachment: racingBlob },
      environment,
      access: spaceBOnlyAccess,
    });

    // TOCTOU window: Space A links the blob before Space B's write batch executes.
    const attachA = await postJson(
      CreateRecord,
      environment,
      '/xrpc/com.atproto.space.createRecord',
      { space: SPACE_A, repo: USER_DID, collection: 'com.example.secret', rkey: '3kbcq3p7ada3b', record: { attachment: racingBlob } },
      bearer,
    );
    expect(attachA.status).toBe(200);

    await expect(
      applySpaceWrites(environment, USER_DID, spaceBRef, [preparedUnauthorized]),
    ).rejects.toThrow(BlobNotFound);
    expect((await getSpaceRepoState(environment, SPACE_B))?.rev).toBeNull();
    expect((await listSpaceRecords(environment, USER_DID, SPACE_B, { limit: 10 })).records).toHaveLength(0);

    // Wildcard-authorized caller (read_self across all SPACE_TYPE spaces under USER_DID)
    // refreshes allowed sources on retry and succeeds cleanly after a concurrent Space A link.
    const wildcardBlob = await uploadBlobBytes(
      environment,
      new TextEncoder().encode('toctou-wildcard-authorized-blob'),
      'application/octet-stream',
    );
    const wildcardAccess = oauthAccessContext(
      `atproto space:${SPACE_TYPE}?authority=${USER_DID}&collection=*`,
      'active',
    );
    const preparedWildcard = await prepareSpaceCreate({
      did: USER_DID,
      space: spaceBRef,
      collection: 'com.example.doc',
      rkey: '3kbcq3p7ada3c',
      record: { attachment: wildcardBlob },
      environment,
      access: wildcardAccess,
    });
    expect(
      (
        await postJson(
          CreateRecord,
          environment,
          '/xrpc/com.atproto.space.createRecord',
          { space: SPACE_A, repo: USER_DID, collection: 'com.example.shared', rkey: '3kbcq3p7ada3d', record: { attachment: wildcardBlob } },
          bearer,
        )
      ).status,
    ).toBe(200);

    const committedWildcard = await applySpaceWrites(environment, USER_DID, spaceBRef, [preparedWildcard]);
    expect(committedWildcard?.rev).toBeTruthy();
  });

  it('enforces atomic blob existence checks in applySpaceWrites for batches referencing more than 80 unique blobs', async () => {
    const environment = await setupEnv();
    const spaceReference = SpaceRef.parse(SPACE_A);
    const blobItems: UploadedBlob[] = [];
    const blobCids: string[] = [];

    for (let index = 0; index < 85; index += 1) {
      const payload = new TextEncoder().encode(`batch-blob-payload-${index}`);
      const cidString = CID.createV1(0x55, await sha256.digest(payload)).toString();
      const key = canonicalBlobKeyFromCid(parseCid(cidString));
      await environment.ALTERAN_BLOBS.put(
        key,
        payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength) as ArrayBuffer,
        { httpMetadata: { contentType: 'application/octet-stream' } },
      );
      await putBlobRef(environment, USER_DID, cidString, key, 'application/octet-stream', payload.byteLength);
      blobCids.push(cidString);
      blobItems.push({ $type: 'blob', ref: { $link: cidString }, mimeType: 'application/octet-stream', size: payload.byteLength });
    }

    const prepared = await prepareSpaceCreate({
      did: USER_DID,
      space: spaceReference,
      collection: 'com.example.gallery',
      rkey: '3kbcq3p7ada2f',
      record: { items: blobItems },
      environment,
    });

    const removedCid = blobCids[84] ?? '';
    await environment.ALTERAN_DB.prepare('DELETE FROM blob WHERE did = ? AND cid = ?')
      .bind(USER_DID, removedCid).run();

    await expect(applySpaceWrites(environment, USER_DID, spaceReference, [prepared])).rejects.toThrow(BlobNotFound);
    expect((await getSpaceRepoState(environment, SPACE_A))?.rev).toBeNull();
    expect((await listSpaceRecords(environment, USER_DID, SPACE_A, { limit: 10 })).records).toHaveLength(0);

    const restoredPayload = new TextEncoder().encode('batch-blob-payload-84');
    await putBlobRef(
      environment,
      USER_DID,
      removedCid,
      canonicalBlobKeyFromCid(parseCid(removedCid)),
      'application/octet-stream',
      restoredPayload.byteLength,
    );
    const committed = await applySpaceWrites(environment, USER_DID, spaceReference, [prepared]);
    expect(committed?.rev).toBeTruthy();

    const eligibleCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM blob WHERE did = ? AND public_eligible = 1',
    ).bind(USER_DID).first<{ readonly count: number }>();
    expect(eligibleCount?.count).toBe(0);
  });
});
