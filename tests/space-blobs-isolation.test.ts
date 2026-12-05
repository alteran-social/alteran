import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { parseCid } from '@atproto/lex-data';
import { type DidString, SpaceRef, type SpaceRefString } from '@atproto/syntax';
import type { APIContext } from 'astro';
import { putBlobRef, setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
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

async function uploadBlobBytes(
  env: Env,
  bytes: Uint8Array,
  mimeType: string,
): Promise<{ readonly $type: 'blob'; readonly ref: { readonly $link: string }; readonly mimeType: string; readonly size: number }> {
  const auth = await bearerHeaders(env);
  const request = new Request(`${BASE_URL}/xrpc/com.atproto.repo.uploadBlob`, {
    method: 'POST',
    headers: { 'content-type': mimeType, ...auth },
    body: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
  });
  const response = await UploadBlob.POST({ locals: { env }, request } as unknown as APIContext);
  expect(response.status).toBe(200);
  const payload = await response.json() as { blob: { $type: 'blob'; ref: { $link: string }; mimeType: string; size: number } };
  return payload.blob;
}

describe('space blobs, hardened download headers, and cross-space isolation', () => {
  it('validates blob existence/mime/size, flips public_eligible=0, serves hardened headers, and isolates spaces', async () => {
    const env = await setupEnv();
    const auth = await bearerHeaders(env);

    // Unwritten repo returns { cids: [] }.
    const emptyListUrl = `${BASE_URL}/xrpc/com.atproto.space.listBlobs?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}`;
    const emptyList = await ListSpaceBlobs.GET({
      locals: { env },
      request: new Request(emptyListUrl, { headers: auth }),
      url: new URL(emptyListUrl),
    } as any);
    expect(emptyList.status).toBe(200);
    expect(await emptyList.json()).toEqual({ cids: [] });

    const payloadBytes = new TextEncoder().encode('super-secret-space-blob-content');
    const uploadedBlob = await uploadBlobBytes(env, payloadBytes, 'application/octet-stream');
    const cid = uploadedBlob.ref.$link;

    // MIME mismatch -> 400 InvalidMimeType.
    const badMimeResponse = await CreateRecord.POST({
      locals: { env },
      request: new Request(`${BASE_URL}/xrpc/com.atproto.space.createRecord`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...auth },
        body: JSON.stringify({
          space: SPACE_A,
          repo: USER_DID,
          collection: 'com.example.doc',
          rkey: '3kbcq3p7ad801',
          record: {
            attachment: { ...uploadedBlob, mimeType: 'image/png' },
          },
        }),
      }),
    } as any);
    expect(badMimeResponse.status).toBe(400);
    expect((await badMimeResponse.json()).error).toBe('InvalidMimeType');

    // Size mismatch -> 400 InvalidSize.
    const badSizeResponse = await CreateRecord.POST({
      locals: { env },
      request: new Request(`${BASE_URL}/xrpc/com.atproto.space.createRecord`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...auth },
        body: JSON.stringify({
          space: SPACE_A,
          repo: USER_DID,
          collection: 'com.example.doc',
          rkey: '3kbcq3p7ad801',
          record: {
            attachment: { ...uploadedBlob, size: uploadedBlob.size + 1 },
          },
        }),
      }),
    } as any);
    expect(badSizeResponse.status).toBe(400);
    expect((await badSizeResponse.json()).error).toBe('InvalidSize');

    // Attach valid blob to Space A.
    const attachResponse = await CreateRecord.POST({
      locals: { env },
      request: new Request(`${BASE_URL}/xrpc/com.atproto.space.createRecord`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...auth },
        body: JSON.stringify({
          space: SPACE_A,
          repo: USER_DID,
          collection: 'com.example.doc',
          rkey: '3kbcq3p7ad801',
          record: { attachment: uploadedBlob },
        }),
      }),
    } as any);
    expect(attachResponse.status).toBe(200);

    // blob.public_eligible flipped to 0 because blob is not in public blob_usage!
    const blobRow = await env.ALTERAN_DB.prepare(
      'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
    )
      .bind(USER_DID, cid)
      .first<{ public_eligible: number }>();
    expect(blobRow?.public_eligible).toBe(0);

    // Public sync.getBlob rejects space-only blob with 400 BlobNotFound.
    const publicGetUrl = `${BASE_URL}/xrpc/com.atproto.sync.getBlob?did=${USER_DID}&cid=${cid}`;
    const publicGet = await SyncGetBlob.GET({
      locals: { env },
      request: new Request(publicGetUrl),
      url: new URL(publicGetUrl),
    } as any);
    expect(publicGet.status).toBe(400);
    expect((await publicGet.json()).error).toBe('BlobNotFound');

    // Space A listBlobs returns [cid]; Space B listBlobs returns [].
    const listAResponse = await ListSpaceBlobs.GET({
      locals: { env },
      request: new Request(emptyListUrl, { headers: auth }),
      url: new URL(emptyListUrl),
    } as any);
    expect(listAResponse.status).toBe(200);
    expect(await listAResponse.json()).toEqual({ cids: [cid] });

    const listBUrl = `${BASE_URL}/xrpc/com.atproto.space.listBlobs?space=${encodeURIComponent(SPACE_B)}&repo=${USER_DID}`;
    const listBResponse = await ListSpaceBlobs.GET({
      locals: { env },
      request: new Request(listBUrl, { headers: auth }),
      url: new URL(listBUrl),
    } as any);
    expect(listBResponse.status).toBe(200);
    expect(await listBResponse.json()).toEqual({ cids: [] });

    // Space A getBlob succeeds with full hardened download headers!
    const getAUrl = `${BASE_URL}/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}&cid=${cid}`;
    const getAResponse = await GetSpaceBlob.GET({
      locals: { env },
      request: new Request(getAUrl, { headers: auth }),
      url: new URL(getAUrl),
    } as any);
    expect(getAResponse.status).toBe(200);
    expect(getAResponse.headers.get('content-type')).toBe('application/octet-stream');
    expect(getAResponse.headers.get('content-length')).toBe(String(payloadBytes.byteLength));
    expect(getAResponse.headers.get('x-content-type-options')).toBe('nosniff');
    expect(getAResponse.headers.get('content-disposition')).toBe(`attachment; filename="${cid}"`);
    expect(getAResponse.headers.get('content-security-policy')).toBe("default-src 'none'; sandbox");
    expect(getAResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(getAResponse.headers.get('vary')).toBe('Authorization');
    expect(new TextDecoder().decode(await getAResponse.arrayBuffer())).toBe(
      'super-secret-space-blob-content',
    );

    // Space B getBlob returns 400 BlobNotFound!
    const getBUrl = `${BASE_URL}/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_B)}&repo=${USER_DID}&cid=${cid}`;
    const getBResponse = await GetSpaceBlob.GET({
      locals: { env },
      request: new Request(getBUrl, { headers: auth }),
      url: new URL(getBUrl),
    } as any);
    expect(getBResponse.status).toBe(400);
    expect((await getBResponse.json()).error).toBe('BlobNotFound');

    // Cross-space blob theft defense: OAuth app scoped ONLY to Space B cannot attach Space A's private blob!
    const createUrl = `${BASE_URL}/xrpc/com.atproto.space.createRecord`;
    const spaceBOnlyScope = `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=com.example.doc&action=create`;
    const stolenAttach = await CreateRecord.POST({
      locals: { env },
      request: new Request(createUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(await oauthHeaders(env, spaceBOnlyScope, 'POST', createUrl)),
        },
        body: JSON.stringify({
          space: SPACE_B,
          repo: USER_DID,
          collection: 'com.example.doc',
          rkey: '3kbcq3p7ad802',
          record: { attachment: uploadedBlob },
        }),
      }),
    } as any);
    expect(stolenAttach.status).toBe(400);
    expect((await stolenAttach.json()).error).toBe('BlobNotFound');

    // Deleting the record in Space A removes space_record_blob so getBlob immediately returns 400 BlobNotFound.
    const deleteResponse = await DeleteRecord.POST({
      locals: { env },
      request: new Request(`${BASE_URL}/xrpc/com.atproto.space.deleteRecord`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...auth },
        body: JSON.stringify({
          space: SPACE_A,
          repo: USER_DID,
          collection: 'com.example.doc',
          rkey: '3kbcq3p7ad801',
        }),
      }),
    } as any);
    expect(deleteResponse.status).toBe(200);

    const getAfterDelete = await GetSpaceBlob.GET({
      locals: { env },
      request: new Request(getAUrl, { headers: auth }),
      url: new URL(getAUrl),
    } as any);
    expect(getAfterDelete.status).toBe(400);
    expect((await getAfterDelete.json()).error).toBe('BlobNotFound');
  });

  it('isolates migrated blobs across importRepo -> uploadBlob, blocks pre-upload blind links, and enforces cross-space checks after re-upload', async () => {
    const environment = await setupEnv();
    const bearer = await bearerHeaders(environment);
    const secretBytes = new TextEncoder().encode('migrated-private-vault-a-payload');
    const digest = await sha256.digest(secretBytes);
    const cid = CID.createV1(0x55, digest).toString();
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
          file: {
            $type: 'blob',
            ref: parseCid(cid),
            mimeType: 'application/octet-stream',
            size: secretBytes.byteLength,
          },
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
          stolen: {
            $type: 'blob',
            ref: parseCid(cid),
            mimeType: 'application/octet-stream',
            size: secretBytes.byteLength,
          },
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

    // Fresh uploadBlob during migration keeps public_eligible = 0.
    await uploadBlobBytes(environment, secretBytes, 'application/octet-stream');
    const migratedBlobRow = await environment.ALTERAN_DB.prepare(
      'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
    ).bind(USER_DID, cid).first<{ readonly public_eligible: number }>();
    expect(migratedBlobRow?.public_eligible).toBe(0);

    // Space A reads succeed; public repo createRecord and Space B createRecord are rejected.
    const getAUrl = `${BASE_URL}/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_A)}&repo=${USER_DID}&cid=${cid}`;
    const spaceAGet = await GetSpaceBlob.GET({
      locals: { env: environment },
      request: new Request(getAUrl, { headers: bearer }),
      url: new URL(getAUrl),
    } as unknown as APIContext);
    expect(spaceAGet.status).toBe(200);

    const publicCreateUrl = `${BASE_URL}/xrpc/com.atproto.repo.createRecord`;
    const blockedPublic = await PublicCreateRecord.POST({
      locals: { env: environment },
      request: new Request(publicCreateUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...bearer },
        body: JSON.stringify({
          repo: USER_DID,
          collection: 'com.example.public',
          rkey: '3kbcq3p7ada2c',
          record: { $type: 'com.example.public', attachment: blobRefJson },
        }),
      }),
    } as unknown as APIContext);
    expect(blockedPublic.status).toBe(400);
    expect(((await blockedPublic.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    const spaceCreateUrl = `${BASE_URL}/xrpc/com.atproto.space.createRecord`;
    const spaceBOnlyScope = `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=vaultb&collection=com.example.doc&action=create`;
    const attemptSpaceBAttach = async () =>
      CreateRecord.POST({
        locals: { env: environment },
        request: new Request(spaceCreateUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(await oauthHeaders(environment, spaceBOnlyScope, 'POST', spaceCreateUrl)),
          },
          body: JSON.stringify({
            space: SPACE_B,
            repo: USER_DID,
            collection: 'com.example.doc',
            rkey: '3kbcq3p7ada2d',
            record: { attachment: blobRefJson },
          }),
        }),
      } as unknown as APIContext);

    const blockedBeforeReupload = await attemptSpaceBAttach();
    expect(blockedBeforeReupload.status).toBe(400);
    expect(((await blockedBeforeReupload.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    // Intentional duplicate re-upload promotes public_eligible = 1, yet Space B is
    // STILL blocked until the blob is actually linked in public blob_usage.
    await uploadBlobBytes(environment, secretBytes, 'application/octet-stream');
    const promotedRow = await environment.ALTERAN_DB.prepare(
      'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
    ).bind(USER_DID, cid).first<{ readonly public_eligible: number }>();
    expect(promotedRow?.public_eligible).toBe(1);

    const stillBlockedSpaceB = await attemptSpaceBAttach();
    expect(stillBlockedSpaceB.status).toBe(400);
    expect(((await stillBlockedSpaceB.json()) as { readonly error: string }).error).toBe('BlobNotFound');

    const allowedPublic = await PublicCreateRecord.POST({
      locals: { env: environment },
      request: new Request(publicCreateUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...bearer },
        body: JSON.stringify({
          repo: USER_DID,
          collection: 'com.example.public',
          rkey: '3kbcq3p7ada2e',
          record: { $type: 'com.example.public', attachment: blobRefJson },
        }),
      }),
    } as unknown as APIContext);
    expect(allowedPublic.status).toBe(200);

    const allowedAfterPublicUsage = await attemptSpaceBAttach();
    expect(allowedAfterPublicUsage.status).toBe(200);
  });

  it('enforces atomic blob existence checks in applySpaceWrites for batches referencing more than 80 unique blobs', async () => {
    const environment = await setupEnv();
    const spaceReference = SpaceRef.parse(SPACE_A);
    const blobItems: Array<{
      readonly $type: 'blob';
      readonly ref: { readonly $link: string };
      readonly mimeType: string;
      readonly size: number;
    }> = [];
    const blobCids: string[] = [];

    for (let index = 0; index < 85; index += 1) {
      const payload = new TextEncoder().encode(`batch-blob-payload-${index}`);
      const digest = await sha256.digest(payload);
      const cidString = CID.createV1(0x55, digest).toString();
      const key = canonicalBlobKeyFromCid(parseCid(cidString));
      await environment.ALTERAN_BLOBS.put(
        key,
        payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength) as ArrayBuffer,
        { httpMetadata: { contentType: 'application/octet-stream' } },
      );
      await putBlobRef(environment, USER_DID, cidString, key, 'application/octet-stream', payload.byteLength);
      blobCids.push(cidString);
      blobItems.push({
        $type: 'blob',
        ref: { $link: cidString },
        mimeType: 'application/octet-stream',
        size: payload.byteLength,
      });
    }

    const prepared = await prepareSpaceCreate({
      did: USER_DID,
      space: spaceReference,
      collection: 'com.example.gallery',
      rkey: '3kbcq3p7ada2f',
      record: { items: blobItems },
      environment,
    });

    // Simulate concurrent GC deleting the 85th blob after validation and before commit.
    const removedCid = blobCids[84] ?? '';
    await environment.ALTERAN_DB.prepare('DELETE FROM blob WHERE did = ? AND cid = ?')
      .bind(USER_DID, removedCid)
      .run();

    await expect(
      applySpaceWrites(environment, USER_DID, spaceReference, [prepared]),
    ).rejects.toThrow(BlobNotFound);
    expect((await getSpaceRepoState(environment, SPACE_A))?.rev).toBeNull();
    expect((await listSpaceRecords(environment, USER_DID, SPACE_A, { limit: 10 })).records).toHaveLength(0);

    // Restoring the 85th blob allows the commit and flips all 85 blobs to public_eligible = 0.
    const restoredPayload = new TextEncoder().encode('batch-blob-payload-84');
    const restoredKey = canonicalBlobKeyFromCid(parseCid(removedCid));
    await putBlobRef(environment, USER_DID, removedCid, restoredKey, 'application/octet-stream', restoredPayload.byteLength);
    const committed = await applySpaceWrites(environment, USER_DID, spaceReference, [prepared]);
    expect(committed?.rev).toBeTruthy();

    const eligibleCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM blob WHERE did = ? AND public_eligible = 1',
    ).bind(USER_DID).first<{ readonly count: number }>();
    expect(eligibleCount?.count).toBe(0);
  });
});
