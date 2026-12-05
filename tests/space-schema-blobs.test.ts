import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { sha256 } from 'multiformats/hashes/sha2';
import * as DebugGcBlobs from '../src/pages/debug/gc/blobs';
import * as ListMissingBlobs from '../src/pages/xrpc/com.atproto.repo.listMissingBlobs';
import {
  deleteUnreferencedBlobKeys,
  deleteUnreferencedBlobRef,
  getRecordsByCids,
  listOrphanBlobRefs,
  purgeTombstonedBlobsFromR2,
  setAccountState,
} from '../src/db/dal';
import { bumpRoot, RepoBlobNotFoundError } from '../src/db/repo';
import {
  CreateRecord,
  GetBlob,
  ListBlobs,
  UploadBlob,
  apiContext,
  apiGetContext,
  authHeader,
  blobBody,
  callGetRoute,
  callRoute,
  json,
  makeEnv,
  postRecord,
  putBlobRef,
  rawBlob,
  registerBlobRefWithQuota,
  sweepEligibleUnreferencedBlobKeys,
  updateBlobQuota,
} from './helpers/repo-write';

const SPACE_URI = 'at:space/did:example:test/app.bsky.space/3jzfcijpj2z2a';
const SPACE_RECORD_URI = `${SPACE_URI}/app.bsky.feed.post/3jzfcijpj2z2b`;

async function canonicalBlobKey(bytes: Uint8Array): Promise<string> {
  const digest = await sha256.digest(bytes);
  let binary = '';
  for (const byte of digest.digest) binary += String.fromCharCode(byte);
  return `blobs/by-cid/${btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')}`;
}

async function seedSpaceOnlyBlob(
  environment: Awaited<ReturnType<typeof makeEnv>>,
  payloadText: string,
  options: { readonly ageMs?: number; readonly mime?: string; readonly putR2?: boolean } = {},
) {
  const bytes = new TextEncoder().encode(payloadText);
  const blob = await rawBlob(bytes);
  const mime = options.mime ?? 'image/png';
  const key = await canonicalBlobKey(bytes);
  if (options.putR2 !== false) {
    await environment.ALTERAN_BLOBS.put(key, blobBody(bytes), {
      httpMetadata: { contentType: mime },
    });
  }
  await putBlobRef(environment, String(environment.PDS_DID), blob.cid, key, mime, blob.size, {
    publicEligible: false,
  });
  await updateBlobQuota(environment, String(environment.PDS_DID), blob.size, 1);
  if (options.ageMs !== undefined) {
    await environment.ALTERAN_DB.prepare(
      'UPDATE blob SET uploaded_at = ? WHERE did = ? AND cid = ?',
    ).bind(Date.now() - options.ageMs, environment.PDS_DID, blob.cid).run();
  }
  await environment.ALTERAN_DB.prepare(
    'INSERT INTO space_record_blob (did, blob_cid, record_uri, blob_key, space) VALUES (?, ?, ?, ?, ?)',
  ).bind(environment.PDS_DID, blob.cid, SPACE_RECORD_URI, key, SPACE_URI).run();
  return { bytes, blob, key, mime };
}

async function uploadBytes(
  environment: Awaited<ReturnType<typeof makeEnv>>,
  bytes: Uint8Array,
  contentType = 'image/png',
) {
  return UploadBlob.POST(
    apiContext(
      environment,
      new Request('https://pds.example/xrpc/com.atproto.repo.uploadBlob', {
        method: 'POST',
        headers: { 'content-type': contentType, ...(await authHeader(environment)) },
        body: blobBody(bytes),
      }),
    ),
  );
}

describe('space schema, dual-table blob isolation, and tombstones', () => {
  it('applies migration cleanly in Miniflare D1 with all space tables, indexes, and rate_limit', async () => {
    const environment = await makeEnv();
    const tablesResult = await environment.ALTERAN_DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table'",
    ).all<{ name: string }>();
    const tableNames = new Set((tablesResult.results ?? []).map((row: { name: string }) => row.name));
    for (const tableName of [
      'space', 'space_policy', 'memberspace_member', 'space_repo', 'space_record',
      'space_record_blob', 'space_record_oplog', 'space_writer', 'space_notify_registration',
      'space_notification_retry', 'space_syncer_notification_retry', 'space_notification_lease',
      'revoked_space_credential', 'lexicon_cache', 'replay_nonce', 'space_import_staging',
      'space_import_blob_staging', 'blob_tombstone', 'rate_limit',
    ]) {
      expect(tableNames.has(tableName)).toBe(true);
    }

    const indexesResult = await environment.ALTERAN_DB.prepare(
      "SELECT name FROM sqlite_master WHERE type = 'index'",
    ).all<{ name: string }>();
    const indexNames = new Set((indexesResult.results ?? []).map((row: { name: string }) => row.name));
    for (const indexName of [
      'space_deleted_type_uri_idx', 'space_record_path_unique', 'space_record_blob_record_idx',
      'space_record_blob_space_cid_idx', 'space_record_blob_did_key_idx', 'space_writer_space_rev_idx',
      'space_notification_retry_at_idx', 'space_syncer_notification_retry_at_idx',
      'revoked_space_credential_expires_at_idx', 'replay_nonce_expires_at_idx',
      'space_import_staging_created_idx', 'blob_tombstone_deleted_at_idx', 'rate_limit_window_start_idx',
    ]) {
      expect(indexNames.has(indexName)).toBe(true);
    }

    const blobColumns = await environment.ALTERAN_DB.prepare(
      'PRAGMA table_info(blob)',
    ).all<{ name: string; dflt_value: string | null }>();
    const publicEligibleColumn = (blobColumns.results ?? []).find(
      (column: { name: string; dflt_value: string | null }) => column.name === 'public_eligible',
    );
    expect(publicEligibleColumn?.dflt_value).toBe('1');

    const leaseRow = await environment.ALTERAN_DB.prepare(
      'SELECT id, owner, expires_at FROM space_notification_lease WHERE id = 1',
    ).first<{ id: number; owner: string; expires_at: number }>();
    expect(leaseRow).toEqual({ id: 1, owner: '', expires_at: 0 });
  });

  it('preserves space-only blobs across sweep, deleteUnreferencedBlobKeys, deleteUnreferencedBlobRef, uploadBlob, and debug GC', async () => {
    const environment = await makeEnv({ PDS_HOSTNAME: 'localhost:4321' });
    // Omit R2 object so head() returns null and any missing space_record_blob
    // check would immediately delete the aged metadata row.
    const { blob, key } = await seedSpaceOnlyBlob(environment, 'space-referenced-blob', {
      ageMs: 2 * 60 * 60 * 1000,
      putR2: false,
    });

    expect(await listOrphanBlobRefs(environment, { did: String(environment.PDS_DID) })).toEqual([]);
    expect(await deleteUnreferencedBlobKeys(environment, [{ did: String(environment.PDS_DID), key }])).toBe(0);
    expect(await sweepEligibleUnreferencedBlobKeys(environment, { did: String(environment.PDS_DID) })).toBe(0);
    await deleteUnreferencedBlobRef(environment, String(environment.PDS_DID), blob.cid);

    const debugResponse = await DebugGcBlobs.POST(
      apiContext(environment, new Request('http://localhost:4321/debug/gc/blobs', { method: 'POST' })),
    );
    expect(debugResponse.status).toBe(200);
    expect(await json(debugResponse)).toEqual({ deleted: 0 });

    const uploadResponse = await uploadBytes(environment, new TextEncoder().encode('trigger upload sweep'));
    expect(uploadResponse.status).toBe(200);

    const remaining = await environment.ALTERAN_DB.prepare(
      'SELECT cid, public_eligible FROM blob WHERE did = ? AND cid = ?',
    ).bind(environment.PDS_DID, blob.cid).first<{ cid: string; public_eligible: number }>();
    expect(remaining).toEqual({ cid: blob.cid, public_eligible: 0 });
    expect(
      await environment.ALTERAN_DB.prepare('SELECT key FROM blob_tombstone WHERE key = ?').bind(key).first(),
    ).toBeNull();
  });

  it('enforces tombstone grace period and purges R2 safely once eligible', async () => {
    const environment = await makeEnv();
    const { blob, key } = await seedSpaceOnlyBlob(environment, 'tombstoned-space-blob');

    await environment.ALTERAN_DB.prepare(
      'DELETE FROM space_record_blob WHERE did = ? AND blob_cid = ?',
    ).bind(environment.PDS_DID, blob.cid).run();
    await deleteUnreferencedBlobRef(environment, String(environment.PDS_DID), blob.cid);

    const tombstone = await environment.ALTERAN_DB.prepare(
      'SELECT key, deleted_at FROM blob_tombstone WHERE key = ?',
    ).bind(key).first<{ key: string; deleted_at: number }>();
    expect(tombstone?.key).toBe(key);

    // Default 60s grace period protects freshly-tombstoned objects from concurrent upload races.
    expect(await purgeTombstonedBlobsFromR2(environment, 50)).toBe(0);
    expect(await environment.ALTERAN_BLOBS.head(key)).not.toBeNull();

    const purged = await purgeTombstonedBlobsFromR2(environment, {
      limit: 50,
      now: (tombstone?.deleted_at ?? Date.now()) + 120_000,
    });
    expect(purged).toBe(1);
    expect(await environment.ALTERAN_BLOBS.head(key)).toBeNull();
    expect(
      await environment.ALTERAN_DB.prepare('SELECT key FROM blob_tombstone WHERE key = ?').bind(key).first(),
    ).toBeNull();
  });

  it('clears tombstones atomically on re-upload, forces R2 put, and deletes superseded tombstones without starving queue', async () => {
    const environment = await makeEnv();
    const { bytes, blob, key } = await seedSpaceOnlyBlob(environment, 'resurrect-reupload');
    await environment.ALTERAN_DB.prepare(
      'DELETE FROM space_record_blob WHERE did = ? AND blob_cid = ?',
    ).bind(environment.PDS_DID, blob.cid).run();
    await deleteUnreferencedBlobRef(environment, String(environment.PDS_DID), blob.cid);
    expect(
      await environment.ALTERAN_DB.prepare('SELECT key FROM blob_tombstone WHERE key = ?').bind(key).first(),
    ).not.toBeNull();

    let putCalls = 0;
    const originalPut = environment.ALTERAN_BLOBS.put.bind(environment.ALTERAN_BLOBS);
    const wrappedBlobs = Object.create(environment.ALTERAN_BLOBS);
    wrappedBlobs.put = (...argumentsList: Parameters<typeof originalPut>) => {
      putCalls++;
      return originalPut(...argumentsList);
    };

    // Re-uploading the exact bytes clears blob_tombstone and forces R2.put even though R2 still has the old object.
    const reuploaded = await uploadBytes({ ...environment, ALTERAN_BLOBS: wrappedBlobs }, bytes, 'image/png');
    expect(reuploaded.status).toBe(200);
    expect(putCalls).toBe(1);
    expect(
      await environment.ALTERAN_DB.prepare('SELECT key FROM blob_tombstone WHERE key = ?').bind(key).first(),
    ).toBeNull();

    // Superseded tombstone (object.uploaded > deleted_at) is deleted instead of pinning the queue head.
    const newerBytes = new TextEncoder().encode('newer-r2-object');
    const newerKey = await canonicalBlobKey(newerBytes);
    await environment.ALTERAN_BLOBS.put(newerKey, blobBody(newerBytes), { httpMetadata: { contentType: 'image/png' } });
    const staleBytes = new TextEncoder().encode('ready-to-purge-after-superseded');
    const staleKey = await canonicalBlobKey(staleBytes);
    await environment.ALTERAN_BLOBS.put(staleKey, blobBody(staleBytes), { httpMetadata: { contentType: 'image/png' } });

    const pastDeletedAt = Date.now() - 120_000;
    const eligibleDeletedAt = Date.now() + 1_000;
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare('INSERT INTO blob_tombstone (key, deleted_at) VALUES (?, ?)').bind(newerKey, pastDeletedAt),
      environment.ALTERAN_DB.prepare('INSERT INTO blob_tombstone (key, deleted_at) VALUES (?, ?)').bind(staleKey, eligibleDeletedAt),
    ]);

    expect(
      await purgeTombstonedBlobsFromR2(environment, { limit: 10, now: eligibleDeletedAt + 120_000 }),
    ).toBe(1);
    expect(await environment.ALTERAN_BLOBS.head(newerKey)).not.toBeNull();
    expect(await environment.ALTERAN_BLOBS.head(staleKey)).toBeNull();
    const remainingTombstones = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM blob_tombstone',
    ).first<{ count: number }>();
    expect(remainingTombstones?.count).toBe(0);
  });

  it('blocks private space blobs until re-uploaded, reconciles MIME without oracle, and attaches returned blob in createRecord', async () => {
    const environment = await makeEnv();
    const { bytes, blob, key } = await seedSpaceOnlyBlob(environment, 'private-space-secret-bytes', { mime: 'image/png' });

    const blockedWrite = await callRoute(CreateRecord, environment, {
      repo: environment.PDS_DID,
      collection: 'app.bsky.feed.post',
      rkey: '3jzfcijpj2z2c',
      record: postRecord('attempt exfil', {
        embed: { $type: 'app.bsky.embed.images', images: [{ image: blob.object, alt: '' }] },
      }),
    });
    expect(blockedWrite.status).toBe(400);
    expect((await json(blockedWrite)).error).toBe('BlobNotFound');
    await expect(bumpRoot(environment, undefined, undefined, { requiredBlobKeys: [key] })).rejects.toThrow(
      RepoBlobNotFoundError,
    );

    // If R2 put fails during duplicate upload of a private blob with missing object, public_eligible stays 0.
    const missingR2 = await seedSpaceOnlyBlob(environment, 'private-missing-r2', { mime: 'image/png', putR2: false });
    const failingBlobs = Object.create(environment.ALTERAN_BLOBS);
    failingBlobs.put = () => Promise.reject(new Error('R2 write failed'));
    const failedUpload = await uploadBytes(
      { ...environment, ALTERAN_BLOBS: failingBlobs },
      missingR2.bytes,
      'image/jpeg',
    );
    expect(failedUpload.status).toBe(500);
    const untouchedRow = await environment.ALTERAN_DB.prepare(
      'SELECT public_eligible, mime FROM blob WHERE did = ? AND cid = ?',
    ).bind(environment.PDS_DID, missingR2.blob.cid).first<{ public_eligible: number; mime: string }>();
    expect(untouchedRow).toEqual({ public_eligible: 0, mime: 'image/png' });

    // Re-uploading raw bytes with image/jpeg reconciles MIME and lets CreateRecord attach the returned blob directly.
    const reupload = await uploadBytes(environment, bytes, 'image/jpeg');
    expect(reupload.status).toBe(200);
    const reuploadBody = await json(reupload);
    expect(reuploadBody).toEqual({
      blob: { $type: 'blob', ref: { $link: blob.cid }, mimeType: 'image/jpeg', size: blob.size },
    });

    const allowedWrite = await callRoute(CreateRecord, environment, {
      repo: environment.PDS_DID,
      collection: 'app.bsky.feed.post',
      rkey: '3jzfcijpj2z2d',
      record: postRecord('valid after reupload', {
        embed: { $type: 'app.bsky.embed.images', images: [{ image: reuploadBody.blob, alt: '' }] },
      }),
    });
    expect(allowedWrite.status).toBe(200);

    // registerBlobRefWithQuota honors monotonic publicEligible on duplicate hit too.
    const privateDup = await seedSpaceOnlyBlob(environment, 'register-quota-dup', { mime: 'image/png' });
    const promoted = await registerBlobRefWithQuota(
      environment,
      String(environment.PDS_DID),
      privateDup.blob.cid,
      privateDup.key,
      'image/webp',
      privateDup.blob.size,
      { publicEligible: true },
    );
    expect(promoted.tag).toBe('alreadyExists');
    if (promoted.tag === 'alreadyExists') {
      expect(promoted.blob.publicEligible).toBe(1);
      expect(promoted.blob.mime).toBe('image/webp');
    }
  });

  it('hides private space-only blobs from listMissingBlobs, sync.getBlob, and sync.listBlobs and masks 500 errors', async () => {
    const environment = await makeEnv();
    const { blob } = await seedSpaceOnlyBlob(environment, 'hidden-from-public-sync');
    const recordUri = `at://${environment.PDS_DID}/app.bsky.feed.post/3jzfcijpj2z2e`;
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO record (uri, did, cid, json, created_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(
      recordUri,
      environment.PDS_DID,
      'bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku',
      JSON.stringify(postRecord('imported', {
        embed: { $type: 'app.bsky.embed.images', images: [{ image: blob.object, alt: '' }] },
      })),
      Date.now(),
    ).run();

    const missingResponse = await ListMissingBlobs.GET(
      apiGetContext(
        environment,
        new Request('https://pds.example/xrpc/com.atproto.repo.listMissingBlobs', {
          method: 'GET',
          headers: await authHeader(environment),
        }),
      ),
    );
    expect(missingResponse.status).toBe(200);
    expect(await json(missingResponse)).toEqual({ blobs: [{ cid: blob.cid, recordUri }] });

    const getBlobResponse = await callGetRoute(
      GetBlob,
      environment,
      `https://pds.example/xrpc/com.atproto.sync.getBlob?did=${environment.PDS_DID}&cid=${blob.cid}`,
    );
    expect(getBlobResponse.status).toBe(400);
    expect((await json(getBlobResponse)).error).toBe('BlobNotFound');

    const listBlobsResponse = await callGetRoute(
      ListBlobs,
      environment,
      `https://pds.example/xrpc/com.atproto.sync.listBlobs?did=${environment.PDS_DID}`,
    );
    expect(listBlobsResponse.status).toBe(200);
    expect(await json(listBlobsResponse)).toEqual({ cids: [] });

    const authHeaders = await authHeader(environment);
    const brokenDatabase = {
      ...environment.ALTERAN_DB,
      prepare: (sqlText: string) => {
        if (sqlText.includes('FROM blob')) throw new Error('sensitive-internal-d1-details');
        return environment.ALTERAN_DB.prepare(sqlText);
      },
    };
    const errorResponse = await ListMissingBlobs.GET(
      apiGetContext(
        { ...environment, ALTERAN_DB: brokenDatabase } as typeof environment,
        new Request('https://pds.example/xrpc/com.atproto.repo.listMissingBlobs', {
          method: 'GET',
          headers: authHeaders,
        }),
      ),
    );
    expect(errorResponse.status).toBe(500);
    expect(await json(errorResponse)).toEqual({
      error: 'InternalServerError',
      message: 'Failed to list missing blobs',
    });
  });

  it('allows uploadBlob when deactivated and rejects takendown, suspended, and deleted accounts', async () => {
    const environment = await makeEnv();
    await setAccountState(environment, String(environment.PDS_DID), { tag: 'deactivated' });
    expect((await uploadBytes(environment, new TextEncoder().encode('deactivated-migration-blob'))).status).toBe(200);

    for (const [tag, expectedError] of [
      ['takendown', 'AccountTakedown'],
      ['suspended', 'AccountSuspended'],
      ['deleted', 'AccountDeleted'],
    ] as const) {
      await setAccountState(environment, String(environment.PDS_DID), { tag });
      const rejected = await uploadBytes(environment, new TextEncoder().encode(`${tag}-blob`));
      expect(rejected.status).toBe(403);
      expect((await json(rejected)).error).toBe(expectedError);
    }
  });

  it('chunks large IN queries cleanly past D1 bound-parameter limits', async () => {
    const environment = await makeEnv();
    const cids = Array.from({ length: 120 }, (_, index) => `cid-${String(index).padStart(3, '0')}`);
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO record (uri, did, cid, json, created_at) VALUES (?, ?, ?, ?, ?)',
    ).bind(
      `at://${environment.PDS_DID}/app.bsky.feed.post/3jzfcijpj2z99`,
      environment.PDS_DID,
      cids[115],
      JSON.stringify(postRecord('chunked')),
      Date.now(),
    ).run();

    const foundRecords = await getRecordsByCids(environment, cids);
    expect(foundRecords).toHaveLength(1);
    expect(foundRecords[0]?.cid).toBe(cids[115]);

    const blobKeys: string[] = [];
    for (let index = 0; index < 90; index++) {
      const key = `blobs/by-cid/batch-key-${index}`;
      blobKeys.push(key);
      await putBlobRef(
        environment,
        String(environment.PDS_DID),
        `bafkreibatch${String(index).padStart(4, '0')}`,
        key,
        'image/png',
        4,
      );
    }

    const committed = await bumpRoot(environment, undefined, undefined, { requiredBlobKeys: blobKeys });
    expect(committed.commitCid).toBeTruthy();

    await environment.ALTERAN_DB.prepare(
      'UPDATE blob SET public_eligible = 0 WHERE did = ? AND key = ?',
    ).bind(environment.PDS_DID, blobKeys[89]).run();
    await expect(bumpRoot(environment, undefined, undefined, { requiredBlobKeys: blobKeys })).rejects.toThrow(
      RepoBlobNotFoundError,
    );
  });

  it('keeps freshly uploaded blobs private when already linked in space_record_blob without public usage', async () => {
    const environment = await makeEnv();
    const bytes = new TextEncoder().encode('migrated-import-before-upload-bytes');
    const blob = await rawBlob(bytes);
    const key = await canonicalBlobKey(bytes);

    await environment.ALTERAN_DB.prepare(
      'INSERT INTO space_record_blob (did, blob_cid, record_uri, blob_key, space) VALUES (?, ?, ?, ?, ?)',
    ).bind(environment.PDS_DID, blob.cid, SPACE_RECORD_URI, key, SPACE_URI).run();

    const firstUpload = await uploadBytes(environment, bytes, 'image/png');
    expect(firstUpload.status).toBe(200);
    const firstRow = await environment.ALTERAN_DB.prepare(
      'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
    ).bind(environment.PDS_DID, blob.cid).first<{ readonly public_eligible: number }>();
    expect(firstRow?.public_eligible).toBe(0);

    const blockedPublicWrite = await callRoute(CreateRecord, environment, {
      repo: environment.PDS_DID,
      collection: 'app.bsky.feed.post',
      rkey: '3jzfcijpj2z3a',
      record: postRecord('should stay private', {
        embed: { $type: 'app.bsky.embed.images', images: [{ image: blob.object, alt: '' }] },
      }),
    });
    expect(blockedPublicWrite.status).toBe(400);
    expect((await json(blockedPublicWrite)).error).toBe('BlobNotFound');

    const secondUpload = await uploadBytes(environment, bytes, 'image/png');
    expect(secondUpload.status).toBe(200);
    const promotedRow = await environment.ALTERAN_DB.prepare(
      'SELECT public_eligible FROM blob WHERE did = ? AND cid = ?',
    ).bind(environment.PDS_DID, blob.cid).first<{ readonly public_eligible: number }>();
    expect(promotedRow?.public_eligible).toBe(1);
  });
});
