import { eq, sql } from 'drizzle-orm';
import { getDb } from './client';
import { blob_ref, blob_quota } from './schema';
import type { Env } from '../env';

export type BlobKeyRef = {
  readonly did: string;
  readonly key: string;
};

export type BlobRefMetadata = {
  readonly did: string;
  readonly cid: string;
  readonly key: string;
  readonly mime: string;
  readonly size: number;
  readonly uploadedAt: number;
  readonly publicEligible: number;
};

export type BlobRegistrationResult =
  | { readonly tag: 'registered'; readonly blob: BlobRefMetadata }
  | { readonly tag: 'alreadyExists'; readonly blob: BlobRefMetadata }
  | { readonly tag: 'quotaExceeded' };

export type PutBlobOptions = {
  readonly publicEligible?: boolean;
};

export type MarkBlobPublicEligibleOptions = { readonly preserveSpaceOnlyPrivate?: boolean };

export type PurgeTombstonedBlobsOptions = {
  readonly limit?: number;
  readonly gracePeriodMs?: number;
  readonly now?: number;
};

const DEFAULT_TOMBSTONE_GRACE_MS = 60_000;

export async function putBlobRef(
  environment: Env,
  did: string,
  cid: string,
  key: string,
  mime: string,
  size: number,
  options: PutBlobOptions = {},
): Promise<void> {
  const uploadedAt = Date.now();
  const publicEligible = options.publicEligible === false ? 0 : 1;
  // Clear any prior tombstone in the same D1 batch so a concurrent purge can
  // never observe the tombstone after this blob row becomes live again.
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `INSERT INTO blob (did, cid, key, mime, size, uploaded_at, public_eligible)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(did, cid) DO UPDATE SET
         key = excluded.key,
         mime = excluded.mime,
         size = excluded.size,
         uploaded_at = excluded.uploaded_at,
         public_eligible = CASE
           WHEN blob.public_eligible = 1 OR excluded.public_eligible = 1 THEN 1
           ELSE 0
         END`,
    ).bind(did, cid, key, mime, size, uploadedAt, publicEligible),
    environment.ALTERAN_DB.prepare(
      'DELETE FROM blob_tombstone WHERE key = ?',
    ).bind(key),
  ]);
}

export async function registerBlobRefWithQuota(
  environment: Env,
  did: string,
  cid: string,
  key: string,
  mime: string,
  size: number,
  options: PutBlobOptions = {},
): Promise<BlobRegistrationResult> {
  const promotePublic = options.publicEligible !== false;
  const publicEligible = promotePublic ? 1 : 0;
  const existing = await getBlobRef(environment, did, cid);
  if (existing) {
    const uploadedAt = Date.now();
    await environment.ALTERAN_DB.batch([
      promotePublic
        ? promoteBlobPublicStatement(environment, did, cid, mime, uploadedAt)
        : environment.ALTERAN_DB.prepare(
          'UPDATE blob SET uploaded_at = ? WHERE did = ? AND cid = ?',
        ).bind(uploadedAt, did, cid),
      environment.ALTERAN_DB.prepare(
        'DELETE FROM blob_tombstone WHERE key = ?',
      ).bind(existing.key),
      environment.ALTERAN_DB.prepare(
        'UPDATE blob_quota SET updated_at = ? WHERE did = ?',
      ).bind(uploadedAt, did),
    ]);
    const refreshed = await getBlobRef(environment, did, cid);
    return {
      tag: 'alreadyExists',
      blob: refreshed ?? { ...existing, uploadedAt },
    };
  }

  const quotaBytes = parseInt(environment.PDS_BLOB_QUOTA_BYTES || '10737418240', 10);
  const maxBytes = Number.isFinite(quotaBytes) && quotaBytes > 0 ? quotaBytes : 10737418240;
  const uploadedAt = Date.now();
  const results = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      'INSERT OR IGNORE INTO blob_quota (did, total_bytes, blob_count, updated_at) VALUES (?, 0, 0, ?)',
    ).bind(did, uploadedAt),
    environment.ALTERAN_DB.prepare(
      'UPDATE blob_quota SET updated_at = ? WHERE did = ?',
    ).bind(uploadedAt, did),
    environment.ALTERAN_DB.prepare(
      `INSERT OR IGNORE INTO blob (did, cid, key, mime, size, uploaded_at, public_eligible)
       SELECT ?, ?, ?, ?, ?, ?, ?
       FROM blob_quota
       WHERE did = ? AND total_bytes + ? <= ?`,
    ).bind(did, cid, key, mime, size, uploadedAt, publicEligible, did, size, maxBytes),
    environment.ALTERAN_DB.prepare(
      'DELETE FROM blob_tombstone WHERE key = ? AND EXISTS (SELECT 1 FROM blob WHERE key = ?)',
    ).bind(key, key),
    recomputeQuotaStatement(environment, did),
  ]);

  const inserted = changedRows(results[2]) === 1;
  if (!inserted && promotePublic) {
    // Handle concurrent insert race: promote public_eligible monotonically if
    // the row already existed as private (public_eligible = 0).
    await promoteBlobPublicStatement(environment, did, cid, mime, uploadedAt).run();
  }
  const blob = await getBlobRef(environment, did, cid);
  if (blob && inserted) return { tag: 'registered', blob };
  if (blob) return { tag: 'alreadyExists', blob };
  return { tag: 'quotaExceeded' };
}

export async function markBlobPublicEligible(
  environment: Env,
  did: string,
  cid: string,
  mime?: string,
  options: MarkBlobPublicEligibleOptions = {},
): Promise<void> {
  await promoteBlobPublicStatement(
    environment,
    did,
    cid,
    mime ?? null,
    undefined,
    options.preserveSpaceOnlyPrivate === true,
  ).run();
}

export async function getRecordBlobKeys(
  environment: Env,
  did: string,
  uri: string,
): Promise<string[]> {
  const result = await environment.ALTERAN_DB.prepare(
    'SELECT key FROM blob_usage WHERE did = ? AND record_uri = ?',
  ).bind(did, uri).all<{ key: string }>();
  return result.results?.map((row: { key: string }) => row.key) ?? [];
}

// Strictly scoped to public repo usage (blob_usage) so sync.getBlob never
// exposes blobs referenced exclusively by private spaces.
export async function blobKeyHasUsage(
  environment: Env,
  did: string,
  key: string,
): Promise<boolean> {
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT 1 FROM blob_usage WHERE did = ? AND key = ? LIMIT 1',
  ).bind(did, key).first();
  return row !== null;
}

export async function deleteUnreferencedBlobKeys(
  environment: Env,
  refs: readonly BlobKeyRef[],
): Promise<number> {
  let deleted = 0;
  for (const { did, key } of uniqueBlobKeyRefs(refs)) {
    const blob = await environment.ALTERAN_DB.prepare(
      'SELECT 1 FROM blob WHERE did = ? AND key = ? LIMIT 1',
    ).bind(did, key).first();
    if (!blob) continue;

    const cutoff = blobDeletionCutoff();
    const object = await environment.ALTERAN_BLOBS.head(key);
    if (object && !uploadedBeforeCutoff(object, cutoff)) continue;

    const deletedAt = Date.now();
    const [deletion] = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        `DELETE FROM blob
         WHERE did = ?
           AND key = ?
           AND uploaded_at <= ?
           AND NOT EXISTS (SELECT 1 FROM blob_usage WHERE did = ? AND key = ?)
           AND NOT EXISTS (SELECT 1 FROM space_record_blob sb WHERE sb.did = blob.did AND sb.blob_key = blob.key)`,
      ).bind(did, key, cutoff, did, key),
      insertBlobTombstoneStatement(environment, key, deletedAt),
      recomputeQuotaStatement(environment, did),
    ]);
    if (changedRows(deletion) !== 1) continue;
    deleted++;
  }
  return deleted;
}

export async function sweepEligibleUnreferencedBlobKeys(
  environment: Env,
  options: { readonly did?: string; readonly limit?: number } = {},
): Promise<number> {
  return deleteUnreferencedBlobKeys(
    environment,
    await listOrphanBlobRefs(environment, { did: options.did, limit: options.limit ?? 100 }),
  );
}

export async function listOrphanBlobKeys(environment: Env): Promise<string[]> {
  return (await listOrphanBlobRefs(environment)).map((ref) => ref.key);
}

export async function listOrphanBlobRefs(
  environment: Env,
  options: { readonly did?: string; readonly limit?: number } = {},
): Promise<BlobKeyRef[]> {
  const limit = Math.max(1, Math.min(options.limit ?? 100, 1000));
  const cutoff = blobDeletionCutoff();
  const result = options.did
    ? await environment.ALTERAN_DB.prepare(
      `SELECT did, key
       FROM blob b
       WHERE b.did = ?
         AND b.uploaded_at <= ?
         AND NOT EXISTS (SELECT 1 FROM blob_usage u WHERE u.did = b.did AND u.key = b.key)
         AND NOT EXISTS (SELECT 1 FROM space_record_blob sb WHERE sb.did = b.did AND sb.blob_key = b.key)
       ORDER BY b.uploaded_at, b.did, b.key
       LIMIT ?`,
    ).bind(options.did, cutoff, limit).all<BlobKeyRef>()
    : await environment.ALTERAN_DB.prepare(
      `SELECT did, key
       FROM blob b
       WHERE b.uploaded_at <= ?
         AND NOT EXISTS (SELECT 1 FROM blob_usage u WHERE u.did = b.did AND u.key = b.key)
         AND NOT EXISTS (SELECT 1 FROM space_record_blob sb WHERE sb.did = b.did AND sb.blob_key = b.key)
       ORDER BY b.uploaded_at, b.did, b.key
       LIMIT ?`,
    ).bind(cutoff, limit).all<BlobKeyRef>();
  return result.results ?? [];
}

export async function deleteBlobByKey(environment: Env, key: string): Promise<void> {
  const database = getDb(environment);
  await database.delete(blob_ref).where(eq(blob_ref.key, key)).run();
}

export async function getBlobQuota(environment: Env, did: string) {
  const database = getDb(environment);
  const quota = await database.select().from(blob_quota).where(eq(blob_quota.did, did)).get();
  return quota ?? { did, total_bytes: 0, blob_count: 0, updated_at: Date.now() };
}

export async function updateBlobQuota(
  environment: Env,
  did: string,
  bytesAdded: number,
  countAdded: number,
): Promise<void> {
  const database = getDb(environment);
  const current = await getBlobQuota(environment, did);
  const newTotalBytes = Math.max(0, current.total_bytes + bytesAdded);
  const newBlobCount = Math.max(0, current.blob_count + countAdded);
  await database
    .insert(blob_quota)
    .values({ did, total_bytes: newTotalBytes, blob_count: newBlobCount, updated_at: Date.now() })
    .onConflictDoUpdate({
      target: blob_quota.did,
      set: {
        total_bytes: sql.raw(`excluded.${blob_quota.total_bytes.name}`),
        blob_count: sql.raw(`excluded.${blob_quota.blob_count.name}`),
        updated_at: sql.raw(`excluded.${blob_quota.updated_at.name}`),
      },
    });
}

export async function checkBlobQuota(
  environment: Env,
  did: string,
  additionalBytes: number,
): Promise<boolean> {
  const quota = await getBlobQuota(environment, did);
  const maxBytes = parseInt(environment.PDS_BLOB_QUOTA_BYTES || '10737418240', 10);
  return quota.total_bytes + additionalBytes <= maxBytes;
}

export async function deleteUnreferencedBlobRef(
  environment: Env,
  did: string,
  cid: string,
): Promise<void> {
  const existing = await getBlobRef(environment, did, cid);
  if (!existing) return;

  const deletedAt = Date.now();
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `DELETE FROM blob
       WHERE did = ?
         AND cid = ?
         AND NOT EXISTS (SELECT 1 FROM blob_usage u WHERE u.did = blob.did AND u.key = blob.key)
         AND NOT EXISTS (SELECT 1 FROM space_record_blob sb WHERE sb.did = blob.did AND sb.blob_key = blob.key)`,
    ).bind(did, cid),
    insertBlobTombstoneStatement(environment, existing.key, deletedAt),
    recomputeQuotaStatement(environment, did),
  ]);
}

export async function purgeTombstonedBlobsFromR2(
  environment: Env,
  limitOrOptions: number | PurgeTombstonedBlobsOptions = {},
): Promise<number> {
  const options = typeof limitOrOptions === 'number'
    ? { limit: limitOrOptions }
    : limitOrOptions;
  const clampedLimit = Math.max(1, Math.min(Math.floor(options.limit ?? 100), 1000));
  const gracePeriodMs = Math.max(0, Math.floor(options.gracePeriodMs ?? DEFAULT_TOMBSTONE_GRACE_MS));
  const now = options.now ?? Date.now();
  const eligibleCutoff = now - gracePeriodMs;

  const tombstones = await environment.ALTERAN_DB.prepare(
    `SELECT key, deleted_at AS deletedAt
     FROM blob_tombstone
     WHERE deleted_at <= ?
     ORDER BY deleted_at, key
     LIMIT ?`,
  ).bind(eligibleCutoff, clampedLimit).all<{ key: string; deletedAt: number }>();

  let purged = 0;
  for (const tombstone of tombstones.results ?? []) {
    const activeBlob = await environment.ALTERAN_DB.prepare(
      'SELECT 1 FROM blob WHERE key = ? LIMIT 1',
    ).bind(tombstone.key).first();
    if (activeBlob) {
      await deleteTombstoneRow(environment, tombstone.key, tombstone.deletedAt, true);
      continue;
    }

    const object = await environment.ALTERAN_BLOBS.head(tombstone.key);
    if (!object) {
      await deleteTombstoneRow(environment, tombstone.key, tombstone.deletedAt, false);
      continue;
    }
    if (!uploadedBeforeCutoff(object, tombstone.deletedAt)) {
      // Object was written after this tombstone was recorded; remove the
      // superseded tombstone so it cannot pin the head of the purge queue.
      await deleteTombstoneRow(environment, tombstone.key, tombstone.deletedAt, false);
      continue;
    }

    // Re-check D1 immediately before R2 delete so a concurrent re-upload that
    // landed while head() was in flight never loses its object.
    const resurrectedBlob = await environment.ALTERAN_DB.prepare(
      'SELECT 1 FROM blob WHERE key = ? LIMIT 1',
    ).bind(tombstone.key).first();
    if (resurrectedBlob) {
      await deleteTombstoneRow(environment, tombstone.key, tombstone.deletedAt, true);
      continue;
    }

    await environment.ALTERAN_BLOBS.delete(tombstone.key);
    await deleteTombstoneRow(environment, tombstone.key, tombstone.deletedAt, false);
    purged++;
  }
  return purged;
}

function deleteTombstoneRow(
  environment: Env,
  key: string,
  deletedAt: number,
  requireLiveBlob: boolean,
) {
  if (requireLiveBlob) {
    return environment.ALTERAN_DB.prepare(
      'DELETE FROM blob_tombstone WHERE key = ? AND deleted_at = ? AND EXISTS (SELECT 1 FROM blob WHERE key = ?)',
    ).bind(key, deletedAt, key).run();
  }
  return environment.ALTERAN_DB.prepare(
    'DELETE FROM blob_tombstone WHERE key = ? AND deleted_at = ?',
  ).bind(key, deletedAt).run();
}

function promoteBlobPublicStatement(
  environment: Env,
  did: string,
  cid: string,
  mime: string | null,
  uploadedAt?: number,
  preserveSpaceOnlyPrivate = false,
) {
  // Reconcile stored MIME on 0 -> 1 public promotion (or when unreferenced by
  // any public record) so duplicate uploads of unsniffable private space blobs
  // attach cleanly to public records without acting as a MIME oracle.
  const uploadedClause = uploadedAt !== undefined ? ', uploaded_at = ?' : '';
  const publicEligibleSql = preserveSpaceOnlyPrivate
    ? 'CASE WHEN EXISTS (SELECT 1 FROM space_record_blob sb WHERE sb.did = blob.did AND sb.blob_cid = blob.cid) AND NOT EXISTS (SELECT 1 FROM blob_usage u WHERE u.did = blob.did AND u.cid = blob.cid) THEN 0 ELSE 1 END'
    : '1';
  const bindings: Array<string | number | null> = [mime, mime];
  if (uploadedAt !== undefined) bindings.push(uploadedAt);
  bindings.push(did, cid);
  return environment.ALTERAN_DB.prepare(
    `UPDATE blob
     SET public_eligible = ${publicEligibleSql},
         mime = CASE
           WHEN ? IS NOT NULL
             AND (public_eligible = 0 OR NOT EXISTS (SELECT 1 FROM blob_usage u WHERE u.did = blob.did AND u.key = blob.key))
           THEN ?
           ELSE mime
         END${uploadedClause}
     WHERE did = ? AND cid = ?`,
  ).bind(...bindings);
}

function insertBlobTombstoneStatement(environment: Env, key: string, deletedAt: number) {
  return environment.ALTERAN_DB.prepare(
    `INSERT OR IGNORE INTO blob_tombstone (key, deleted_at)
     SELECT ?, ?
     WHERE NOT EXISTS (SELECT 1 FROM blob WHERE key = ?)`,
  ).bind(key, deletedAt, key);
}

function uniqueBlobKeyRefs(refs: readonly BlobKeyRef[]): BlobKeyRef[] {
  const seen = new Set<string>();
  const unique: BlobKeyRef[] = [];
  for (const ref of refs) {
    const id = `${ref.did}\0${ref.key}`;
    if (seen.has(id)) continue;
    seen.add(id);
    unique.push(ref);
  }
  return unique;
}

function blobDeletionCutoff(): number {
  return Date.now() - 60 * 60 * 1000;
}

function changedRows(result: unknown): number {
  const meta = (result as { meta?: Record<string, unknown> } | undefined)?.meta;
  const changes = meta?.changes ?? meta?.rows_written ?? meta?.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}

function recomputeQuotaStatement(environment: Env, did: string) {
  return environment.ALTERAN_DB.prepare(
    `UPDATE blob_quota
     SET total_bytes = (SELECT COALESCE(SUM(size), 0) FROM blob WHERE did = ?),
         blob_count = (SELECT COUNT(*) FROM blob WHERE did = ?),
         updated_at = ?
     WHERE did = ?`,
  ).bind(did, did, Date.now(), did);
}

async function getBlobRef(
  environment: Env,
  did: string,
  cid: string,
): Promise<BlobRefMetadata | null> {
  const row = await environment.ALTERAN_DB.prepare(
    `SELECT did, cid, key, mime, size, uploaded_at AS uploadedAt, public_eligible AS publicEligible
     FROM blob
     WHERE did = ? AND cid = ?
     LIMIT 1`,
  ).bind(did, cid).first<BlobRefMetadata>();
  return row ?? null;
}

function uploadedBeforeCutoff(
  object: { readonly uploaded?: Date | string | number },
  cutoff: number,
): boolean {
  const uploaded = object.uploaded;
  if (uploaded instanceof Date) return uploaded.getTime() <= cutoff;
  if (typeof uploaded === 'string' || typeof uploaded === 'number') {
    const timestamp = new Date(uploaded).getTime();
    return Number.isFinite(timestamp) && timestamp <= cutoff;
  }
  return false;
}
