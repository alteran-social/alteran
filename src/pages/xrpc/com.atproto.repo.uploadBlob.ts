import type { APIContext } from 'astro';
import type { Env } from '../../env';
import { PayloadTooLarge } from '../../lib/errors';
import {
  verifyResourceRequestHybrid,
  dpopResourceUnauthorized,
  handleResourceAuthError,
  scopeMissingResponse,
  type ResourceAuthContext,
} from '../../lib/oauth/resource';
import { canUploadBlob } from '../../lib/auth-scope';
import { verifyServiceAuth, isServiceAuthToken } from '../../lib/service-auth';
import { checkRate } from '../../lib/ratelimit';
import { sniffMime, baseMime, readBodyBounded, readStreamBounded } from '../../lib/util';
import {
  deleteUnreferencedBlobRef,
  getAccountState,
  markBlobPublicEligible,
  registerBlobRefWithQuota,
  sweepEligibleUnreferencedBlobKeys,
} from '../../db/dal';
import type { AccountState } from '../../lib/account-state';
import { resolveSecret } from '../../lib/secrets';
import { CID } from 'multiformats/cid';
import { sha256 } from 'multiformats/hashes/sha2';
import { jsonError } from '../../lib/repo-write-error';

export const prerender = false;

const UPLOAD_BLOB_LXM = 'com.atproto.repo.uploadBlob';

type UploadAuth =
  | { readonly tag: 'service' }
  | { readonly tag: 'user'; readonly auth: ResourceAuthContext };

export async function POST({ locals, request }: APIContext) {
  const { env } = locals;
  const did = await resolveSecret(env.PDS_DID);
  if (!did) {
    return jsonError('InternalServerError', 'PDS_DID is not configured', 500);
  }
  const uploadAuth = await authenticateUpload(env, request, did);
  if (uploadAuth instanceof Response) return uploadAuth;
  if (uploadAuth.tag === 'user' && uploadAuth.auth.did !== did) {
    return jsonError('InvalidRequest', 'authenticated user does not own this repo', 400);
  }

  // Inbound account/space migration uploads blobs while the account is
  // deactivated, so allow active and deactivated states while rejecting
  // takendown, suspended, and deleted accounts.
  const accountState = await getAccountState(env, did);
  const accountStateRejection = rejectDisallowedUploadAccountState(accountState);
  if (accountStateRejection) return accountStateRejection;

  const rateLimitResponse = await checkRate(env, request, 'blob', { key: did });
  if (rateLimitResponse) return rateLimitResponse;

  const encoding = uploadEncoding(request);
  if (!isSupportedUploadEncoding(encoding)) {
    return jsonError('InvalidRequest', `unsupported content-encoding: ${encoding}`, 400);
  }
  let bytes: Uint8Array;
  try {
    bytes = await readUploadBytes(request, maxBlobBytes(env), encoding);
  } catch (error) {
    if (error instanceof PayloadTooLarge) {
      return jsonError('PayloadTooLarge', 'blob exceeds maximum size', 413);
    }
    return jsonError('InvalidRequest', 'failed to read upload body', 400);
  }
  const buf = toArrayBuffer(bytes);
  const headerMime = baseMime(request.headers.get('content-type'));
  const sniffed = sniffMime(buf);
  const contentType = resolveUploadMime(headerMime, sniffed);
  if (uploadAuth.tag === 'user' && !canUploadBlob(uploadAuth.auth.access, contentType)) {
    return scopeMissingResponse();
  }

  // Skip MIME type validation during migration - accept all types
  // Uncomment to enforce: if (!isAllowedMime(env, contentType)) return new Response(JSON.stringify({ error: 'UnsupportedMediaType' }), { status: 415 });

  await sweepEligibleUnreferencedBlobKeys(env, { did, limit: 20 }).catch((error) => {
    console.warn('[uploadBlob] Failed to sweep dereferenced blobs:', error);
  });

  let registeredCid: string | undefined;
  try {
    const identity = await blobIdentity(env, buf);

    const registration = await registerBlobRefWithQuota(
      env,
      did,
      identity.cid,
      identity.key,
      contentType,
      identity.size,
      { publicEligible: false },
    );
    if (registration.tag === 'quotaExceeded') {
      return new Response(
        JSON.stringify({
          error: 'BlobQuotaExceeded',
          message: 'Blob storage quota exceeded',
        }),
        { status: 413, headers: { 'Content-Type': 'application/json' } },
      );
    }
    if (registration.tag === 'registered') registeredCid = identity.cid;

    // Force an R2 write on fresh registrations so object.uploaded strictly
    // advances past any prior blob_tombstone.deleted_at before public promotion.
    await ensureBlobObject(
      env,
      registration.blob.key,
      buf,
      contentType,
      identity.size,
      registration.tag === 'registered',
    );

    // Only promote public_eligible (and reconcile MIME on 0 -> 1 or unreferenced
    // blobs) once the R2 object is durably confirmed present. Keep freshly
    // uploaded and deactivated-account migration-retry space-only blobs private.
    await markBlobPublicEligible(env, did, identity.cid, contentType, {
      preserveSpaceOnlyPrivate:
        registration.tag === 'registered' || accountState?.tag === 'deactivated',
    });

    // Mirror upstream shape exactly; return the current upload's computed MIME
    // and size rather than echoing existing.mime so private space metadata is
    // never disclosed via duplicate-CID probing.
    const body = {
      blob: {
        $type: 'blob',
        ref: { $link: registration.blob.cid },
        mimeType: contentType,
        size: identity.size,
      },
    };
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    // Debug-only headers (safe for clients to ignore)
    headers['x-sniffed-mime'] = sniffed || '';
    headers['x-header-mime'] = headerMime;
    if (encoding) headers['x-upload-encoding'] = encoding;

    return new Response(JSON.stringify(body), { headers });
  } catch (error) {
    if (registeredCid) await deleteUnreferencedBlobRef(env, did, registeredCid).catch(() => undefined);
    if (error instanceof PayloadTooLarge) {
      return jsonError('PayloadTooLarge', 'blob exceeds maximum size', 413);
    }
    return new Response(JSON.stringify({ error: 'UploadFailed' }), { status: 500 });
  }
}

function rejectDisallowedUploadAccountState(
  accountState: AccountState | null,
): Response | null {
  if (accountState === null) return null;
  switch (accountState.tag) {
    case 'active':
    case 'deactivated':
      return null;
    case 'takendown':
      return jsonError('AccountTakedown', 'Account has been taken down.', 403);
    case 'suspended':
      return jsonError('AccountSuspended', 'Account is suspended.', 403);
    case 'deleted':
      return jsonError('AccountDeleted', 'Account has been deleted.', 403);
  }
}

async function authenticateUpload(env: Env, request: Request, did: string): Promise<UploadAuth | Response> {
  const authHeader = request.headers.get('authorization');
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;

  if (token && isServiceAuthToken(token)) {
    const serviceAuth = await verifyServiceAuth(env, request);
    if (!serviceAuth || serviceAuth.lxm !== UPLOAD_BLOB_LXM || serviceAuth.iss !== did) {
      return jsonError('InvalidToken', 'Invalid service auth token', 401);
    }
    return { tag: 'service' };
  }

  try {
    const auth = await verifyResourceRequestHybrid(env, request);
    if (!auth) return dpopResourceUnauthorized(env);
    return { tag: 'user', auth };
  } catch (error) {
    const handled = await handleResourceAuthError(env, error);
    if (handled) return handled;
    throw error;
  }
}

async function readUploadBytes(
  request: Request,
  maxBytes: number,
  encoding: string,
): Promise<Uint8Array> {
  if (!isCompressedEncoding(encoding)) {
    return readBodyBounded(request, maxBytes);
  }
  const decompressed = request.body?.pipeThrough(createDecompressionStream(encoding));
  return readStreamBounded(decompressed ?? null, maxBytes);
}

function uploadEncoding(request: Request): string {
  return (request.headers.get('content-encoding') || '').trim().toLowerCase();
}

function isCompressedEncoding(encoding: string): boolean {
  return encoding === 'gzip' || encoding === 'deflate' || encoding === 'deflate-raw';
}

function isSupportedUploadEncoding(encoding: string): boolean {
  return encoding === '' || isCompressedEncoding(encoding);
}

function resolveUploadMime(headerMime: string, sniffed: string | null): string {
  if (!sniffed) return headerMime;
  if (sniffed === 'video/webm' && (headerMime === 'audio/webm' || headerMime === 'video/webm')) {
    return headerMime;
  }
  if (sniffed === 'video/mp4' && (headerMime === 'audio/mp4' || headerMime === 'video/mp4')) {
    return headerMime;
  }
  return sniffed;
}

function createDecompressionStream(encoding: string): TransformStream<Uint8Array, Uint8Array> {
  const Decompression = globalThis.DecompressionStream as unknown as {
    new (format: string): TransformStream<Uint8Array, Uint8Array>;
  };
  return new Decompression(encoding);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

type BlobIdentity = {
  cid: string;
  key: string;
  size: number;
};

async function blobIdentity(env: Env, body: ArrayBuffer): Promise<BlobIdentity> {
  const size = body.byteLength;
  const limit = maxBlobBytes(env);
  if (size > limit) throw new PayloadTooLarge('blob exceeds maximum size');

  const digest = await sha256.digest(new Uint8Array(body));
  const cid = CID.createV1(0x55, digest);
  return {
    cid: cid.toString(),
    key: `blobs/by-cid/${base64Url(digest.digest)}`,
    size,
  };
}

async function ensureBlobObject(
  env: Env,
  key: string,
  body: ArrayBuffer,
  contentType: string,
  expectedSize: number,
  forcePut: boolean,
): Promise<void> {
  if (!forcePut) {
    const existing = await env.ALTERAN_BLOBS.head(key);
    if (existing?.size === expectedSize) return;
  }
  await env.ALTERAN_BLOBS.put(key, body, { httpMetadata: { contentType } });
}

function maxBlobBytes(env: Env, defaultMax = 5 * 1024 * 1024): number {
  const raw = env.PDS_MAX_BLOB_SIZE;
  const parsed = raw ? Number(raw) : defaultMax;
  return Number.isFinite(parsed) && parsed > 0 ? parsed : defaultMax;
}

function base64Url(bytes: Uint8Array): string {
  let value = '';
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
