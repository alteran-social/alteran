import { parseCidSafe } from '@atproto/lex-data';
import type { APIContext } from 'astro';
import { InvalidRequest } from '../../lib/errors';
import { BlobNotFound, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import {
  buildAbortableR2ResponseBody,
  extractPdsLocals,
  isSpaceOwner,
  requireQueryDid,
  requireQuerySpaceRef,
} from '../../services/space/records/http-helpers';
import { isBlobInSpace } from '../../services/space/records/read';

export const prerender = false;

type StoredBlobMetadataRow = {
  readonly key: string;
  readonly mime: string;
  readonly size: number;
};

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);
    const rawCid = url.searchParams.get('cid');
    if (rawCid === null) {
      throw new InvalidRequest('cid parameter is required');
    }
    const parsedCid = parseCidSafe(rawCid);
    if (parsedCid === null) {
      throw new InvalidRequest('cid must be a valid CID');
    }
    const cidString = parsedCid.toString();

    const auth = await authenticateSpaceRead(request, env, {
      spaceRef: spaceReference,
      repoDid,
      allowTakendown: true,
      signal: request.signal,
    });
    await assertSpaceRepoAvailability(env, repoDid, {
      isOwner: isSpaceOwner(auth, repoDid),
    });

    const inSpace = await isBlobInSpace(env, repoDid, spaceReference, cidString);
    if (!inSpace) {
      throw new BlobNotFound('Blob not found');
    }

    const blobMetadata = await env.ALTERAN_DB.prepare(
      'SELECT key, mime, size FROM blob WHERE did = ? AND cid = ? LIMIT 1',
    )
      .bind(repoDid, cidString)
      .first<StoredBlobMetadataRow>();
    if (!blobMetadata) {
      throw new BlobNotFound('Blob not found');
    }

    request.signal.throwIfAborted();
    const object = await env.ALTERAN_BLOBS.get(blobMetadata.key);
    if (!object || object.size !== Number(blobMetadata.size)) {
      throw new BlobNotFound('Blob not found');
    }

    // workers-types and DOM declare distinct ReadableStream types.
    const body = buildAbortableR2ResponseBody(
      object.body as unknown as ReadableStream<Uint8Array>,
      request.signal,
    );
    const headers = new Headers({
      'Content-Type': blobMetadata.mime || 'application/octet-stream',
      'Content-Length': String(blobMetadata.size),
      'X-Content-Type-Options': 'nosniff',
      'Content-Disposition': `attachment; filename="${cidString}"`,
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'private, no-store',
      Vary: 'Authorization',
    });
    if (requestId) {
      headers.set('X-Request-ID', requestId);
    }

    return new Response(body, { status: 200, headers });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
