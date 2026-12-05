import type { APIContext } from 'astro';
import { eq } from 'drizzle-orm';
import { getDb } from '../../db/client';
import { record } from '../../db/schema';
import { authErrorResponse, authenticateRequest, unauthorized } from '../../lib/auth';
import { canUseAppPasswordLevelAccess } from '../../lib/auth-scope';
import { extractBlobRefs } from '../../lib/blob-refs';
import { logger } from '../../lib/logger';
import { resolveSecret } from '../../lib/secrets';

export const prerender = false;

type MissingBlobEntry = {
  readonly cid: string;
  readonly recordUri: string;
};

/**
 * com.atproto.repo.listMissingBlobs
 *
 * Lists blob CIDs that are referenced in public records but not present as
 * publicly eligible blobs in blob storage. Used during migration to identify
 * which blobs need to be transferred without exposing private space-only blobs.
 */
export async function GET({ locals, request, url }: APIContext) {
  const { env } = locals;

  try {
    const auth = await authenticateRequest(request, env);
    if (!auth || !canUseAppPasswordLevelAccess(auth.access)) return unauthorized();
  } catch (error) {
    const handled = await authErrorResponse(env, error);
    if (handled) return handled;
    throw error;
  }

  try {
    const did = (await resolveSecret(env.PDS_DID)) ?? 'did:example:single-user';
    const parsedLimit = Number.parseInt(url.searchParams.get('limit') || '500', 10);
    const limit = Number.isInteger(parsedLimit)
      ? Math.max(1, Math.min(parsedLimit, 1000))
      : 500;
    const cursor = url.searchParams.get('cursor') || '';

    const database = getDb(env);

    const records = await database
      .select()
      .from(record)
      .where(eq(record.did, did))
      .all();

    // Only treat blobs that are publicly eligible (or already linked in
    // blob_usage) as present so non-space callers cannot probe private
    // space-only blobs.
    const existingBlobsResult = await env.ALTERAN_DB.prepare(
      `SELECT cid
       FROM blob b
       WHERE b.did = ?
         AND (
           b.public_eligible = 1
           OR EXISTS (
             SELECT 1 FROM blob_usage u WHERE u.did = b.did AND u.cid = b.cid
           )
         )`,
    )
      .bind(did)
      .all<{ cid: string }>();

    const existingBlobCids = new Set(
      (existingBlobsResult.results ?? []).map((row: { cid: string }) => row.cid),
    );

    const referencedBlobs = new Map<string, string>();
    for (const recordRow of records) {
      try {
        const data: unknown = JSON.parse(recordRow.json);
        const refs = extractBlobRefs(data);
        for (const cid of refs) {
          if (!referencedBlobs.has(cid)) {
            referencedBlobs.set(cid, recordRow.uri);
          }
        }
      } catch {
        // Skip malformed historical record JSON rows rather than failing migration discovery.
      }
    }

    const missingBlobs: MissingBlobEntry[] = [];
    for (const [cid, recordUri] of referencedBlobs) {
      if (!existingBlobCids.has(cid)) {
        if (!cursor || cid > cursor) {
          missingBlobs.push({ cid, recordUri });
        }
      }
    }

    missingBlobs.sort((left, right) => (left.cid < right.cid ? -1 : left.cid > right.cid ? 1 : 0));
    const page = missingBlobs.slice(0, limit);
    const nextCursor = page.length === limit ? page[page.length - 1]?.cid : undefined;

    return new Response(
      JSON.stringify({
        blobs: page,
        ...(nextCursor ? { cursor: nextCursor } : {}),
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  } catch (error) {
    logger.error('Failed to list missing blobs', error, {
      path: url.pathname,
      method: request.method,
    });
    return new Response(
      JSON.stringify({
        error: 'InternalServerError',
        message: 'Failed to list missing blobs',
      }),
      { status: 500, headers: { 'Content-Type': 'application/json' } },
    );
  }
}
