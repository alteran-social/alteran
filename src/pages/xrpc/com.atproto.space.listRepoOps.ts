import type { APIContext } from 'astro';
import { RepoNotFound, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import {
  COMMIT_MAC_PROFILE,
  buildCommitMacHeaders,
  prepareSpaceMac,
} from '../../lib/space/mac';
import {
  lexValueToDagJson,
  serializeSpaceCommitJson,
} from '../../services/space/records/dag-json';
import {
  extractPdsLocals,
  isSpaceOwner,
  optionalQueryString,
  optionalQueryTid,
  parseQueryBoolean,
  parseQueryLimit,
  requireQueryDid,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { listSpaceRepoOps } from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);
    const since = optionalQueryTid(url, 'since');
    const limit = parseQueryLimit(url, { min: 1, max: 1000, defaultValue: 100 });
    const cursor = optionalQueryString(url, 'cursor');
    const excludeValues = parseQueryBoolean(url, 'excludeValues', false);

    const auth = await authenticateSpaceRead(request, env, {
      spaceRef: spaceReference,
      repoDid,
      signal: request.signal,
    });
    await assertSpaceRepoAvailability(env, repoDid, {
      isOwner: isSpaceOwner(auth, repoDid),
    });

    const mac = await prepareSpaceMac(
      request,
      env,
      auth,
      repoDid,
      COMMIT_MAC_PROFILE,
    );

    const { ops, commit, cursor: nextCursor } = await listSpaceRepoOps(
      env,
      repoDid,
      spaceReference.toString(),
      {
        limit,
        since,
        cursor,
        excludeValues,
      },
    );
    if (!commit) {
      throw new RepoNotFound(
        `Could not find repo for space: ${spaceReference.toString()}`,
      );
    }

    return spaceJsonResponse(
      {
        ops: ops.map((op) => ({
          rev: op.rev,
          collection: op.collection,
          rkey: op.rkey,
          cid: op.cid,
          prev: op.prev,
          ...(op.value !== undefined ? { value: lexValueToDagJson(op.value) } : {}),
        })),
        ...(nextCursor !== undefined ? { cursor: nextCursor } : {}),
        commit: serializeSpaceCommitJson(commit),
      },
      { headers: buildCommitMacHeaders(commit, mac), requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
