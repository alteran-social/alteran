import type { APIContext } from 'astro';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import {
  extractPdsLocals,
  isSpaceOwner,
  optionalQueryString,
  parseQueryLimit,
  requireQueryDid,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { listSpaceBlobs } from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);
    const limit = parseQueryLimit(url, { min: 1, max: 1000, defaultValue: 500 });
    const cursor = optionalQueryString(url, 'cursor');

    const auth = await authenticateSpaceRead(request, env, {
      spaceRef: spaceReference,
      repoDid,
      allowTakendown: true,
      signal: request.signal,
    });
    await assertSpaceRepoAvailability(env, repoDid, {
      isOwner: isSpaceOwner(auth, repoDid),
    });

    const result = await listSpaceBlobs(env, repoDid, spaceReference, {
      limit,
      cursor,
    });

    return spaceJsonResponse(
      {
        cids: result.cids,
        ...(result.cursor !== undefined ? { cursor: result.cursor } : {}),
      },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
