import type { APIContext } from 'astro';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import { lexValueToDagJson } from '../../services/space/records/dag-json';
import {
  extractPdsLocals,
  isSpaceOwner,
  optionalQueryNsid,
  optionalQueryString,
  parseQueryBoolean,
  parseQueryLimit,
  requireQueryDid,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { listSpaceRecords } from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);
    const collection = optionalQueryNsid(url, 'collection');
    const limit = parseQueryLimit(url, { min: 1, max: 1000, defaultValue: 50 });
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

    const result = await listSpaceRecords(env, repoDid, spaceReference, {
      limit,
      cursor,
      collection,
      excludeValues,
    });

    return spaceJsonResponse(
      {
        ...(result.cursor !== undefined ? { cursor: result.cursor } : {}),
        records: result.records.map((record) => ({
          collection: record.collection,
          rkey: record.rkey,
          cid: record.cid,
          ...(record.value !== undefined
            ? { value: lexValueToDagJson(record.value) }
            : {}),
        })),
      },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
