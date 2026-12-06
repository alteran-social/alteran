import { parseCid } from '@atproto/lex-data';
import type { APIContext } from 'astro';
import { RecordNotFound, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import {
  RECORD_MAC_PROFILE,
  buildRecordMacHeaders,
  prepareSpaceMac,
} from '../../lib/space/mac';
import { buildSpaceRecordUri } from '../../lib/space/uri';
import { lexValueToDagJson } from '../../services/space/records/dag-json';
import {
  extractPdsLocals,
  isSpaceOwner,
  requireQueryDid,
  requireQueryNsid,
  requireQueryRecordKey,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { getSpaceRecord } from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);
    const collection = requireQueryNsid(url);
    const rkey = requireQueryRecordKey(url);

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
      RECORD_MAC_PROFILE,
    );

    const uri = buildSpaceRecordUri(spaceReference, repoDid, collection, rkey);
    const record = await getSpaceRecord(env, uri);
    if (!record) {
      throw new RecordNotFound(`Could not locate record: ${uri}`);
    }

    const headers = buildRecordMacHeaders(
      uri,
      parseCid(record.cid, { flavor: 'cbor' }),
      mac,
    );

    return spaceJsonResponse(
      {
        uri,
        cid: record.cid,
        value: lexValueToDagJson(record.value),
      },
      { headers, requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
