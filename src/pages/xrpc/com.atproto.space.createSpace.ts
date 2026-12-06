import {
  type RecordKeyString,
  SpaceRef,
  isValidNsid,
  isValidRecordKey,
} from '@atproto/syntax';
import type { APIContext } from 'astro';
import { InvalidRequest } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import {
  extractPdsLocals,
  jsonOkResponse,
  readSpaceJsonBody,
} from '../../services/space/lifecycle/http-helpers';
import { createHostedSpace } from '../../services/space/lifecycle/manager';
import { nextSpaceTid } from '../../services/space/writers/tid';

export const prerender = false;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });
    const body = await readSpaceJsonBody(request);

    if (typeof body.spaceType !== 'string' || !isValidNsid(body.spaceType)) {
      throw new InvalidRequest('spaceType must be a valid NSID');
    }

    let skey: RecordKeyString;
    if (body.skey === undefined) {
      skey = nextSpaceTid() as RecordKeyString;
    } else if (typeof body.skey === 'string' && isValidRecordKey(body.skey)) {
      skey = body.skey;
    } else {
      throw new InvalidRequest('skey must be a valid record key');
    }

    if (body.policy === undefined) {
      throw new InvalidRequest('policy is required');
    }

    const spaceReference = new SpaceRef(principal.did, body.spaceType, skey);
    assertSpacePermission(principal, spaceReference, { manage: 'create' });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
    });
    if (rateLimitResponse !== null) {
      return rateLimitResponse;
    }

    const created = await createHostedSpace(env, {
      authorityDid: principal.did,
      spaceType: body.spaceType,
      skey,
      policy: body.policy,
      executionContext: cfContext,
    });

    return jsonOkResponse({ space: created.space }, requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
