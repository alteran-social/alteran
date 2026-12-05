import type { APIContext } from 'astro';
import { InvalidRequest } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceAuthority,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import {
  emptyOkResponse,
  extractPdsLocals,
  readSpaceJsonBody,
} from '../../services/space/lifecycle/http-helpers';
import { updateHostedSpace } from '../../services/space/lifecycle/manager';

export const prerender = false;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });
    const body = await readSpaceJsonBody(request);
    const spaceReference = parseSpaceRef(body.space);

    if (body.policy === undefined) {
      throw new InvalidRequest('policy is required');
    }

    assertSpaceAuthority(principal, spaceReference, { manage: 'update' });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
    });
    if (rateLimitResponse !== null) {
      return rateLimitResponse;
    }

    await updateHostedSpace(env, {
      spaceReference,
      policy: body.policy,
      executionContext: cfContext,
    });

    return emptyOkResponse(requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
