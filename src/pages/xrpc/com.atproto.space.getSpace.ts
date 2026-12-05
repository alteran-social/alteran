import type { APIContext } from 'astro';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceAuthority,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import {
  extractPdsLocals,
  jsonOkResponse,
} from '../../services/space/lifecycle/http-helpers';
import { getHostedSpace } from '../../services/space/lifecycle/manager';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: false,
      checkDeactivated: false,
    });
    const spaceReference = parseSpaceRef(url.searchParams.get('space'));
    assertSpaceAuthority(principal, spaceReference, { action: 'read_self' });

    const result = await getHostedSpace(env, spaceReference);
    return jsonOkResponse(result, requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
