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
  parseOptionalLimitParameter,
} from '../../services/space/lifecycle/http-helpers';
import { listSpaceMembers } from '../../services/space/members/manager';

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

    const limit = parseOptionalLimitParameter(
      url.searchParams.get('limit'),
      100,
      1,
      1000,
    );
    const cursor = url.searchParams.get('cursor') ?? undefined;
    const result = await listSpaceMembers(env, spaceReference, { limit, cursor });

    return jsonOkResponse(result, requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
