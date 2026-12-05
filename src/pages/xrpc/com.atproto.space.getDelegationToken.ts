import type { APIContext } from 'astro';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { mintDelegationToken } from '../../lib/space/tokens';
import {
  extractPdsLocals,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });

    const spaceReference = requireQuerySpaceRef(url);
    assertSpacePermission(principal, spaceReference, { action: 'read' });

    const token = await mintDelegationToken(env, spaceReference, {
      issuerDid: principal.did,
    });

    return spaceJsonResponse({ token }, { requestId });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
