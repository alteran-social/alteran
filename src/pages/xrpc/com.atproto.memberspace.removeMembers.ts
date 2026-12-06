import { type DidString, isValidDid } from '@atproto/syntax';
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
import {
  MAX_MEMBERS_PER_MUTATION,
  removeSpaceMembers,
} from '../../services/space/members/manager';

export const prerender = false;

function parseDidsArray(rawDids: unknown): readonly DidString[] {
  if (!Array.isArray(rawDids)) {
    throw new InvalidRequest('dids must be an array');
  }
  if (rawDids.length > MAX_MEMBERS_PER_MUTATION) {
    throw new InvalidRequest(
      `dids must contain at most ${MAX_MEMBERS_PER_MUTATION} entries`,
    );
  }

  const parsed: DidString[] = [];
  for (const entry of rawDids) {
    if (typeof entry !== 'string' || !isValidDid(entry)) {
      throw new InvalidRequest(`Invalid member DID: ${String(entry)}`);
    }
    parsed.push(entry);
  }
  return parsed;
}

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });
    const body = await readSpaceJsonBody(request);
    const spaceReference = parseSpaceRef(body.space);
    const dids = parseDidsArray(body.dids);

    assertSpaceAuthority(principal, spaceReference, { manage: 'update' });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: Math.max(1, dids.length),
    });
    if (rateLimitResponse !== null) {
      return rateLimitResponse;
    }

    await removeSpaceMembers(env, {
      spaceReference,
      dids,
      executionContext: cfContext,
    });

    return emptyOkResponse(requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
