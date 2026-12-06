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
  isPlainJsonObject,
  readSpaceJsonBody,
} from '../../services/space/lifecycle/http-helpers';
import {
  MAX_MEMBERS_PER_MUTATION,
  putSpaceMembers,
} from '../../services/space/members/manager';
import type { SpaceMemberAccessEntry } from '../../services/space/policies/publish';

export const prerender = false;

function parseMembersArray(rawMembers: unknown): readonly SpaceMemberAccessEntry[] {
  if (!Array.isArray(rawMembers)) {
    throw new InvalidRequest('members must be an array');
  }
  if (rawMembers.length > MAX_MEMBERS_PER_MUTATION) {
    throw new InvalidRequest(
      `members must contain at most ${MAX_MEMBERS_PER_MUTATION} entries`,
    );
  }

  const parsed: SpaceMemberAccessEntry[] = [];
  for (const entry of rawMembers) {
    if (!isPlainJsonObject(entry)) {
      throw new InvalidRequest('Each member entry must be an object');
    }
    if (typeof entry.did !== 'string' || !isValidDid(entry.did)) {
      throw new InvalidRequest(`Invalid member DID: ${String(entry.did)}`);
    }
    if (typeof entry.read !== 'boolean' || typeof entry.write !== 'boolean') {
      throw new InvalidRequest('Member read and write flags must be booleans');
    }
    parsed.push({
      did: entry.did as DidString,
      read: entry.read,
      write: entry.write,
    });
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
    const members = parseMembersArray(body.members);

    assertSpaceAuthority(principal, spaceReference, { manage: 'update' });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: Math.max(1, members.length),
    });
    if (rateLimitResponse !== null) {
      return rateLimitResponse;
    }

    await putSpaceMembers(env, {
      spaceReference,
      members,
      executionContext: cfContext,
    });

    return emptyOkResponse(requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
