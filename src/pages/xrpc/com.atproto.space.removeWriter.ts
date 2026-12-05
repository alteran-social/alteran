import { isValidDid } from '@atproto/syntax';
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
import { dispatchWriterRemovedNotification } from '../../services/space/notifications/delivery';
import { getActiveSpacePolicy } from '../../services/space/policies/policy';
import { removeSpaceWriter } from '../../services/space/writers/writer-set';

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

    if (typeof body.repo !== 'string' || !isValidDid(body.repo)) {
      throw new InvalidRequest('repo must be a valid DID');
    }

    assertSpaceAuthority(principal, spaceReference, { manage: 'update' });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
    });
    if (rateLimitResponse !== null) {
      return rateLimitResponse;
    }

    await getActiveSpacePolicy(env, spaceReference.toString());
    const removed = await removeSpaceWriter(env, spaceReference, body.repo);
    if (removed !== null) {
      dispatchWriterRemovedNotification(env, cfContext, spaceReference, {
        repo: body.repo,
        ...removed,
      });
    }

    return emptyOkResponse(requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
