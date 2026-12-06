import type { APIContext } from 'astro';
import { Forbidden } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertClearEmptySpacePermission,
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { dispatchRepoUpdateNotification } from '../../services/space/notifications/delivery';
import {
  extractPdsLocals,
  readSmallSpaceJsonBody,
  requireBodyDid,
  requireBodySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { clearSpaceRecords } from '../../services/space/records/store';
import { PUBLISHED_COLLECTIONS } from '../../services/space/records/validation';

export const prerender = false;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = extractPdsLocals(locals);
  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });

    const body = await readSmallSpaceJsonBody(request);
    const spaceReference = requireBodySpaceRef(body);
    const repoDid = requireBodyDid(body);

    if (repoDid !== principal.did) {
      throw new Forbidden('repo must match authenticated user');
    }

    // Require at least a covering space grant (delete on some collection or
    // read_self) before rate-limiting or revealing whether the space is empty.
    assertClearEmptySpacePermission(principal, spaceReference);

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: 1,
    });
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const keepCollections: readonly string[] =
      spaceReference.spaceDid === principal.did ? PUBLISHED_COLLECTIONS : [];

    const commit = await clearSpaceRecords(env, principal.did, spaceReference, {
      keepCollections,
      assertAuthorizedCollections: (collections) => {
        if (collections.length === 0) {
          assertClearEmptySpacePermission(principal, spaceReference);
          return;
        }
        for (const collection of collections) {
          assertSpacePermission(principal, spaceReference, {
            action: 'delete',
            collection,
          });
        }
      },
    });

    if (commit) {
      await dispatchRepoUpdateNotification(env, cfContext, {
        spaceReference,
        writerDid: principal.did,
        commit,
      });
    }

    return spaceJsonResponse({}, { requestId });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
