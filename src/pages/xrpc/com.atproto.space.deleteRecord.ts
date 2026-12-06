import type { APIContext } from 'astro';
import { Forbidden } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { RecordNotFound, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { dispatchRepoUpdateNotification } from '../../services/space/notifications/delivery';
import {
  extractPdsLocals,
  readSmallSpaceJsonBody,
  requireBodyDid,
  requireBodyNsid,
  requireBodyRecordKey,
  requireBodySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { hasSpaceRecord } from '../../services/space/records/read';
import {
  type SpaceCommitResult,
  applySpaceWrites,
} from '../../services/space/records/store';
import {
  assertNotPolicyRecord,
  prepareSpaceDelete,
} from '../../services/space/records/validation';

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
    const collection = requireBodyNsid(body);
    const rkey = requireBodyRecordKey(body);

    if (repoDid !== principal.did) {
      throw new Forbidden('repo must match authenticated user');
    }
    assertNotPolicyRecord(collection);
    assertSpacePermission(principal, spaceReference, {
      action: 'delete',
      collection,
    });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: 1,
    });
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const preparedDelete = prepareSpaceDelete({
      did: principal.did,
      space: spaceReference,
      collection,
      rkey,
    });

    // Idempotent delete: missing records succeed without creating the repo or notifying.
    const exists = await hasSpaceRecord(env, preparedDelete.uri);
    let commit: SpaceCommitResult | null = null;
    if (exists) {
      try {
        commit = await applySpaceWrites(
          env,
          principal.did,
          spaceReference,
          [preparedDelete],
        );
      } catch (error) {
        if (!(error instanceof RecordNotFound)) {
          throw error;
        }
      }
    }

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
