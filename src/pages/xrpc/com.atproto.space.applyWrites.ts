import type { APIContext } from 'astro';
import { Forbidden } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import { authenticateSpaceWriteOrManage } from '../../lib/space/http-auth';
import { dispatchRepoUpdateNotification } from '../../services/space/notifications/delivery';
import {
  formatApplyWriteResult,
  prepareApplyWriteOperations,
  validateApplyWriteOperations,
} from '../../services/space/records/apply-writes';
import {
  SPACE_JSON_LIMIT_BYTES,
  extractPdsLocals,
  optionalBodyBoolean,
  readSpaceJsonBody,
  requireBodyDid,
  requireBodySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { applySpaceWrites } from '../../services/space/records/store';

export const prerender = false;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = extractPdsLocals(locals);
  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: true,
    });

    const body = await readSpaceJsonBody(request, SPACE_JSON_LIMIT_BYTES);
    const spaceReference = requireBodySpaceRef(body);
    const repoDid = requireBodyDid(body);
    const validate = optionalBodyBoolean(body, 'validate');

    if (repoDid !== principal.did) {
      throw new Forbidden('repo must match authenticated user');
    }

    const { operations, ratePoints } = validateApplyWriteOperations(
      body.writes,
      principal,
      spaceReference,
    );

    if (ratePoints > 0) {
      const rateLimitResponse = await checkRate(env, request, 'space_writes', {
        key: principal.did,
        cost: ratePoints,
      });
      if (rateLimitResponse) {
        return rateLimitResponse;
      }
    }

    const preparedWrites = await prepareApplyWriteOperations(
      env,
      principal,
      spaceReference,
      operations,
      { validate, signal: request.signal },
    );

    const commit = await applySpaceWrites(
      env,
      principal.did,
      spaceReference,
      preparedWrites,
    );

    if (commit) {
      await dispatchRepoUpdateNotification(env, cfContext, {
        spaceReference,
        writerDid: principal.did,
        commit,
      });
    }

    return spaceJsonResponse(
      { results: preparedWrites.map(formatApplyWriteResult) },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
