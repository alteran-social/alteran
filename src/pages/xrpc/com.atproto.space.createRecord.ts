import type { APIContext } from 'astro';
import { Forbidden } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { dispatchRepoUpdateNotification } from '../../services/space/notifications/delivery';
import {
  SPACE_JSON_LIMIT_BYTES,
  extractPdsLocals,
  optionalBodyBoolean,
  optionalBodyRecordKey,
  readSpaceJsonBody,
  requireBodyDid,
  requireBodyNsid,
  requireBodySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { applySpaceWrites } from '../../services/space/records/store';
import {
  assertNotPolicyRecord,
  prepareSpaceCreate,
} from '../../services/space/records/validation';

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
    const collection = requireBodyNsid(body);
    const rkey = optionalBodyRecordKey(body);
    const validate = optionalBodyBoolean(body, 'validate');

    if (repoDid !== principal.did) {
      throw new Forbidden('repo must match authenticated user');
    }
    assertNotPolicyRecord(collection);
    assertSpacePermission(principal, spaceReference, {
      action: 'create',
      collection,
    });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: 3,
    });
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const preparedWrite = await prepareSpaceCreate({
      did: principal.did,
      space: spaceReference,
      collection,
      rkey,
      record: body.record,
      validate,
      environment: env,
      access: principal.access,
      signal: request.signal,
    });

    const commit = await applySpaceWrites(
      env,
      principal.did,
      spaceReference,
      [preparedWrite],
    );

    if (commit) {
      await dispatchRepoUpdateNotification(env, cfContext, {
        spaceReference,
        writerDid: principal.did,
        commit,
      });
    }

    return spaceJsonResponse(
      {
        uri: preparedWrite.uri,
        cid: preparedWrite.cid.toString(),
        ...(preparedWrite.validationStatus !== undefined
          ? { validationStatus: preparedWrite.validationStatus }
          : {}),
      },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
