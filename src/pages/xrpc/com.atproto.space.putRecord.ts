import type { APIContext } from 'astro';
import { Forbidden } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import {
  RecordAlreadyExists,
  RecordNotFound,
  spaceErrorResponse,
} from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { buildSpaceRecordUri } from '../../lib/space/uri';
import { dispatchRepoUpdateNotification } from '../../services/space/notifications/delivery';
import {
  SPACE_JSON_LIMIT_BYTES,
  extractPdsLocals,
  optionalBodyBoolean,
  readSpaceJsonBody,
  requireBodyDid,
  requireBodyNsid,
  requireBodyRecordKey,
  requireBodySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { hasSpaceRecord } from '../../services/space/records/read';
import { applySpaceWrites } from '../../services/space/records/store';
import {
  type PreparedSpaceCreate,
  type PreparedSpaceUpdate,
  assertNotPolicyRecord,
  prepareSpaceCreate,
  prepareSpaceUpdate,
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
    const rkey = requireBodyRecordKey(body);
    const validate = optionalBodyBoolean(body, 'validate');

    if (repoDid !== principal.did) {
      throw new Forbidden('repo must match authenticated user');
    }
    assertNotPolicyRecord(collection);

    const recordUri = buildSpaceRecordUri(
      spaceReference,
      principal.did,
      collection,
      rkey,
    );

    const initialExists = await hasSpaceRecord(env, recordUri);
    assertSpacePermission(principal, spaceReference, {
      action: initialExists ? 'update' : 'create',
      collection,
    });

    const rateLimitResponse = await checkRate(env, request, 'space_writes', {
      key: principal.did,
      cost: 2,
    });
    if (rateLimitResponse) {
      return rateLimitResponse;
    }

    const attemptPut = async (
      exists: boolean,
    ): Promise<{
      readonly write: PreparedSpaceCreate | PreparedSpaceUpdate;
      readonly commit: Awaited<ReturnType<typeof applySpaceWrites>>;
    }> => {
      const writeInput = {
        did: principal.did,
        space: spaceReference,
        collection,
        rkey,
        record: body.record,
        validate,
        environment: env,
        access: principal.access,
        signal: request.signal,
      };
      const preparedWrite = exists
        ? await prepareSpaceUpdate(writeInput)
        : await prepareSpaceCreate(writeInput);

      const commit = await applySpaceWrites(
        env,
        principal.did,
        spaceReference,
        [preparedWrite],
      );
      return { write: preparedWrite, commit };
    };

    let result: {
      readonly write: PreparedSpaceCreate | PreparedSpaceUpdate;
      readonly commit: Awaited<ReturnType<typeof applySpaceWrites>>;
    };
    try {
      result = await attemptPut(initialExists);
    } catch (error) {
      if (
        error instanceof RecordAlreadyExists ||
        error instanceof RecordNotFound
      ) {
        const retryExists = await hasSpaceRecord(env, recordUri);
        assertSpacePermission(principal, spaceReference, {
          action: retryExists ? 'update' : 'create',
          collection,
        });
        result = await attemptPut(retryExists);
      } else {
        throw error;
      }
    }

    if (result.commit) {
      await dispatchRepoUpdateNotification(env, cfContext, {
        spaceReference,
        writerDid: principal.did,
        commit: result.commit,
      });
    }

    return spaceJsonResponse(
      {
        uri: result.write.uri,
        cid: result.write.cid.toString(),
        ...(result.write.validationStatus !== undefined
          ? { validationStatus: result.write.validationStatus }
          : {}),
      },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
