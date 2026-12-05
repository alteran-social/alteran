import type { APIContext } from 'astro';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertActiveSpaceHost,
  authenticateSpaceCredentialOnly,
} from '../../lib/space/http-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import {
  extractPdsLocals,
  jsonOkResponse,
  parseOptionalLimitParameter,
} from '../../services/space/lifecycle/http-helpers';
import { listSpaceWriters } from '../../services/space/writers/writer-set';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);

  try {
    const spaceReference = parseSpaceRef(url.searchParams.get('space'));
    await authenticateSpaceCredentialOnly(request, env, spaceReference, {
      signal: request.signal,
    });
    await assertActiveSpaceHost(env, spaceReference);

    const limit = parseOptionalLimitParameter(
      url.searchParams.get('limit'),
      100,
      1,
      1000,
    );
    const cursor = url.searchParams.get('cursor') ?? undefined;
    const result = await listSpaceWriters(env, spaceReference, { limit, cursor });

    return jsonOkResponse(result, requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
