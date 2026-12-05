import type { APIContext } from 'astro';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  authorizeSpaceSync,
  parseAuthorizeSpaceSyncBody,
} from '../../services/space/lifecycle/authorize-sync';
import {
  extractPdsLocals,
  extractRequestClientIp,
  jsonOkResponse,
  readSpaceJsonBody,
  withPrivateNoStoreHeaders,
} from '../../services/space/lifecycle/http-helpers';

export const prerender = false;

const MAX_AUTHORIZE_BODY_BYTES = 64 * 1024;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  const clientIp = extractRequestClientIp(request);

  try {
    // Enforce an aggregate fail-closed per-IP limit before parsing so rotating
    // space URIs or malformed JSON cannot bypass rate limiting.
    const ipRateLimitResponse = await checkRate(env, request, 'space_authorize', {
      key: `ip:${clientIp}`,
      failClosed: true,
    });
    if (ipRateLimitResponse !== null) {
      return withPrivateNoStoreHeaders(ipRateLimitResponse, requestId);
    }

    const body = await readSpaceJsonBody(request, MAX_AUTHORIZE_BODY_BYTES);
    const parsed = parseAuthorizeSpaceSyncBody(body);

    const spaceRateLimitResponse = await checkRate(env, request, 'space_authorize', {
      key: `${clientIp}:${parsed.spaceReference.toString()}`,
      failClosed: true,
    });
    if (spaceRateLimitResponse !== null) {
      return withPrivateNoStoreHeaders(spaceRateLimitResponse, requestId);
    }

    const result = await authorizeSpaceSync(env, parsed, {
      signal: request.signal,
    });

    return jsonOkResponse(result, requestId);
  } catch (error) {
    return withPrivateNoStoreHeaders(spaceErrorResponse(error, requestId), requestId);
  }
}
