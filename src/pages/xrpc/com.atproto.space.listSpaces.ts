import type { APIContext } from 'astro';
import { canAccessSpace } from '../../lib/auth-scope';
import { InvalidToken, XRPCError } from '../../lib/errors';
import { spaceErrorResponse } from '../../lib/space/errors';
import { authenticateSpaceWriteOrManage } from '../../lib/space/http-auth';
import {
  extractPdsLocals,
  optionalQueryDid,
  optionalQueryNsid,
  optionalQueryString,
  parseQueryLimit,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import { listAccountSpaces } from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      allowTakendown: true,
      checkDeactivated: false,
    });

    const spaceDid = optionalQueryDid(url, 'spaceDid');
    const spaceType = optionalQueryNsid(url, 'spaceType');
    const limit = parseQueryLimit(url, { min: 1, max: 100, defaultValue: 50 });
    const cursor = optionalQueryString(url, 'cursor');

    const allowed = canAccessSpace(
      principal.access,
      {
        spaceType: spaceType ?? '*',
        authority: spaceDid ?? '*',
        skey: '*',
      },
      { action: 'read_self' },
      { allowTakendown: true },
    );
    if (!allowed) {
      if (principal.tag === 'oauth') {
        throw new XRPCError('ScopeMissingError', 'Missing required scope', 403);
      }
      throw new InvalidToken('Credential does not permit listing spaces');
    }

    const result = await listAccountSpaces(env, principal.did, {
      limit,
      cursor,
      spaceDid,
      spaceType,
    });

    return spaceJsonResponse(
      {
        ...(result.cursor !== undefined ? { cursor: result.cursor } : {}),
        spaces: result.spaces,
      },
      { requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
