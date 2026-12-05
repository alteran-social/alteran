import type { APIContext } from 'astro';
import { InvalidRequest } from '../../lib/errors';
import { spaceErrorResponse } from '../../lib/space/errors';
import { authenticateSpaceWriteOrManage } from '../../lib/space/http-auth';
import { importSpaceRepoFromRequest } from '../../services/space/migration/repo-import';
import { extractPdsLocals } from '../../services/space/records/http-helpers';

export const prerender = false;

const STAR_MEDIA_TYPE = 'application/vnd.dasl.star';

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: false,
    });

    const rawContentType = request.headers.get('content-type') ?? '';
    const mediaType = rawContentType.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType !== STAR_MEDIA_TYPE) {
      throw new InvalidRequest(`Content-Type must be ${STAR_MEDIA_TYPE}`);
    }

    await importSpaceRepoFromRequest(env, request, principal);

    const headers = new Headers({
      'Cache-Control': 'private, no-store',
      Vary: 'Authorization',
    });
    if (requestId) {
      headers.set('X-Request-ID', requestId);
    }
    return new Response(null, { status: 200, headers });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
