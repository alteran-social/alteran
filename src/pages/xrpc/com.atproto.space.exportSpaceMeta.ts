import type { APIContext } from 'astro';
import { NotAuthorized, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpacePermission,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import { extractPdsLocals } from '../../services/space/lifecycle/http-helpers';
import {
  SPACE_META_MEDIA_TYPE,
  createSpaceMetaStarStream,
  exportSpaceMetaArchive,
} from '../../services/space/migration/meta-archive';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      allowTakendown: true,
      checkTakedown: false,
      checkDeactivated: false,
    });
    const spaceReference = parseSpaceRef(url.searchParams.get('space'));

    // Enforce authority + read_self with allowTakendown so takendown accounts
    // can still export their space metadata for migration.
    assertSpacePermission(
      principal,
      spaceReference,
      { action: 'read_self' },
      { allowTakendown: true },
    );
    if (spaceReference.spaceDid !== principal.did) {
      throw new NotAuthorized('Not the space authority');
    }

    const archive = await exportSpaceMetaArchive(env, spaceReference);
    const stream = createSpaceMetaStarStream(archive, request.signal);
    const headers = new Headers({
      'Content-Type': SPACE_META_MEDIA_TYPE,
      'Cache-Control': 'private, no-store',
      Vary: 'Authorization',
    });
    if (requestId) {
      headers.set('X-Request-ID', requestId);
    }
    return new Response(stream, { status: 200, headers });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
