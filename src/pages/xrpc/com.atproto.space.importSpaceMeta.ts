import type { APIContext } from 'astro';
import { InvalidRequest } from '../../lib/errors';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceAuthority,
  authenticateSpaceWriteOrManage,
} from '../../lib/space/http-auth';
import {
  emptyOkResponse,
  extractPdsLocals,
  readBoundedBytesWithSignal,
} from '../../services/space/lifecycle/http-helpers';
import {
  MAX_SPACE_META_ARCHIVE_BYTES,
  SPACE_META_MEDIA_TYPE,
  importSpaceMetaArchive,
  parseSpaceMetaArchiveBytes,
} from '../../services/space/migration/meta-archive';

export const prerender = false;

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);

  try {
    const principal = await authenticateSpaceWriteOrManage(request, env, {
      checkTakedown: true,
      checkDeactivated: false,
    });

    if (request.headers.get('content-encoding') !== null) {
      throw new InvalidRequest('Content-Encoding is not supported');
    }

    const contentType = request.headers.get('content-type') ?? '';
    const mediaType = contentType.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType !== SPACE_META_MEDIA_TYPE) {
      throw new InvalidRequest(`Content-Type must be ${SPACE_META_MEDIA_TYPE}`);
    }

    const bytes = await readBoundedBytesWithSignal(
      request,
      MAX_SPACE_META_ARCHIVE_BYTES,
    );
    const { spaceReference, archive } = await parseSpaceMetaArchiveBytes(bytes);

    // Importing both creates the space on this host and replaces its policy state.
    assertSpaceAuthority(principal, spaceReference, { manage: 'create' });
    assertSpaceAuthority(principal, spaceReference, { manage: 'update' });

    await importSpaceMetaArchive(env, spaceReference, archive);

    return emptyOkResponse(requestId);
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
