import type { APIContext } from 'astro';
import { RepoNotFound, spaceErrorResponse } from '../../lib/space/errors';
import {
  assertSpaceRepoAvailability,
  authenticateSpaceRead,
} from '../../lib/space/http-auth';
import {
  COMMIT_MAC_PROFILE,
  buildCommitMacHeaders,
  prepareSpaceMac,
} from '../../lib/space/mac';
import { serializeSpaceCommitJson } from '../../services/space/records/dag-json';
import {
  extractPdsLocals,
  isSpaceOwner,
  requireQueryDid,
  requireQuerySpaceRef,
  spaceJsonResponse,
} from '../../services/space/records/http-helpers';
import {
  buildSpaceCommit,
  getSpaceRepoState,
} from '../../services/space/records/read';

export const prerender = false;

export async function GET({ locals, request, url }: APIContext): Promise<Response> {
  const { env, requestId } = extractPdsLocals(locals);
  try {
    const spaceReference = requireQuerySpaceRef(url);
    const repoDid = requireQueryDid(url);

    const auth = await authenticateSpaceRead(request, env, {
      spaceRef: spaceReference,
      repoDid,
      signal: request.signal,
    });
    await assertSpaceRepoAvailability(env, repoDid, {
      isOwner: isSpaceOwner(auth, repoDid),
    });

    const mac = await prepareSpaceMac(
      request,
      env,
      auth,
      repoDid,
      COMMIT_MAC_PROFILE,
    );

    const state = await getSpaceRepoState(env, spaceReference);
    const commit = buildSpaceCommit(spaceReference, repoDid, state);
    if (!commit) {
      throw new RepoNotFound(
        `Could not find repo for space: ${spaceReference.toString()}`,
      );
    }

    return spaceJsonResponse(
      { commit: serializeSpaceCommitJson(commit) },
      { headers: buildCommitMacHeaders(commit, mac), requestId },
    );
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
