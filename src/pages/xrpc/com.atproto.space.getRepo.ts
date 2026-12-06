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
import {
  extractPdsLocals,
  isSpaceOwner,
  requireQueryDid,
  requireQuerySpaceRef,
} from '../../services/space/records/http-helpers';
import {
  buildSpaceCommit,
  createSpaceRepoStarStream,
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
      allowTakendown: true,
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

    const starStream = createSpaceRepoStarStream(env, commit, {
      signal: request.signal,
    });
    const headers = new Headers({
      'Content-Type': 'application/vnd.dasl.star',
      ...buildCommitMacHeaders(commit, mac),
    });
    headers.set('Cache-Control', 'private, no-store');
    const varyTokens = new Set(
      (headers.get('Vary') ?? '')
        .split(',')
        .map((token) => token.trim())
        .filter((token) => token.length > 0),
    );
    varyTokens.add('Authorization');
    varyTokens.add('Accept-Signature');
    headers.set('Vary', Array.from(varyTokens).join(', '));
    if (requestId) {
      headers.set('X-Request-ID', requestId);
    }

    return new Response(starStream, { status: 200, headers });
  } catch (error) {
    return spaceErrorResponse(error, requestId);
  }
}
