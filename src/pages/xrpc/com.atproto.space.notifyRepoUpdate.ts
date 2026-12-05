import {
  type DidString,
  type SpaceRef,
  isValidDid,
  isValidTid,
} from '@atproto/syntax';
import type { APIContext } from 'astro';
import type { PdsLocals } from '../../env';
import { Forbidden, InvalidRequest, ServerMisconfigured } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import {
  spaceServiceAuthAudiences,
  verifySpaceServiceAuth,
} from '../../lib/space/service-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import {
  emptyOkResponse,
  extractRequestClientIp,
  readSpaceJsonBody,
  withPrivateNoStoreHeaders,
} from '../../services/space/lifecycle/http-helpers';
import { processInboundRepoUpdate } from '../../services/space/notifications/delivery';
import { resolveConfiguredAuthorityDid } from '../../services/space/notifications/transport';
import { decodeDagJsonBytes } from '../../services/space/records/dag-json';

export const prerender = false;

const MAX_NOTIFY_BODY_BYTES = 16 * 1024;
const DIGEST_BYTE_LENGTH = 32;

type ParsedNotifyRepoUpdate = {
  readonly spaceReference: SpaceRef;
  readonly repo: DidString;
  readonly repoRev: string;
  readonly data: Uint8Array;
};

function parseNotifyRepoUpdateBody(
  body: Readonly<Record<string, unknown>>,
): ParsedNotifyRepoUpdate {
  const spaceReference = parseSpaceRef(body.space);

  if (typeof body.repo !== 'string' || !isValidDid(body.repo)) {
    throw new InvalidRequest('repo must be a valid DID');
  }
  if (typeof body.repoRev !== 'string' || !isValidTid(body.repoRev)) {
    throw new InvalidRequest('repoRev must be a valid TID');
  }
  const data = decodeDagJsonBytes(body.data, 'data');
  if (data.byteLength !== DIGEST_BYTE_LENGTH) {
    throw new InvalidRequest('data must be a 32-byte digest');
  }

  return {
    spaceReference,
    repo: body.repo,
    repoRev: body.repoRev,
    data,
  };
}

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, cfContext, requestId } = locals as unknown as PdsLocals;
  const clientIp = extractRequestClientIp(request);

  try {
    const ipRateLimitResponse = await checkRate(env, request, 'space_notify', {
      key: `ip:${clientIp}`,
      failClosed: true,
    });
    if (ipRateLimitResponse !== null) {
      return withPrivateNoStoreHeaders(ipRateLimitResponse, requestId);
    }

    const configuredDid = await resolveConfiguredAuthorityDid(env);
    if (configuredDid === null) {
      throw new ServerMisconfigured('PDS_DID is not configured as a valid DID');
    }

    const serviceAuth = await verifySpaceServiceAuth(env, request, {
      expectedLxm: 'com.atproto.space.notifyRepoUpdate',
      acceptedAudiences: spaceServiceAuthAudiences(configuredDid),
      signal: request.signal,
    });

    const issuerRateLimitResponse = await checkRate(env, request, 'space_notify', {
      key: serviceAuth.iss,
      failClosed: true,
    });
    if (issuerRateLimitResponse !== null) {
      return withPrivateNoStoreHeaders(issuerRateLimitResponse, requestId);
    }

    const rawBody = await readSpaceJsonBody(request, MAX_NOTIFY_BODY_BYTES);
    const parsed = parseNotifyRepoUpdateBody(rawBody);

    if (serviceAuth.iss !== parsed.repo) {
      throw new Forbidden('Notification iss does not match the repo');
    }
    if (parsed.spaceReference.spaceDid !== configuredDid) {
      // Uniform 403 closes existence oracle across unknown space hosts,
      // nonexistent/deleted spaces, and unauthorized writers.
      throw new Forbidden('Repo is not authorized to write to the space');
    }

    await processInboundRepoUpdate(
      env,
      cfContext,
      parsed.spaceReference,
      {
        repo: parsed.repo,
        repoRev: parsed.repoRev,
        data: parsed.data,
      },
      { signal: request.signal },
    );

    return emptyOkResponse(requestId);
  } catch (error) {
    return withPrivateNoStoreHeaders(spaceErrorResponse(error, requestId), requestId);
  }
}
