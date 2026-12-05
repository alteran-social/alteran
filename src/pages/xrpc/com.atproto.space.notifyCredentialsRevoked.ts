import type { SpaceRef } from '@atproto/syntax';
import type { APIContext } from 'astro';
import type { PdsLocals } from '../../env';
import { getAccountState } from '../../db/dal';
import { Forbidden, InvalidRequest, ServerMisconfigured } from '../../lib/errors';
import { checkRate } from '../../lib/ratelimit';
import { spaceErrorResponse } from '../../lib/space/errors';
import { recordRevokedSpaceCredentials } from '../../lib/space/revocation';
import { verifySpaceServiceAuth } from '../../lib/space/service-auth';
import { parseSpaceRef } from '../../lib/space/uri';
import {
  emptyOkResponse,
  extractRequestClientIp,
  readSpaceJsonBody,
  withPrivateNoStoreHeaders,
} from '../../services/space/lifecycle/http-helpers';
import { resolveConfiguredAuthorityDid } from '../../services/space/notifications/transport';
import { getSpaceRepoState } from '../../services/space/records/read';

export const prerender = false;

const MAX_REVOKE_BODY_BYTES = 64 * 1024;
const MIN_CREDENTIALS_COUNT = 1;
const MAX_CREDENTIALS_COUNT = 100;
const MAX_CREDENTIAL_JTI_LENGTH = 512;

type ParsedNotifyCredentialsRevoked = {
  readonly spaceReference: SpaceRef;
  readonly credentials: readonly string[];
};

function parseNotifyCredentialsRevokedBody(
  body: Readonly<Record<string, unknown>>,
): ParsedNotifyCredentialsRevoked {
  const spaceReference = parseSpaceRef(body.space);

  if (!Array.isArray(body.credentials)) {
    throw new InvalidRequest('credentials must be an array');
  }
  if (
    body.credentials.length < MIN_CREDENTIALS_COUNT ||
    body.credentials.length > MAX_CREDENTIALS_COUNT
  ) {
    throw new InvalidRequest(
      `credentials must contain between ${MIN_CREDENTIALS_COUNT} and ${MAX_CREDENTIALS_COUNT} entries`,
    );
  }

  const credentials: string[] = [];
  for (const item of body.credentials) {
    if (
      typeof item !== 'string' ||
      item.length === 0 ||
      item.length > MAX_CREDENTIAL_JTI_LENGTH
    ) {
      throw new InvalidRequest('Each credential must be a non-empty string');
    }
    credentials.push(item);
  }

  return {
    spaceReference,
    credentials,
  };
}

export async function POST({ locals, request }: APIContext): Promise<Response> {
  const { env, requestId } = locals as unknown as PdsLocals;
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
      expectedLxm: 'com.atproto.space.notifyCredentialsRevoked',
      acceptedAudiences: [configuredDid],
      signal: request.signal,
    });

    const issuerRateLimitResponse = await checkRate(env, request, 'space_notify', {
      key: serviceAuth.iss,
      failClosed: true,
    });
    if (issuerRateLimitResponse !== null) {
      return withPrivateNoStoreHeaders(issuerRateLimitResponse, requestId);
    }

    const rawBody = await readSpaceJsonBody(request, MAX_REVOKE_BODY_BYTES);
    const parsed = parseNotifyCredentialsRevokedBody(rawBody);

    if (serviceAuth.iss !== parsed.spaceReference.spaceDid) {
      throw new Forbidden('Revocation issuer is not the space authority');
    }

    const accountState = await getAccountState(env, configuredDid);
    if (accountState?.tag === 'deleted') {
      throw new Forbidden('Revocation audience does not match a repo hosted here');
    }

    // Silent 200 OK without writing to D1 when this PDS holds no space_repo
    // for the space, closing both the participation oracle and D1 bloat vector.
    const repoState = await getSpaceRepoState(env, parsed.spaceReference);
    if (repoState === null) {
      return emptyOkResponse(requestId);
    }

    await recordRevokedSpaceCredentials(
      env,
      parsed.spaceReference.toString(),
      parsed.credentials,
    );

    return emptyOkResponse(requestId);
  } catch (error) {
    return withPrivateNoStoreHeaders(spaceErrorResponse(error, requestId), requestId);
  }
}
