import type { APIContext } from 'astro';
import { authErrorResponse, authenticateRequest, unauthorized } from '../../lib/auth';
import { canAccessFullAccount } from '../../lib/auth-scope';
import { errorMessage, XRPCError } from '../../lib/errors';
import { logger } from '../../lib/logger';
import {
  canonicalPdsOrigin,
  configuredHandle,
  validAtprotoHandle,
} from '../../lib/public-host';
import { resolveSecret } from '../../lib/secrets';
import {
  loadKemKeypair,
  loadPlcRotationKeypair,
  loadSigningKeypair,
} from '../../lib/space/keys';

export const prerender = false;

function jsonError(status: number, error: string, message: string): Response {
  return new Response(
    JSON.stringify({ error, message }),
    { status, headers: { 'Content-Type': 'application/json' } },
  );
}

function isRedirectResponse(response: Response): boolean {
  return response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400);
}

/**
 * com.atproto.identity.getRecommendedDidCredentials
 *
 * Returns the recommended DID credentials for the current account, including
 * handle, `#atproto` signing key, `#atproto_kem` key (when configured),
 * rotation keys, and canonical PDS service endpoint.
 */
export async function GET({ locals, request }: APIContext) {
  const { env } = locals;

  try {
    const auth = await authenticateRequest(request, env);
    if (!auth || !canAccessFullAccount(auth.access)) return unauthorized();
  } catch (error) {
    const handled = await authErrorResponse(env, error);
    if (handled) return handled;
    throw error;
  }

  try {
    const handle = await configuredHandle(env);
    const claimedHandle = validAtprotoHandle(handle);
    const serviceEndpoint = await canonicalPdsOrigin(env);

    const signingKeypair = await loadSigningKeypair(env);
    if (!signingKeypair) {
      return jsonError(
        400,
        'InvalidRequest',
        'REPO_SIGNING_KEY not configured for ES256K',
      );
    }

    const kemKeypair = await loadKemKeypair(env);
    const rotationKeypair = await loadPlcRotationKeypair(env);

    const did = await resolveSecret(env.PDS_DID);
    if (!did) {
      return jsonError(400, 'InvalidRequest', 'PDS_DID is not configured');
    }

    const plcResponse = await fetch(
      `https://plc.directory/${encodeURIComponent(did)}/data`,
      {
        redirect: 'manual',
        signal: request.signal,
      },
    );

    let rotationKeys: string[] = [];
    if (!isRedirectResponse(plcResponse) && plcResponse.ok) {
      const plcData: unknown = await plcResponse.json();
      if (
        plcData !== null &&
        typeof plcData === 'object' &&
        Object.hasOwn(plcData, 'rotationKeys') &&
        Array.isArray((plcData as { rotationKeys?: unknown }).rotationKeys)
      ) {
        rotationKeys = (plcData as { rotationKeys: unknown[] }).rotationKeys.filter(
          (entry): entry is string => typeof entry === 'string',
        );
      }
    }
    if (rotationKeys.length === 0 && rotationKeypair) {
      rotationKeys = [rotationKeypair.did()];
    }

    const verificationMethods: Record<string, string> = {
      atproto: signingKeypair.did(),
      ...(kemKeypair ? { atproto_kem: kemKeypair.did() } : {}),
    };

    const credentials = {
      rotationKeys,
      alsoKnownAs: claimedHandle ? [`at://${claimedHandle}`] : [],
      verificationMethods,
      services: {
        atproto_pds: {
          type: 'AtprotoPersonalDataServer',
          endpoint: serviceEndpoint,
        },
      },
    };

    return new Response(
      JSON.stringify(credentials),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  } catch (error) {
    if (error instanceof XRPCError) {
      return error.toResponse();
    }
    logger.error('get_recommended_did_credentials_failed', {
      error: errorMessage(error),
    });
    return jsonError(
      500,
      'InternalServerError',
      'Failed to get recommended credentials',
    );
  }
}
