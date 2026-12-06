import type { APIContext } from 'astro';
import { authErrorResponse, authenticateRequest, unauthorized } from '../../lib/auth';
import { canAccessFullAccount } from '../../lib/auth-scope';
import { invalidateCache } from '../../lib/cache';
import { errorMessage, XRPCError } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { canonicalPdsOrigin, configuredHandle } from '../../lib/public-host';
import { resolveSecret } from '../../lib/secrets';
import { notifySequencerIdentity } from '../../lib/sequencer';
import {
  loadKemKeypair,
  loadPlcRotationKeypair,
  loadSigningKeypair,
} from '../../lib/space/keys';

export const prerender = false;

const FORBIDDEN_OBJECT_KEYS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

type PlcService = {
  readonly type: string;
  readonly endpoint: string;
};

type PlcOperation = {
  readonly type: 'plc_operation';
  readonly rotationKeys: readonly string[];
  readonly verificationMethods: Readonly<Record<string, string>>;
  readonly alsoKnownAs: readonly string[];
  readonly services: Readonly<Record<string, PlcService>>;
  readonly prev: string | null;
  readonly sig: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasForbiddenKeys(record: Record<string, unknown>): boolean {
  return Object.keys(record).some((key) => FORBIDDEN_OBJECT_KEYS.has(key));
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string');
}

function parseStringRecord(value: unknown): Record<string, string> | null {
  if (!isRecord(value) || hasForbiddenKeys(value)) return null;
  const parsed: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== 'string') return null;
    parsed[key] = entry;
  }
  return parsed;
}

function parsePlcServices(value: unknown): Record<string, PlcService> | null {
  if (!isRecord(value) || hasForbiddenKeys(value)) return null;
  const services: Record<string, PlcService> = {};
  for (const [serviceName, rawService] of Object.entries(value)) {
    if (
      !isRecord(rawService) ||
      hasForbiddenKeys(rawService) ||
      typeof rawService.type !== 'string' ||
      typeof rawService.endpoint !== 'string'
    ) {
      return null;
    }
    services[serviceName] = {
      type: rawService.type,
      endpoint: rawService.endpoint,
    };
  }
  return services;
}

function parsePlcOperation(value: unknown): PlcOperation | null {
  if (!isRecord(value) || hasForbiddenKeys(value)) return null;
  if (value.type !== 'plc_operation') return null;
  if (!isStringArray(value.rotationKeys)) return null;
  const verificationMethods = parseStringRecord(value.verificationMethods);
  if (!verificationMethods) return null;
  if (!isStringArray(value.alsoKnownAs)) return null;
  const services = parsePlcServices(value.services);
  if (!services) return null;
  if (value.prev !== null && typeof value.prev !== 'string') return null;
  if (typeof value.sig !== 'string' || value.sig.length === 0) return null;

  return {
    type: 'plc_operation',
    rotationKeys: value.rotationKeys,
    verificationMethods,
    alsoKnownAs: value.alsoKnownAs,
    services,
    prev: value.prev,
    sig: value.sig,
  };
}

function isRedirectResponse(response: Response): boolean {
  return response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400);
}

function jsonError(status: number, error: string, message: string): Response {
  return new Response(
    JSON.stringify({ error, message }),
    { status, headers: { 'Content-Type': 'application/json' } },
  );
}

/**
 * com.atproto.identity.submitPlcOperation
 *
 * Validates a signed PLC operation against this PDS's identity invariants
 * (service endpoint, rotation key, `#atproto` signing key, and `#atproto_kem`
 * key), forwards it to plc.directory, emits an `#identity` firehose event,
 * and invalidates edge-cached DID documents.
 */
export async function POST({ locals, request }: APIContext) {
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
    let rawBody: unknown;
    try {
      rawBody = await request.json();
    } catch {
      return jsonError(400, 'InvalidRequest', 'Malformed JSON body');
    }

    if (!isRecord(rawBody) || !Object.hasOwn(rawBody, 'operation') || rawBody.operation === undefined) {
      return jsonError(400, 'InvalidRequest', 'Missing operation in request body');
    }

    const operation = parsePlcOperation(rawBody.operation);
    if (!operation) {
      return jsonError(400, 'InvalidRequest', 'Invalid operation');
    }

    const did = await resolveSecret(env.PDS_DID);
    if (!did) {
      return jsonError(400, 'InvalidRequest', 'PDS_DID is not configured');
    }

    const rotationKeypair = await loadPlcRotationKeypair(env);
    if (rotationKeypair && !operation.rotationKeys.includes(rotationKeypair.did())) {
      return jsonError(
        400,
        'InvalidRequest',
        "Rotation keys do not include server's rotation key",
      );
    }

    const pdsService = Object.hasOwn(operation.services, 'atproto_pds')
      ? operation.services.atproto_pds
      : undefined;
    if (!pdsService || pdsService.type !== 'AtprotoPersonalDataServer') {
      return jsonError(
        400,
        'InvalidRequest',
        'Incorrect type on atproto_pds service',
      );
    }

    const expectedOrigin = await canonicalPdsOrigin(env);
    if (pdsService.endpoint !== expectedOrigin) {
      return jsonError(
        400,
        'InvalidRequest',
        'Incorrect endpoint on atproto_pds service',
      );
    }

    const signingKeypair = await loadSigningKeypair(env);
    const operationSigningKey = Object.hasOwn(operation.verificationMethods, 'atproto')
      ? operation.verificationMethods.atproto
      : undefined;
    if (signingKeypair && operationSigningKey !== signingKeypair.did()) {
      return jsonError(400, 'InvalidRequest', 'Incorrect signing key');
    }

    const kemKeypair = await loadKemKeypair(env);
    const operationKemKey = Object.hasOwn(operation.verificationMethods, 'atproto_kem')
      ? operation.verificationMethods.atproto_kem
      : undefined;
    if (kemKeypair) {
      if (operationKemKey === undefined) {
        return jsonError(
          400,
          'IncorrectKemKey',
          'Operation would remove the KEM key',
        );
      }
      if (operationKemKey !== kemKeypair.did()) {
        return jsonError(400, 'IncorrectKemKey', 'Incorrect KEM key');
      }
    } else if (operationKemKey !== undefined) {
      return jsonError(400, 'IncorrectKemKey', 'Incorrect KEM key');
    }

    const plcResponse = await fetch(
      `https://plc.directory/${encodeURIComponent(did)}`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(operation),
        redirect: 'manual',
        signal: request.signal,
      },
    );

    if (isRedirectResponse(plcResponse) || !plcResponse.ok) {
      const errorText = await plcResponse.text();
      logger.error('plc_directory_submission_failed', {
        did,
        status: plcResponse.status,
        errorText,
      });
      return jsonError(
        isRedirectResponse(plcResponse) ? 502 : plcResponse.status,
        'PlcOperationFailed',
        `PLC directory rejected operation (${plcResponse.status}): ${errorText}`,
      );
    }

    const handleFromOperation = operation.alsoKnownAs
      .find((entry) => entry.startsWith('at://') && entry.length > 'at://'.length)
      ?.slice('at://'.length)
      .trim();
    const resolvedHandle = handleFromOperation || (await configuredHandle(env));
    await notifySequencerIdentity(env, {
      did,
      handle: resolvedHandle,
    });

    const didDocumentOrigins = new Set<string>([expectedOrigin]);
    try {
      didDocumentOrigins.add(new URL(request.url).origin);
    } catch {
      // Unparseable request URL cannot map to a cached DID document origin.
    }
    await Promise.all(
      Array.from(didDocumentOrigins).map((origin) =>
        invalidateCache(new Request(`${origin}/.well-known/did.json`))
      ),
    );

    return new Response(
      JSON.stringify({ success: true }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  } catch (error) {
    if (error instanceof XRPCError) {
      return error.toResponse();
    }
    logger.error('submit_plc_operation_failed', {
      error: errorMessage(error),
    });
    return jsonError(500, 'InternalServerError', 'Failed to submit PLC operation');
  }
}
