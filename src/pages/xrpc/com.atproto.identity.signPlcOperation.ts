import type { APIContext } from 'astro';
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { sha256 } from 'multiformats/hashes/sha2';
import * as uint8arrays from 'uint8arrays';
import { authErrorResponse, authenticateRequest, unauthorized } from '../../lib/auth';
import { canAccessFullAccount } from '../../lib/auth-scope';
import { errorMessage, XRPCError } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { resolveSecret } from '../../lib/secrets';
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

type PlcServiceInput = {
  readonly type?: string;
  readonly endpoint?: string;
};

type SignPlcOperationBody = {
  readonly token?: string;
  readonly rotationKeys?: readonly string[];
  readonly alsoKnownAs?: readonly string[];
  readonly verificationMethods?: Readonly<Record<string, string>>;
  readonly services?: Readonly<Record<string, PlcServiceInput>>;
};

type PlcDocumentData = {
  readonly rotationKeys?: readonly string[];
  readonly alsoKnownAs?: readonly string[];
  readonly verificationMethods?: Readonly<Record<string, string>>;
  readonly services?: Readonly<Record<string, PlcServiceInput>>;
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

function parseServicesRecord(
  value: unknown,
): Record<string, PlcServiceInput> | null {
  if (!isRecord(value) || hasForbiddenKeys(value)) return null;
  const parsed: Record<string, PlcServiceInput> = {};
  for (const [serviceName, rawService] of Object.entries(value)) {
    if (!isRecord(rawService) || hasForbiddenKeys(rawService)) return null;
    if (rawService.type !== undefined && typeof rawService.type !== 'string') {
      return null;
    }
    if (
      rawService.endpoint !== undefined &&
      typeof rawService.endpoint !== 'string'
    ) {
      return null;
    }
    parsed[serviceName] = {
      ...(typeof rawService.type === 'string' ? { type: rawService.type } : {}),
      ...(typeof rawService.endpoint === 'string'
        ? { endpoint: rawService.endpoint }
        : {}),
    };
  }
  return parsed;
}

function parseSignPlcBody(value: unknown): SignPlcOperationBody | null {
  if (!isRecord(value) || hasForbiddenKeys(value)) return null;
  if (value.token !== undefined && typeof value.token !== 'string') return null;
  if (value.rotationKeys !== undefined && !isStringArray(value.rotationKeys)) {
    return null;
  }
  if (value.alsoKnownAs !== undefined && !isStringArray(value.alsoKnownAs)) {
    return null;
  }
  let verificationMethods: Record<string, string> | undefined;
  if (value.verificationMethods !== undefined) {
    const parsedMethods = parseStringRecord(value.verificationMethods);
    if (!parsedMethods) return null;
    verificationMethods = parsedMethods;
  }
  let services: Record<string, PlcServiceInput> | undefined;
  if (value.services !== undefined) {
    const parsedServices = parseServicesRecord(value.services);
    if (!parsedServices) return null;
    services = parsedServices;
  }

  return {
    ...(typeof value.token === 'string' ? { token: value.token } : {}),
    ...(value.rotationKeys ? { rotationKeys: value.rotationKeys } : {}),
    ...(value.alsoKnownAs ? { alsoKnownAs: value.alsoKnownAs } : {}),
    ...(verificationMethods ? { verificationMethods } : {}),
    ...(services ? { services } : {}),
  };
}

function parsePlcDocumentData(value: unknown): PlcDocumentData {
  if (!isRecord(value)) return {};
  const verificationMethods = parseStringRecord(value.verificationMethods);
  const services = parseServicesRecord(value.services);
  return {
    ...(isStringArray(value.rotationKeys) ? { rotationKeys: value.rotationKeys } : {}),
    ...(isStringArray(value.alsoKnownAs) ? { alsoKnownAs: value.alsoKnownAs } : {}),
    ...(verificationMethods ? { verificationMethods } : {}),
    ...(services ? { services } : {}),
  };
}

function getOwnString(
  record: Readonly<Record<string, string>>,
  key: string,
): string | undefined {
  return Object.hasOwn(record, key) ? record[key] : undefined;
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
 * com.atproto.identity.signPlcOperation
 *
 * Signs a PLC update operation with the server's PLC rotation key and returns it
 * to the caller. Single-user deployments control the rotation key directly, so
 * the email challenge token is accepted without enforcement.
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

    const parsedBody = parseSignPlcBody(rawBody);
    if (!parsedBody) {
      return jsonError(400, 'InvalidRequest', 'Malformed JSON body');
    }

    const did = (await resolveSecret(env.PDS_DID)) ?? '';
    if (!did || !did.startsWith('did:')) {
      return jsonError(400, 'InvalidRequest', 'PDS_DID is not configured');
    }

    const rotationKeypair = await loadPlcRotationKeypair(env);
    if (!rotationKeypair) {
      return jsonError(
        500,
        'ServerMisconfigured',
        'PDS_PLC_ROTATION_KEY is not configured',
      );
    }

    const signingKeypair = await loadSigningKeypair(env);
    const kemKeypair = await loadKemKeypair(env);

    const encodedDid = encodeURIComponent(did);
    const lastResponse = await fetch(
      `https://plc.directory/${encodedDid}/log/last`,
      { redirect: 'manual', signal: request.signal },
    );
    if (isRedirectResponse(lastResponse) || !lastResponse.ok) {
      const text = await lastResponse.text();
      return jsonError(
        isRedirectResponse(lastResponse) ? 502 : lastResponse.status,
        'PlcFetchFailed',
        `Failed to fetch last op: ${text}`,
      );
    }
    const lastOperation: unknown = await lastResponse.json();
    if (isRecord(lastOperation) && lastOperation.type === 'plc_tombstone') {
      return jsonError(400, 'DidTombstoned', 'DID is tombstoned');
    }
    const lastOperationCbor = dagCbor.encode(lastOperation);
    const previousDigest = await sha256.digest(lastOperationCbor);
    const previousCid = CID.createV1(dagCbor.code, previousDigest);

    const dataResponse = await fetch(
      `https://plc.directory/${encodedDid}/data`,
      { redirect: 'manual', signal: request.signal },
    );
    if (isRedirectResponse(dataResponse) || !dataResponse.ok) {
      const text = await dataResponse.text();
      return jsonError(
        isRedirectResponse(dataResponse) ? 502 : dataResponse.status,
        'PlcFetchFailed',
        `Failed to fetch document data: ${text}`,
      );
    }
    const documentData = parsePlcDocumentData(await dataResponse.json());

    const rotationKeys = [...(parsedBody.rotationKeys ?? documentData.rotationKeys ?? [])];
    const alsoKnownAs = [...(parsedBody.alsoKnownAs ?? documentData.alsoKnownAs ?? [])];

    const documentVerificationMethods = documentData.verificationMethods ?? {};
    const documentKemKey = getOwnString(documentVerificationMethods, 'atproto_kem');
    const verificationMethods: Record<string, string> =
      parsedBody.verificationMethods !== undefined
        ? { ...parsedBody.verificationMethods }
        : {
          ...documentVerificationMethods,
          ...(kemKeypair && documentKemKey === undefined
            ? { atproto_kem: kemKeypair.did() }
            : {}),
        };

    const operationSigningKey = getOwnString(verificationMethods, 'atproto');
    if (signingKeypair && operationSigningKey !== signingKeypair.did()) {
      return jsonError(400, 'InvalidRequest', 'Incorrect signing key');
    }

    const operationKemKey = getOwnString(verificationMethods, 'atproto_kem');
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

    const baseServices = parsedBody.services ?? documentData.services ?? {};
    const existingPdsService = Object.hasOwn(baseServices, 'atproto_pds')
      ? baseServices.atproto_pds
      : undefined;
    if (!existingPdsService || typeof existingPdsService !== 'object') {
      return jsonError(
        400,
        'InvalidRequest',
        'Missing atproto_pds service in PLC operation',
      );
    }

    const services: Record<string, PlcServiceInput> = {
      ...baseServices,
      atproto_pds: {
        ...existingPdsService,
        type: existingPdsService.type || 'AtprotoPersonalDataServer',
      },
    };

    const signerDid = rotationKeypair.did();
    if (!rotationKeys.includes(signerDid)) {
      return jsonError(
        400,
        'RotationKeyMismatch',
        `Configured PDS_PLC_ROTATION_KEY (${signerDid}) is not present in PLC rotationKeys. Update PLC or your configuration.`,
      );
    }

    const unsignedOperation = {
      type: 'plc_operation',
      rotationKeys,
      verificationMethods,
      alsoKnownAs,
      services,
      prev: previousCid.toString(),
    };

    const encodedBytes = dagCbor.encode(unsignedOperation);
    const signature = await rotationKeypair.sign(encodedBytes);
    const signatureBase64Url = uint8arrays.toString(signature, 'base64url');
    const operation = { ...unsignedOperation, sig: signatureBase64Url };

    return new Response(JSON.stringify({ operation }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    if (error instanceof XRPCError) {
      return error.toResponse();
    }
    logger.error('sign_plc_operation_failed', {
      error: errorMessage(error),
    });
    return jsonError(500, 'InternalServerError', 'Failed to sign PLC operation');
  }
}
