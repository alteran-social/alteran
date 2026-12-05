import {
  CLOCK_SKEW_SEC,
  SPACE_CREDENTIAL_MAX_AGE_SEC,
  SpaceTokenError,
  createDelegationToken,
  createSpaceCredential,
  isP256DidKey,
  verifySpaceToken,
} from '@atproto/space';
import {
  type DidString,
  SpaceRef,
  type SpaceRefString,
  isValidDid,
} from '@atproto/syntax';
import type { Env } from '../../env';
import { InvalidRequest, ServerMisconfigured, XRPCError } from '../errors';
import { getRuntimeString, resolveSecret } from '../secrets';
import {
  type ClientAttestationVerificationOptions,
  type VerifiedClientAttestation,
  resetClientAttestationCachesForTests,
  verifyClientAttestation,
} from './client-attestation';
import { resolveAtprotoSigningKey } from './did-resolution';
import { CredentialRevoked, InvalidDelegationToken } from './errors';
import { loadSigningKeypair } from './keys';
import { consumeReplayNonce } from './replay-nonce';
import { isSpaceCredentialRevoked } from './revocation';
import { parseSpaceRef, spaceHostAudience, tryParseSpaceRef } from './uri';

export {
  resetClientAttestationCachesForTests,
  verifyClientAttestation,
  type ClientAttestationVerificationOptions,
  type VerifiedClientAttestation,
};

export type SpaceTokenVerificationOptions = {
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
  readonly resolveSigningKey?: (
    did: string,
    forceRefresh: boolean,
  ) => Promise<string | null>;
};

export type VerifiedDelegationToken = {
  readonly repo: DidString;
  readonly space: SpaceRefString;
  readonly jti: string;
  readonly iat: number;
  readonly exp: number;
};

export type VerifiedSpaceCredential = {
  readonly space: SpaceRefString;
  readonly spaceReference: SpaceRef;
  readonly iss: DidString;
  readonly keyId: DidString;
  readonly jti: string;
  readonly iat: number;
  readonly exp: number;
};

async function resolveOptionalConfiguredDid(
  environment: Env,
): Promise<DidString | null> {
  const rawDid =
    (await resolveSecret(environment.PDS_DID)) ??
    (await getRuntimeString(environment, 'PDS_DID', '')) ??
    '';
  const trimmed = rawDid.trim();
  return isValidDid(trimmed) ? trimmed : null;
}

async function resolveConfiguredDid(environment: Env): Promise<DidString> {
  const configured = await resolveOptionalConfiguredDid(environment);
  if (configured === null) {
    throw new ServerMisconfigured('PDS_DID is not configured as a valid DID');
  }
  return configured;
}

function buildKeyResolver(
  environment: Env,
  options: SpaceTokenVerificationOptions,
): (issuerDid: string, forceRefresh: boolean) => Promise<string> {
  return async (issuerDid: string, forceRefresh: boolean): Promise<string> => {
    if (options.resolveSigningKey) {
      const resolved = await options.resolveSigningKey(issuerDid, forceRefresh);
      if (resolved === null) {
        throw new SpaceTokenError(
          `Could not resolve #atproto signing key for ${issuerDid}`,
          'BadJwtIss',
        );
      }
      return resolved;
    }

    // Resolve this PDS's own signing keypair locally when verifying self-issued
    // delegation tokens and space credentials, avoiding PLC round-trips and
    // self-origin SSRF blocks on did:web hosts.
    const configuredDid = await resolveOptionalConfiguredDid(environment);
    if (configuredDid !== null && issuerDid === configuredDid) {
      const localKeypair = await loadSigningKeypair(environment);
      if (localKeypair !== null) {
        return localKeypair.did();
      }
    }

    const resolved = await resolveAtprotoSigningKey(issuerDid, {
      forceRefresh,
      signal: options.signal,
      environment,
      fetchImplementation: options.fetchImplementation,
    });
    if (resolved === null) {
      throw new SpaceTokenError(
        `Could not resolve #atproto signing key for ${issuerDid}`,
        'BadJwtIss',
      );
    }
    return resolved;
  };
}

export async function mintDelegationToken(
  environment: Env,
  spaceReference: SpaceRef | SpaceRefString,
  options?: { readonly issuerDid?: DidString; readonly expiresInSeconds?: number },
): Promise<string> {
  const parsedSpace =
    typeof spaceReference === 'string'
      ? parseSpaceRef(spaceReference)
      : spaceReference;
  const keypair = await loadSigningKeypair(environment);
  if (keypair === null) {
    throw new ServerMisconfigured(
      'REPO_SIGNING_KEY is required to mint delegation tokens',
    );
  }
  const issuerDid = options?.issuerDid ?? (await resolveConfiguredDid(environment));

  return createDelegationToken({
    iss: issuerDid,
    sub: parsedSpace.toString(),
    aud: spaceHostAudience(parsedSpace.spaceDid),
    keypair,
    expiresInSec: options?.expiresInSeconds ?? 60,
  });
}

export async function verifyDelegationToken(
  environment: Env,
  token: string,
  expectedSpaceReference: SpaceRef | SpaceRefString,
  options: SpaceTokenVerificationOptions = {},
): Promise<VerifiedDelegationToken> {
  const expectedSpace =
    typeof expectedSpaceReference === 'string'
      ? parseSpaceRef(expectedSpaceReference)
      : expectedSpaceReference;
  const expectedSpaceUri = expectedSpace.toString();

  let payload: Awaited<ReturnType<typeof verifySpaceToken<'delegation'>>>['payload'];
  try {
    const verified = await verifySpaceToken('delegation', token, {
      aud: spaceHostAudience(expectedSpace.spaceDid),
      sub: expectedSpaceUri,
      getSigningKey: buildKeyResolver(environment, options),
    });
    payload = verified.payload;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    throw new InvalidDelegationToken(message);
  }

  if (!isValidDid(payload.iss)) {
    throw new InvalidDelegationToken('Delegation token issuer must be a valid DID');
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  const maxLifetimeSeconds = 300;
  if (
    payload.jti.trim().length === 0 ||
    !Number.isFinite(payload.iat) ||
    !Number.isFinite(payload.exp) ||
    payload.exp <= payload.iat ||
    payload.exp - payload.iat > maxLifetimeSeconds ||
    payload.iat > nowSeconds + CLOCK_SKEW_SEC ||
    payload.exp > nowSeconds + maxLifetimeSeconds + CLOCK_SKEW_SEC
  ) {
    throw new InvalidDelegationToken('Delegation token timestamps are invalid');
  }

  // Consume single-use jti ONLY after valid signature verification.
  // Keep the nonce well past exp + clock skew so pruning cannot reopen a replay window.
  const unique = await consumeReplayNonce(
    environment,
    'space-delegation',
    payload.iss,
    payload.jti,
    (payload.exp + 2 * CLOCK_SKEW_SEC) * 1000,
  );
  if (!unique) {
    throw new InvalidDelegationToken('Delegation token has already been used');
  }

  return {
    repo: payload.iss,
    space: expectedSpaceUri,
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
}

export async function mintSpaceCredential(
  environment: Env,
  options: {
    readonly spaceRef: SpaceRef | SpaceRefString;
    readonly credentialKey: string;
    readonly expiresInSeconds?: number;
  },
): Promise<string> {
  const parsedSpace =
    typeof options.spaceRef === 'string'
      ? parseSpaceRef(options.spaceRef)
      : options.spaceRef;

  if (!isP256DidKey(options.credentialKey)) {
    throw new InvalidRequest('credentialKey must be a P-256 did:key');
  }

  const keypair = await loadSigningKeypair(environment);
  if (keypair === null) {
    throw new ServerMisconfigured(
      'REPO_SIGNING_KEY is required to mint space credentials',
    );
  }

  return createSpaceCredential({
    iss: parsedSpace.spaceDid,
    sub: parsedSpace.toString(),
    keyId: options.credentialKey,
    keypair,
    expiresInSec: options.expiresInSeconds ?? 600,
  });
}

export async function verifySpaceCredential(
  environment: Env,
  token: string,
  options: SpaceTokenVerificationOptions & {
    readonly skipRevocationCheck?: boolean;
  } = {},
): Promise<VerifiedSpaceCredential> {
  let payload: Awaited<ReturnType<typeof verifySpaceToken<'credential'>>>['payload'];
  try {
    const verified = await verifySpaceToken('credential', token, {
      getSigningKey: buildKeyResolver(environment, options),
    });
    payload = verified.payload;
  } catch (error) {
    if (error instanceof SpaceTokenError) {
      throw new XRPCError(error.code, error.message, 401);
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new XRPCError('BadJwt', `Invalid space credential: ${message}`, 401);
  }

  const spaceReference = tryParseSpaceRef(payload.sub);
  if (spaceReference === null) {
    throw new XRPCError(
      'BadJwtSub',
      `Space credential subject is not a valid space URI: ${payload.sub}`,
      401,
    );
  }

  if (payload.iss !== spaceReference.spaceDid) {
    throw new XRPCError(
      'BadJwtIss',
      'Space credential issuer is not the space authority',
      401,
    );
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (
    !Number.isFinite(payload.iat) ||
    payload.exp <= payload.iat ||
    payload.exp - payload.iat > SPACE_CREDENTIAL_MAX_AGE_SEC ||
    payload.iat > nowSeconds + CLOCK_SKEW_SEC
  ) {
    throw new XRPCError('BadJwt', 'Invalid space credential lifetime', 401);
  }

  const keyId = payload.cnf.kid;
  if (!isP256DidKey(keyId)) {
    throw new XRPCError(
      'BadJwtCnf',
      'Space credential cnf.kid must be a P-256 did:key',
      401,
    );
  }

  const spaceUri = spaceReference.toString();
  if (!options.skipRevocationCheck) {
    const revoked = await isSpaceCredentialRevoked(
      environment,
      spaceUri,
      payload.jti,
    );
    if (revoked) {
      throw new CredentialRevoked();
    }
  }

  return {
    space: spaceUri,
    spaceReference,
    iss: spaceReference.spaceDid,
    keyId,
    jti: payload.jti,
    iat: payload.iat,
    exp: payload.exp,
  };
}
