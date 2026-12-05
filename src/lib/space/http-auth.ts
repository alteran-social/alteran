import { SpaceSignatureError, verifyCredentialSig } from '@atproto/space';
import {
  type DidString,
  SpaceRef,
  type SpaceRefString,
  isValidDid,
} from '@atproto/syntax';
import { getAccountState } from '../../db/dal';
import type { Env } from '../../env';
import { authenticateRequest } from '../auth';
import { AuthTokenExpiredError } from '../auth-errors';
import {
  type AuthAccessContext,
  type SpaceAccessOperation,
  type SpaceAccessOptions,
  type SpaceAccessTarget,
  canAccessSpace,
  canDeleteAnyCollectionInSpace,
} from '../auth-scope';
import { AuthRequired, Forbidden, InvalidToken, XRPCError } from '../errors';
import {
  ResourceAuthError,
  verifyResourceRequestHybrid,
} from '../oauth/resource';
import {
  AccountDeactivated,
  AccountTakedown,
  BadSpaceAudience,
  BadSpaceSignature,
  CredentialRevoked,
  InvalidCredential,
  NotAuthorized,
  RepoNotFound,
} from './errors';
import {
  assertActiveSpaceHost,
  assertSpaceHost,
  assertSpaceRepoAvailability,
} from './host-availability';
import { isSpaceCredentialRevoked } from './revocation';
import {
  type SpaceTokenVerificationOptions,
  verifySpaceCredential,
} from './tokens';
import { parseSpaceRef } from './uri';

export {
  assertActiveSpaceHost,
  assertSpaceHost,
  assertSpaceRepoAvailability,
};

export type SpaceCredentialPrincipal = {
  readonly tag: 'spaceCredential';
  readonly space: SpaceRefString;
  readonly audience: DidString;
  readonly jti: string;
  readonly keyId: string;
};

export type SpaceOAuthPrincipal = {
  readonly tag: 'oauth';
  readonly did: DidString;
  readonly access: AuthAccessContext;
  readonly token: string;
};

export type SpaceLegacyFullPrincipal = {
  readonly tag: 'legacyFull';
  readonly did: DidString;
  readonly access: AuthAccessContext;
  readonly token: string;
};

export type SpaceAccountPrincipal =
  | SpaceOAuthPrincipal
  | SpaceLegacyFullPrincipal;

export type SpaceAuthPrincipal =
  | SpaceCredentialPrincipal
  | SpaceAccountPrincipal;

export type AuthenticateSpaceReadOptions = SpaceTokenVerificationOptions & {
  readonly spaceRef: SpaceRef | SpaceRefString;
  readonly repoDid: DidString;
  readonly allowTakendown?: boolean;
};

export type AuthenticateSpaceWriteOrManageOptions = {
  readonly checkTakedown?: boolean;
  readonly checkDeactivated?: boolean;
  readonly allowTakendown?: boolean;
};

type ParsedAuthScheme =
  | { readonly tag: 'missing' }
  | {
      readonly tag: 'present';
      readonly scheme: string;
      readonly rawAuthorization: string;
      readonly token: string;
    };

function extractAuthHeader(request: Request): ParsedAuthScheme {
  const rawAuthorization = request.headers.get('authorization');
  if (rawAuthorization === null || rawAuthorization.trim().length === 0) {
    return { tag: 'missing' };
  }

  const trimmed = rawAuthorization.trim();
  const firstSpace = trimmed.indexOf(' ');
  if (firstSpace <= 0) {
    if (trimmed.toLowerCase().startsWith('atproto-space-credential')) {
      throw new BadSpaceSignature(
        'Malformed space credential authorization header',
      );
    }
    throw new InvalidToken('Malformed authorization header');
  }

  const scheme = trimmed.slice(0, firstSpace).toLowerCase();
  const rest = trimmed.slice(firstSpace + 1);
  if (scheme === 'atproto-space-credential') {
    const parts = trimmed.split(' ');
    if (parts.length !== 2 || !parts[1] || rawAuthorization.includes(',')) {
      throw new BadSpaceSignature(
        'Malformed space credential authorization header',
      );
    }
    return {
      tag: 'present',
      scheme,
      rawAuthorization,
      token: parts[1],
    };
  }

  const token = rest.trim();
  if (!token) {
    throw new InvalidToken('Malformed authorization header');
  }
  return {
    tag: 'present',
    scheme,
    rawAuthorization,
    token,
  };
}

function spaceTargetFromRef(spaceReference: SpaceRef): SpaceAccessTarget {
  return {
    authority: spaceReference.spaceDid,
    spaceType: spaceReference.spaceType,
    skey: spaceReference.skey,
  };
}

function normalizeSpaceRef(spaceRef: SpaceRef | SpaceRefString): SpaceRef {
  return typeof spaceRef === 'string' ? parseSpaceRef(spaceRef) : spaceRef;
}

async function verifySpaceCredentialRequest(
  request: Request,
  environment: Env,
  rawAuthorization: string,
  credentialToken: string,
  expectedSpaceReference: SpaceRef,
  expectedAudience: DidString,
  options: SpaceTokenVerificationOptions,
): Promise<SpaceCredentialPrincipal> {
  const verifiedCredential = await verifySpaceCredential(
    environment,
    credentialToken,
    {
      ...options,
      skipRevocationCheck: true,
    },
  );

  const rawAudience = request.headers.get('atproto-space-audience');
  if (
    rawAudience === null ||
    rawAudience.includes(',') ||
    !isValidDid(rawAudience.trim())
  ) {
    throw new BadSpaceSignature(
      'Missing or malformed Atproto-Space-Audience header',
    );
  }
  const audience = rawAudience.trim() as DidString;

  try {
    // Preserve the exact raw received Authorization header in the RFC 9421 base.
    await verifyCredentialSig(
      {
        authorization: rawAuthorization,
        'atproto-space-audience': rawAudience,
        'signature-input': request.headers.get('signature-input') ?? undefined,
        signature: request.headers.get('signature') ?? undefined,
      },
      verifiedCredential.keyId,
    );
  } catch (error) {
    if (error instanceof SpaceSignatureError) {
      throw new BadSpaceSignature(error.message);
    }
    throw error;
  }

  const revoked = await isSpaceCredentialRevoked(
    environment,
    verifiedCredential.space,
    verifiedCredential.jti,
  );
  if (revoked) {
    throw new CredentialRevoked();
  }

  if (audience !== expectedAudience) {
    throw new BadSpaceAudience();
  }

  if (verifiedCredential.space !== expectedSpaceReference.toString()) {
    throw new InvalidCredential();
  }

  return {
    tag: 'spaceCredential',
    space: verifiedCredential.space,
    audience,
    jti: verifiedCredential.jti,
    keyId: verifiedCredential.keyId,
  };
}

async function authenticateAccountPrincipal(
  request: Request,
  environment: Env,
  scheme: string,
  allowTakendownScope: boolean,
): Promise<SpaceAccountPrincipal> {
  if (scheme === 'dpop') {
    let result: Awaited<ReturnType<typeof verifyResourceRequestHybrid>>;
    try {
      result = await verifyResourceRequestHybrid(environment, request);
    } catch (error) {
      if (error instanceof ResourceAuthError) {
        if (error.code === 'use_dpop_nonce') throw error;
        if (error.code === 'expired_token') {
          throw new AuthTokenExpiredError(error.message);
        }
        throw new InvalidToken(error.message);
      }
      throw error;
    }

    if (!result || !isValidDid(result.did)) {
      throw new InvalidToken('Invalid OAuth DPoP token');
    }

    return {
      tag: 'oauth',
      did: result.did,
      access: result.access,
      token: result.token,
    };
  }

  if (scheme === 'bearer') {
    const legacy = await authenticateRequest(request, environment);
    if (!legacy || !isValidDid(legacy.claims.sub)) {
      throw new InvalidToken('Invalid bearer access token');
    }

    if (legacy.access.isAppPassword) {
      throw new InvalidToken('App passwords cannot access permissioned spaces');
    }

    if (legacy.access.kind === 'takendown') {
      if (!allowTakendownScope) throw new AccountTakedown();
    } else if (!legacy.access.isFullAccess) {
      throw new InvalidToken('Bearer token scope is not permitted for spaces');
    }

    return {
      tag: 'legacyFull',
      did: legacy.claims.sub,
      access: legacy.access,
      token: legacy.token,
    };
  }

  throw new InvalidToken(`Unsupported authorization scheme: ${scheme}`);
}

function throwDeniedSpaceAccess(
  principal: SpaceAccountPrincipal,
  options?: SpaceAccessOptions,
): never {
  if (principal.access.accountStatus === 'deleted') {
    throw new Forbidden('Account not found');
  }
  if (
    !options?.allowTakendown &&
    (principal.access.isTakendown || principal.access.accountStatus === 'suspended')
  ) {
    throw new AccountTakedown(
      principal.access.accountStatus === 'suspended'
        ? 'Account is suspended'
        : undefined,
    );
  }
  if (principal.tag === 'oauth') {
    throw new XRPCError('ScopeMissingError', 'Missing required scope', 403);
  }
  throw new InvalidToken('Credential does not permit this space operation');
}

export function assertSpacePermission(
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef | SpaceRefString,
  operation: SpaceAccessOperation,
  options?: SpaceAccessOptions,
): void {
  const parsedSpace = normalizeSpaceRef(spaceReference);
  const allowed = canAccessSpace(
    principal.access,
    spaceTargetFromRef(parsedSpace),
    operation,
    options,
  );
  if (allowed) return;
  throwDeniedSpaceAccess(principal, options);
}

export function assertClearEmptySpacePermission(
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef | SpaceRefString,
): void {
  const target = spaceTargetFromRef(normalizeSpaceRef(spaceReference));
  const allowed =
    canAccessSpace(principal.access, target, { action: 'read_self' }) ||
    canDeleteAnyCollectionInSpace(principal.access, target);
  if (allowed) return;
  throwDeniedSpaceAccess(principal);
}

export function assertSpaceAuthority(
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef | SpaceRefString,
  operation: SpaceAccessOperation,
): void {
  const parsedSpace = normalizeSpaceRef(spaceReference);
  assertSpacePermission(principal, parsedSpace, operation);
  if (parsedSpace.spaceDid !== principal.did) {
    throw new NotAuthorized('Not the space authority');
  }
}

export async function authenticateSpaceRead(
  request: Request,
  environment: Env,
  options: AuthenticateSpaceReadOptions,
): Promise<SpaceAuthPrincipal> {
  const parsedSpace = normalizeSpaceRef(options.spaceRef);
  const parsedHeader = extractAuthHeader(request);
  if (parsedHeader.tag === 'missing') {
    throw new AuthRequired();
  }

  if (parsedHeader.scheme === 'atproto-space-credential') {
    return verifySpaceCredentialRequest(
      request,
      environment,
      parsedHeader.rawAuthorization,
      parsedHeader.token,
      parsedSpace,
      options.repoDid,
      options,
    );
  }

  const principal = await authenticateAccountPrincipal(
    request,
    environment,
    parsedHeader.scheme,
    Boolean(options.allowTakendown),
  );

  // An account credential may only read its own repo in a space; reading
  // another account's repo requires a space credential issued by the authority.
  if (principal.did !== options.repoDid) {
    throw new RepoNotFound(`Could not find repo for DID: ${options.repoDid}`);
  }

  assertSpacePermission(
    principal,
    parsedSpace,
    { action: 'read_self' },
    { allowTakendown: options.allowTakendown },
  );

  return principal;
}

export async function authenticateSpaceWriteOrManage(
  request: Request,
  environment: Env,
  options: AuthenticateSpaceWriteOrManageOptions = {},
): Promise<SpaceAccountPrincipal> {
  const parsedHeader = extractAuthHeader(request);
  if (parsedHeader.tag === 'missing') {
    throw new AuthRequired();
  }
  if (parsedHeader.scheme === 'atproto-space-credential') {
    throw new InvalidToken('Space credentials are read-only');
  }

  const allowTakendown = Boolean(options.allowTakendown);
  const checkTakedown = options.checkTakedown ?? !allowTakendown;
  const checkDeactivated = options.checkDeactivated ?? true;

  const principal = await authenticateAccountPrincipal(
    request,
    environment,
    parsedHeader.scheme,
    allowTakendown,
  );

  const accountState = await getAccountState(environment, principal.did);
  if (accountState?.tag === 'deleted') {
    throw new Forbidden('Account not found');
  }
  if (
    checkTakedown &&
    (principal.access.isTakendown ||
      accountState?.tag === 'takendown' ||
      accountState?.tag === 'suspended')
  ) {
    throw new AccountTakedown(
      accountState?.tag === 'suspended' ? 'Account is suspended' : undefined,
    );
  }
  if (checkDeactivated && accountState?.tag === 'deactivated') {
    throw new AccountDeactivated();
  }

  return principal;
}

export async function authenticateSpaceCredentialOnly(
  request: Request,
  environment: Env,
  spaceRef: SpaceRef | SpaceRefString,
  options: SpaceTokenVerificationOptions = {},
): Promise<SpaceCredentialPrincipal> {
  const parsedSpace = normalizeSpaceRef(spaceRef);
  const parsedHeader = extractAuthHeader(request);
  if (parsedHeader.tag === 'missing') {
    throw new AuthRequired();
  }
  if (parsedHeader.scheme !== 'atproto-space-credential') {
    throw new InvalidToken('Endpoint requires an Atproto-Space-Credential');
  }

  return verifySpaceCredentialRequest(
    request,
    environment,
    parsedHeader.rawAuthorization,
    parsedHeader.token,
    parsedSpace,
    parsedSpace.spaceDid,
    options,
  );
}
