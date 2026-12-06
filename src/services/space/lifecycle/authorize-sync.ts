import { isP256DidKey, parseSpaceToken } from '@atproto/space';
import {
  type DidString,
  type SpaceRef,
  isValidUri,
  toDatetimeString,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidRequest, XRPCError } from '../../../lib/errors';
import { SpaceDeleted } from '../../../lib/space/errors';
import { assertActiveSpaceHost } from '../../../lib/space/host-availability';
import {
  type SpaceTokenVerificationOptions,
  mintSpaceCredential,
  verifyClientAttestation,
  verifyDelegationToken,
} from '../../../lib/space/tokens';
import { parseSpaceRef, spaceHostAudience } from '../../../lib/space/uri';
import {
  confirmSyncerRegistration,
  getSyncerNotifyRegistration,
  putSyncerNotifyRegistration,
  removeSyncerNotifyRegistration,
} from '../notifications/outbox';
import {
  authorizeSpaceAccountAndApp,
  getActiveSpacePolicy,
} from '../policies/policy';
import { isPlainJsonObject } from './http-helpers';

const MAX_NOTIFY_TOKEN_LENGTH = 512;

export type AuthorizeSpaceSyncNotifyInput = {
  readonly endpoint: string;
  readonly token: string;
};

export type ParsedAuthorizeSpaceSyncInput = {
  readonly spaceReference: SpaceRef;
  readonly credentialKey: string;
  readonly delegationToken?: string;
  readonly clientAttestation?: string;
  readonly notify?: AuthorizeSpaceSyncNotifyInput;
};

export type AuthorizeSpaceSyncOutput = {
  readonly credential: string;
  readonly spaceRev?: string;
};

export function parseAuthorizeSpaceSyncBody(
  body: Readonly<Record<string, unknown>>,
): ParsedAuthorizeSpaceSyncInput {
  const spaceReference = parseSpaceRef(body.space);

  if (typeof body.credentialKey !== 'string' || !isP256DidKey(body.credentialKey)) {
    throw new InvalidRequest('credentialKey must be a P-256 did:key');
  }

  let delegationToken: string | undefined;
  if (body.delegationToken !== undefined) {
    if (typeof body.delegationToken !== 'string' || body.delegationToken.length === 0) {
      throw new InvalidRequest('delegationToken must be a non-empty string');
    }
    delegationToken = body.delegationToken;
  }

  let clientAttestation: string | undefined;
  if (body.clientAttestation !== undefined) {
    if (typeof body.clientAttestation !== 'string' || body.clientAttestation.length === 0) {
      throw new InvalidRequest('clientAttestation must be a non-empty string');
    }
    clientAttestation = body.clientAttestation;
  }

  let notify: AuthorizeSpaceSyncNotifyInput | undefined;
  if (body.notify !== undefined) {
    if (!isPlainJsonObject(body.notify)) {
      throw new InvalidRequest('notify must be an object');
    }
    if (typeof body.notify.endpoint !== 'string' || !isValidUri(body.notify.endpoint)) {
      throw new InvalidRequest('notify.endpoint must be a valid URI');
    }
    if (
      typeof body.notify.token !== 'string' ||
      body.notify.token.length === 0 ||
      body.notify.token.length > MAX_NOTIFY_TOKEN_LENGTH
    ) {
      throw new InvalidRequest(
        `notify.token must be a non-empty string up to ${MAX_NOTIFY_TOKEN_LENGTH} characters`,
      );
    }
    notify = {
      endpoint: body.notify.endpoint,
      token: body.notify.token,
    };
  }

  return {
    spaceReference,
    credentialKey: body.credentialKey,
    ...(delegationToken !== undefined ? { delegationToken } : {}),
    ...(clientAttestation !== undefined ? { clientAttestation } : {}),
    ...(notify !== undefined ? { notify } : {}),
  };
}

export async function authorizeSpaceSync(
  environment: Env,
  input: ParsedAuthorizeSpaceSyncInput,
  options: SpaceTokenVerificationOptions = {},
): Promise<AuthorizeSpaceSyncOutput> {
  const { spaceReference, credentialKey, delegationToken, clientAttestation, notify } = input;
  const spaceUri = spaceReference.toString();

  // Precedence step 2: host availability before space state.
  await assertActiveSpaceHost(environment, spaceReference);

  // Precedence step 3: SpaceDeleted MUST be answered before verifying
  // delegationToken or clientAttestation so syncers that missed a deletion
  // notice always discover deletion on reauthorization.
  const existingSpace = await environment.ALTERAN_DB.prepare(
    'SELECT deleted_at FROM space WHERE uri = ? LIMIT 1',
  )
    .bind(spaceUri)
    .first<{ readonly deleted_at: string | null }>();
  if (existingSpace !== null && existingSpace.deleted_at !== null) {
    throw new SpaceDeleted('Space has been deleted');
  }

  // Precedence step 4: verify optional delegation token.
  let repoDid: DidString | undefined;
  if (delegationToken !== undefined) {
    const verifiedDelegation = await verifyDelegationToken(
      environment,
      delegationToken,
      spaceReference,
      options,
    );
    repoDid = verifiedDelegation.repo;
  }

  // Precedence step 5: verify optional client attestation.
  let clientId: string | undefined;
  if (clientAttestation !== undefined) {
    const verifiedAttestation = await verifyClientAttestation(
      environment,
      clientAttestation,
      spaceHostAudience(spaceReference.spaceDid),
      {
        signal: options.signal,
        fetchImplementation: options.fetchImplementation,
      },
    );
    clientId = verifiedAttestation.clientId;
  }

  // Precedence step 6: load policy and check account FIRST, app SECOND.
  // Refusal (400) withdraws any supplied notify registration; upstream outage
  // (502 UpstreamFailure) leaves existing registrations intact.
  const policy = await getActiveSpacePolicy(environment, spaceUri);
  try {
    await authorizeSpaceAccountAndApp(environment, {
      spaceReference,
      policy,
      repoDid,
      clientId,
      signal: options.signal,
      fetchImplementation: options.fetchImplementation,
    });
  } catch (error) {
    if (notify !== undefined && error instanceof XRPCError && error.status === 400) {
      await removeSyncerNotifyRegistration(environment, spaceUri, notify);
    }
    throw error;
  }

  // Precedence step 7: confirm new notify registration if not already registered.
  if (notify !== undefined) {
    const existingRegistration = await getSyncerNotifyRegistration(
      environment,
      spaceUri,
      notify,
    );
    if (existingRegistration === null) {
      await confirmSyncerRegistration(environment, spaceReference, notify, {
        signal: options.signal,
        fetchImplementation: options.fetchImplementation,
      });
    }
  }

  // Precedence step 8: mint credential, then persist/renew notify registration.
  const credential = await mintSpaceCredential(environment, {
    spaceRef: spaceReference,
    credentialKey,
  });

  if (notify !== undefined) {
    const { exp } = parseSpaceToken('credential', credential).payload;
    await putSyncerNotifyRegistration(environment, {
      space: spaceUri,
      endpoint: notify.endpoint,
      token: notify.token,
      expiresAt: toDatetimeString(exp * 1000),
    });
  }

  // Precedence step 9: read deleted_at and spaceRev AFTER registering so every
  // subsequent update reaches the registered endpoint and a concurrent
  // deleteHostedSpace during Steps 6-8 (with or without notify) never returns
  // a minted credential.
  const latestSpace = await environment.ALTERAN_DB.prepare(
    'SELECT deleted_at AS deletedAt, space_rev AS spaceRev FROM space WHERE uri = ? LIMIT 1',
  )
    .bind(spaceUri)
    .first<{
      readonly deletedAt: string | null;
      readonly spaceRev: string | null;
    }>();
  if (latestSpace === null || latestSpace.deletedAt !== null) {
    throw new SpaceDeleted('Space has been deleted');
  }

  const spaceRev = latestSpace.spaceRev ?? undefined;
  return {
    credential,
    ...(spaceRev !== undefined ? { spaceRev } : {}),
  };
}
