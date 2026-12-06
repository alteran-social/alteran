import type { DidString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { Env } from '../../../env';
import { logger } from '../../../lib/logger';
import { resolveDidServiceEndpoint } from '../../../lib/space/did-resolution';
import {
  AppNotAuthorized,
  SpaceNotFound,
  UpstreamFailure,
} from '../../../lib/space/errors';
import { isSafeXrpcBaseUrl, safeFetchJson } from '../../../lib/space/safe-client';
import { createSpaceServiceAuthHeader } from '../../../lib/space/service-auth';
import {
  MANAGED_SPACE_POLICY_TYPE,
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
  type ManagedSpacePolicy,
  type MemberSpacePolicy,
  type PersonalSpacePolicy,
  type SpacePolicy,
  areMembersPublished,
  assertMemberspacePolicy,
  isAppAuthorizedForPolicy,
  isAtprotoDidRefAbsolute,
  isPolicyPublished,
  normalizeSpacePolicy,
  parseArchivedSpacePolicy,
} from './policy-validation';

export {
  MANAGED_SPACE_POLICY_TYPE,
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
  areMembersPublished,
  assertMemberspacePolicy,
  isAppAuthorizedForPolicy,
  isAtprotoDidRefAbsolute,
  isPolicyPublished,
  normalizeSpacePolicy,
  parseArchivedSpacePolicy,
  type ManagedSpacePolicy,
  type MemberSpacePolicy,
  type PersonalSpacePolicy,
  type SpacePolicy,
};

const MANAGED_CHECK_ACCESS_LXM = 'com.atproto.managedspace.checkAccess';
const MANAGED_CHECK_TIMEOUT_MILLISECONDS = 10_000;
const MANAGED_CHECK_MAX_RESPONSE_BYTES = 64 * 1024;

type AccessKind = 'read' | 'write';

type ManagedAccessDecision = {
  readonly read: boolean;
  readonly write: boolean;
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function parseStoredPolicy(policyJson: string): SpacePolicy {
  const parsed: unknown = JSON.parse(policyJson);
  return normalizeSpacePolicy(parsed);
}

export async function getSpacePolicy(
  environment: Env,
  space: SpaceRefString,
): Promise<SpacePolicy | null> {
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT policy_json FROM space_policy WHERE uri = ?',
  )
    .bind(space)
    .first<{ readonly policy_json: string }>();

  if (!row) return null;
  return parseStoredPolicy(row.policy_json);
}

export async function getActiveSpacePolicy(
  environment: Env,
  space: SpaceRefString,
): Promise<SpacePolicy> {
  const row = await environment.ALTERAN_DB.prepare(
    `SELECT space.deleted_at, space_policy.policy_json
     FROM space
     INNER JOIN space_policy ON space_policy.uri = space.uri
     WHERE space.uri = ?`,
  )
    .bind(space)
    .first<{
      readonly deleted_at: string | null;
      readonly policy_json: string;
    }>();

  if (!row || row.deleted_at !== null) {
    throw new SpaceNotFound('Space not found');
  }
  return parseStoredPolicy(row.policy_json);
}

async function checkManagedSpaceAccess(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly managingApp: string;
    readonly repoDid?: DidString;
    readonly clientId?: string;
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<ManagedAccessDecision> {
  const spaceUri = input.spaceReference.toString();
  try {
    const endpoint = await resolveDidServiceEndpoint(input.managingApp, {
      signal: input.signal,
      environment,
      fetchImplementation: input.fetchImplementation,
    });
    if (endpoint === null || !isSafeXrpcBaseUrl(endpoint, environment)) {
      throw new Error('Could not resolve a safe managing app endpoint');
    }

    const serviceAuth = await createSpaceServiceAuthHeader(environment, {
      issuerDid: input.spaceReference.spaceDid,
      audience: input.managingApp,
      lxm: MANAGED_CHECK_ACCESS_LXM,
    });

    const queryParameters = new URLSearchParams({ space: spaceUri });
    if (input.repoDid !== undefined) {
      queryParameters.set('repo', input.repoDid);
    }
    if (input.clientId !== undefined) {
      queryParameters.set('clientId', input.clientId);
    }

    const requestUrl = `${endpoint.replace(/\/+$/, '')}/xrpc/${MANAGED_CHECK_ACCESS_LXM}?${queryParameters.toString()}`;
    const response = await safeFetchJson<unknown>(requestUrl, {
      method: 'GET',
      headers: { authorization: serviceAuth.authorization },
      signal: input.signal,
      timeoutMs: MANAGED_CHECK_TIMEOUT_MILLISECONDS,
      maxResponseBytes: MANAGED_CHECK_MAX_RESPONSE_BYTES,
      environment,
      fetchImplementation: input.fetchImplementation,
    });

    if (
      !isPlainRecord(response.data) ||
      typeof response.data.read !== 'boolean' ||
      typeof response.data.write !== 'boolean'
    ) {
      throw new Error('Managing app returned an invalid checkAccess response');
    }

    return {
      read: response.data.read,
      write: response.data.write,
    };
  } catch (error) {
    logger.warn('space_managed_check_access_failed', {
      space: spaceUri,
      managingApp: input.managingApp,
      repoDid: input.repoDid,
      error: error instanceof Error ? error.message : String(error),
    });
    throw new UpstreamFailure('Managing app did not answer');
  }
}

async function authorizeSpaceRepoAccess(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly policy: SpacePolicy;
    readonly access: AccessKind;
    readonly repoDid?: DidString;
    readonly clientId?: string;
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<boolean> {
  // The space authority is always admitted locally under every policy so it
  // can never be locked out by a misconfigured or unreachable managing app.
  if (input.repoDid !== undefined && input.repoDid === input.spaceReference.spaceDid) {
    return true;
  }

  switch (input.policy.$type) {
    case PERSONAL_SPACE_POLICY_TYPE:
      return false;

    case MEMBER_SPACE_POLICY_TYPE: {
      if (input.access === 'read' && input.policy.publicRead) {
        return true;
      }
      if (input.repoDid === undefined) {
        return false;
      }
      const member = await environment.ALTERAN_DB.prepare(
        'SELECT read, write FROM memberspace_member WHERE space = ? AND did = ?',
      )
        .bind(input.spaceReference.toString(), input.repoDid)
        .first<{ readonly read: number; readonly write: number }>();

      if (input.access === 'read') {
        return member !== null && member.read === 1;
      }
      // An explicit member entry with write=false overrides publicWrite=true.
      if (member !== null) {
        return member.write === 1;
      }
      return input.policy.publicWrite === true;
    }

    case MANAGED_SPACE_POLICY_TYPE: {
      const decision = await checkManagedSpaceAccess(environment, {
        spaceReference: input.spaceReference,
        managingApp: input.policy.managingApp,
        repoDid: input.repoDid,
        clientId: input.clientId,
        signal: input.signal,
        fetchImplementation: input.fetchImplementation,
      });
      return decision[input.access];
    }
  }
}

export async function authorizeSpaceAccountAndApp(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly policy: SpacePolicy;
    readonly repoDid?: DidString;
    readonly clientId?: string;
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  const accountAllowed = await authorizeSpaceRepoAccess(environment, {
    spaceReference: input.spaceReference,
    policy: input.policy,
    access: 'read',
    repoDid: input.repoDid,
    clientId: input.clientId,
    signal: input.signal,
    fetchImplementation: input.fetchImplementation,
  });

  if (!accountAllowed) {
    throw new SpaceNotFound('Space not found');
  }

  if (!isAppAuthorizedForPolicy(input.policy, input.clientId)) {
    throw new AppNotAuthorized('Application not authorized for this space');
  }
}

export async function authorizeSpaceWriterRepo(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly policy: SpacePolicy;
    readonly repoDid: DidString;
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<boolean> {
  return authorizeSpaceRepoAccess(environment, {
    spaceReference: input.spaceReference,
    policy: input.policy,
    access: 'write',
    repoDid: input.repoDid,
    signal: input.signal,
    fetchImplementation: input.fetchImplementation,
  });
}
