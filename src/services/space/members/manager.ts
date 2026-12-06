import {
  type DidString,
  type SpaceRef,
  isValidDid,
} from '@atproto/syntax';
import type { ExecutionContext } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import { InvalidCursor, SpaceNotFound } from '../../../lib/space/errors';
import {
  dispatchRepoUpdateNotification,
  dispatchWriterRemovedNotifications,
} from '../notifications/delivery';
import {
  assertMemberspacePolicy,
  normalizeSpacePolicy,
} from '../policies/policy';
import {
  type SpaceMemberAccessEntry,
  prepareAuthorityMemberDeletionWrites,
  prepareAuthorityMemberRecordWrites,
} from '../policies/publish';
import type { SpaceCommitResult } from '../records/store';
import { d1ChangedRows, runWithCasRetries } from '../writers/cas';
import {
  type RemovedSpaceWriterEntry,
  buildMembersMutationBatch,
} from './batch';
import {
  queryDidsInTable,
  readActiveMemberspaceContext,
  readExistingRecordCids,
} from './queries';

export const MAX_MEMBERS_PER_MUTATION = 100;

export type SpaceMemberView = {
  readonly did: DidString;
  readonly read: boolean;
  readonly write: boolean;
};

type MemberListRow = {
  readonly did: string;
  readonly read: number;
  readonly write: number;
};

export async function listSpaceMembers(
  environment: Env,
  spaceReference: SpaceRef,
  options: { readonly limit: number; readonly cursor?: string },
): Promise<{
  readonly members: readonly SpaceMemberView[];
  readonly cursor?: string;
}> {
  if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 1000) {
    throw new InvalidRequest('limit must be an integer between 1 and 1000');
  }
  if (options.cursor !== undefined && !isValidDid(options.cursor)) {
    throw new InvalidCursor('Malformed cursor');
  }

  const spaceUri = spaceReference.toString();
  const membersQuery =
    options.cursor !== undefined
      ? environment.ALTERAN_DB.prepare(
          `SELECT did, read, write
           FROM memberspace_member
           WHERE space = ? AND did > ?
           ORDER BY did ASC
           LIMIT ?`,
        ).bind(spaceUri, options.cursor, options.limit)
      : environment.ALTERAN_DB.prepare(
          `SELECT did, read, write
           FROM memberspace_member
           WHERE space = ?
           ORDER BY did ASC
           LIMIT ?`,
        ).bind(spaceUri, options.limit);

  const batchResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `SELECT space.deleted_at, space_policy.policy_json
       FROM space
       INNER JOIN space_policy ON space_policy.uri = space.uri
       WHERE space.uri = ?
       LIMIT 1`,
    ).bind(spaceUri),
    membersQuery,
  ]);

  const headerRow = (batchResults[0]?.results?.[0] ?? null) as {
    readonly deleted_at: string | null;
    readonly policy_json: string;
  } | null;
  if (headerRow === null || headerRow.deleted_at !== null) {
    throw new SpaceNotFound('Space not found');
  }
  const policy = normalizeSpacePolicy(JSON.parse(headerRow.policy_json));
  assertMemberspacePolicy(policy);

  const rows = (batchResults[1]?.results ?? []) as readonly MemberListRow[];
  const members: SpaceMemberView[] = rows.map((row) => ({
    did: row.did as DidString,
    read: row.read === 1,
    write: row.write === 1,
  }));
  const lastMember = members.at(-1);

  return {
    members,
    ...(lastMember !== undefined ? { cursor: lastMember.did } : {}),
  };
}

export async function putSpaceMembers(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly members: readonly SpaceMemberAccessEntry[];
    readonly executionContext?: ExecutionContext;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<{
  readonly commit: SpaceCommitResult | null;
  readonly removedWriters: readonly RemovedSpaceWriterEntry[];
}> {
  if (input.members.length > MAX_MEMBERS_PER_MUTATION) {
    throw new InvalidRequest(
      `At most ${MAX_MEMBERS_PER_MUTATION} members may be updated at once`,
    );
  }

  // Deduplicate by DID so the last entry in the request wins.
  const deduplicatedByDid = new Map<DidString, SpaceMemberAccessEntry>();
  for (const entry of input.members) {
    if (!isValidDid(entry.did)) {
      throw new InvalidRequest(`Invalid member DID: ${String(entry.did)}`);
    }
    if (typeof entry.read !== 'boolean' || typeof entry.write !== 'boolean') {
      throw new InvalidRequest('Member read and write flags must be booleans');
    }
    deduplicatedByDid.set(entry.did, {
      did: entry.did,
      read: entry.read,
      write: entry.write,
    });
  }

  const normalizedMembers = Array.from(deduplicatedByDid.values());
  if (normalizedMembers.length === 0) {
    await readActiveMemberspaceContext(environment, input.spaceReference);
    return { commit: null, removedWriters: [] };
  }

  const spaceUri = input.spaceReference.toString();
  const nonWritableDids = normalizedMembers
    .filter((member) => !member.write)
    .map((member) => member.did);

  const outcome = await runWithCasRetries<{
    readonly commit: SpaceCommitResult | null;
    readonly removedWriters: readonly RemovedSpaceWriterEntry[];
  }>(async () => {
    const context = await readActiveMemberspaceContext(
      environment,
      input.spaceReference,
    );
    const activeWriterDids = await queryDidsInTable(
      environment,
      'SELECT did FROM space_writer WHERE space = ? AND did IN',
      spaceUri,
      nonWritableDids,
      ' AND removed_at IS NULL',
    );
    const activeWritersToRemove = nonWritableDids.filter((did) =>
      activeWriterDids.has(did),
    );
    const publishedWrites = await prepareAuthorityMemberRecordWrites(
      environment,
      input.spaceReference,
      context.policy,
      normalizedMembers,
    );
    const existingRecordCids = await readExistingRecordCids(
      environment,
      publishedWrites.map((write) => write.uri),
    );

    const built = buildMembersMutationBatch(environment, {
      spaceReference: input.spaceReference,
      expectedPolicyJson: context.policyJson,
      expectedSpaceRev: context.spaceRev,
      spaceRepoExists: context.spaceRepoExists,
      expectedRepoRev: context.repoRev,
      existingSetHashBase64: context.repoSetHash,
      existingRecordCids,
      membersToUpsert: normalizedMembers,
      membersToDelete: [],
      activeWritersToRemove,
      publishedWrites,
      nowMs: Date.now(),
    });

    const batchResults = await environment.ALTERAN_DB.batch([...built.statements]);
    if (d1ChangedRows(batchResults[built.primaryGuardIndex]) !== 1) {
      return { tag: 'conflict' };
    }

    return {
      tag: 'committed',
      value: {
        commit: built.commit,
        removedWriters: built.removedWriters,
      },
    };
  });

  dispatchWriterRemovedNotifications(
    environment,
    input.executionContext,
    input.spaceReference,
    outcome.removedWriters,
    { fetchImplementation: input.fetchImplementation },
  );
  if (outcome.commit !== null) {
    await dispatchRepoUpdateNotification(environment, input.executionContext, {
      spaceReference: input.spaceReference,
      writerDid: input.spaceReference.spaceDid,
      commit: outcome.commit,
      fetchImplementation: input.fetchImplementation,
    });
  }

  return outcome;
}

export async function removeSpaceMembers(
  environment: Env,
  input: {
    readonly spaceReference: SpaceRef;
    readonly dids: readonly DidString[];
    readonly executionContext?: ExecutionContext;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<{
  readonly commit: SpaceCommitResult | null;
  readonly removedWriters: readonly RemovedSpaceWriterEntry[];
}> {
  if (input.dids.length > MAX_MEMBERS_PER_MUTATION) {
    throw new InvalidRequest(
      `At most ${MAX_MEMBERS_PER_MUTATION} DIDs may be removed at once`,
    );
  }

  const uniqueDids: DidString[] = [];
  const seen = new Set<string>();
  for (const did of input.dids) {
    if (!isValidDid(did)) {
      throw new InvalidRequest(`Invalid member DID: ${String(did)}`);
    }
    if (!seen.has(did)) {
      seen.add(did);
      uniqueDids.push(did);
    }
  }

  if (uniqueDids.length === 0) {
    await readActiveMemberspaceContext(environment, input.spaceReference);
    return { commit: null, removedWriters: [] };
  }

  const spaceUri = input.spaceReference.toString();
  const outcome = await runWithCasRetries<{
    readonly commit: SpaceCommitResult | null;
    readonly removedWriters: readonly RemovedSpaceWriterEntry[];
  }>(async () => {
    const context = await readActiveMemberspaceContext(
      environment,
      input.spaceReference,
    );
    // Ignore DIDs that are not currently members so non-members (e.g. under
    // publicWrite) are never removed from space_writer.
    const existingMemberSet = await queryDidsInTable(
      environment,
      'SELECT did FROM memberspace_member WHERE space = ? AND did IN',
      spaceUri,
      uniqueDids,
    );
    const actualRemovedDids = uniqueDids.filter((did) =>
      existingMemberSet.has(did),
    );
    if (actualRemovedDids.length === 0) {
      return {
        tag: 'committed',
        value: { commit: null, removedWriters: [] },
      };
    }

    const activeWriterDids = await queryDidsInTable(
      environment,
      'SELECT did FROM space_writer WHERE space = ? AND did IN',
      spaceUri,
      actualRemovedDids,
      ' AND removed_at IS NULL',
    );
    const activeWritersToRemove = actualRemovedDids.filter((did) =>
      activeWriterDids.has(did),
    );
    const publishedWrites = await prepareAuthorityMemberDeletionWrites(
      environment,
      input.spaceReference,
      actualRemovedDids,
    );
    const existingRecordCids = await readExistingRecordCids(
      environment,
      publishedWrites.map((write) => write.uri),
    );

    const built = buildMembersMutationBatch(environment, {
      spaceReference: input.spaceReference,
      expectedPolicyJson: context.policyJson,
      expectedSpaceRev: context.spaceRev,
      spaceRepoExists: context.spaceRepoExists,
      expectedRepoRev: context.repoRev,
      existingSetHashBase64: context.repoSetHash,
      existingRecordCids,
      membersToUpsert: [],
      membersToDelete: actualRemovedDids,
      activeWritersToRemove,
      publishedWrites,
      nowMs: Date.now(),
    });

    const batchResults = await environment.ALTERAN_DB.batch([...built.statements]);
    if (d1ChangedRows(batchResults[built.primaryGuardIndex]) !== 1) {
      return { tag: 'conflict' };
    }

    return {
      tag: 'committed',
      value: {
        commit: built.commit,
        removedWriters: built.removedWriters,
      },
    };
  });

  dispatchWriterRemovedNotifications(
    environment,
    input.executionContext,
    input.spaceReference,
    outcome.removedWriters,
    { fetchImplementation: input.fetchImplementation },
  );
  if (outcome.commit !== null) {
    await dispatchRepoUpdateNotification(environment, input.executionContext, {
      spaceReference: input.spaceReference,
      writerDid: input.spaceReference.spaceDid,
      commit: outcome.commit,
      fetchImplementation: input.fetchImplementation,
    });
  }

  return outcome;
}
