import {
  type DidString,
  type NsidString,
  type RecordKeyString,
  type SpaceAtUriString,
  SpaceRef,
  type SpaceRefString,
  isValidNsid,
  isValidRecordKey,
} from '@atproto/syntax';
import type { ExecutionContext } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import { SpaceNotFound } from '../../../lib/space/errors';
import {
  dispatchRepoUpdateNotification,
  dispatchSpaceDeletedNotices,
} from '../notifications/delivery';
import { buildSpaceDeletedOutboxStatements } from '../notifications/outbox';
import {
  type SpacePolicy,
  areMembersPublished,
  getActiveSpacePolicy,
  isPolicyPublished,
  normalizeSpacePolicy,
} from '../policies/policy';
import {
  MEMBER_RECORD_COLLECTION,
  POLICY_RECORD_COLLECTION,
  prepareAuthorityPolicyRecordWrites,
} from '../policies/publish';
import { type SpaceCommitResult, applySpaceWrites } from '../records/store';
import { d1ChangedRows, runWithCasRetries } from '../writers/cas';
import { nextSpaceTid } from '../writers/tid';
import {
  spaceLifecycleStateFromRow,
  transitionSpaceLifecycle,
} from './fsm';
import { buildUpdateSpaceBatch } from './update-batch';
import {
  type SnapshotMemberRow,
  type SnapshotPublishedRecordRow,
  preparePolicyUpdateWritesFromSnapshot,
  serializeMemberSnapshotDigest,
} from './update-writes';

type SpaceRowLookup = {
  readonly deleted_at: string | null;
};

type SpacePolicyLookup = {
  readonly policy_json: string;
};

type SpaceRepoLookup = {
  readonly set_hash: string | null;
  readonly rev: string | null;
};

type SyncerRegistrationRow = {
  readonly endpoint: string;
  readonly token: string;
};

export type CreateHostedSpaceInput = {
  readonly authorityDid: DidString;
  readonly spaceType: NsidString;
  readonly skey?: RecordKeyString;
  readonly policy: unknown;
  readonly executionContext?: ExecutionContext;
  readonly fetchImplementation?: typeof fetch;
};

export type UpdateHostedSpaceInput = {
  readonly spaceReference: SpaceRef;
  readonly policy: unknown;
  readonly executionContext?: ExecutionContext;
  readonly fetchImplementation?: typeof fetch;
};

export type DeleteHostedSpaceInput = {
  readonly spaceReference: SpaceRef;
  readonly executionContext?: ExecutionContext;
  readonly fetchImplementation?: typeof fetch;
};

function parseStoredPolicyOrNull(row: SpacePolicyLookup | null): SpacePolicy | null {
  if (row === null) return null;
  const parsed: unknown = JSON.parse(row.policy_json);
  return normalizeSpacePolicy(parsed);
}

export async function createHostedSpace(
  environment: Env,
  input: CreateHostedSpaceInput,
): Promise<{
  readonly space: SpaceRefString;
  readonly commit: SpaceCommitResult | null;
}> {
  if (!isValidNsid(input.spaceType)) {
    throw new InvalidRequest(`Invalid spaceType NSID: ${String(input.spaceType)}`);
  }
  if (input.skey !== undefined && !isValidRecordKey(input.skey)) {
    throw new InvalidRequest(`Invalid skey record key: ${String(input.skey)}`);
  }

  const normalizedPolicy = normalizeSpacePolicy(input.policy);
  const policyJson = JSON.stringify(normalizedPolicy);
  const skey = (input.skey ?? nextSpaceTid()) as RecordKeyString;
  const spaceReference = new SpaceRef(input.authorityDid, input.spaceType, skey);
  const spaceUri = spaceReference.toString();

  await runWithCasRetries<void>(async () => {
    const readResults = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'SELECT deleted_at FROM space WHERE uri = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT policy_json FROM space_policy WHERE uri = ? LIMIT 1',
      ).bind(spaceUri),
    ]);

    const spaceRow = (readResults[0]?.results?.[0] ?? null) as SpaceRowLookup | null;
    const policyRow = (readResults[1]?.results?.[0] ?? null) as SpacePolicyLookup | null;
    const state = spaceLifecycleStateFromRow(
      spaceRow === null ? null : { deletedAt: spaceRow.deleted_at },
      parseStoredPolicyOrNull(policyRow),
    );
    const transition = transitionSpaceLifecycle(state, {
      tag: 'create',
      policy: normalizedPolicy,
    });
    const nowIso = new Date().toISOString();

    if (transition.effect.tag === 'created' && transition.effect.recreatedFromDeleted) {
      const expectedDeletedAt = state.tag === 'deleted' ? state.deletedAt : null;
      const writeResults = await environment.ALTERAN_DB.batch([
        environment.ALTERAN_DB.prepare(
          `UPDATE space
           SET type = ?, space_rev = NULL, created_at = ?, deleted_at = NULL
           WHERE uri = ? AND deleted_at = ?`,
        ).bind(input.spaceType, nowIso, spaceUri, expectedDeletedAt),
        environment.ALTERAN_DB.prepare(
          `INSERT INTO space_policy (uri, policy_json)
           SELECT ?, ?
           WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
        ).bind(spaceUri, policyJson, spaceUri, spaceUri),
        environment.ALTERAN_DB.prepare(
          `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
           SELECT ?, NULL, NULL, NULL
           WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)`,
        ).bind(spaceUri, spaceUri),
      ]);

      if (d1ChangedRows(writeResults[0]) === 1 && d1ChangedRows(writeResults[1]) === 1) {
        return { tag: 'committed', value: undefined };
      }
      return { tag: 'conflict' };
    }

    const writeResults = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
         VALUES (?, ?, NULL, ?, NULL)`,
      ).bind(spaceUri, input.spaceType, nowIso),
      environment.ALTERAN_DB.prepare(
        `INSERT INTO space_policy (uri, policy_json)
         SELECT ?, ?
         WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
      ).bind(spaceUri, policyJson, spaceUri, spaceUri),
      environment.ALTERAN_DB.prepare(
        `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
         SELECT ?, NULL, NULL, NULL
         WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)`,
      ).bind(spaceUri, spaceUri),
    ]);

    if (d1ChangedRows(writeResults[1]) === 1) {
      return { tag: 'committed', value: undefined };
    }
    return { tag: 'conflict' };
  });

  let commit: SpaceCommitResult | null = null;
  if (isPolicyPublished(normalizedPolicy)) {
    const writes = await prepareAuthorityPolicyRecordWrites(
      environment,
      spaceReference,
      normalizedPolicy,
    );
    commit = await applySpaceWrites(
      environment,
      input.authorityDid,
      spaceReference,
      writes,
      {
        allowPublishedCollections: true,
        includeRemoteNotifyOutbox: false,
      },
    );
    if (commit !== null) {
      await dispatchRepoUpdateNotification(environment, input.executionContext, {
        spaceReference,
        writerDid: input.authorityDid,
        commit,
        fetchImplementation: input.fetchImplementation,
      });
    }
  }

  return { space: spaceUri, commit };
}

export async function getHostedSpace(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<{
  readonly space: SpaceRefString;
  readonly policy: SpacePolicy;
}> {
  const spaceUri = spaceReference.toString();
  const policy = await getActiveSpacePolicy(environment, spaceUri);
  return { space: spaceUri, policy };
}

export async function updateHostedSpace(
  environment: Env,
  input: UpdateHostedSpaceInput,
): Promise<SpaceCommitResult | null> {
  const nextPolicy = normalizeSpacePolicy(input.policy);
  const nextPolicyJson = JSON.stringify(nextPolicy);
  const spaceUri = input.spaceReference.toString();

  const commit = await runWithCasRetries<SpaceCommitResult | null>(async () => {
    const readResults = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'SELECT deleted_at FROM space WHERE uri = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT policy_json FROM space_policy WHERE uri = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT set_hash, rev FROM space_repo WHERE space = ? LIMIT 1',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        'SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did ASC',
      ).bind(spaceUri),
      environment.ALTERAN_DB.prepare(
        `SELECT uri, collection, rkey, cid
         FROM space_record
         WHERE space = ? AND collection IN (?, ?)
         ORDER BY collection ASC, rkey ASC`,
      ).bind(spaceUri, POLICY_RECORD_COLLECTION, MEMBER_RECORD_COLLECTION),
    ]);

    const spaceRow = (readResults[0]?.results?.[0] ?? null) as SpaceRowLookup | null;
    const policyRow = (readResults[1]?.results?.[0] ?? null) as SpacePolicyLookup | null;
    const repoRow = (readResults[2]?.results?.[0] ?? null) as SpaceRepoLookup | null;
    const memberRows = (readResults[3]?.results ?? []) as readonly SnapshotMemberRow[];
    const existingRecords =
      (readResults[4]?.results ?? []) as readonly SnapshotPublishedRecordRow[];

    const state = spaceLifecycleStateFromRow(
      spaceRow === null ? null : { deletedAt: spaceRow.deleted_at },
      parseStoredPolicyOrNull(policyRow),
    );
    const transition = transitionSpaceLifecycle(state, {
      tag: 'updatePolicy',
      policy: nextPolicy,
    });
    if (transition.effect.tag !== 'policyUpdated' || policyRow === null) {
      throw new SpaceNotFound('Space not found');
    }

    const { discardMembers, memberPublishChanged } = transition.effect;
    const publishedWrites = await preparePolicyUpdateWritesFromSnapshot(
      input.spaceReference,
      {
        nextPolicy,
        discardMembers,
        memberPublishChanged,
        memberRows,
        existingRecords,
      },
    );

    const existingRecordCids = new Map<SpaceAtUriString, string>();
    for (const row of existingRecords) {
      existingRecordCids.set(row.uri, row.cid);
    }

    const guardMemberSnapshot =
      areMembersPublished(nextPolicy) && memberPublishChanged && !discardMembers;
    const built = buildUpdateSpaceBatch(environment, {
      spaceReference: input.spaceReference,
      expectedPolicyJson: policyRow.policy_json,
      nextPolicyJson,
      discardMembers,
      guardMemberSnapshot,
      memberSnapshotDigest: guardMemberSnapshot
        ? serializeMemberSnapshotDigest(memberRows)
        : '',
      spaceRepoExists: repoRow !== null,
      expectedRepoRev: repoRow?.rev ?? null,
      existingSetHashBase64: repoRow?.set_hash ?? null,
      existingRecordCids,
      publishedWrites,
      nowMs: Date.now(),
    });

    const batchResults = await environment.ALTERAN_DB.batch([...built.statements]);
    if (d1ChangedRows(batchResults[built.primaryGuardIndex]) !== 1) {
      return { tag: 'conflict' };
    }

    return { tag: 'committed', value: built.commit };
  });

  if (commit !== null) {
    await dispatchRepoUpdateNotification(environment, input.executionContext, {
      spaceReference: input.spaceReference,
      writerDid: input.spaceReference.spaceDid,
      commit,
      fetchImplementation: input.fetchImplementation,
    });
  }

  return commit;
}

export async function deleteHostedSpace(
  environment: Env,
  input: DeleteHostedSpaceInput,
): Promise<{ readonly deleted: boolean; readonly notifiedCount: number }> {
  const spaceUri = input.spaceReference.toString();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  const readResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      'SELECT deleted_at FROM space WHERE uri = ? LIMIT 1',
    ).bind(spaceUri),
    environment.ALTERAN_DB.prepare(
      'SELECT policy_json FROM space_policy WHERE uri = ? LIMIT 1',
    ).bind(spaceUri),
  ]);

  const spaceRow = (readResults[0]?.results?.[0] ?? null) as SpaceRowLookup | null;
  const policyRow = (readResults[1]?.results?.[0] ?? null) as SpacePolicyLookup | null;
  const state = spaceLifecycleStateFromRow(
    spaceRow === null ? null : { deletedAt: spaceRow.deleted_at },
    parseStoredPolicyOrNull(policyRow),
  );
  const transition = transitionSpaceLifecycle(state, {
    tag: 'delete',
    deletedAt: nowIso,
  });

  if (transition.effect.tag === 'alreadyDeleted') {
    return { deleted: false, notifiedCount: 0 };
  }

  // Persist #spaceDeleted outbox rows from space_notify_registration BEFORE
  // deleting registrations in the exact same atomic D1 batch, while retaining
  // the space tombstone row (deleted_at IS NOT NULL) indefinitely. Every
  // statement after Statement 0 is gated on the exact deleted_at written by
  // Statement 0 so a lost race becomes a complete no-op.
  const outboxStatements = buildSpaceDeletedOutboxStatements(environment, {
    space: spaceUri,
    deletedAt: nowIso,
    nowMs,
  });
  const deleteGuard = 'EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at = ?)';

  const batchResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `UPDATE space
       SET deleted_at = ?, space_rev = NULL
       WHERE uri = ? AND deleted_at IS NULL`,
    ).bind(nowIso, spaceUri),
    ...outboxStatements,
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_policy WHERE uri = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM memberspace_member WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_writer WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_notify_registration WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_record_blob WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_record WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_record_oplog WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
    environment.ALTERAN_DB.prepare(
      `DELETE FROM space_repo WHERE space = ? AND ${deleteGuard}`,
    ).bind(spaceUri, spaceUri, nowIso),
  ]);

  if (d1ChangedRows(batchResults[0]) !== 1) {
    return { deleted: false, notifiedCount: 0 };
  }

  const outboxRecipientsResult = await environment.ALTERAN_DB.prepare(
    'SELECT endpoint, token FROM space_syncer_notification_retry WHERE space = ?',
  )
    .bind(spaceUri)
    .all<SyncerRegistrationRow>();
  const recipients = outboxRecipientsResult.results ?? [];

  if (recipients.length > 0) {
    dispatchSpaceDeletedNotices(
      environment,
      input.executionContext,
      input.spaceReference,
      recipients,
      { fetchImplementation: input.fetchImplementation },
    );
  }

  return { deleted: true, notifiedCount: recipients.length };
}
