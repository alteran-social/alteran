import { type Cid, fromBase64, parseCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import type {
  NsidString,
  RecordKeyString,
  SpaceAtUriString,
  SpaceRef,
  SpaceRefString,
} from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import type { SpaceCommitResult } from '../records/store';
import type { PreparedSpaceWrite } from '../records/validation';
import { nextSpaceTid } from '../writers/tid';

const MAX_RECORD_UPSERT_ROWS_PER_STATEMENT = 10;
const MAX_RECORD_DELETE_URIS_PER_STATEMENT = 70;
const MAX_OPLOG_ROWS_PER_STATEMENT = 10;

type OplogEntry = {
  readonly operationIndex: number;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string | null;
  readonly prev: string | null;
};

export type BuildUpdateSpaceBatchInput = {
  readonly spaceReference: SpaceRef;
  readonly expectedPolicyJson: string;
  readonly nextPolicyJson: string;
  readonly discardMembers: boolean;
  readonly guardMemberSnapshot: boolean;
  readonly memberSnapshotDigest: string;
  readonly spaceRepoExists: boolean;
  readonly expectedRepoRev: string | null;
  readonly existingSetHashBase64: string | null;
  readonly existingRecordCids: ReadonlyMap<SpaceAtUriString, string>;
  readonly publishedWrites: readonly PreparedSpaceWrite[];
  readonly nowMs: number;
};

export type BuiltUpdateSpaceBatch = {
  readonly statements: readonly D1PreparedStatement[];
  readonly primaryGuardIndex: number;
  readonly commit: SpaceCommitResult | null;
};

function chunkItems<T>(
  items: readonly T[],
  chunkSize: number,
): readonly (readonly T[])[] {
  const chunks: (readonly T[])[] = [];
  for (let offset = 0; offset < items.length; offset += chunkSize) {
    chunks.push(items.slice(offset, offset + chunkSize));
  }
  return chunks;
}

function computeRepoCommitPlan(
  existingSetHashBase64: string | null,
  expectedRepoRev: string | null,
  existingRecordCids: ReadonlyMap<SpaceAtUriString, string>,
  publishedWrites: readonly PreparedSpaceWrite[],
  nowMs: number,
): {
  readonly commit: SpaceCommitResult;
  readonly setHashBase64: string;
  readonly emptiedAt: number | null;
  readonly oplogEntries: readonly OplogEntry[];
} {
  const repoCommit = RepoCommit.fromState(
    existingSetHashBase64 ? fromBase64(existingSetHashBase64) : null,
  );
  const nextRev = nextSpaceTid(expectedRepoRev ?? undefined, nowMs);
  const simulatedCids = new Map<SpaceAtUriString, Cid | null>();
  for (const [uri, cidString] of existingRecordCids.entries()) {
    simulatedCids.set(uri, parseCid(cidString, { flavor: 'cbor' }));
  }

  const oplogEntries: OplogEntry[] = [];
  for (const write of publishedWrites) {
    const previousCid = simulatedCids.get(write.uri) ?? null;
    if (write.action === 'delete') {
      simulatedCids.set(write.uri, null);
      repoCommit.applyOp({
        collection: write.collection,
        rkey: write.rkey,
        cid: null,
        prev: previousCid,
      });
      oplogEntries.push({
        operationIndex: oplogEntries.length,
        collection: write.collection,
        rkey: write.rkey,
        cid: null,
        prev: previousCid?.toString() ?? null,
      });
      continue;
    }

    simulatedCids.set(write.uri, write.cid);
    repoCommit.applyOp({
      collection: write.collection,
      rkey: write.rkey,
      cid: write.cid,
      prev: previousCid,
    });
    oplogEntries.push({
      operationIndex: oplogEntries.length,
      collection: write.collection,
      rkey: write.rkey,
      cid: write.cid.toString(),
      prev: previousCid?.toString() ?? null,
    });
  }

  const setHash = repoCommit.setHash.state();
  const data = repoCommit.setHash.digest();
  return {
    commit: { rev: nextRev, setHash, data },
    setHashBase64: toBase64(setHash),
    emptiedAt: repoCommit.setHash.isEmpty() ? nowMs : null,
    oplogEntries,
  };
}

export function buildMemberSnapshotGuard(
  spaceUri: SpaceRefString,
  memberSnapshotDigest: string,
): {
  readonly clause: string;
  readonly parameters: readonly [SpaceRefString, string];
} {
  return {
    clause: `COALESCE((
         SELECT group_concat(entry, ',')
         FROM (
           SELECT did || ':' || read || ':' || write AS entry
           FROM memberspace_member
           WHERE space = ?
           ORDER BY did ASC
         )
       ), '') = ?`,
    parameters: [spaceUri, memberSnapshotDigest],
  };
}

export function buildUpdateSpaceBatch(
  environment: Env,
  input: BuildUpdateSpaceBatchInput,
): BuiltUpdateSpaceBatch {
  const database = environment.ALTERAN_DB;
  const spaceUri: SpaceRefString = input.spaceReference.toString();
  const nowIso = new Date(input.nowMs).toISOString();

  const memberSnapshotGuard = input.guardMemberSnapshot
    ? buildMemberSnapshotGuard(spaceUri, input.memberSnapshotDigest)
    : null;
  const memberSnapshotClause = memberSnapshotGuard
    ? ` AND ${memberSnapshotGuard.clause}`
    : '';
  const memberSnapshotParameters = memberSnapshotGuard
    ? memberSnapshotGuard.parameters
    : [];

  if (input.publishedWrites.length === 0) {
    const repoGuardClause = input.spaceRepoExists
      ? 'EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev IS ?)'
      : 'NOT EXISTS (SELECT 1 FROM space_repo WHERE space = ?)';
    const repoGuardParameters = input.spaceRepoExists
      ? [spaceUri, input.expectedRepoRev]
      : [spaceUri];

    const statements: D1PreparedStatement[] = [
      database
        .prepare(
          `UPDATE space_policy
           SET policy_json = ?
           WHERE uri = ?
             AND policy_json = ?
             AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
             AND ${repoGuardClause}${memberSnapshotClause}`,
        )
        .bind(
          input.nextPolicyJson,
          spaceUri,
          input.expectedPolicyJson,
          spaceUri,
          ...repoGuardParameters,
          ...memberSnapshotParameters,
        ),
    ];

    if (input.discardMembers) {
      statements.push(
        database
          .prepare(
            `DELETE FROM memberspace_member
             WHERE space = ?
               AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
               AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)
               AND ${repoGuardClause}`,
          )
          .bind(spaceUri, spaceUri, spaceUri, input.nextPolicyJson, ...repoGuardParameters),
      );
    }

    return { statements, primaryGuardIndex: 0, commit: null };
  }

  const repoPlan = computeRepoCommitPlan(
    input.existingSetHashBase64,
    input.expectedRepoRev,
    input.existingRecordCids,
    input.publishedWrites,
    input.nowMs,
  );

  const statements: D1PreparedStatement[] = [];
  if (!input.spaceRepoExists) {
    statements.push(
      database
        .prepare(
          `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
           SELECT ?, NULL, NULL, NULL
           WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
             AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)${memberSnapshotClause}`,
        )
        .bind(
          spaceUri,
          spaceUri,
          spaceUri,
          input.expectedPolicyJson,
          ...memberSnapshotParameters,
        ),
    );
  }

  const primaryGuardIndex = statements.length;

  statements.push(
    database
      .prepare(
        `UPDATE space_repo
         SET set_hash = ?, rev = ?, emptied_at = ?
         WHERE space = ?
           AND rev IS ?
           AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
           AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)${memberSnapshotClause}`,
      )
      .bind(
        repoPlan.setHashBase64,
        repoPlan.commit.rev,
        repoPlan.emptiedAt,
        spaceUri,
        input.expectedRepoRev,
        spaceUri,
        spaceUri,
        input.expectedPolicyJson,
        ...memberSnapshotParameters,
      ),
  );

  const guardClause = 'EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)';
  const guardParameters = [spaceUri, repoPlan.commit.rev] as const;

  statements.push(
    database
      .prepare(
        `UPDATE space_policy
         SET policy_json = ?
         WHERE uri = ?
           AND ${guardClause}`,
      )
      .bind(input.nextPolicyJson, spaceUri, ...guardParameters),
  );

  if (input.discardMembers) {
    statements.push(
      database
        .prepare(
          `DELETE FROM memberspace_member
           WHERE space = ?
             AND ${guardClause}`,
        )
        .bind(spaceUri, ...guardParameters),
    );
  }

  const upsertWrites = input.publishedWrites.filter(
    (write): write is Exclude<PreparedSpaceWrite, { readonly action: 'delete' }> =>
      write.action !== 'delete',
  );
  const deletedRecordUris = input.publishedWrites
    .filter((write) => write.action === 'delete')
    .map((write) => write.uri);

  for (const writeChunk of chunkItems(upsertWrites, MAX_RECORD_UPSERT_ROWS_PER_STATEMENT)) {
    const tuples = writeChunk.map(() => '(?, ?, ?, ?, ?, ?, ?, ?)').join(', ');
    const rowParameters: unknown[] = [];
    for (const write of writeChunk) {
      rowParameters.push(
        write.uri,
        spaceUri,
        write.collection,
        write.rkey,
        write.cid.toString(),
        write.encodedBase64,
        repoPlan.commit.rev,
        nowIso,
      );
    }
    statements.push(
      database
        .prepare(
          `WITH pending(uri, space, collection, rkey, cid, value, repo_rev, indexed_at) AS (VALUES ${tuples})
           INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
           SELECT pending.uri, pending.space, pending.collection, pending.rkey, pending.cid, pending.value, pending.repo_rev, pending.indexed_at
           FROM pending
           WHERE ${guardClause}
           ON CONFLICT(uri) DO UPDATE SET
             cid = excluded.cid,
             value = excluded.value,
             repo_rev = excluded.repo_rev,
             indexed_at = excluded.indexed_at`,
        )
        .bind(...rowParameters, ...guardParameters),
    );
  }

  for (const uriChunk of chunkItems(deletedRecordUris, MAX_RECORD_DELETE_URIS_PER_STATEMENT)) {
    const placeholders = uriChunk.map(() => '?').join(', ');
    statements.push(
      database
        .prepare(
          `DELETE FROM space_record
           WHERE uri IN (${placeholders})
             AND ${guardClause}`,
        )
        .bind(...uriChunk, ...guardParameters),
    );
  }

  for (const oplogChunk of chunkItems(repoPlan.oplogEntries, MAX_OPLOG_ROWS_PER_STATEMENT)) {
    const tuples = oplogChunk.map(() => '(?, ?, ?, ?, ?, ?, ?)').join(', ');
    const rowParameters: unknown[] = [];
    for (const entry of oplogChunk) {
      rowParameters.push(
        spaceUri,
        repoPlan.commit.rev,
        entry.operationIndex,
        entry.collection,
        entry.rkey,
        entry.cid,
        entry.prev,
      );
    }
    statements.push(
      database
        .prepare(
          `WITH pending(space, rev, operation_index, collection, rkey, cid, prev) AS (VALUES ${tuples})
           INSERT INTO space_record_oplog (space, rev, operation_index, collection, rkey, cid, prev)
           SELECT pending.space, pending.rev, pending.operation_index, pending.collection, pending.rkey, pending.cid, pending.prev
           FROM pending
           WHERE ${guardClause}`,
        )
        .bind(...rowParameters, ...guardParameters),
    );
  }

  return { statements, primaryGuardIndex, commit: repoPlan.commit };
}

export type BuildCreateSpaceBatchInput = {
  readonly spaceReference: SpaceRef;
  readonly policyJson: string;
  readonly recreatedFromDeleted: boolean;
  readonly expectedDeletedAt: string | null;
  readonly initialPolicyWrite: Exclude<PreparedSpaceWrite, { readonly action: 'delete' }> | null;
  readonly nowMs: number;
};

export type BuiltCreateSpaceBatch = {
  readonly statements: readonly D1PreparedStatement[];
  readonly policyStatementIndex: number;
  readonly commit: SpaceCommitResult | null;
};

export function buildCreateSpaceBatch(
  environment: Env,
  input: BuildCreateSpaceBatchInput,
): BuiltCreateSpaceBatch {
  const database = environment.ALTERAN_DB;
  const spaceUri: SpaceRefString = input.spaceReference.toString();
  const nowIso = new Date(input.nowMs).toISOString();
  const repoPlan = input.initialPolicyWrite
    ? computeRepoCommitPlan(null, null, new Map(), [input.initialPolicyWrite], input.nowMs)
    : null;
  const nextRev = repoPlan?.commit.rev ?? null;

  // Gate every pre-policy statement on NOT EXISTS(space_policy) so a lost
  // create/recreate race is a complete no-op across all tables, then seal the
  // batch with the space_policy INSERT last.
  const statements: D1PreparedStatement[] = [];
  if (input.recreatedFromDeleted) {
    statements.push(
      database
        .prepare(
          `UPDATE space
           SET type = ?, space_rev = NULL, created_at = ?, deleted_at = NULL
           WHERE uri = ? AND deleted_at = ?`,
        )
        .bind(input.spaceReference.spaceType, nowIso, spaceUri, input.expectedDeletedAt),
      database
        .prepare(
          `DELETE FROM space_syncer_notification_retry
           WHERE space = ?
             AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
             AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
        )
        .bind(spaceUri, spaceUri, spaceUri),
    );
  } else {
    statements.push(
      database
        .prepare(
          `INSERT OR IGNORE INTO space (uri, type, space_rev, created_at, deleted_at)
           VALUES (?, ?, NULL, ?, NULL)`,
        )
        .bind(spaceUri, input.spaceReference.spaceType, nowIso),
    );
  }

  statements.push(
    database
      .prepare(
        `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
         SELECT ?, ?, ?, NULL
         WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
      )
      .bind(spaceUri, repoPlan?.setHashBase64 ?? null, nextRev, spaceUri, spaceUri),
  );

  if (input.initialPolicyWrite !== null && repoPlan !== null && nextRev !== null) {
    const write = input.initialPolicyWrite;
    const writeCid = write.cid.toString();
    statements.push(
      database
        .prepare(
          `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)
             AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
        )
        .bind(
          write.uri, spaceUri, write.collection, write.rkey,
          writeCid, write.encodedBase64, nextRev, nowIso,
          spaceUri, nextRev, spaceUri,
        ),
      database
        .prepare(
          `INSERT INTO space_record_oplog (space, rev, operation_index, collection, rkey, cid, prev)
           SELECT ?, ?, 0, ?, ?, ?, NULL
           WHERE EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)
             AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)`,
        )
        .bind(
          spaceUri, nextRev, write.collection, write.rkey, writeCid,
          spaceUri, nextRev, spaceUri,
        ),
    );
  }

  const policyStatementIndex = statements.length;
  const repoSealClause =
    nextRev !== null ? ' AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)' : '';
  const repoSealParameters = nextRev !== null ? [spaceUri, nextRev] : [];
  statements.push(
    database
      .prepare(
        `INSERT INTO space_policy (uri, policy_json)
         SELECT ?, ?
         WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)
           AND NOT EXISTS (SELECT 1 FROM space_policy WHERE uri = ?)${repoSealClause}`,
      )
      .bind(spaceUri, input.policyJson, spaceUri, spaceUri, ...repoSealParameters),
  );

  return { statements, policyStatementIndex, commit: repoPlan?.commit ?? null };
}
