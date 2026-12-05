import { type Cid, fromBase64, parseCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import type {
  DidString,
  NsidString,
  RecordKeyString,
  SpaceAtUriString,
  SpaceRef,
  SpaceRefString,
} from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import type { SpaceMemberAccessEntry } from '../policies/publish';
import type { SpaceCommitResult } from '../records/store';
import type { PreparedSpaceWrite } from '../records/validation';
import { nextSpaceTid } from '../writers/tid';

const MAX_MEMBER_UPSERT_ROWS_PER_STATEMENT = 15;
const MAX_MEMBER_DELETE_DIDS_PER_STATEMENT = 70;
const MAX_OPLOG_ROWS_PER_STATEMENT = 10;
const MAX_RECORD_DELETE_URIS_PER_STATEMENT = 70;

export type RemovedSpaceWriterEntry = {
  readonly repo: DidString;
  readonly spaceRev: string;
  readonly prevSpaceRev?: string;
};

type OplogEntry = {
  readonly operationIndex: number;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string | null;
  readonly prev: string | null;
};

export type BuildMembersMutationBatchInput = {
  readonly spaceReference: SpaceRef;
  readonly expectedPolicyJson: string;
  readonly expectedSpaceRev: string | null;
  readonly spaceRepoExists: boolean;
  readonly expectedRepoRev: string | null;
  readonly existingSetHashBase64: string | null;
  readonly existingRecordCids: ReadonlyMap<SpaceAtUriString, string>;
  readonly membersToUpsert: readonly SpaceMemberAccessEntry[];
  readonly membersToDelete: readonly DidString[];
  readonly activeWritersToRemove: readonly DidString[];
  readonly publishedWrites: readonly PreparedSpaceWrite[];
  readonly nowMs: number;
};

export type BuiltMembersMutationBatch = {
  readonly statements: readonly D1PreparedStatement[];
  readonly primaryGuardIndex: number;
  readonly commit: SpaceCommitResult | null;
  readonly removedWriters: readonly RemovedSpaceWriterEntry[];
};

function chunkItems<T>(items: readonly T[], chunkSize: number): readonly (readonly T[])[] {
  const chunks: (readonly T[])[] = [];
  for (let offset = 0; offset < items.length; offset += chunkSize) {
    chunks.push(items.slice(offset, offset + chunkSize));
  }
  return chunks;
}

function sequenceWriterRemovals(
  writersToRemove: readonly DidString[],
  initialSpaceRev: string | null,
  nowMs: number,
): {
  readonly removedWriters: readonly RemovedSpaceWriterEntry[];
  readonly finalSpaceRev: string | null;
} {
  let cursorRev = initialSpaceRev ?? undefined;
  const removedWriters: RemovedSpaceWriterEntry[] = [];

  for (const writerDid of writersToRemove) {
    const nextRev = nextSpaceTid(cursorRev, nowMs);
    removedWriters.push({
      repo: writerDid,
      spaceRev: nextRev,
      ...(cursorRev !== undefined ? { prevSpaceRev: cursorRev } : {}),
    });
    cursorRev = nextRev;
  }

  return {
    removedWriters,
    finalSpaceRev: cursorRev ?? null,
  };
}

function computePublishedRepoCommit(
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

export function buildMembersMutationBatch(
  environment: Env,
  input: BuildMembersMutationBatchInput,
): BuiltMembersMutationBatch {
  const database = environment.ALTERAN_DB;
  const spaceUri: SpaceRefString = input.spaceReference.toString();
  const nowIso = new Date(input.nowMs).toISOString();
  const hasWriterRemovals = input.activeWritersToRemove.length > 0;
  const hasPublishedWrites = input.publishedWrites.length > 0;

  const { removedWriters, finalSpaceRev } = hasWriterRemovals
    ? sequenceWriterRemovals(
        input.activeWritersToRemove,
        input.expectedSpaceRev,
        input.nowMs,
      )
    : { removedWriters: [] as readonly RemovedSpaceWriterEntry[], finalSpaceRev: input.expectedSpaceRev };

  const repoPlan = hasPublishedWrites
    ? computePublishedRepoCommit(
        input.existingSetHashBase64,
        input.expectedRepoRev,
        input.existingRecordCids,
        input.publishedWrites,
        input.nowMs,
      )
    : null;

  const statements: D1PreparedStatement[] = [];
  if (hasPublishedWrites && !input.spaceRepoExists) {
    statements.push(
      database
        .prepare(
          `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
           SELECT ?, NULL, NULL, NULL
           WHERE EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL)`,
        )
        .bind(spaceUri, spaceUri),
    );
  }

  const primaryGuardIndex = statements.length;
  let guardClause: string;
  let guardParameters: readonly unknown[];

  if (hasWriterRemovals && repoPlan !== null && finalSpaceRev !== null) {
    // Dual-CAS: lock both space.space_rev and space_repo.rev in Statement 0,
    // then advance space_repo.rev gated on the winning space.space_rev.
    statements.push(
      database
        .prepare(
          `UPDATE space
           SET space_rev = ?
           WHERE uri = ?
             AND deleted_at IS NULL
             AND space_rev IS ?
             AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev IS ?)
             AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)`,
        )
        .bind(
          finalSpaceRev,
          spaceUri,
          input.expectedSpaceRev,
          spaceUri,
          input.expectedRepoRev,
          spaceUri,
          input.expectedPolicyJson,
        ),
    );
    statements.push(
      database
        .prepare(
          `UPDATE space_repo
           SET set_hash = ?, rev = ?, emptied_at = ?
           WHERE space = ?
             AND rev IS ?
             AND EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL AND space_rev = ?)`,
        )
        .bind(
          repoPlan.setHashBase64,
          repoPlan.commit.rev,
          repoPlan.emptiedAt,
          spaceUri,
          input.expectedRepoRev,
          spaceUri,
          finalSpaceRev,
        ),
    );
    guardClause =
      'EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL AND space_rev = ?) AND EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)';
    guardParameters = [spaceUri, finalSpaceRev, spaceUri, repoPlan.commit.rev];
  } else if (hasWriterRemovals && finalSpaceRev !== null) {
    statements.push(
      database
        .prepare(
          `UPDATE space
           SET space_rev = ?
           WHERE uri = ?
             AND deleted_at IS NULL
             AND space_rev IS ?
             AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)`,
        )
        .bind(
          finalSpaceRev,
          spaceUri,
          input.expectedSpaceRev,
          spaceUri,
          input.expectedPolicyJson,
        ),
    );
    guardClause =
      'EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL AND space_rev = ?)';
    guardParameters = [spaceUri, finalSpaceRev];
  } else if (repoPlan !== null) {
    statements.push(
      database
        .prepare(
          `UPDATE space_repo
           SET set_hash = ?, rev = ?, emptied_at = ?
           WHERE space = ?
             AND rev IS ?
             AND EXISTS (
               SELECT 1 FROM space
               WHERE uri = ? AND deleted_at IS NULL AND space_rev IS ?
             )
             AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)`,
        )
        .bind(
          repoPlan.setHashBase64,
          repoPlan.commit.rev,
          repoPlan.emptiedAt,
          spaceUri,
          input.expectedRepoRev,
          spaceUri,
          input.expectedSpaceRev,
          spaceUri,
          input.expectedPolicyJson,
        ),
    );
    guardClause = 'EXISTS (SELECT 1 FROM space_repo WHERE space = ? AND rev = ?)';
    guardParameters = [spaceUri, repoPlan.commit.rev];
  } else {
    statements.push(
      database
        .prepare(
          `UPDATE space_policy
           SET policy_json = policy_json
           WHERE uri = ?
             AND policy_json = ?
             AND EXISTS (
               SELECT 1 FROM space
               WHERE uri = ? AND deleted_at IS NULL AND space_rev IS ?
             )`,
        )
        .bind(spaceUri, input.expectedPolicyJson, spaceUri, input.expectedSpaceRev),
    );
    guardClause =
      'EXISTS (SELECT 1 FROM space WHERE uri = ? AND deleted_at IS NULL AND space_rev IS ?) AND EXISTS (SELECT 1 FROM space_policy WHERE uri = ? AND policy_json = ?)';
    guardParameters = [
      spaceUri,
      input.expectedSpaceRev,
      spaceUri,
      input.expectedPolicyJson,
    ];
  }

  for (const chunk of chunkItems(input.membersToUpsert, MAX_MEMBER_UPSERT_ROWS_PER_STATEMENT)) {
    const valueTuples = chunk.map(() => '(?, ?, ?, ?)').join(', ');
    const rowParameters: unknown[] = [];
    for (const member of chunk) {
      rowParameters.push(spaceUri, member.did, member.read ? 1 : 0, member.write ? 1 : 0);
    }
    statements.push(
      database
        .prepare(
          `WITH pending(space, did, read, write) AS (VALUES ${valueTuples})
           INSERT INTO memberspace_member (space, did, read, write)
           SELECT pending.space, pending.did, pending.read, pending.write
           FROM pending
           WHERE ${guardClause}
           ON CONFLICT(space, did) DO UPDATE SET
             read = excluded.read,
             write = excluded.write`,
        )
        .bind(...rowParameters, ...guardParameters),
    );
  }

  for (const chunk of chunkItems(input.membersToDelete, MAX_MEMBER_DELETE_DIDS_PER_STATEMENT)) {
    const placeholders = chunk.map(() => '?').join(', ');
    statements.push(
      database
        .prepare(
          `DELETE FROM memberspace_member
           WHERE space = ?
             AND did IN (${placeholders})
             AND ${guardClause}`,
        )
        .bind(spaceUri, ...chunk, ...guardParameters),
    );
  }

  for (const removed of removedWriters) {
    statements.push(
      database
        .prepare(
          `UPDATE space_writer
           SET space_rev = ?, removed_at = ?
           WHERE space = ?
             AND did = ?
             AND removed_at IS NULL
             AND ${guardClause}`,
        )
        .bind(removed.spaceRev, nowIso, spaceUri, removed.repo, ...guardParameters),
    );
  }

  if (repoPlan !== null) {
    const deletedRecordUris: SpaceAtUriString[] = [];
    for (const write of input.publishedWrites) {
      if (write.action === 'delete') {
        deletedRecordUris.push(write.uri);
        continue;
      }
      statements.push(
        database
          .prepare(
            `INSERT INTO space_record (uri, space, collection, rkey, cid, value, repo_rev, indexed_at)
             SELECT ?, ?, ?, ?, ?, ?, ?, ?
             WHERE ${guardClause}
             ON CONFLICT(uri) DO UPDATE SET
               cid = excluded.cid,
               value = excluded.value,
               repo_rev = excluded.repo_rev,
               indexed_at = excluded.indexed_at`,
          )
          .bind(
            write.uri,
            spaceUri,
            write.collection,
            write.rkey,
            write.cid.toString(),
            write.encodedBase64,
            repoPlan.commit.rev,
            nowIso,
            ...guardParameters,
          ),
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
  }

  return {
    statements,
    primaryGuardIndex,
    commit: repoPlan?.commit ?? null,
    removedWriters,
  };
}
