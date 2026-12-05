import type {
  DidString,
  RecordKeyString,
  SpaceAtUriString,
  SpaceRef,
} from '@atproto/syntax';
import { didToRecordKey } from '../../../lib/space/uri';
import {
  type SpacePolicy,
  areMembersPublished,
  isPolicyPublished,
} from '../policies/policy';
import {
  MEMBER_RECORD_COLLECTION,
  POLICY_RECORD_COLLECTION,
  POLICY_RECORD_KEY,
} from '../policies/publish';
import {
  type PreparedSpaceWrite,
  prepareSpaceCreate,
  prepareSpaceDelete,
  prepareSpaceUpdate,
} from '../records/validation';

export type SnapshotMemberRow = {
  readonly did: string;
  readonly read: number;
  readonly write: number;
};

export type SnapshotPublishedRecordRow = {
  readonly uri: SpaceAtUriString;
  readonly collection: string;
  readonly rkey: string;
  readonly cid: string;
};

export function serializeMemberSnapshotDigest(
  members: readonly SnapshotMemberRow[],
): string {
  return members
    .map((member) => `${member.did}:${member.read}:${member.write}`)
    .join(',');
}

export async function preparePolicyUpdateWritesFromSnapshot(
  spaceReference: SpaceRef,
  input: {
    readonly nextPolicy: SpacePolicy;
    readonly discardMembers: boolean;
    readonly memberPublishChanged: boolean;
    readonly memberRows: readonly SnapshotMemberRow[];
    readonly existingRecords: readonly SnapshotPublishedRecordRow[];
  },
): Promise<readonly PreparedSpaceWrite[]> {
  const writes: PreparedSpaceWrite[] = [];

  const policyRecordExists = input.existingRecords.some(
    (row) =>
      row.collection === POLICY_RECORD_COLLECTION &&
      row.rkey === POLICY_RECORD_KEY,
  );
  if (isPolicyPublished(input.nextPolicy)) {
    const policyWriteInput = {
      did: spaceReference.spaceDid,
      space: spaceReference,
      collection: POLICY_RECORD_COLLECTION,
      rkey: POLICY_RECORD_KEY,
      record: {
        $type: POLICY_RECORD_COLLECTION,
        policy: input.nextPolicy,
      },
      validate: false,
    };
    writes.push(
      policyRecordExists
        ? await prepareSpaceUpdate(policyWriteInput)
        : await prepareSpaceCreate(policyWriteInput),
    );
  } else if (policyRecordExists) {
    writes.push(
      prepareSpaceDelete({
        did: spaceReference.spaceDid,
        space: spaceReference,
        collection: POLICY_RECORD_COLLECTION,
        rkey: POLICY_RECORD_KEY,
      }),
    );
  }

  const existingMemberRkeys = new Set(
    input.existingRecords
      .filter((row) => row.collection === MEMBER_RECORD_COLLECTION)
      .map((row) => row.rkey),
  );
  const shouldPublishMembers = areMembersPublished(input.nextPolicy);

  if (shouldPublishMembers) {
    if (input.memberPublishChanged || input.discardMembers) {
      const effectiveMembers = input.discardMembers ? [] : input.memberRows;
      const activeRkeys = new Set<string>();
      for (const memberRow of effectiveMembers) {
        const recordKey = didToRecordKey(memberRow.did as DidString);
        activeRkeys.add(recordKey);
        const memberWriteInput = {
          did: spaceReference.spaceDid,
          space: spaceReference,
          collection: MEMBER_RECORD_COLLECTION,
          rkey: recordKey,
          record: {
            $type: MEMBER_RECORD_COLLECTION,
            read: memberRow.read === 1,
            write: memberRow.write === 1,
          },
          validate: false,
        };
        writes.push(
          existingMemberRkeys.has(recordKey)
            ? await prepareSpaceUpdate(memberWriteInput)
            : await prepareSpaceCreate(memberWriteInput),
        );
      }
      for (const staleRkey of existingMemberRkeys) {
        if (!activeRkeys.has(staleRkey)) {
          writes.push(
            prepareSpaceDelete({
              did: spaceReference.spaceDid,
              space: spaceReference,
              collection: MEMBER_RECORD_COLLECTION,
              rkey: staleRkey as RecordKeyString,
            }),
          );
        }
      }
    }
  } else {
    for (const existingRkey of existingMemberRkeys) {
      writes.push(
        prepareSpaceDelete({
          did: spaceReference.spaceDid,
          space: spaceReference,
          collection: MEMBER_RECORD_COLLECTION,
          rkey: existingRkey as RecordKeyString,
        }),
      );
    }
  }

  return writes;
}
