import type {
  DidString,
  NsidString,
  RecordKeyString,
  SpaceAtUriString,
  SpaceRef,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import { buildSpaceRecordUri, didToRecordKey } from '../../../lib/space/uri';
import {
  type PreparedSpaceWrite,
  prepareSpaceCreate,
  prepareSpaceDelete,
  prepareSpaceUpdate,
} from '../records/validation';
import {
  type SpacePolicy,
  areMembersPublished,
  getActiveSpacePolicy,
  isPolicyPublished,
} from './policy';

export const POLICY_RECORD_COLLECTION = 'com.atproto.space.policy' as NsidString;
export const POLICY_RECORD_KEY = 'self' as RecordKeyString;
export const MEMBER_RECORD_COLLECTION = 'com.atproto.memberspace.member' as NsidString;

const MAX_IN_CLAUSE_PARAMETERS = 80;

export type SpaceMemberAccessEntry = {
  readonly did: DidString;
  readonly read: boolean;
  readonly write: boolean;
};

type ExistingUriRow = {
  readonly uri: string;
};

type ExistingRkeyRow = {
  readonly rkey: string;
};

type MemberRow = {
  readonly did: string;
  readonly read: number;
  readonly write: number;
};

async function fetchExistingRecordUris(
  environment: Env,
  uris: readonly SpaceAtUriString[],
): Promise<ReadonlySet<string>> {
  if (uris.length === 0) {
    return new Set();
  }
  const existing = new Set<string>();
  for (let offset = 0; offset < uris.length; offset += MAX_IN_CLAUSE_PARAMETERS) {
    const chunk = uris.slice(offset, offset + MAX_IN_CLAUSE_PARAMETERS);
    const placeholders = chunk.map(() => '?').join(', ');
    const queryResult = await environment.ALTERAN_DB.prepare(
      `SELECT uri FROM space_record WHERE uri IN (${placeholders})`,
    )
      .bind(...chunk)
      .all<ExistingUriRow>();
    for (const row of queryResult.results ?? []) {
      existing.add(row.uri);
    }
  }
  return existing;
}

async function preparePublishedPutWrite(
  spaceReference: SpaceRef,
  collection: NsidString,
  recordKey: RecordKeyString,
  record: Readonly<Record<string, unknown>>,
  recordExists: boolean,
): Promise<PreparedSpaceWrite> {
  const input = {
    did: spaceReference.spaceDid,
    space: spaceReference,
    collection,
    rkey: recordKey,
    record,
    validate: false,
  };
  return recordExists ? prepareSpaceUpdate(input) : prepareSpaceCreate(input);
}

export async function prepareAuthorityPolicyRecordWrites(
  environment: Env,
  spaceReference: SpaceRef,
  policy: SpacePolicy,
): Promise<readonly PreparedSpaceWrite[]> {
  const recordUri = buildSpaceRecordUri(
    spaceReference,
    spaceReference.spaceDid,
    POLICY_RECORD_COLLECTION,
    POLICY_RECORD_KEY,
  );
  const existingRow = await environment.ALTERAN_DB.prepare(
    'SELECT uri FROM space_record WHERE uri = ? LIMIT 1',
  )
    .bind(recordUri)
    .first<ExistingUriRow>();
  const recordExists = existingRow !== null;

  if (isPolicyPublished(policy)) {
    const write = await preparePublishedPutWrite(
      spaceReference,
      POLICY_RECORD_COLLECTION,
      POLICY_RECORD_KEY,
      {
        $type: POLICY_RECORD_COLLECTION,
        policy,
      },
      recordExists,
    );
    return [write];
  }

  if (!recordExists) {
    return [];
  }

  return [
    prepareSpaceDelete({
      did: spaceReference.spaceDid,
      space: spaceReference,
      collection: POLICY_RECORD_COLLECTION,
      rkey: POLICY_RECORD_KEY,
    }),
  ];
}

export async function prepareAuthorityMemberRecordWrites(
  environment: Env,
  spaceReference: SpaceRef,
  policy: SpacePolicy,
  members?: readonly SpaceMemberAccessEntry[],
): Promise<readonly PreparedSpaceWrite[]> {
  const spaceUri = spaceReference.toString();
  const shouldPublish = areMembersPublished(policy);

  if (members !== undefined) {
    const uris = members.map((member) =>
      buildSpaceRecordUri(
        spaceReference,
        spaceReference.spaceDid,
        MEMBER_RECORD_COLLECTION,
        didToRecordKey(member.did),
      ),
    );
    const existingUris = await fetchExistingRecordUris(environment, uris);
    const writes: PreparedSpaceWrite[] = [];

    for (let index = 0; index < members.length; index += 1) {
      const member = members[index];
      const uri = uris[index];
      if (!member || !uri) continue;
      const recordKey = didToRecordKey(member.did);
      const recordExists = existingUris.has(uri);

      if (shouldPublish) {
        writes.push(
          await preparePublishedPutWrite(
            spaceReference,
            MEMBER_RECORD_COLLECTION,
            recordKey,
            {
              $type: MEMBER_RECORD_COLLECTION,
              read: member.read,
              write: member.write,
            },
            recordExists,
          ),
        );
      } else if (recordExists) {
        writes.push(
          prepareSpaceDelete({
            did: spaceReference.spaceDid,
            space: spaceReference,
            collection: MEMBER_RECORD_COLLECTION,
            rkey: recordKey,
          }),
        );
      }
    }

    return writes;
  }

  const readResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      'SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did ASC',
    ).bind(spaceUri),
    environment.ALTERAN_DB.prepare(
      'SELECT rkey FROM space_record WHERE space = ? AND collection = ? ORDER BY rkey ASC',
    ).bind(spaceUri, MEMBER_RECORD_COLLECTION),
  ]);

  const memberRows = (readResults[0]?.results ?? []) as readonly MemberRow[];
  const existingRkeys = new Set(
    ((readResults[1]?.results ?? []) as readonly ExistingRkeyRow[]).map(
      (row) => row.rkey,
    ),
  );

  const writes: PreparedSpaceWrite[] = [];
  if (shouldPublish) {
    const activeRkeys = new Set<string>();
    for (const memberRow of memberRows) {
      const memberDid = memberRow.did as DidString;
      const recordKey = didToRecordKey(memberDid);
      activeRkeys.add(recordKey);
      writes.push(
        await preparePublishedPutWrite(
          spaceReference,
          MEMBER_RECORD_COLLECTION,
          recordKey,
          {
            $type: MEMBER_RECORD_COLLECTION,
            read: memberRow.read === 1,
            write: memberRow.write === 1,
          },
          existingRkeys.has(recordKey),
        ),
      );
    }
    for (const staleRkey of existingRkeys) {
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
    return writes;
  }

  for (const existingRkey of existingRkeys) {
    writes.push(
      prepareSpaceDelete({
        did: spaceReference.spaceDid,
        space: spaceReference,
        collection: MEMBER_RECORD_COLLECTION,
        rkey: existingRkey as RecordKeyString,
      }),
    );
  }
  return writes;
}

export async function prepareAuthorityMemberDeletionWrites(
  environment: Env,
  spaceReference: SpaceRef,
  memberDids: readonly DidString[],
): Promise<readonly PreparedSpaceWrite[]> {
  if (memberDids.length === 0) {
    return [];
  }
  const uniqueDids = Array.from(new Set(memberDids));
  const uris = uniqueDids.map((did) =>
    buildSpaceRecordUri(
      spaceReference,
      spaceReference.spaceDid,
      MEMBER_RECORD_COLLECTION,
      didToRecordKey(did),
    ),
  );
  const existingUris = await fetchExistingRecordUris(environment, uris);
  const writes: PreparedSpaceWrite[] = [];

  for (let index = 0; index < uniqueDids.length; index += 1) {
    const memberDid = uniqueDids[index];
    const uri = uris[index];
    if (!memberDid || !uri || !existingUris.has(uri)) {
      continue;
    }
    writes.push(
      prepareSpaceDelete({
        did: spaceReference.spaceDid,
        space: spaceReference,
        collection: MEMBER_RECORD_COLLECTION,
        rkey: didToRecordKey(memberDid),
      }),
    );
  }
  return writes;
}

export async function prepareAuthorityRepublishWrites(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<readonly PreparedSpaceWrite[]> {
  const policy = await getActiveSpacePolicy(
    environment,
    spaceReference.toString(),
  );
  const [policyWrites, memberWrites] = await Promise.all([
    prepareAuthorityPolicyRecordWrites(environment, spaceReference, policy),
    prepareAuthorityMemberRecordWrites(environment, spaceReference, policy),
  ]);
  return [...policyWrites, ...memberWrites];
}
