import type {
  DidString,
  SpaceAtUriString,
  SpaceRef,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import { SpaceNotFound } from '../../../lib/space/errors';
import {
  type MemberSpacePolicy,
  assertMemberspacePolicy,
  normalizeSpacePolicy,
} from '../policies/policy';

const MAX_IN_CLAUSE_PARAMETERS = 80;

type SpaceHeaderRow = {
  readonly deleted_at: string | null;
  readonly space_rev: string | null;
  readonly policy_json: string;
};

type SpaceRepoStateRow = {
  readonly set_hash: string | null;
  readonly rev: string | null;
};

type DidRow = {
  readonly did: string;
};

type ExistingRecordCidRow = {
  readonly uri: SpaceAtUriString;
  readonly cid: string;
};

export type ActiveMemberspaceContext = {
  readonly policy: MemberSpacePolicy;
  readonly policyJson: string;
  readonly spaceRev: string | null;
  readonly spaceRepoExists: boolean;
  readonly repoRev: string | null;
  readonly repoSetHash: string | null;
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

export async function queryDidsInTable(
  environment: Env,
  sqlPrefix: string,
  spaceUri: string,
  dids: readonly DidString[],
  sqlSuffix = '',
): Promise<ReadonlySet<DidString>> {
  if (dids.length === 0) {
    return new Set();
  }
  const matched = new Set<DidString>();
  for (const chunk of chunkItems(dids, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = chunk.map(() => '?').join(', ');
    const queryResult = await environment.ALTERAN_DB.prepare(
      `${sqlPrefix} (${placeholders})${sqlSuffix}`,
    )
      .bind(spaceUri, ...chunk)
      .all<DidRow>();
    for (const row of queryResult.results ?? []) {
      matched.add(row.did as DidString);
    }
  }
  return matched;
}

export async function readExistingRecordCids(
  environment: Env,
  uris: readonly SpaceAtUriString[],
): Promise<ReadonlyMap<SpaceAtUriString, string>> {
  const cids = new Map<SpaceAtUriString, string>();
  if (uris.length === 0) {
    return cids;
  }
  for (const chunk of chunkItems(uris, MAX_IN_CLAUSE_PARAMETERS)) {
    const placeholders = chunk.map(() => '?').join(', ');
    const queryResult = await environment.ALTERAN_DB.prepare(
      `SELECT uri, cid FROM space_record WHERE uri IN (${placeholders})`,
    )
      .bind(...chunk)
      .all<ExistingRecordCidRow>();
    for (const row of queryResult.results ?? []) {
      cids.set(row.uri, row.cid);
    }
  }
  return cids;
}

export async function readActiveMemberspaceContext(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<ActiveMemberspaceContext> {
  const spaceUri = spaceReference.toString();
  const readResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `SELECT space.deleted_at, space.space_rev, space_policy.policy_json
       FROM space
       INNER JOIN space_policy ON space_policy.uri = space.uri
       WHERE space.uri = ?
       LIMIT 1`,
    ).bind(spaceUri),
    environment.ALTERAN_DB.prepare(
      'SELECT set_hash, rev FROM space_repo WHERE space = ? LIMIT 1',
    ).bind(spaceUri),
  ]);

  const headerRow = (readResults[0]?.results?.[0] ?? null) as SpaceHeaderRow | null;
  if (headerRow === null || headerRow.deleted_at !== null) {
    throw new SpaceNotFound('Space not found');
  }
  const policy = normalizeSpacePolicy(JSON.parse(headerRow.policy_json));
  assertMemberspacePolicy(policy);

  const repoRow = (readResults[1]?.results?.[0] ?? null) as SpaceRepoStateRow | null;
  return {
    policy,
    policyJson: headerRow.policy_json,
    spaceRev: headerRow.space_rev,
    spaceRepoExists: repoRow !== null,
    repoRev: repoRow?.rev ?? null,
    repoSetHash: repoRow?.set_hash ?? null,
  };
}
