import { decode } from '@atproto/lex-cbor';
import { type LexMap, fromBase64 } from '@atproto/lex-data';
import { LtHash, RepoCommit, type SpaceCommit } from '@atproto/space';
import {
  type AtUriString,
  type DidString,
  type NsidString,
  type RecordKeyString,
  type SpaceAtUriString,
  type SpaceRef,
  type SpaceRefString,
  isAtUriString,
  isSpaceRefString,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidCursor } from '../../../lib/space/errors';
import {
  authoritySpaceRange,
  collectionRecordRange,
  parseSpaceRef,
  rangeAfter,
  rangeBefore,
  spaceRecordRange,
} from '../../../lib/space/uri';
import { type DagJsonBytes, encodeDagJsonBytes } from './dag-json';
import {
  DEFAULT_MAX_PAGE_BASE64_BYTES,
  type ListSpaceRepoOpsOptions,
  type ListSpaceRepoOpsResult,
  type RepoOpsCursor,
  type SpaceRepoOpEntry,
  createSpaceRepoStarStream,
  formatRepoOpsCursor,
  listSpaceRepoOps,
  parseRepoOpsCursor,
  streamSpaceRecords,
} from './read-sync';

export {
  DEFAULT_MAX_PAGE_BASE64_BYTES,
  createSpaceRepoStarStream,
  formatRepoOpsCursor,
  listSpaceRepoOps,
  parseRepoOpsCursor,
  streamSpaceRecords,
  type ListSpaceRepoOpsOptions,
  type ListSpaceRepoOpsResult,
  type RepoOpsCursor,
  type SpaceRepoOpEntry,
};

export type SpaceRecordEntry = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string;
  readonly value: LexMap;
  readonly rawValue: Uint8Array;
  readonly repoRev: string;
  readonly indexedAt: string;
};

export type SpaceRecordListEntry = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string;
  readonly repoRev: string;
  readonly indexedAt: string;
  readonly value?: LexMap;
};

export type SpaceRepoState = {
  readonly space: SpaceRefString;
  readonly setHash: Uint8Array | null;
  readonly rev: string | null;
  readonly emptiedAt: number | null;
};

export type ListSpaceRecordsOptions = {
  readonly limit: number;
  readonly cursor?: string;
  readonly collection?: NsidString;
  readonly excludeValues?: boolean;
  readonly maxResponseBytes?: number;
};

export type ListSpaceRecordsResult = {
  readonly records: readonly SpaceRecordListEntry[];
  readonly cursor?: string;
};

export type AccountSpaceView = {
  readonly space: SpaceRefString;
  readonly repoRev?: string;
  readonly data?: DagJsonBytes;
  readonly spaceRev?: string;
};

export type ListAccountSpacesOptions = {
  readonly limit: number;
  readonly cursor?: string;
  readonly spaceDid?: DidString;
  readonly spaceType?: NsidString;
};

export type ListAccountSpacesResult = {
  readonly spaces: readonly AccountSpaceView[];
  readonly cursor?: string;
};

type SpaceRecordRow = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string;
  readonly value?: string;
  readonly repo_rev: string;
  readonly indexed_at: string;
  readonly candidate_count?: number;
};

type SpaceRepoRow = {
  readonly space: SpaceRefString;
  readonly set_hash: string | null;
  readonly rev: string | null;
  readonly emptied_at: number | null;
};

type AccountSpaceRow = {
  readonly uri: SpaceRefString;
  readonly repoRev: string | null;
  readonly setHash: string | null;
  readonly spaceRev: string | null;
};

function normalizeSpaceUri(space: SpaceRef | SpaceRefString): SpaceRefString {
  return typeof space === 'string' ? space : space.toString();
}

export function buildSpaceCommit(
  space: SpaceRef | SpaceRefString,
  repoDid: DidString,
  state: SpaceRepoState | null,
): SpaceCommit | undefined {
  if (!state?.setHash || !state.rev) {
    return undefined;
  }
  return RepoCommit.fromState(state.setHash).toCommit({
    space: normalizeSpaceUri(space),
    repo: repoDid,
    rev: state.rev,
  });
}

export async function getSpaceRecord(
  environment: Env,
  uri: SpaceAtUriString,
  options?: { readonly cid?: string | null },
): Promise<SpaceRecordEntry | null> {
  const row = options?.cid
    ? await environment.ALTERAN_DB.prepare(
        `SELECT uri, space, collection, rkey, cid, value, repo_rev, indexed_at
         FROM space_record
         WHERE uri = ? AND cid = ?
         LIMIT 1`,
      )
        .bind(uri, options.cid)
        .first<SpaceRecordRow>()
    : await environment.ALTERAN_DB.prepare(
        `SELECT uri, space, collection, rkey, cid, value, repo_rev, indexed_at
         FROM space_record
         WHERE uri = ?
         LIMIT 1`,
      )
        .bind(uri)
        .first<SpaceRecordRow>();

  if (!row || row.value === undefined) {
    return null;
  }
  const rawValue = fromBase64(row.value);
  return {
    uri: row.uri,
    space: row.space,
    collection: row.collection,
    rkey: row.rkey,
    cid: row.cid,
    value: decode(rawValue) as LexMap,
    rawValue,
    repoRev: row.repo_rev,
    indexedAt: row.indexed_at,
  };
}

export async function hasSpaceRecord(
  environment: Env,
  uri: SpaceAtUriString,
): Promise<boolean> {
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT 1 AS found FROM space_record WHERE uri = ? LIMIT 1',
  )
    .bind(uri)
    .first<{ readonly found: number }>();
  return row !== null;
}

export async function getSpaceRepoState(
  environment: Env,
  space: SpaceRef | SpaceRefString,
): Promise<SpaceRepoState | null> {
  const spaceUri = normalizeSpaceUri(space);
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT space, set_hash, rev, emptied_at FROM space_repo WHERE space = ? LIMIT 1',
  )
    .bind(spaceUri)
    .first<SpaceRepoRow>();
  if (!row) {
    return null;
  }
  return {
    space: row.space,
    setHash: row.set_hash ? fromBase64(row.set_hash) : null,
    rev: row.rev,
    emptiedAt: row.emptied_at === null ? null : Number(row.emptied_at),
  };
}

export async function listSpaceRecords(
  environment: Env,
  repoDid: DidString,
  space: SpaceRef | SpaceRefString,
  options: ListSpaceRecordsOptions,
): Promise<ListSpaceRecordsResult> {
  const spaceUri = normalizeSpaceUri(space);
  let cursor: AtUriString | undefined;
  if (options.cursor !== undefined) {
    if (!isAtUriString(options.cursor)) {
      throw new InvalidCursor('Malformed cursor');
    }
    cursor = options.cursor;
  }

  const range = rangeBefore(
    options.collection
      ? collectionRecordRange(spaceUri, repoDid, options.collection)
      : spaceRecordRange(spaceUri),
    cursor,
  );
  const requestedLimit = options.limit;
  const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_PAGE_BASE64_BYTES;

  const result = options.excludeValues
    ? await environment.ALTERAN_DB.prepare(
        `SELECT uri, space, collection, rkey, cid, repo_rev, indexed_at
         FROM space_record
         WHERE uri > ? AND uri < ?
         ORDER BY uri DESC
         LIMIT ?`,
      )
        .bind(range.gt, range.lt, requestedLimit + 1)
        .all<SpaceRecordRow>()
    : await environment.ALTERAN_DB.prepare(
        `WITH candidate AS (
           SELECT
             uri,
             ROW_NUMBER() OVER (ORDER BY uri DESC) AS row_num,
             SUM(LENGTH(value)) OVER (
               ORDER BY uri DESC
               ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
             ) AS cumulative_bytes
           FROM space_record
           WHERE uri > ? AND uri < ?
           ORDER BY uri DESC
           LIMIT ?
         ),
         total AS (
           SELECT COUNT(*) AS candidate_count FROM candidate
         ),
         selected AS (
           SELECT uri
           FROM candidate
           WHERE row_num = 1 OR cumulative_bytes <= ?
           ORDER BY uri DESC
           LIMIT ?
         )
         SELECT
           r.uri,
           r.space,
           r.collection,
           r.rkey,
           r.cid,
           r.value,
           r.repo_rev,
           r.indexed_at,
           t.candidate_count
         FROM selected s
         INNER JOIN space_record r ON r.uri = s.uri
         CROSS JOIN total t
         ORDER BY r.uri DESC`,
      )
        .bind(range.gt, range.lt, requestedLimit + 1, maxBytes, requestedLimit)
        .all<SpaceRecordRow>();

  const rawRows = result.results ?? [];
  let pageRows: readonly SpaceRecordRow[];
  let hasMore: boolean;

  if (options.excludeValues) {
    hasMore = rawRows.length > requestedLimit;
    pageRows = hasMore ? rawRows.slice(0, requestedLimit) : rawRows;
  } else {
    pageRows = rawRows.slice(0, requestedLimit);
    const candidateCount = Number(rawRows[0]?.candidate_count ?? 0);
    hasMore = pageRows.length < candidateCount;
  }

  const records: SpaceRecordListEntry[] = pageRows.map((row) => ({
    uri: row.uri,
    space: row.space,
    collection: row.collection,
    rkey: row.rkey,
    cid: row.cid,
    repoRev: row.repo_rev,
    indexedAt: row.indexed_at,
    ...(row.value !== undefined ? { value: decode(fromBase64(row.value)) as LexMap } : {}),
  }));

  const nextCursor = hasMore ? records[records.length - 1]?.uri : undefined;
  return { records, cursor: nextCursor };
}

export async function listSpaceBlobs(
  environment: Env,
  repoDid: DidString,
  space: SpaceRef | SpaceRefString,
  options: { readonly limit: number; readonly cursor?: string },
): Promise<{ readonly cids: readonly string[]; readonly cursor?: string }> {
  const spaceUri = normalizeSpaceUri(space);
  const result = options.cursor
    ? await environment.ALTERAN_DB.prepare(
        `SELECT DISTINCT srb.blob_cid AS blobCid
         FROM space_record_blob srb
         INNER JOIN space_record sr ON sr.uri = srb.record_uri
         WHERE srb.did = ?
           AND sr.space = ?
           AND srb.blob_cid > ?
         ORDER BY srb.blob_cid ASC
         LIMIT ?`,
      )
        .bind(repoDid, spaceUri, options.cursor, options.limit + 1)
        .all<{ readonly blobCid: string }>()
    : await environment.ALTERAN_DB.prepare(
        `SELECT DISTINCT srb.blob_cid AS blobCid
         FROM space_record_blob srb
         INNER JOIN space_record sr ON sr.uri = srb.record_uri
         WHERE srb.did = ?
           AND sr.space = ?
         ORDER BY srb.blob_cid ASC
         LIMIT ?`,
      )
        .bind(repoDid, spaceUri, options.limit + 1)
        .all<{ readonly blobCid: string }>();

  const rows = (result.results ?? []) as ReadonlyArray<{ readonly blobCid: string }>;
  const hasMore = rows.length > options.limit;
  const page = hasMore ? rows.slice(0, options.limit) : rows;
  const cids = page.map((row) => row.blobCid);
  return {
    cids,
    cursor: hasMore ? cids[cids.length - 1] : undefined,
  };
}

export async function isBlobInSpace(
  environment: Env,
  repoDid: DidString,
  space: SpaceRef | SpaceRefString,
  blobCid: string,
): Promise<boolean> {
  const spaceUri = normalizeSpaceUri(space);
  const row = await environment.ALTERAN_DB.prepare(
    `SELECT 1 AS found
     FROM space_record_blob srb
     INNER JOIN space_record sr ON sr.uri = srb.record_uri
     WHERE srb.did = ?
       AND srb.blob_cid = ?
       AND srb.space = ?
       AND sr.space = ?
     LIMIT 1`,
  )
    .bind(repoDid, blobCid, spaceUri, spaceUri)
    .first<{ readonly found: number }>();
  return row !== null;
}

export async function listAccountSpaces(
  environment: Env,
  callerDid: DidString,
  options: ListAccountSpacesOptions,
): Promise<ListAccountSpacesResult> {
  let cursor: SpaceRefString | undefined;
  if (options.cursor !== undefined) {
    if (!isSpaceRefString(options.cursor)) {
      throw new InvalidCursor('Malformed cursor');
    }
    cursor = options.cursor;
  }

  const predicates: string[] = ['s.deleted_at IS NULL'];
  const parameters: unknown[] = [];

  if (options.spaceDid) {
    const range = rangeAfter(authoritySpaceRange(options.spaceDid), cursor);
    predicates.push('s.uri > ?', 's.uri < ?');
    parameters.push(range.gt, range.lt);
  } else if (cursor) {
    predicates.push('s.uri > ?');
    parameters.push(cursor);
  }

  if (options.spaceType) {
    predicates.push('s.type = ?');
    parameters.push(options.spaceType);
  }

  const result = await environment.ALTERAN_DB.prepare(
    `SELECT
       s.uri AS uri,
       sr.rev AS repoRev,
       sr.set_hash AS setHash,
       s.space_rev AS spaceRev
     FROM space s
     LEFT JOIN space_repo sr ON sr.space = s.uri
     WHERE ${predicates.join(' AND ')}
     ORDER BY s.uri ASC
     LIMIT ?`,
  )
    .bind(...parameters, options.limit + 1)
    .all<AccountSpaceRow>();

  const rows = (result.results ?? []) as readonly AccountSpaceRow[];
  const hasMore = rows.length > options.limit;
  const page = hasMore ? rows.slice(0, options.limit) : rows;

  const spaces: AccountSpaceView[] = page.map((row) => {
    const spaceReference = parseSpaceRef(row.uri);
    const isAuthority = spaceReference.spaceDid === callerDid;
    return {
      space: row.uri,
      ...(row.repoRev ? { repoRev: row.repoRev } : {}),
      ...(row.setHash
        ? { data: encodeDagJsonBytes(new LtHash(fromBase64(row.setHash)).digest()) }
        : {}),
      ...(isAuthority && row.spaceRev ? { spaceRev: row.spaceRev } : {}),
    };
  });

  return {
    spaces,
    cursor: hasMore ? spaces[spaces.length - 1]?.space : undefined,
  };
}
