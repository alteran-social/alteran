import { decode } from '@atproto/lex-cbor';
import { type LexMap, fromBase64 } from '@atproto/lex-data';
import {
  RepoCommit,
  type SerializedRecord,
  type SpaceCommit,
  writeRepoStar,
} from '@atproto/space';
import {
  type AtUriString,
  type DidString,
  type NsidString,
  type RecordKeyString,
  type SpaceRefString,
  isValidTid,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import { InvalidCursor, SpaceConflictError } from '../../../lib/space/errors';
import { rangeAfter, spaceRecordRange } from '../../../lib/space/uri';

export const DEFAULT_MAX_PAGE_BASE64_BYTES = 4_194_304;
const DEFAULT_STREAM_PAGE_LIMIT = 500;

export type RepoOpsCursor = {
  readonly rev: string;
  readonly operationIndex: number;
};

export type SpaceRepoOpEntry = {
  readonly rev: string;
  readonly operationIndex: number;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string | null;
  readonly prev: string | null;
  readonly value?: LexMap;
};

export type ListSpaceRepoOpsOptions = {
  readonly limit: number;
  readonly since?: string;
  readonly cursor?: string;
  readonly excludeValues?: boolean;
  readonly maxResponseBytes?: number;
};

export type ListSpaceRepoOpsResult = {
  readonly ops: readonly SpaceRepoOpEntry[];
  readonly commit: SpaceCommit | undefined;
  readonly cursor?: string;
};

type OplogJoinedRow = {
  readonly rev: string;
  readonly operation_index: number;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: string | null;
  readonly prev: string | null;
  readonly value?: string | null;
  readonly candidate_count?: number;
};

type SpaceRepoRawRow = {
  readonly space: SpaceRefString;
  readonly set_hash: string | null;
  readonly rev: string | null;
  readonly emptied_at: number | null;
};

type StreamRecordRow = {
  readonly uri: AtUriString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly value: string;
};

export function parseRepoOpsCursor(rawCursor: string): RepoOpsCursor {
  const parts = rawCursor.split('/');
  if (parts.length !== 2) {
    throw new InvalidCursor('Malformed cursor');
  }
  const [rev, indexText] = parts;
  if (!isValidTid(rev) || !/^\d+$/.test(indexText)) {
    throw new InvalidCursor('Malformed cursor');
  }
  const operationIndex = Number(indexText);
  if (!Number.isSafeInteger(operationIndex) || operationIndex < 0) {
    throw new InvalidCursor('Malformed cursor');
  }
  return { rev, operationIndex };
}

export function formatRepoOpsCursor(rev: string, operationIndex: number): string {
  return `${rev}/${operationIndex}`;
}

function buildSpaceCommitFromRawRow(
  space: SpaceRefString,
  repoDid: DidString,
  row: SpaceRepoRawRow | undefined,
): SpaceCommit | undefined {
  if (!row || !row.set_hash || !row.rev) {
    return undefined;
  }
  return RepoCommit.fromState(fromBase64(row.set_hash)).toCommit({
    space,
    repo: repoDid,
    rev: row.rev,
  });
}

function decodeStoredRecordValue(base64Value: string): LexMap {
  return decode(fromBase64(base64Value)) as LexMap;
}

export async function listSpaceRepoOps(
  environment: Env,
  repoDid: DidString,
  space: SpaceRefString,
  options: ListSpaceRepoOpsOptions,
): Promise<ListSpaceRepoOpsResult> {
  if (options.since !== undefined && !isValidTid(options.since)) {
    throw new InvalidRequest('since must be a valid TID');
  }
  const parsedCursor =
    options.cursor !== undefined ? parseRepoOpsCursor(options.cursor) : undefined;
  const requestedLimit = options.limit;
  const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_PAGE_BASE64_BYTES;

  const filterClauses: string[] = ['o.space = ?'];
  const filterParameters: unknown[] = [space];

  if (parsedCursor && (!options.since || parsedCursor.rev > options.since)) {
    filterClauses.push('(o.rev, o.operation_index) > (?, ?)');
    filterParameters.push(parsedCursor.rev, parsedCursor.operationIndex);
  } else if (options.since) {
    filterClauses.push('o.rev > ?');
    filterParameters.push(options.since);
  }
  const whereClause = filterClauses.join(' AND ');

  const opsStatement = options.excludeValues
    ? environment.ALTERAN_DB.prepare(
        `SELECT o.rev, o.operation_index, o.collection, o.rkey, o.cid, o.prev
         FROM space_record_oplog o
         WHERE ${whereClause}
         ORDER BY o.rev ASC, o.operation_index ASC
         LIMIT ?`,
      ).bind(...filterParameters, requestedLimit + 1)
    : environment.ALTERAN_DB.prepare(
        `WITH candidate AS (
           SELECT
             o.space,
             o.rev,
             o.operation_index,
             ROW_NUMBER() OVER (ORDER BY o.rev ASC, o.operation_index ASC) AS row_num,
             SUM(COALESCE(LENGTH(r.value), 0)) OVER (
               ORDER BY o.rev ASC, o.operation_index ASC
               ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
             ) AS cumulative_bytes
           FROM space_record_oplog o
           LEFT JOIN space_record r
             ON r.space = o.space
            AND r.collection = o.collection
            AND r.rkey = o.rkey
            AND r.cid = o.cid
           WHERE ${whereClause}
           ORDER BY o.rev ASC, o.operation_index ASC
           LIMIT ?
         ),
         total AS (
           SELECT COUNT(*) AS candidate_count FROM candidate
         ),
         selected AS (
           SELECT space, rev, operation_index
           FROM candidate
           WHERE row_num = 1 OR cumulative_bytes <= ?
           ORDER BY rev ASC, operation_index ASC
           LIMIT ?
         )
         SELECT
           o.rev,
           o.operation_index,
           o.collection,
           o.rkey,
           o.cid,
           o.prev,
           r.value,
           t.candidate_count
         FROM selected s
         INNER JOIN space_record_oplog o
           ON o.space = s.space
          AND o.rev = s.rev
          AND o.operation_index = s.operation_index
         LEFT JOIN space_record r
           ON r.space = o.space
          AND r.collection = o.collection
          AND r.rkey = o.rkey
          AND r.cid = o.cid
         CROSS JOIN total t
         ORDER BY o.rev ASC, o.operation_index ASC`,
      ).bind(...filterParameters, requestedLimit + 1, maxBytes, requestedLimit);

  const repoStateStatement = environment.ALTERAN_DB.prepare(
    'SELECT space, set_hash, rev, emptied_at FROM space_repo WHERE space = ? LIMIT 1',
  ).bind(space);

  // Execute both queries in a single D1 read batch so `ops` and `commit` observe one snapshot.
  const [opsResult, stateResult] = await environment.ALTERAN_DB.batch([
    opsStatement,
    repoStateStatement,
  ]);

  const rawRows = (opsResult.results ?? []) as readonly OplogJoinedRow[];
  const stateRows = (stateResult.results ?? []) as readonly SpaceRepoRawRow[];
  const commit = buildSpaceCommitFromRawRow(space, repoDid, stateRows[0]);

  let pageRows: readonly OplogJoinedRow[];
  let hasMore: boolean;
  if (options.excludeValues) {
    hasMore = rawRows.length > requestedLimit;
    pageRows = hasMore ? rawRows.slice(0, requestedLimit) : rawRows;
  } else {
    pageRows = rawRows.slice(0, requestedLimit);
    const candidateCount = Number(rawRows[0]?.candidate_count ?? 0);
    hasMore = pageRows.length < candidateCount;
  }

  const ops: SpaceRepoOpEntry[] = pageRows.map((row) => ({
    rev: row.rev,
    operationIndex: Number(row.operation_index),
    collection: row.collection,
    rkey: row.rkey,
    cid: row.cid,
    prev: row.prev,
    ...(row.value ? { value: decodeStoredRecordValue(row.value) } : {}),
  }));

  const lastEntry = ops[ops.length - 1];
  const cursor =
    hasMore && lastEntry
      ? formatRepoOpsCursor(lastEntry.rev, lastEntry.operationIndex)
      : undefined;

  return { ops, commit, cursor };
}

export async function* streamSpaceRecords(
  environment: Env,
  space: SpaceRefString,
  options: {
    readonly expectedRev: string;
    readonly signal?: AbortSignal;
    readonly maxPageBytes?: number;
    readonly pageLimit?: number;
  },
): AsyncGenerator<SerializedRecord> {
  const maxPageBytes = options.maxPageBytes ?? DEFAULT_MAX_PAGE_BASE64_BYTES;
  const pageLimit = options.pageLimit ?? DEFAULT_STREAM_PAGE_LIMIT;
  let cursor: AtUriString | undefined;

  while (true) {
    options.signal?.throwIfAborted();
    const range = rangeAfter(spaceRecordRange(space), cursor);

    const [revResult, pageResult] = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'SELECT rev FROM space_repo WHERE space = ? LIMIT 1',
      ).bind(space),
      environment.ALTERAN_DB.prepare(
        `WITH candidate AS (
           SELECT
             uri,
             ROW_NUMBER() OVER (ORDER BY uri ASC) AS row_num,
             SUM(LENGTH(value)) OVER (
               ORDER BY uri ASC
               ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
             ) AS cumulative_bytes
           FROM space_record
           WHERE uri > ? AND uri < ?
           ORDER BY uri ASC
           LIMIT ?
         ),
         selected AS (
           SELECT uri
           FROM candidate
           WHERE row_num = 1 OR cumulative_bytes <= ?
           ORDER BY uri ASC
         )
         SELECT r.uri, r.collection, r.rkey, r.value
         FROM selected s
         INNER JOIN space_record r ON r.uri = s.uri
         ORDER BY r.uri ASC`,
      ).bind(range.gt, range.lt, pageLimit, maxPageBytes),
    ]);

    options.signal?.throwIfAborted();

    const revRows = (revResult.results ?? []) as ReadonlyArray<{ readonly rev: string | null }>;
    if (revRows[0]?.rev !== options.expectedRev) {
      throw new SpaceConflictError('Space repo changed during export');
    }

    const rows = (pageResult.results ?? []) as readonly StreamRecordRow[];
    if (rows.length === 0) {
      return;
    }

    for (const row of rows) {
      options.signal?.throwIfAborted();
      yield {
        collection: row.collection,
        rkey: row.rkey,
        bytes: fromBase64(row.value),
      };
    }

    cursor = rows[rows.length - 1]?.uri;
    if (!cursor) {
      return;
    }
  }
}

export function createSpaceRepoStarStream(
  environment: Env,
  commit: SpaceCommit,
  options: {
    readonly signal?: AbortSignal;
    readonly maxPageBytes?: number;
    readonly pageLimit?: number;
  } = {},
): ReadableStream<Uint8Array> {
  const generator = writeRepoStar(
    commit,
    streamSpaceRecords(environment, commit.space, {
      expectedRev: commit.rev,
      signal: options.signal,
      maxPageBytes: options.maxPageBytes,
      pageLimit: options.pageLimit,
    }),
  );
  const iterator = generator[Symbol.asyncIterator]();

  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (!options.signal) {
        return;
      }
      if (options.signal.aborted) {
        const reason = options.signal.reason ?? new DOMException('Aborted', 'AbortError');
        controller.error(reason);
        void iterator.return?.(undefined);
        return;
      }
      options.signal.addEventListener(
        'abort',
        () => {
          const reason = options.signal?.reason ?? new DOMException('Aborted', 'AbortError');
          try {
            controller.error(reason);
          } catch {
            // Stream controller may already be closed or errored.
          }
          void iterator.return?.(undefined);
        },
        { once: true },
      );
    },
    async pull(controller) {
      try {
        options.signal?.throwIfAborted();
        const nextChunk = await iterator.next();
        if (nextChunk.done) {
          controller.close();
          return;
        }
        controller.enqueue(nextChunk.value);
      } catch (error) {
        controller.error(error);
        await iterator.return?.(undefined).catch(() => {
          // Ignore cleanup errors after surfacing the primary stream failure.
        });
      }
    },
    async cancel() {
      await iterator.return?.(undefined).catch(() => {
        // Ignore cleanup errors when consumer cancels stream early.
      });
    },
  });
}
