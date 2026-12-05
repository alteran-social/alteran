import { toBase64 } from '@atproto/lex-data';
import { type DidString, type SpaceRef, isValidTid } from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import {
  FutureRev,
  InvalidCursor,
  SpaceNotFound,
} from '../../../lib/space/errors';
import { d1ChangedRows, runWithCasRetries } from './cas';
import { isFutureTid, nextSpaceTid } from './tid';

const SPACE_DIGEST_BYTES = 32;

export const REPO_WRITE_TYPE = 'com.atproto.space.defs#repoWrite' as const;
export const REPO_REMOVED_TYPE = 'com.atproto.space.defs#repoRemoved' as const;

export type SequencedWriterUpdate = {
  readonly spaceRev: string;
  readonly prevSpaceRev?: string;
};

export type SpaceWriterWriteView = {
  readonly $type: typeof REPO_WRITE_TYPE;
  readonly repo: DidString;
  readonly repoRev: string;
  readonly data: { readonly $bytes: string };
  readonly spaceRev: string;
};

export type SpaceWriterRemovedView = {
  readonly $type: typeof REPO_REMOVED_TYPE;
  readonly repo: DidString;
  readonly spaceRev: string;
};

export type SpaceWriterView = SpaceWriterWriteView | SpaceWriterRemovedView;

type SpaceStateRow = {
  readonly deleted_at: string | null;
  readonly space_rev: string | null;
};

type WriterRevRow = {
  readonly repo_rev: string;
};

type WriterRemovedRow = {
  readonly removed_at: string | null;
};

type WriterListRow = {
  readonly did: string;
  readonly space_rev: string;
  readonly repo_rev: string;
  readonly data: string;
  readonly removed_at: string | null;
};

export async function getSpaceCurrentRev(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<string | undefined> {
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT space_rev FROM space WHERE uri = ? AND deleted_at IS NULL',
  )
    .bind(spaceReference.toString())
    .first<{ readonly space_rev: string | null }>();
  return row?.space_rev ?? undefined;
}

export async function recordSpaceWriter(
  environment: Env,
  spaceReference: SpaceRef,
  writerDid: DidString,
  repoRev: string,
  dataDigest: Uint8Array,
  options?: { readonly nowMs?: number },
): Promise<SequencedWriterUpdate | null> {
  if (!isValidTid(repoRev)) {
    throw new InvalidRequest('repoRev must be a valid TID');
  }
  if (dataDigest.byteLength !== SPACE_DIGEST_BYTES) {
    throw new InvalidRequest('data digest must be 32 bytes');
  }
  if (isFutureTid(repoRev, options?.nowMs)) {
    throw new FutureRev('Repo revision is in the future');
  }

  const spaceUri = spaceReference.toString();
  const dataBase64 = toBase64(dataDigest);

  return runWithCasRetries<SequencedWriterUpdate | null>(
    async () => {
      const readResults = await environment.ALTERAN_DB.batch([
        environment.ALTERAN_DB.prepare(
          'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
        ).bind(spaceUri),
        environment.ALTERAN_DB.prepare(
          'SELECT repo_rev FROM space_writer WHERE space = ? AND did = ?',
        ).bind(spaceUri, writerDid),
      ]);

      const spaceRow = (readResults[0]?.results?.[0] ?? null) as SpaceStateRow | null;
      if (!spaceRow || spaceRow.deleted_at !== null) {
        throw new SpaceNotFound('Space not found');
      }

      const existingWriter = (readResults[1]?.results?.[0] ?? null) as WriterRevRow | null;
      if (existingWriter !== null && existingWriter.repo_rev >= repoRev) {
        return { tag: 'committed', value: null };
      }

      const prevSpaceRev = spaceRow.space_rev ?? undefined;
      const spaceRev = nextSpaceTid(prevSpaceRev, options?.nowMs);

      const writeResults = await environment.ALTERAN_DB.batch([
        environment.ALTERAN_DB.prepare(
          `UPDATE space
           SET space_rev = ?
           WHERE uri = ?
             AND deleted_at IS NULL
             AND space_rev IS ?
             AND NOT EXISTS (
               SELECT 1 FROM space_writer
               WHERE space = ? AND did = ? AND repo_rev >= ?
             )`,
        ).bind(spaceRev, spaceUri, prevSpaceRev ?? null, spaceUri, writerDid, repoRev),
        environment.ALTERAN_DB.prepare(
          `INSERT INTO space_writer (space, did, space_rev, repo_rev, data, removed_at)
           SELECT ?, ?, ?, ?, ?, NULL
           WHERE EXISTS (
             SELECT 1 FROM space
             WHERE uri = ? AND deleted_at IS NULL AND space_rev = ?
           )
           ON CONFLICT(space, did) DO UPDATE SET
             space_rev = excluded.space_rev,
             repo_rev = excluded.repo_rev,
             data = excluded.data,
             removed_at = NULL`,
        ).bind(spaceUri, writerDid, spaceRev, repoRev, dataBase64, spaceUri, spaceRev),
      ]);

      if (d1ChangedRows(writeResults[0]) === 1) {
        return {
          tag: 'committed',
          value: {
            spaceRev,
            ...(prevSpaceRev !== undefined ? { prevSpaceRev } : {}),
          },
        };
      }

      return { tag: 'conflict' };
    },
    {
      onExhausted: async () => {
        const checkResults = await environment.ALTERAN_DB.batch([
          environment.ALTERAN_DB.prepare(
            'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
          ).bind(spaceUri),
          environment.ALTERAN_DB.prepare(
            'SELECT repo_rev FROM space_writer WHERE space = ? AND did = ?',
          ).bind(spaceUri, writerDid),
        ]);
        const spaceRow = (checkResults[0]?.results?.[0] ?? null) as SpaceStateRow | null;
        if (!spaceRow || spaceRow.deleted_at !== null) {
          throw new SpaceNotFound('Space not found');
        }
        const existingWriter = (checkResults[1]?.results?.[0] ?? null) as WriterRevRow | null;
        if (existingWriter !== null && existingWriter.repo_rev >= repoRev) {
          return { tag: 'committed', value: null };
        }
        return { tag: 'conflict' };
      },
    },
  );
}

export async function removeSpaceWriter(
  environment: Env,
  spaceReference: SpaceRef,
  writerDid: DidString,
): Promise<SequencedWriterUpdate | null> {
  const spaceUri = spaceReference.toString();

  return runWithCasRetries<SequencedWriterUpdate | null>(
    async () => {
      const readResults = await environment.ALTERAN_DB.batch([
        environment.ALTERAN_DB.prepare(
          'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
        ).bind(spaceUri),
        environment.ALTERAN_DB.prepare(
          'SELECT removed_at FROM space_writer WHERE space = ? AND did = ?',
        ).bind(spaceUri, writerDid),
      ]);

      const spaceRow = (readResults[0]?.results?.[0] ?? null) as SpaceStateRow | null;
      if (!spaceRow || spaceRow.deleted_at !== null) {
        throw new SpaceNotFound('Space not found');
      }

      const existingWriter = (readResults[1]?.results?.[0] ?? null) as WriterRemovedRow | null;
      if (existingWriter === null || existingWriter.removed_at !== null) {
        return { tag: 'committed', value: null };
      }

      const prevSpaceRev = spaceRow.space_rev ?? undefined;
      const spaceRev = nextSpaceTid(prevSpaceRev);
      const removedAt = new Date().toISOString();

      const writeResults = await environment.ALTERAN_DB.batch([
        environment.ALTERAN_DB.prepare(
          `UPDATE space
           SET space_rev = ?
           WHERE uri = ?
             AND deleted_at IS NULL
             AND space_rev IS ?
             AND EXISTS (
               SELECT 1 FROM space_writer
               WHERE space = ? AND did = ? AND removed_at IS NULL
             )`,
        ).bind(spaceRev, spaceUri, prevSpaceRev ?? null, spaceUri, writerDid),
        environment.ALTERAN_DB.prepare(
          `UPDATE space_writer
           SET space_rev = ?, removed_at = ?
           WHERE space = ?
             AND did = ?
             AND removed_at IS NULL
             AND EXISTS (
               SELECT 1 FROM space
               WHERE uri = ? AND deleted_at IS NULL AND space_rev = ?
             )`,
        ).bind(spaceRev, removedAt, spaceUri, writerDid, spaceUri, spaceRev),
      ]);

      if (d1ChangedRows(writeResults[0]) === 1) {
        return {
          tag: 'committed',
          value: {
            spaceRev,
            ...(prevSpaceRev !== undefined ? { prevSpaceRev } : {}),
          },
        };
      }

      return { tag: 'conflict' };
    },
    {
      onExhausted: async () => {
        const checkResults = await environment.ALTERAN_DB.batch([
          environment.ALTERAN_DB.prepare(
            'SELECT deleted_at, space_rev FROM space WHERE uri = ?',
          ).bind(spaceUri),
          environment.ALTERAN_DB.prepare(
            'SELECT removed_at FROM space_writer WHERE space = ? AND did = ?',
          ).bind(spaceUri, writerDid),
        ]);
        const spaceRow = (checkResults[0]?.results?.[0] ?? null) as SpaceStateRow | null;
        if (!spaceRow || spaceRow.deleted_at !== null) {
          throw new SpaceNotFound('Space not found');
        }
        const existingWriter = (checkResults[1]?.results?.[0] ?? null) as WriterRemovedRow | null;
        if (existingWriter === null || existingWriter.removed_at !== null) {
          return { tag: 'committed', value: null };
        }
        return { tag: 'conflict' };
      },
    },
  );
}

export async function listSpaceWriters(
  environment: Env,
  spaceReference: SpaceRef,
  options: { readonly limit: number; readonly cursor?: string },
): Promise<{
  readonly repos: readonly SpaceWriterView[];
  readonly cursor?: string;
}> {
  if (!Number.isInteger(options.limit) || options.limit < 1 || options.limit > 1000) {
    throw new InvalidRequest('limit must be an integer between 1 and 1000');
  }
  if (options.cursor !== undefined && !isValidTid(options.cursor)) {
    throw new InvalidCursor('Malformed cursor');
  }

  const spaceUri = spaceReference.toString();
  const writerQuery =
    options.cursor !== undefined
      ? environment.ALTERAN_DB.prepare(
          `SELECT did, space_rev, repo_rev, data, removed_at
           FROM space_writer
           WHERE space = ? AND space_rev > ?
           ORDER BY space_rev ASC
           LIMIT ?`,
        ).bind(spaceUri, options.cursor, options.limit)
      : environment.ALTERAN_DB.prepare(
          `SELECT did, space_rev, repo_rev, data, removed_at
           FROM space_writer
           WHERE space = ?
           ORDER BY space_rev ASC
           LIMIT ?`,
        ).bind(spaceUri, options.limit);

  const batchResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `SELECT space.deleted_at
       FROM space
       INNER JOIN space_policy ON space_policy.uri = space.uri
       WHERE space.uri = ?`,
    ).bind(spaceUri),
    writerQuery,
  ]);

  const spaceRow = (batchResults[0]?.results?.[0] ?? null) as {
    readonly deleted_at: string | null;
  } | null;
  if (!spaceRow || spaceRow.deleted_at !== null) {
    throw new SpaceNotFound('Space not found');
  }

  const rows = (batchResults[1]?.results ?? []) as readonly WriterListRow[];
  const repos: SpaceWriterView[] = rows.map((row) =>
    row.removed_at !== null
      ? {
          $type: REPO_REMOVED_TYPE,
          repo: row.did as DidString,
          spaceRev: row.space_rev,
        }
      : {
          $type: REPO_WRITE_TYPE,
          repo: row.did as DidString,
          repoRev: row.repo_rev,
          data: { $bytes: row.data },
          spaceRev: row.space_rev,
        },
  );

  const lastRepo = repos.at(-1);
  return {
    repos,
    ...(lastRepo !== undefined ? { cursor: lastRepo.spaceRev } : {}),
  };
}
