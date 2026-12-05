import { type LexMap, fromBase64, toBase64 } from '@atproto/lex-data';
import {
  type PolicyStateEntry,
  type SpaceMetaArchive,
  SpaceMetaArchiveError,
  type SpaceMetaWriter,
  readSpaceMetaStar,
  writeSpaceMetaStar,
} from '@atproto/space';
import { StarParseError } from '@atproto/star';
import {
  type DidString,
  type SpaceRef,
  isValidDid,
  isValidTid,
} from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../../env';
import {
  InvalidSpaceMeta,
  InvalidSpaceUri,
  SpaceNotFound,
} from '../../../lib/space/errors';
import {
  didToRecordKey,
  parseSpaceRef,
  recordKeyToDid,
} from '../../../lib/space/uri';
import {
  MEMBER_SPACE_POLICY_TYPE,
  type SpacePolicy,
  normalizeSpacePolicy,
  parseArchivedSpacePolicy,
} from '../policies/policy';
import {
  MEMBER_RECORD_COLLECTION,
  type SpaceMemberAccessEntry,
} from '../policies/publish';

export const MAX_SPACE_META_ARCHIVE_BYTES = 4 * 1024 * 1024;
export const MAX_SPACE_META_ARCHIVE_ENTRIES = 10_000;
export const SPACE_META_MEDIA_TYPE = 'application/vnd.dasl.star';

const MEMBER_STATE_KEY_PREFIX = `${MEMBER_RECORD_COLLECTION}/`;
const WRITER_DIGEST_BYTES = 32;
const MAX_MEMBER_INSERT_ROWS = 20;
const MAX_WRITER_INSERT_ROWS = 13;

type ExportSpaceHeaderRow = {
  readonly deleted_at: string | null;
  readonly policy_json: string;
};

type ExportMemberRow = {
  readonly did: string;
  readonly read: number;
  readonly write: number;
};

type ExportWriterRow = {
  readonly did: string;
  readonly space_rev: string;
  readonly repo_rev: string;
  readonly data: string;
};

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function chunkItems<T>(items: readonly T[], chunkSize: number): readonly (readonly T[])[] {
  const chunks: (readonly T[])[] = [];
  for (let offset = 0; offset < items.length; offset += chunkSize) {
    chunks.push(items.slice(offset, offset + chunkSize));
  }
  return chunks;
}

function policyToLexMap(policy: SpacePolicy): LexMap {
  if (policy.$type === MEMBER_SPACE_POLICY_TYPE) {
    return {
      $type: policy.$type,
      publicRead: policy.publicRead,
      publicWrite: policy.publicWrite,
      ...(policy.allowedApps !== undefined ? { allowedApps: [...policy.allowedApps] } : {}),
      publishPolicy: policy.publishPolicy,
      publishMembers: policy.publishMembers,
    };
  }
  if (policy.$type === 'com.atproto.managedspace.policy') {
    return {
      $type: policy.$type,
      managingApp: policy.managingApp,
      publishPolicy: policy.publishPolicy,
    };
  }
  return { $type: policy.$type };
}

function parseArchivedMembers(
  policy: SpacePolicy,
  policyState: readonly PolicyStateEntry[],
): readonly SpaceMemberAccessEntry[] {
  const members: SpaceMemberAccessEntry[] = [];
  const seenDids = new Set<string>();
  for (const { key, value } of policyState) {
    if (
      policy.$type !== MEMBER_SPACE_POLICY_TYPE ||
      !key.startsWith(MEMBER_STATE_KEY_PREFIX)
    ) {
      throw new InvalidSpaceMeta(`Unrecognized policy state: ${key}`);
    }
    const rawRecordKey = key.slice(MEMBER_STATE_KEY_PREFIX.length);
    const did = recordKeyToDid(rawRecordKey);
    if (!isValidDid(did) || didToRecordKey(did) !== rawRecordKey) {
      throw new InvalidSpaceMeta(`Unrecognized policy state: ${key}`);
    }
    if (seenDids.has(did)) {
      throw new InvalidSpaceMeta(`Duplicate member DID: ${did}`);
    }
    if (
      !isPlainRecord(value) ||
      value.$type !== MEMBER_RECORD_COLLECTION ||
      typeof value.read !== 'boolean' ||
      typeof value.write !== 'boolean'
    ) {
      throw new InvalidSpaceMeta(`Invalid member at ${key}`);
    }
    seenDids.add(did);
    members.push({
      did,
      read: value.read,
      write: value.write,
    });
  }
  return members;
}

function validateArchivedWriters(
  writers: readonly SpaceMetaWriter[],
): {
  readonly validatedWriters: readonly SpaceMetaWriter[];
  readonly maxSpaceRev: string | null;
} {
  let maxSpaceRev: string | null = null;
  const seenDids = new Set<string>();
  for (const writer of writers) {
    if (!isValidDid(writer.did)) {
      throw new InvalidSpaceMeta(`Invalid writer DID: ${String(writer.did)}`);
    }
    if (seenDids.has(writer.did)) {
      throw new InvalidSpaceMeta(`Duplicate writer DID: ${writer.did}`);
    }
    if (!isValidTid(writer.spaceRev)) {
      throw new InvalidSpaceMeta(`Invalid writer spaceRev: ${String(writer.spaceRev)}`);
    }
    if (!isValidTid(writer.repoRev)) {
      throw new InvalidSpaceMeta(`Invalid writer repoRev: ${String(writer.repoRev)}`);
    }
    if (!(writer.data instanceof Uint8Array) || writer.data.byteLength !== WRITER_DIGEST_BYTES) {
      throw new InvalidSpaceMeta(`Invalid writer data digest for ${writer.did}`);
    }
    seenDids.add(writer.did);
    if (maxSpaceRev === null || writer.spaceRev > maxSpaceRev) {
      maxSpaceRev = writer.spaceRev;
    }
  }
  return { validatedWriters: writers, maxSpaceRev };
}

export async function exportSpaceMetaArchive(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<SpaceMetaArchive> {
  const spaceUri = spaceReference.toString();
  const readResults = await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `SELECT space.deleted_at, space_policy.policy_json
       FROM space
       INNER JOIN space_policy ON space_policy.uri = space.uri
       WHERE space.uri = ?
       LIMIT 1`,
    ).bind(spaceUri),
    environment.ALTERAN_DB.prepare(
      'SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did ASC',
    ).bind(spaceUri),
    environment.ALTERAN_DB.prepare(
      `SELECT did, space_rev, repo_rev, data
       FROM space_writer
       WHERE space = ? AND removed_at IS NULL
       ORDER BY did ASC`,
    ).bind(spaceUri),
  ]);

  const headerRow = (readResults[0]?.results?.[0] ?? null) as ExportSpaceHeaderRow | null;
  if (headerRow === null || headerRow.deleted_at !== null) {
    throw new SpaceNotFound('Space not found');
  }

  const policy = normalizeSpacePolicy(JSON.parse(headerRow.policy_json));
  const memberRows =
    policy.$type === MEMBER_SPACE_POLICY_TYPE
      ? ((readResults[1]?.results ?? []) as readonly ExportMemberRow[])
      : [];
  const writerRows = (readResults[2]?.results ?? []) as readonly ExportWriterRow[];

  const policyState: PolicyStateEntry[] = memberRows.map((member) => ({
    key: `${MEMBER_STATE_KEY_PREFIX}${didToRecordKey(member.did as DidString)}`,
    value: {
      $type: MEMBER_RECORD_COLLECTION,
      read: member.read === 1,
      write: member.write === 1,
    },
  }));

  const writers: SpaceMetaWriter[] = writerRows.map((writer) => ({
    did: writer.did as DidString,
    repoRev: writer.repo_rev,
    data: fromBase64(writer.data),
    spaceRev: writer.space_rev,
  }));

  return {
    space: spaceUri,
    policy: policyToLexMap(policy),
    policyState,
    writers,
  };
}

export function createSpaceMetaStarStream(
  archive: SpaceMetaArchive,
  signal?: AbortSignal,
): ReadableStream<Uint8Array> {
  const iterator = writeSpaceMetaStar(archive);
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (signal?.aborted) {
        await iterator.return?.(undefined);
        controller.error(signal.reason ?? new Error('Export stream aborted'));
        return;
      }
      const next = await iterator.next();
      if (next.done) {
        controller.close();
        return;
      }
      controller.enqueue(next.value);
    },
    async cancel() {
      await iterator.return?.(undefined);
    },
  });
}

export async function parseSpaceMetaArchiveBytes(
  bytes: Uint8Array,
): Promise<{
  readonly spaceReference: SpaceRef;
  readonly archive: SpaceMetaArchive;
}> {
  let archive: SpaceMetaArchive;
  try {
    archive = await readSpaceMetaStar([bytes]);
  } catch (error) {
    if (error instanceof StarParseError || error instanceof SpaceMetaArchiveError) {
      throw new InvalidSpaceMeta(error.message);
    }
    throw error;
  }

  const totalEntries = 1 + archive.policyState.length + archive.writers.length;
  if (totalEntries > MAX_SPACE_META_ARCHIVE_ENTRIES) {
    throw new InvalidSpaceMeta(
      `Space meta archive exceeds ${MAX_SPACE_META_ARCHIVE_ENTRIES} entries`,
    );
  }

  let spaceReference: SpaceRef;
  try {
    spaceReference = parseSpaceRef(archive.space);
  } catch (error) {
    if (error instanceof InvalidSpaceUri) {
      throw new InvalidSpaceMeta(error.message);
    }
    throw error;
  }

  return { spaceReference, archive };
}

export async function importSpaceMetaArchive(
  environment: Env,
  spaceReference: SpaceRef,
  archive: SpaceMetaArchive,
): Promise<void> {
  const spaceUri = spaceReference.toString();
  if (archive.space !== spaceUri) {
    throw new InvalidSpaceMeta('Archive space URI does not match target space');
  }

  const policy = parseArchivedSpacePolicy(archive.policy);
  const members = parseArchivedMembers(policy, archive.policyState);
  const { validatedWriters, maxSpaceRev } = validateArchivedWriters(archive.writers);

  const nowIso = new Date().toISOString();
  const policyJson = JSON.stringify(policy);
  const database = environment.ALTERAN_DB;

  const statements: D1PreparedStatement[] = [
    database
      .prepare(
        `INSERT INTO space (uri, type, space_rev, created_at, deleted_at)
         VALUES (?, ?, ?, ?, NULL)
         ON CONFLICT(uri) DO UPDATE SET
           type = excluded.type,
           space_rev = excluded.space_rev,
           deleted_at = NULL`,
      )
      .bind(spaceUri, spaceReference.spaceType, maxSpaceRev, nowIso),
    database
      .prepare(
        `INSERT INTO space_policy (uri, policy_json)
         VALUES (?, ?)
         ON CONFLICT(uri) DO UPDATE SET policy_json = excluded.policy_json`,
      )
      .bind(spaceUri, policyJson),
    database
      .prepare(
        `INSERT OR IGNORE INTO space_repo (space, set_hash, rev, emptied_at)
         VALUES (?, NULL, NULL, NULL)`,
      )
      .bind(spaceUri),
    database
      .prepare('DELETE FROM memberspace_member WHERE space = ?')
      .bind(spaceUri),
  ];

  for (const chunk of chunkItems(members, MAX_MEMBER_INSERT_ROWS)) {
    const tuples = chunk.map(() => '(?, ?, ?, ?)').join(', ');
    const parameters: unknown[] = [];
    for (const member of chunk) {
      parameters.push(spaceUri, member.did, member.read ? 1 : 0, member.write ? 1 : 0);
    }
    statements.push(
      database
        .prepare(
          `INSERT INTO memberspace_member (space, did, read, write) VALUES ${tuples}`,
        )
        .bind(...parameters),
    );
  }

  statements.push(
    database.prepare('DELETE FROM space_writer WHERE space = ?').bind(spaceUri),
  );

  for (const chunk of chunkItems(validatedWriters, MAX_WRITER_INSERT_ROWS)) {
    const tuples = chunk.map(() => '(?, ?, ?, ?, ?, NULL)').join(', ');
    const parameters: unknown[] = [];
    for (const writer of chunk) {
      parameters.push(
        spaceUri,
        writer.did,
        writer.spaceRev,
        writer.repoRev,
        toBase64(writer.data),
      );
    }
    statements.push(
      database
        .prepare(
          `INSERT INTO space_writer (space, did, space_rev, repo_rev, data, removed_at) VALUES ${tuples}`,
        )
        .bind(...parameters),
    );
  }

  // Policy and member records are published when the authority repo arrives via
  // importRepo; importSpaceMeta restores space metadata only.
  await database.batch(statements);
}
