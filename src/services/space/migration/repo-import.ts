import { encode } from '@atproto/lex-cbor';
import {
  cidForCbor,
  enumBlobRefs,
  isCid,
  isLegacyBlobRef,
  toBase64,
} from '@atproto/lex-data';
import {
  RepoCommit,
  SpaceMetaArchiveError,
  SpaceRepoVerificationError,
  readRepoStar,
} from '@atproto/space';
import { StarParseError } from '@atproto/star';
import type { SpaceRef, SpaceRefString } from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidRequest, PayloadTooLarge } from '../../../lib/errors';
import {
  InvalidRepoFile,
  RepoMismatch,
  SpaceNotFound,
} from '../../../lib/space/errors';
import {
  type SpaceAccountPrincipal,
  assertSpacePermission,
} from '../../../lib/space/http-auth';
import { buildSpaceRecordUri, parseSpaceRef } from '../../../lib/space/uri';
import { prepareAuthorityRepublishWrites } from '../policies/publish';
import { canonicalBlobKeyFromCid } from '../records/blob-access';
import { isPublishedCollection } from '../records/validation';
import {
  type StagedImportState,
  createStagedImportState,
  transitionStagedImport,
} from './import-fsm';
import {
  type PreparedAuthorityImportRecord,
  type StagedImportBlobRow,
  type StagedImportRecordRow,
  cleanupImportStaging,
  commitStagedImportSwap,
  flushRecordStagingChunk,
  verifyAndStageImportBlobs,
} from './repo-import-stage';

export const DEFAULT_MAX_SPACE_IMPORT_BYTES = 16 * 1024 * 1024;
export const MAX_SPACE_IMPORT_RECORDS = 10_000;
export const MAX_SPACE_IMPORT_CBOR_DEPTH = 64;
const RECORD_STAGE_FLUSH_THRESHOLD = 50;

export type SpaceRepoImportResult = {
  readonly space: SpaceRefString;
  readonly rev: string;
  readonly importedRecordCount: number;
  readonly state: StagedImportState;
};

type SpaceExistsRow = {
  readonly uri: string;
  readonly deleted_at: string | null;
};

export function resolveMaxSpaceImportBytes(environment: Env): number {
  const raw = (environment as Readonly<Record<string, unknown>>)
    .PDS_MAX_SPACE_IMPORT_BYTES;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.floor(parsed);
    }
  }
  return DEFAULT_MAX_SPACE_IMPORT_BYTES;
}

function assertImportedValueSafe(
  value: unknown,
  maxDepth: number,
  currentDepth = 0,
): void {
  if (currentDepth > maxDepth) {
    throw new InvalidRepoFile(
      `Invalid STAR: record exceeds maximum CBOR nesting depth of ${maxDepth}`,
    );
  }
  if (
    value === null ||
    typeof value !== 'object' ||
    value instanceof Uint8Array ||
    isCid(value)
  ) {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertImportedValueSafe(item, maxDepth, currentDepth + 1);
    }
    return;
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new InvalidRepoFile(
      'Invalid STAR: record contains a forbidden map key or non-plain object',
    );
  }
  for (const [key, childValue] of Object.entries(value)) {
    if (key === '__proto__') {
      throw new InvalidRepoFile(
        'Invalid STAR: record contains forbidden property name "__proto__"',
      );
    }
    assertImportedValueSafe(childValue, maxDepth, currentDepth + 1);
  }
}

async function* readBoundedBodyChunks(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  signal: AbortSignal | undefined,
  onBytesRead: (totalBytes: number) => void,
): AsyncGenerator<Uint8Array> {
  if (!body) {
    throw new InvalidRepoFile('Empty STAR archive body');
  }
  const reader = body.getReader();
  let totalBytes = 0;

  try {
    while (true) {
      signal?.throwIfAborted();
      const result = await reader.read();
      if (result.done) {
        return;
      }
      const chunk =
        result.value instanceof Uint8Array
          ? result.value
          : new Uint8Array(result.value);
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new PayloadTooLarge(
          `Space repo import exceeds maximum size of ${maxBytes} bytes`,
        );
      }
      onBytesRead(totalBytes);
      yield chunk;
    }
  } finally {
    reader.releaseLock();
  }
}

function translateArchiveError(error: unknown): never {
  if (
    error instanceof StarParseError ||
    error instanceof SpaceRepoVerificationError ||
    error instanceof SpaceMetaArchiveError
  ) {
    throw new InvalidRepoFile(error.message);
  }
  throw error;
}

function assertImportAuthorization(
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef,
): void {
  assertSpacePermission(principal, spaceReference, { action: 'read' });
  for (const action of ['create', 'update', 'delete'] as const) {
    assertSpacePermission(principal, spaceReference, {
      action,
      collection: '*',
    });
  }
}

async function disposeArchiveSafely(
  archive: Awaited<ReturnType<typeof readRepoStar>>,
): Promise<void> {
  try {
    await archive[Symbol.asyncDispose]();
  } catch {
    // Ignore archive disposal failures while propagating primary errors.
  }
}

async function loadAuthorityPublishedImportRecords(
  environment: Env,
  spaceReference: SpaceRef,
): Promise<readonly PreparedAuthorityImportRecord[]> {
  const republishWrites = await prepareAuthorityRepublishWrites(
    environment,
    spaceReference,
  );
  const preparedRecords: PreparedAuthorityImportRecord[] = [];
  for (const write of republishWrites) {
    if (write.action === 'delete') {
      continue;
    }
    preparedRecords.push({
      cid: write.cid,
      row: {
        uri: write.uri,
        space: write.space,
        collection: write.collection,
        rkey: write.rkey,
        cid: write.cid.toString(),
        valueBase64: write.encodedBase64,
      },
    });
  }
  return preparedRecords;
}

export async function importSpaceRepoFromRequest(
  environment: Env,
  request: Request,
  principal: SpaceAccountPrincipal,
): Promise<SpaceRepoImportResult> {
  const contentEncoding = request.headers.get('content-encoding');
  if (contentEncoding !== null && contentEncoding.trim().length > 0) {
    throw new InvalidRequest('Content-Encoding is not supported for importRepo');
  }

  const maxImportBytes = resolveMaxSpaceImportBytes(environment);
  const rawContentLength = request.headers.get('content-length');
  if (rawContentLength !== null) {
    const parsedLength = Number(rawContentLength);
    if (Number.isFinite(parsedLength) && parsedLength > maxImportBytes) {
      throw new PayloadTooLarge(
        `Space repo import exceeds maximum size of ${maxImportBytes} bytes`,
      );
    }
  }

  const importId = crypto.randomUUID();
  const createdAtMs = Date.now();
  let state: StagedImportState = createStagedImportState(importId);
  let bytesRead = 0;
  let stagedAnyRows = false;

  try {
    const byteStream = readBoundedBodyChunks(
      request.body,
      maxImportBytes,
      request.signal,
      (total) => {
        bytesRead = total;
      },
    );

    let archive: Awaited<ReturnType<typeof readRepoStar>>;
    try {
      archive = await readRepoStar(byteStream);
    } catch (error) {
      translateArchiveError(error);
    }

    const commit = archive.commit;
    if (commit.repo !== principal.did) {
      await disposeArchiveSafely(archive);
      throw new RepoMismatch('Repo does not match the authenticated account');
    }

    const spaceReference = parseSpaceRef(commit.space);
    const spaceUri = spaceReference.toString();
    assertImportAuthorization(principal, spaceReference);

    const isAuthoritySpace = spaceReference.spaceDid === principal.did;
    if (isAuthoritySpace) {
      const existingSpace = await environment.ALTERAN_DB.prepare(
        `SELECT s.uri, s.deleted_at
         FROM space s
         INNER JOIN space_policy sp ON sp.uri = s.uri
         WHERE s.uri = ?
         LIMIT 1`,
      )
        .bind(spaceUri)
        .first<SpaceExistsRow>();
      if (!existingSpace || existingSpace.deleted_at !== null) {
        await disposeArchiveSafely(archive);
        throw new SpaceNotFound('Space not found');
      }
    }

    const fullArchiveCommit = new RepoCommit();
    const importedCommit = new RepoCommit();
    const pendingRecords: StagedImportRecordRow[] = [];
    const pendingBlobs: StagedImportBlobRow[] = [];
    let totalRecordCount = 0;
    let importedRecordCount = 0;

    try {
      for await (const verifiedRecord of archive.records) {
        request.signal.throwIfAborted();
        totalRecordCount += 1;
        if (totalRecordCount > MAX_SPACE_IMPORT_RECORDS) {
          throw new InvalidRepoFile(
            `Archive exceeds maximum of ${MAX_SPACE_IMPORT_RECORDS} records`,
          );
        }

        assertImportedValueSafe(
          verifiedRecord.record,
          MAX_SPACE_IMPORT_CBOR_DEPTH,
        );

        const canonicalBytes = encode(verifiedRecord.record);
        const recomputedCid = await cidForCbor(canonicalBytes);
        if (!verifiedRecord.cid.equals(recomputedCid)) {
          throw new InvalidRepoFile(
            `Invalid STAR: record is not canonical DRISL at ${verifiedRecord.collection}/${verifiedRecord.rkey}`,
          );
        }

        fullArchiveCommit.add(
          verifiedRecord.collection,
          verifiedRecord.rkey,
          verifiedRecord.cid,
        );

        state = transitionStagedImport(state, {
          tag: 'recordStaged',
          bytesRead,
        });

        // Policy and member records are published solely by the PDS, never imported directly.
        if (isPublishedCollection(verifiedRecord.collection)) {
          continue;
        }

        importedCommit.add(
          verifiedRecord.collection,
          verifiedRecord.rkey,
          verifiedRecord.cid,
        );
        importedRecordCount += 1;

        const recordUri = buildSpaceRecordUri(
          spaceReference,
          principal.did,
          verifiedRecord.collection,
          verifiedRecord.rkey,
        );
        pendingRecords.push({
          uri: recordUri,
          space: spaceUri,
          collection: verifiedRecord.collection,
          rkey: verifiedRecord.rkey,
          cid: verifiedRecord.cid.toString(),
          valueBase64: toBase64(canonicalBytes),
        });

        for (const blob of enumBlobRefs(verifiedRecord.record, {
          strict: false,
          allowLegacy: true,
        })) {
          if (isLegacyBlobRef(blob)) {
            throw new InvalidRepoFile(
              `Invalid STAR: legacy blob reference is not allowed (${blob.cid})`,
            );
          }
          pendingBlobs.push({
            did: principal.did,
            blobCid: blob.ref.toString(),
            recordUri,
            defaultBlobKey: canonicalBlobKeyFromCid(blob.ref),
            space: spaceUri,
          });
        }

        if (pendingRecords.length >= RECORD_STAGE_FLUSH_THRESHOLD) {
          stagedAnyRows = true;
          await flushRecordStagingChunk(
            environment,
            importId,
            pendingRecords,
            createdAtMs,
            request.signal,
          );
          pendingRecords.length = 0;
        }
      }
    } catch (error) {
      await disposeArchiveSafely(archive);
      translateArchiveError(error);
    }

    await archive[Symbol.asyncDispose]();

    if (!fullArchiveCommit.matches(commit)) {
      throw new InvalidRepoFile('Invalid STAR: commit set hash does not match records');
    }

    if (pendingRecords.length > 0) {
      stagedAnyRows = true;
      await flushRecordStagingChunk(
        environment,
        importId,
        pendingRecords,
        createdAtMs,
        request.signal,
      );
      pendingRecords.length = 0;
    }

    if (pendingBlobs.length > 0) {
      stagedAnyRows = true;
      await verifyAndStageImportBlobs(environment, {
        importId,
        did: principal.did,
        targetSpace: spaceUri,
        blobRows: pendingBlobs,
        access: principal.access,
        createdAtMs,
        signal: request.signal,
      });
    }

    const importedSetHash = importedCommit.setHash.state();
    state = transitionStagedImport(state, {
      tag: 'streamVerified',
      space: spaceUri,
      repo: principal.did,
      setHash: importedSetHash,
    });

    const committedRev = await commitStagedImportSwap(environment, {
      importId,
      did: principal.did,
      spaceReference,
      baseSetHash: importedSetHash,
      createdAtMs,
      prepareAuthorityPublishedRecords: isAuthoritySpace
        ? () => loadAuthorityPublishedImportRecords(environment, spaceReference)
        : undefined,
      onStagedRows: () => {
        stagedAnyRows = true;
      },
      signal: request.signal,
    });

    state = transitionStagedImport(state, {
      tag: 'swapCommitted',
      rev: committedRev,
    });

    return {
      space: spaceUri,
      rev: committedRev,
      importedRecordCount,
      state,
    };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    if (state.tag === 'streaming' || state.tag === 'verified') {
      state = transitionStagedImport(state, { tag: 'abort', reason });
    }
    if (stagedAnyRows && state.tag !== 'committed') {
      await cleanupImportStaging(environment, importId).catch(() => {
        // Staging rows also expire via periodic maintenance GC if cleanup fails.
      });
    }
    throw error;
  }
}
