import { type Cid, type TypedBlobRef, toBase64 } from '@atproto/lex-data';
import type { DidString, SpaceRefString } from '@atproto/syntax';
import type { Env } from '../../../env';
import { type AuthAccessContext, canAccessSpace } from '../../../lib/auth-scope';
import { Forbidden, XRPCError } from '../../../lib/errors';
import { BlobNotFound } from '../../../lib/space/errors';
import { tryParseSpaceRef } from '../../../lib/space/uri';

import { MAX_IN_CLAUSE_PARAMETERS, chunkArray } from './store-batch';

export type ResolvedSpaceBlobReference = {
  readonly cid: string;
  readonly key: string;
  readonly mimeType: string;
  readonly size: number;
};

type StoredBlobRow = {
  readonly cid: string;
  readonly key: string;
  readonly mime: string;
  readonly size: number;
};

export function canonicalBlobKeyFromCid(cid: Cid): string {
  return `blobs/by-cid/${toBase64(cid.multihash.digest, 'base64url')}`;
}

function canCallerReadOtherSpace(
  access: AuthAccessContext,
  otherSpaceUri: string,
): boolean {
  const parsedSpace = tryParseSpaceRef(otherSpaceUri);
  if (parsedSpace === null) {
    return false;
  }
  return canAccessSpace(
    access,
    {
      authority: parsedSpace.spaceDid,
      spaceType: parsedSpace.spaceType,
      skey: parsedSpace.skey,
    },
    { action: 'read_self' },
  );
}

export async function assertCrossSpaceBlobLinksAllowed(
  environment: Env,
  input: {
    readonly did: DidString;
    readonly targetSpace: SpaceRefString;
    readonly blobCids: readonly string[];
    readonly access?: AuthAccessContext;
    readonly onDenied: 'notFound' | 'forbidden';
    readonly signal?: AbortSignal;
  },
): Promise<void> {
  const access = input.access;
  if (!access || access.isFullAccess || input.blobCids.length === 0) {
    return;
  }

  const uniqueCids = Array.from(new Set(input.blobCids));
  for (const cidChunk of chunkArray(uniqueCids, MAX_IN_CLAUSE_PARAMETERS)) {
    input.signal?.throwIfAborted();
    const placeholders = cidChunk.map(() => '?').join(', ');
    const [publicUsageResult, spaceLinksResult] = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        `SELECT DISTINCT cid FROM blob_usage WHERE did = ? AND cid IN (${placeholders})`,
      ).bind(input.did, ...cidChunk),
      environment.ALTERAN_DB.prepare(
        `SELECT DISTINCT blob_cid, space FROM space_record_blob WHERE did = ? AND blob_cid IN (${placeholders})`,
      ).bind(input.did, ...cidChunk),
    ]);

    const publicCids = new Set(
      ((publicUsageResult.results ?? []) as ReadonlyArray<{ readonly cid: string }>).map(
        (row) => row.cid,
      ),
    );
    const linkedSpacesByCid = new Map<string, string[]>();
    for (const row of (spaceLinksResult.results ?? []) as ReadonlyArray<{
      readonly blob_cid: string;
      readonly space: string;
    }>) {
      const existingSpaces = linkedSpacesByCid.get(row.blob_cid);
      if (existingSpaces) {
        existingSpaces.push(row.space);
      } else {
        linkedSpacesByCid.set(row.blob_cid, [row.space]);
      }
    }

    for (const [blobCid, linkedSpaces] of linkedSpacesByCid.entries()) {
      if (publicCids.has(blobCid) || linkedSpaces.includes(input.targetSpace)) {
        continue;
      }

      const hasAuthorizedSourceSpace = linkedSpaces.some((otherSpace) =>
        canCallerReadOtherSpace(access, otherSpace),
      );
      if (hasAuthorizedSourceSpace) {
        continue;
      }

      if (input.onDenied === 'forbidden') {
        throw new Forbidden(
          `Not authorized to reference private blob from another space: ${blobCid}`,
        );
      }
      throw new BlobNotFound(`Could not find blob: ${blobCid}`);
    }
  }
}

export async function assertCrossSpaceBlobLinkAllowed(
  environment: Env,
  input: {
    readonly did: DidString;
    readonly targetSpace: SpaceRefString;
    readonly blobCid: string;
    readonly access?: AuthAccessContext;
    readonly onDenied: 'notFound' | 'forbidden';
    readonly signal?: AbortSignal;
  },
): Promise<void> {
  await assertCrossSpaceBlobLinksAllowed(environment, {
    did: input.did,
    targetSpace: input.targetSpace,
    blobCids: [input.blobCid],
    access: input.access,
    onDenied: input.onDenied,
    signal: input.signal,
  });
}

export async function verifyAndResolveSpaceBlobs(
  environment: Env,
  input: {
    readonly did: DidString;
    readonly space: SpaceRefString;
    readonly blobs: readonly TypedBlobRef[];
    readonly access?: AuthAccessContext;
    readonly signal?: AbortSignal;
  },
): Promise<readonly ResolvedSpaceBlobReference[]> {
  if (input.blobs.length === 0) {
    return [];
  }

  const resolvedByCid = new Map<string, ResolvedSpaceBlobReference>();
  const storedByCid = new Map<string, StoredBlobRow>();

  for (const blob of input.blobs) {
    input.signal?.throwIfAborted();
    const blobCid = blob.ref.toString();

    const cached = storedByCid.get(blobCid);
    let stored: StoredBlobRow;
    if (cached) {
      stored = cached;
    } else {
      const row = await environment.ALTERAN_DB.prepare(
        'SELECT cid, key, mime, size FROM blob WHERE did = ? AND cid = ? LIMIT 1',
      )
        .bind(input.did, blobCid)
        .first<StoredBlobRow>();

      input.signal?.throwIfAborted();
      if (!row) {
        throw new BlobNotFound(`Could not find blob: ${blobCid}`);
      }

      await assertCrossSpaceBlobLinkAllowed(environment, {
        did: input.did,
        targetSpace: input.space,
        blobCid,
        access: input.access,
        onDenied: 'notFound',
        signal: input.signal,
      });

      stored = row;
      storedByCid.set(blobCid, row);
    }

    if (stored.mime !== blob.mimeType) {
      throw new XRPCError(
        'InvalidMimeType',
        `Referenced MIME type does not match stored blob. Expected: ${stored.mime}, got: ${blob.mimeType}`,
        400,
      );
    }
    if (Number(stored.size) !== blob.size) {
      throw new XRPCError(
        'InvalidSize',
        `Referenced size does not match stored blob. Expected: ${stored.size}, got: ${blob.size}`,
        400,
      );
    }

    if (!resolvedByCid.has(blobCid)) {
      const objectHead = await environment.ALTERAN_BLOBS.head(stored.key);
      input.signal?.throwIfAborted();
      if (!objectHead || objectHead.size !== Number(stored.size)) {
        throw new BlobNotFound(`Could not find blob: ${blobCid}`);
      }
      resolvedByCid.set(blobCid, {
        cid: blobCid,
        key: stored.key,
        mimeType: stored.mime,
        size: Number(stored.size),
      });
    }
  }

  return Array.from(resolvedByCid.values());
}
