import {
  type DidString,
  type SpaceRef,
  isValidDid,
  isValidTid,
} from '@atproto/syntax';
import { getAccountState } from '../../../db/dal';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import { getRuntimeString, resolveSecret } from '../../../lib/secrets';
import { resolveDidServiceEndpoint } from '../../../lib/space/did-resolution';
import { isSafeXrpcBaseUrl, safeFetchBytes } from '../../../lib/space/safe-client';
import { createSpaceServiceAuthHeader } from '../../../lib/space/service-auth';
import { spaceHostAudience } from '../../../lib/space/uri';
import { encodeDagJsonBytes } from '../records/dag-json';
import type { SyncerNotice, SyncerRecipient } from './retry-store';

export const SYNCER_NOTIFY_CONCURRENCY = 4;
export const SYNCER_UPDATE_TIMEOUT_MS = 5_000;
export const SYNCER_NOTICE_TIMEOUT_MS = 10_000;
export const REMOTE_NOTIFY_TIMEOUT_MS = 10_000;
export const NOTIFY_MAX_RESPONSE_BYTES = 8 * 1024;

const SORTABLE_BASE32_ALPHABET = '234567abcdefghijklmnopqrstuvwxyz';

export type RepoWriteUpdatePayload = {
  readonly $type: 'com.atproto.space.defs#repoWrite';
  readonly repo: DidString;
  readonly repoRev: string;
  readonly data: { readonly $bytes: string };
  readonly spaceRev: string;
  readonly prevSpaceRev?: string;
};

export type RepoRemovedUpdatePayload = {
  readonly $type: 'com.atproto.space.defs#repoRemoved';
  readonly repo: DidString;
  readonly spaceRev: string;
  readonly prevSpaceRev?: string;
};

export type WriterSetUpdatePayload =
  | RepoWriteUpdatePayload
  | RepoRemovedUpdatePayload;

function stripTrailingSlash(url: string): string {
  return url.endsWith('/') ? url.slice(0, -1) : url;
}

function createHttpStatusError(message: string, status: number): Error {
  const error = new Error(message);
  Object.assign(error, { status });
  return error;
}

function createNonRetryableError(message: string): Error {
  const error = new Error(message);
  Object.assign(error, { nonRetryable: true });
  return error;
}

export function decodeTidTimestampMicros(tid: string): bigint {
  if (!isValidTid(tid)) {
    throw new InvalidRequest(`Invalid TID: ${tid}`);
  }
  let value = 0n;
  for (let index = 0; index < 11; index += 1) {
    const digit = SORTABLE_BASE32_ALPHABET.indexOf(tid[index] ?? '');
    if (digit < 0) {
      throw new InvalidRequest(`Invalid TID: ${tid}`);
    }
    value = (value << 5n) | BigInt(digit);
  }
  return value;
}

export async function resolveConfiguredAuthorityDid(
  environment: Env,
): Promise<DidString | null> {
  const rawDid =
    (await resolveSecret(environment.PDS_DID)) ??
    (await getRuntimeString(environment, 'PDS_DID', '')) ??
    '';
  const trimmed = rawDid.trim();
  return isValidDid(trimmed) ? trimmed : null;
}

export async function isAuthorityAccountActive(
  environment: Env,
  authorityDid: DidString,
): Promise<boolean> {
  const configuredDid = await resolveConfiguredAuthorityDid(environment);
  if (configuredDid === null || configuredDid !== authorityDid) {
    return false;
  }
  const accountState = await getAccountState(environment, authorityDid);
  return accountState === null ? true : accountState.tag === 'active';
}

export async function runWithBoundedConcurrency<Item>(
  items: readonly Item[],
  concurrency: number,
  worker: (item: Item) => Promise<void>,
): Promise<void> {
  if (items.length === 0) {
    return;
  }
  const workerCount = Math.max(
    1,
    Math.min(Math.floor(concurrency), items.length),
  );
  let nextIndex = 0;
  const runWorker = async (): Promise<void> => {
    while (nextIndex < items.length) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      const item = items[currentIndex];
      if (item !== undefined) {
        await worker(item);
      }
    }
  };
  await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
}

export async function deliverRemoteRepoUpdateHttp(
  environment: Env,
  spaceReference: SpaceRef,
  input: {
    readonly repo: DidString;
    readonly repoRev: string;
    readonly data: Uint8Array;
  },
  options?: {
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  const serviceReference = spaceHostAudience(spaceReference.spaceDid);
  const endpoint = await resolveDidServiceEndpoint(serviceReference, {
    signal: options?.signal,
    environment,
    fetchImplementation: options?.fetchImplementation,
  });
  if (endpoint === null) {
    throw new Error(
      `Could not resolve space host for ${spaceReference.spaceDid}`,
    );
  }
  if (!isSafeXrpcBaseUrl(endpoint, environment)) {
    throw new Error(`Resolved space host URL is not safe: ${endpoint}`);
  }

  const { authorization } = await createSpaceServiceAuthHeader(environment, {
    audience: serviceReference,
    lxm: 'com.atproto.space.notifyRepoUpdate',
    issuerDid: input.repo,
  });

  const url = `${stripTrailingSlash(endpoint)}/xrpc/com.atproto.space.notifyRepoUpdate`;
  const response = await safeFetchBytes(url, {
    method: 'POST',
    headers: {
      authorization,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      space: spaceReference.toString(),
      repo: input.repo,
      repoRev: input.repoRev,
      data: encodeDagJsonBytes(input.data),
    }),
    signal: options?.signal,
    timeoutMs: REMOTE_NOTIFY_TIMEOUT_MS,
    maxResponseBytes: NOTIFY_MAX_RESPONSE_BYTES,
    environment,
    fetchImplementation: options?.fetchImplementation,
  });

  if (response.status < 200 || response.status >= 300) {
    throw createHttpStatusError(
      `notifyRepoUpdate failed with status ${response.status}`,
      response.status,
    );
  }
}

export async function deliverSyncerUpdateHttp(
  environment: Env,
  recipient: SyncerRecipient,
  update: WriterSetUpdatePayload | SyncerNotice,
  options?: {
    readonly timeoutMs?: number;
    readonly signal?: AbortSignal;
    readonly fetchImplementation?: typeof fetch;
  },
): Promise<void> {
  if (!isSafeXrpcBaseUrl(recipient.endpoint, environment)) {
    throw createNonRetryableError(
      `Syncer notification endpoint is not safe: ${recipient.endpoint}`,
    );
  }

  const url = `${stripTrailingSlash(recipient.endpoint)}/xrpc/com.atproto.space.notifySpaceUpdate`;
  const response = await safeFetchBytes(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      space: recipient.space,
      token: recipient.token,
      update,
    }),
    signal: options?.signal,
    timeoutMs: options?.timeoutMs ?? SYNCER_UPDATE_TIMEOUT_MS,
    maxResponseBytes: NOTIFY_MAX_RESPONSE_BYTES,
    environment,
    fetchImplementation: options?.fetchImplementation,
  });

  if (response.status < 200 || response.status >= 300) {
    throw createHttpStatusError(
      `notifySpaceUpdate failed with status ${response.status}`,
      response.status,
    );
  }
}
