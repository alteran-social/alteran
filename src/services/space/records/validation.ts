import { jsonToLex, lexicons } from '@atproto/api';
import { encode } from '@atproto/lex-cbor';
import {
  type CborCid,
  type LexMap,
  type TypedBlobRef,
  cidForCbor,
  enumBlobRefs,
  isLegacyBlobRef,
  toBase64,
  validateCidString,
} from '@atproto/lex-data';
import { MAX_RECORD_SIZE } from '@atproto/space';
import {
  type DidString,
  type NsidString,
  type RecordKeyString,
  type SpaceAtUriString,
  type SpaceRef,
  type SpaceRefString,
  ensureValidDatetime,
  isValidNsid,
  isValidRecordKey,
  isValidTid,
} from '@atproto/syntax';
import type { Env } from '../../../env';
import type { AuthAccessContext } from '../../../lib/auth-scope';
import { InvalidRequest, XRPCError } from '../../../lib/errors';
import { enforceRepoWriteLexiconConstraints } from '../../../lib/repo-write-blob-constraints';
import { RepoWriteError } from '../../../lib/repo-write-error';
import { InvalidRecord } from '../../../lib/space/errors';
import { buildSpaceRecordUri } from '../../../lib/space/uri';
import {
  type ResolvedSpaceBlobReference,
  canonicalBlobKeyFromCid,
  verifyAndResolveSpaceBlobs,
} from './blob-access';
import { dagJsonToLexValue, lexValueToDagJson } from './dag-json';
import { generateSpaceTid } from './tid';

export { MAX_RECORD_SIZE };
export type { ResolvedSpaceBlobReference };

export const PUBLISHED_COLLECTIONS = [
  'com.atproto.space.policy',
  'com.atproto.memberspace.member',
] as const;

export type PublishedSpaceCollection = (typeof PUBLISHED_COLLECTIONS)[number];

export type SpaceValidationStatus = 'valid' | 'unknown';

export type PreparedSpaceCreate = {
  readonly action: 'create';
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: CborCid;
  readonly record: LexMap;
  readonly encodedBytes: Uint8Array;
  readonly encodedBase64: string;
  readonly blobs: readonly ResolvedSpaceBlobReference[];
  readonly validationStatus?: SpaceValidationStatus;
};

export type PreparedSpaceUpdate = {
  readonly action: 'update';
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: CborCid;
  readonly record: LexMap;
  readonly encodedBytes: Uint8Array;
  readonly encodedBase64: string;
  readonly blobs: readonly ResolvedSpaceBlobReference[];
  readonly validationStatus?: SpaceValidationStatus;
};

export type PreparedSpaceDelete = {
  readonly action: 'delete';
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
};

export type PreparedSpaceWrite =
  | PreparedSpaceCreate
  | PreparedSpaceUpdate
  | PreparedSpaceDelete;

export type PrepareSpaceRecordWriteInput = {
  readonly did: DidString;
  readonly space: SpaceRef;
  readonly collection: NsidString;
  readonly rkey?: RecordKeyString;
  readonly record: unknown;
  readonly validate?: boolean;
  readonly environment?: Env;
  readonly access?: AuthAccessContext;
  readonly signal?: AbortSignal;
};

export type PrepareSpaceUpdateInput = Omit<PrepareSpaceRecordWriteInput, 'rkey'> & {
  readonly rkey: RecordKeyString;
};

export type PrepareSpaceDeleteInput = {
  readonly did: DidString;
  readonly space: SpaceRef;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
};

export type PreparedSpaceRecordData = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRefString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
  readonly cid: CborCid;
  readonly record: LexMap;
  readonly encodedBytes: Uint8Array;
  readonly encodedBase64: string;
  readonly blobs: readonly ResolvedSpaceBlobReference[];
  readonly validationStatus?: SpaceValidationStatus;
};

const PUBLISHED_COLLECTION_SET: ReadonlySet<string> = new Set(PUBLISHED_COLLECTIONS);
const LABEL_RECORD_COLLECTION = 'com.atproto.label.record';
const MAX_LABEL_VAL_BYTES = 128;

export function isPublishedCollection(collection: string): collection is PublishedSpaceCollection {
  return PUBLISHED_COLLECTION_SET.has(collection);
}

export function assertNotPolicyRecord(collection: string): void {
  if (PUBLISHED_COLLECTION_SET.has(collection)) {
    throw new InvalidRequest(
      `${collection} records are published by the PDS from a space's configuration and cannot be written directly`,
    );
  }
}

function isPlainRecordObject(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function assertValidRecordKeyForSchema(
  collection: string,
  rkey: string,
  keySchema: unknown,
): void {
  if (typeof keySchema !== 'string' || keySchema === 'any') {
    return;
  }
  if (keySchema === 'tid') {
    if (!isValidTid(rkey)) {
      throw new InvalidRecord(`Invalid record key for ${collection}: expected a valid TID`);
    }
    return;
  }
  if (keySchema === 'nsid') {
    if (!isValidNsid(rkey)) {
      throw new InvalidRecord(`Invalid record key for ${collection}: expected a valid NSID`);
    }
    return;
  }
  if (keySchema.startsWith('literal:')) {
    const literalValue = keySchema.slice('literal:'.length);
    if (rkey !== literalValue) {
      throw new InvalidRecord(
        `Invalid record key for ${collection}: expected "${literalValue}"`,
      );
    }
  }
}

function validateLabelRecordExplicitly(
  record: Readonly<Record<string, unknown>>,
  rkey: string,
): void {
  if (!isValidTid(rkey)) {
    throw new InvalidRecord('Invalid record key for com.atproto.label.record: expected TID');
  }
  if (typeof record.uri !== 'string' || record.uri.trim().length === 0 || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(record.uri)) {
    throw new InvalidRecord('Invalid com.atproto.label.record: uri must be a valid URI');
  }
  if (typeof record.val !== 'string' || new TextEncoder().encode(record.val).byteLength > MAX_LABEL_VAL_BYTES) {
    throw new InvalidRecord('Invalid com.atproto.label.record: val must be a string up to 128 bytes');
  }
  if (typeof record.cts !== 'string') {
    throw new InvalidRecord('Invalid com.atproto.label.record: cts is required');
  }
  try {
    ensureValidDatetime(record.cts);
  } catch {
    throw new InvalidRecord('Invalid com.atproto.label.record: cts must be a valid datetime');
  }
  if (record.exp !== undefined) {
    if (typeof record.exp !== 'string') {
      throw new InvalidRecord('Invalid com.atproto.label.record: exp must be a datetime string');
    }
    try {
      ensureValidDatetime(record.exp);
    } catch {
      throw new InvalidRecord('Invalid com.atproto.label.record: exp must be a valid datetime');
    }
  }
  if (record.cid !== undefined) {
    if (typeof record.cid !== 'string' || !validateCidString(record.cid)) {
      throw new InvalidRecord('Invalid com.atproto.label.record: cid must be a valid CID');
    }
  }
}

function validateSpaceRecordSchema(
  collection: NsidString,
  rkey: RecordKeyString,
  dagJsonRecord: Readonly<Record<string, unknown>>,
  validate: boolean | undefined,
): SpaceValidationStatus | undefined {
  if (validate === false) {
    return undefined;
  }

  const definition = lexicons.getDef(collection);
  if (!definition || definition.type !== 'record') {
    if (collection === LABEL_RECORD_COLLECTION) {
      validateLabelRecordExplicitly(dagJsonRecord, rkey);
      return 'valid';
    }
    if (validate === true) {
      throw new InvalidRecord(`Unknown lexicon type: ${collection}`);
    }
    return 'unknown';
  }

  assertValidRecordKeyForSchema(collection, rkey, definition.key);

  const validation = lexicons.validate(collection, jsonToLex(dagJsonRecord));
  if (!validation.success) {
    throw new InvalidRecord(
      `Invalid ${collection} record: ${validation.error.message}`,
    );
  }

  try {
    enforceRepoWriteLexiconConstraints(
      definition as unknown as Record<string, unknown>,
      dagJsonRecord as Record<string, unknown>,
    );
  } catch (error) {
    if (error instanceof RepoWriteError) {
      throw new XRPCError(error.error, error.message, error.status);
    }
    throw error;
  }

  return 'valid';
}

function extractTypedBlobs(lexRecord: LexMap): readonly TypedBlobRef[] {
  const blobs: TypedBlobRef[] = [];
  for (const candidate of enumBlobRefs(lexRecord, { strict: false, allowLegacy: true })) {
    if (isLegacyBlobRef(candidate)) {
      throw new InvalidRecord(`Legacy blobs are not allowed (${candidate.cid})`);
    }
    blobs.push(candidate);
  }
  return blobs;
}

export async function prepareSpaceRecordWrite(
  input: PrepareSpaceRecordWriteInput,
): Promise<PreparedSpaceRecordData> {
  if (!isValidNsid(input.collection)) {
    throw new InvalidRequest(`Invalid collection NSID: ${String(input.collection)}`);
  }

  if (input.rkey !== undefined && !isValidRecordKey(input.rkey)) {
    throw new InvalidRecord(`Invalid record key: ${String(input.rkey)}`);
  }
  const rkey: RecordKeyString = input.rkey ?? generateSpaceTid();

  if (!isPlainRecordObject(input.record)) {
    throw new InvalidRecord('Record must be a plain JSON object');
  }

  const rawType = input.record.$type;
  if (rawType !== undefined && rawType !== input.collection) {
    throw new InvalidRecord(
      `Invalid $type: expected ${input.collection}, got ${String(rawType)}`,
    );
  }

  const recordWithType: Record<string, unknown> = {
    ...input.record,
    $type: input.collection,
  };
  const lexValue = dagJsonToLexValue(recordWithType, 'record', 0);
  if (
    lexValue === null ||
    typeof lexValue !== 'object' ||
    Array.isArray(lexValue) ||
    lexValue instanceof Uint8Array
  ) {
    throw new InvalidRecord('Record must encode as a CBOR map');
  }
  const lexRecord = lexValue as LexMap;

  const encodedBytes = encode(lexRecord);
  if (encodedBytes.byteLength > MAX_RECORD_SIZE) {
    throw new InvalidRecord(
      `Record too large: ${encodedBytes.byteLength} bytes, max ${MAX_RECORD_SIZE}`,
    );
  }

  const dagJsonRecord = lexValueToDagJson(lexRecord) as Readonly<Record<string, unknown>>;
  const validationStatus = validateSpaceRecordSchema(
    input.collection,
    rkey,
    dagJsonRecord,
    input.validate,
  );

  const typedBlobs = extractTypedBlobs(lexRecord);
  const spaceUri = input.space.toString();
  const resolvedBlobs = input.environment
    ? await verifyAndResolveSpaceBlobs(input.environment, {
        did: input.did,
        space: spaceUri,
        blobs: typedBlobs,
        access: input.access,
        signal: input.signal,
      })
    : typedBlobs.map((blob) => ({
        cid: blob.ref.toString(),
        key: canonicalBlobKeyFromCid(blob.ref),
        mimeType: blob.mimeType,
        size: blob.size,
      }));

  const cid = await cidForCbor(encodedBytes);
  const uri = buildSpaceRecordUri(input.space, input.did, input.collection, rkey);

  return {
    uri,
    space: spaceUri,
    collection: input.collection,
    rkey,
    cid,
    record: lexRecord,
    encodedBytes,
    encodedBase64: toBase64(encodedBytes),
    blobs: resolvedBlobs,
    validationStatus,
  };
}

export async function prepareSpaceCreate(
  input: PrepareSpaceRecordWriteInput,
): Promise<PreparedSpaceCreate> {
  const prepared = await prepareSpaceRecordWrite(input);
  return { action: 'create', ...prepared };
}

export async function prepareSpaceUpdate(
  input: PrepareSpaceUpdateInput,
): Promise<PreparedSpaceUpdate> {
  if (!isValidRecordKey(input.rkey)) {
    throw new InvalidRecord(`Invalid record key: ${String(input.rkey)}`);
  }
  const prepared = await prepareSpaceRecordWrite(input);
  return { action: 'update', ...prepared };
}

export function prepareSpaceDelete(
  input: PrepareSpaceDeleteInput,
): PreparedSpaceDelete {
  if (!isValidNsid(input.collection)) {
    throw new InvalidRequest(`Invalid collection NSID: ${String(input.collection)}`);
  }
  if (!isValidRecordKey(input.rkey)) {
    throw new InvalidRecord(`Invalid record key: ${String(input.rkey)}`);
  }
  return {
    action: 'delete',
    uri: buildSpaceRecordUri(input.space, input.did, input.collection, input.rkey),
    space: input.space.toString(),
    collection: input.collection,
    rkey: input.rkey,
  };
}
