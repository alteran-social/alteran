import {
  type Cid,
  type LexMap,
  type LexValue,
  fromBase64,
  isCid,
  parseCidSafe,
  toBase64,
} from '@atproto/lex-data';
import type { SpaceCommit } from '@atproto/space';
import type { DidString, SpaceRefString } from '@atproto/syntax';
import { InvalidRequest } from '../../../lib/errors';
import { InvalidRecord } from '../../../lib/space/errors';

export const MAX_RECORD_NESTING_DEPTH = 64;

export type DagJsonBytes = {
  readonly $bytes: string;
};

export type DagJsonLink = {
  readonly $link: string;
};

export type SerializedSpaceCommitJson = {
  readonly ver: 1;
  readonly repo: DidString;
  readonly space: SpaceRefString;
  readonly rev: string;
  readonly data: DagJsonBytes;
};

function isPlainRecordObject(
  value: unknown,
): value is Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function isValidBase64Text(encoded: string): boolean {
  if (encoded.length === 0) {
    return true;
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
    return false;
  }
  const paddingCount = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  const bodyLength = encoded.length - paddingCount;
  if (bodyLength === 0) {
    return false;
  }
  if (paddingCount > 0 && encoded.length % 4 !== 0) {
    return false;
  }
  if (paddingCount === 1) {
    return bodyLength % 4 === 3;
  }
  if (paddingCount === 2) {
    return bodyLength % 4 === 2;
  }
  return bodyLength % 4 !== 1;
}

export function encodeDagJsonBytes(bytes: Uint8Array): DagJsonBytes {
  return { $bytes: toBase64(bytes) };
}

export function decodeDagJsonBytes(value: unknown, fieldName: string): Uint8Array {
  if (!isPlainRecordObject(value)) {
    throw new InvalidRequest(`${fieldName} must be a DAG-JSON bytes object`);
  }
  const keys = Object.keys(value);
  if (keys.length !== 1 || typeof value.$bytes !== 'string') {
    throw new InvalidRequest(`${fieldName} must have a single string $bytes field`);
  }
  if (!isValidBase64Text(value.$bytes)) {
    throw new InvalidRequest(`${fieldName} must contain valid RFC 4648 base64 bytes`);
  }
  try {
    return fromBase64(value.$bytes);
  } catch {
    throw new InvalidRequest(`${fieldName} must contain valid base64 bytes`);
  }
}

export function lexValueToDagJson(value: unknown): unknown {
  if (
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'string' ||
    typeof value === 'number'
  ) {
    return value;
  }
  if (value instanceof Uint8Array) {
    return encodeDagJsonBytes(value);
  }
  if (isCid(value)) {
    return { $link: value.toString() };
  }
  if (Array.isArray(value)) {
    return value.map((item) => lexValueToDagJson(item));
  }
  if (typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, childValue] of Object.entries(value)) {
      if (childValue === undefined) {
        continue;
      }
      // Define own data properties explicitly so keys like "__proto__" never
      // mutate result's prototype or drop silently under V8/workerd.
      Object.defineProperty(result, key, {
        value: lexValueToDagJson(childValue),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return result;
  }
  return value;
}

function parseDagJsonLink(
  objectValue: Readonly<Record<string, unknown>>,
  path: string,
): Cid {
  const keys = Object.keys(objectValue);
  if (keys.length !== 1 || typeof objectValue.$link !== 'string') {
    throw new InvalidRecord(`${path} must be a valid CID link object`);
  }
  const rawCid = objectValue.$link;
  if (!rawCid.startsWith('b') || rawCid !== rawCid.toLowerCase()) {
    throw new InvalidRecord(`${path} must be a canonical base32 CID string`);
  }
  const parsedCid = parseCidSafe(rawCid, { flavor: 'dasl' });
  if (parsedCid === null || parsedCid.toString() !== rawCid) {
    throw new InvalidRecord(`${path} must be a canonical DASL CIDv1`);
  }
  return parsedCid;
}

function isLegacyBlobShape(objectValue: Readonly<Record<string, unknown>>): boolean {
  const keys = Object.keys(objectValue);
  return (
    keys.length === 2 &&
    typeof objectValue.cid === 'string' &&
    typeof objectValue.mimeType === 'string'
  );
}

function convertBlobObjectToLex(
  objectValue: Readonly<Record<string, unknown>>,
  path: string,
): LexMap {
  const keys = Object.keys(objectValue).sort();
  if (keys.join('\0') !== ['$type', 'mimeType', 'ref', 'size'].join('\0')) {
    throw new InvalidRecord(`${path} must be a valid typed blob object`);
  }

  let blobCid: Cid;
  if (isCid(objectValue.ref, { flavor: 'raw' })) {
    blobCid = objectValue.ref;
  } else if (isPlainRecordObject(objectValue.ref)) {
    const parsedLink = parseDagJsonLink(objectValue.ref, `${path}/ref`);
    if (!isCid(parsedLink, { flavor: 'raw' })) {
      throw new InvalidRecord(`${path}/ref must be a raw CIDv1 SHA-256`);
    }
    blobCid = parsedLink;
  } else {
    throw new InvalidRecord(`${path}/ref must be a CID link`);
  }

  if (
    typeof objectValue.mimeType !== 'string' ||
    objectValue.mimeType.length === 0 ||
    !objectValue.mimeType.includes('/')
  ) {
    throw new InvalidRecord(`${path}/mimeType must be a valid MIME type`);
  }
  if (
    typeof objectValue.size !== 'number' ||
    !Number.isSafeInteger(objectValue.size) ||
    objectValue.size < 0
  ) {
    throw new InvalidRecord(`${path}/size must be a non-negative integer`);
  }

  return {
    $type: 'blob',
    ref: blobCid,
    mimeType: objectValue.mimeType,
    size: objectValue.size,
  };
}

export function dagJsonToLexValue(
  value: unknown,
  path = 'record',
  depth = 0,
): LexValue {
  if (depth > MAX_RECORD_NESTING_DEPTH) {
    throw new InvalidRecord(`${path} exceeds maximum nesting depth of ${MAX_RECORD_NESTING_DEPTH}`);
  }
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new InvalidRecord(`${path} must be a safe integer`);
    }
    return value;
  }
  if (value instanceof Uint8Array) {
    return value;
  }
  if (isCid(value)) {
    if (!isCid(value, { flavor: 'dasl' })) {
      throw new InvalidRecord(`${path} must be a DASL CIDv1`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item, index) =>
      dagJsonToLexValue(item, `${path}/${index}`, depth + 1),
    );
  }
  if (!isPlainRecordObject(value)) {
    throw new InvalidRecord(`${path} contains an unsupported value`);
  }

  if ('$bytes' in value) {
    try {
      return decodeDagJsonBytes(value, path);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new InvalidRecord(message);
    }
  }
  if ('$link' in value) {
    return parseDagJsonLink(value, path);
  }
  if (isLegacyBlobShape(value)) {
    throw new InvalidRecord(`${path} contains a legacy blob reference, which is not allowed`);
  }
  if (value.$type === 'blob') {
    return convertBlobObjectToLex(value, path);
  }

  const output: Record<string, LexValue> = {};
  for (const [key, childValue] of Object.entries(value)) {
    if (childValue === undefined) {
      continue;
    }
    if (key === '__proto__') {
      throw new InvalidRecord(`${path} contains a forbidden property name`);
    }
    if (key === '$type' && typeof childValue !== 'string') {
      throw new InvalidRecord(`${path}/$type must be a string`);
    }
    output[key] = dagJsonToLexValue(childValue, `${path}/${key}`, depth + 1);
  }
  return output;
}

export function serializeSpaceCommitJson(
  commit: SpaceCommit,
): SerializedSpaceCommitJson {
  return {
    ver: 1,
    repo: commit.repo,
    space: commit.space,
    rev: commit.rev,
    data: encodeDagJsonBytes(commit.data),
  };
}
