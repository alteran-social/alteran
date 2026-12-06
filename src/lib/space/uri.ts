import { spaceHostAud } from '@atproto/space';
import {
  AtUri,
  type AtUriString,
  type DidString,
  type NsidString,
  type RecordKeyString,
  SPACE_URI_PREFIX,
  type SpaceAtUriString,
  SpaceRef,
  type SpaceRefString,
  isSpaceRefString,
  parseAtUriString,
} from '@atproto/syntax';
import { InvalidSpaceUri } from './errors';

export type ParsedSpaceRecordUri = {
  readonly uri: SpaceAtUriString;
  readonly space: SpaceRef;
  readonly spaceUri: SpaceRefString;
  readonly spaceDid: DidString;
  readonly spaceType: NsidString;
  readonly skey: RecordKeyString;
  readonly authorDid: DidString;
  readonly collection: NsidString;
  readonly rkey: RecordKeyString;
};

export type UriRange<T extends string = string> = {
  readonly gt: T;
  readonly lt: T;
};

export function parseSpaceRef(rawSpaceUri: unknown): SpaceRef {
  if (typeof rawSpaceUri !== 'string' || !isSpaceRefString(rawSpaceUri)) {
    throw new InvalidSpaceUri(`Not a space uri: ${String(rawSpaceUri)}`);
  }
  try {
    return SpaceRef.parse(rawSpaceUri);
  } catch {
    throw new InvalidSpaceUri(`Not a space uri: ${rawSpaceUri}`);
  }
}

export function tryParseSpaceRef(rawSpaceUri: unknown): SpaceRef | null {
  if (typeof rawSpaceUri !== 'string' || !isSpaceRefString(rawSpaceUri)) {
    return null;
  }
  try {
    return SpaceRef.parse(rawSpaceUri);
  } catch {
    return null;
  }
}

export function parseSpaceRecordUri(rawRecordUri: unknown): ParsedSpaceRecordUri {
  if (typeof rawRecordUri !== 'string') {
    throw new InvalidSpaceUri(`Not a space record uri: ${String(rawRecordUri)}`);
  }
  const parsed = parseAtUriString(rawRecordUri, {
    type: 'space',
    strict: true,
  });
  if (!parsed.success) {
    throw new InvalidSpaceUri(`Not a space record uri: ${rawRecordUri}`);
  }
  const value = parsed.value;
  if (
    value.query !== undefined ||
    value.hash !== undefined ||
    value.authorDid === undefined ||
    value.collection === undefined ||
    value.rkey === undefined
  ) {
    throw new InvalidSpaceUri(
      `Space record uri must specify authorDid, collection, and rkey: ${rawRecordUri}`,
    );
  }

  const space = new SpaceRef(value.authority, value.spaceType, value.skey);
  const canonicalUri = space.recordUri(
    value.authorDid,
    value.collection,
    value.rkey,
  );
  if (canonicalUri.toString() !== rawRecordUri) {
    throw new InvalidSpaceUri(`Space record uri is not canonical: ${rawRecordUri}`);
  }

  return {
    uri: rawRecordUri as SpaceAtUriString,
    space,
    spaceUri: space.toString(),
    spaceDid: space.spaceDid,
    spaceType: space.spaceType,
    skey: space.skey,
    authorDid: value.authorDid,
    collection: value.collection,
    rkey: value.rkey,
  };
}

export function buildSpaceRecordUri(
  spaceReference: SpaceRef,
  authorDid: DidString,
  collection: NsidString,
  recordKey: RecordKeyString,
): SpaceAtUriString {
  const built = spaceReference.recordUri(authorDid, collection, recordKey);
  return built.toString() as SpaceAtUriString;
}

export function parseSpaceAtUri(rawUri: string): AtUri {
  const parsed = parseAtUriString(rawUri, { type: 'space', strict: true });
  if (!parsed.success) {
    throw new InvalidSpaceUri(`Invalid space AT-URI: ${rawUri}`);
  }
  return new AtUri(rawUri);
}

export function spaceHostAudience(did: DidString): `${DidString}#atproto_pds` {
  return spaceHostAud(did);
}

// A record key cannot contain `%`, so localhost `did:web:localhost%3A<port>`
// maps `%3A` <-> `:` unambiguously because ATProto does not support did:web paths.
export function didToRecordKey(did: DidString): RecordKeyString {
  return did.replace(/%3A/g, ':');
}

export function recordKeyToDid(recordKey: string): string {
  return recordKey.replace(/^(did:web:[^:]+):(\d+)$/, '$1%3A$2');
}

// Every ASCII URI starting with a `/`-terminated prefix lies strictly between
// `prefix` and `prefix.slice(0, -1) + '0'` ('0' is ASCII 0x30, immediately after '/' 0x2f).
function prefixRange<T extends string>(prefix: string): UriRange<T> {
  return {
    gt: prefix as T,
    lt: `${prefix.slice(0, -1)}0` as T,
  };
}

export function spaceRecordRange(space: SpaceRefString): UriRange<AtUriString> {
  return prefixRange<AtUriString>(`${space}/`);
}

export function collectionRecordRange(
  space: SpaceRefString,
  authorDid: DidString,
  collection: NsidString,
): UriRange<AtUriString> {
  return prefixRange<AtUriString>(`${space}/${authorDid}/${collection}/`);
}

export function authoritySpaceRange(did: DidString): UriRange<SpaceRefString> {
  return prefixRange<SpaceRefString>(`${SPACE_URI_PREFIX}${did}/`);
}

export function rangeAfter<T extends string>(
  range: UriRange<T>,
  cursor?: T,
): UriRange<T> {
  return cursor !== undefined && cursor > range.gt
    ? { gt: cursor, lt: range.lt }
    : range;
}

export function rangeBefore<T extends string>(
  range: UriRange<T>,
  cursor?: T,
): UriRange<T> {
  return cursor !== undefined && cursor < range.lt
    ? { gt: range.gt, lt: cursor }
    : range;
}
