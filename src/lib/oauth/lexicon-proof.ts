import { verifySignature } from '@atproto/crypto';
import type { NsidString } from '@atproto/syntax';
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { sha256 } from 'multiformats/hashes/sha2';
import {
  LEXICON_SCHEMA_COLLECTION,
  createLexiconResolutionError,
  isPlainRecord,
} from './lexicon-schema';

export const MAX_PROOF_BLOCKS = 256;
const MAX_MST_DEPTH = 64;
const MAX_VARINT_BYTES = 8;

export type VerifyLexiconCarProofOptions = {
  readonly expectedDid: string;
  readonly nsid: NsidString;
  readonly signingKey: string;
  readonly refreshSigningKey?: () => Promise<string | null>;
};

type StrictCarBlock = {
  readonly cid: CID;
  readonly bytes: Uint8Array;
};

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  for (let index = 0; index < left.length; index += 1) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const sharedLength = Math.min(left.length, right.length);
  for (let index = 0; index < sharedLength; index += 1) {
    const difference = left[index] - right[index];
    if (difference !== 0) return difference;
  }
  return left.length - right.length;
}

function readUnsignedVarint(
  bytes: Uint8Array,
  startOffset: number,
  nsid: NsidString,
): { readonly value: number; readonly nextOffset: number } {
  let value = 0n;
  let shift = 0n;
  let bytesRead = 0;

  while (startOffset + bytesRead < bytes.length) {
    if (bytesRead >= MAX_VARINT_BYTES) {
      throw createLexiconResolutionError(nsid, 'CAR varint exceeds maximum byte length');
    }
    const byte = bytes[startOffset + bytesRead];
    bytesRead += 1;

    if ((byte & 0x80) === 0) {
      if (bytesRead > 1 && byte === 0) {
        throw createLexiconResolutionError(nsid, 'Non-canonical overlong CAR varint');
      }
      value |= BigInt(byte) << shift;
      if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw createLexiconResolutionError(nsid, 'CAR varint exceeds safe integer range');
      }
      return { value: Number(value), nextOffset: startOffset + bytesRead };
    }

    value |= BigInt(byte & 0x7f) << shift;
    shift += 7n;
  }

  throw createLexiconResolutionError(nsid, 'Truncated CAR varint');
}

function parseStrictProofCar(
  carBytes: Uint8Array,
  nsid: NsidString,
): { readonly rootCid: CID; readonly blocks: readonly StrictCarBlock[] } {
  if (carBytes.length === 0) {
    throw createLexiconResolutionError(nsid, 'Empty CAR lexicon proof');
  }

  const headerLengthResult = readUnsignedVarint(carBytes, 0, nsid);
  const headerLength = headerLengthResult.value;
  const headerStart = headerLengthResult.nextOffset;
  const headerEnd = headerStart + headerLength;
  if (headerLength <= 0 || headerEnd > carBytes.length) {
    throw createLexiconResolutionError(nsid, 'CAR header length out of bounds');
  }

  let decodedHeader: unknown;
  try {
    decodedHeader = dagCbor.decode(carBytes.subarray(headerStart, headerEnd));
  } catch (error) {
    throw createLexiconResolutionError(nsid, 'Malformed CAR header CBOR', error);
  }

  if (
    !isPlainRecord(decodedHeader) ||
    decodedHeader.version !== 1 ||
    !Array.isArray(decodedHeader.roots) ||
    decodedHeader.roots.length !== 1
  ) {
    throw createLexiconResolutionError(nsid, 'CAR lexicon proof must be v1 with exactly one root');
  }

  const rootCid = CID.asCID(decodedHeader.roots[0]);
  if (rootCid === null) {
    throw createLexiconResolutionError(nsid, 'Invalid CAR root CID');
  }

  const blocks: StrictCarBlock[] = [];
  let offset = headerEnd;
  while (offset < carBytes.length) {
    if (blocks.length >= MAX_PROOF_BLOCKS) {
      throw createLexiconResolutionError(
        nsid,
        `CAR lexicon proof exceeds maximum of ${MAX_PROOF_BLOCKS} blocks`,
      );
    }

    const sectionLengthResult = readUnsignedVarint(carBytes, offset, nsid);
    const sectionLength = sectionLengthResult.value;
    const sectionStart = sectionLengthResult.nextOffset;
    const sectionEnd = sectionStart + sectionLength;
    if (sectionLength <= 0 || sectionEnd > carBytes.length) {
      throw createLexiconResolutionError(nsid, 'CAR block length out of bounds');
    }

    const section = carBytes.subarray(sectionStart, sectionEnd);
    let cid: CID;
    let blockBytes: Uint8Array;
    try {
      [cid, blockBytes] = CID.decodeFirst(section);
    } catch (error) {
      throw createLexiconResolutionError(nsid, 'Malformed CID in CAR block', error);
    }
    if (blockBytes.length === 0) {
      throw createLexiconResolutionError(nsid, 'Empty block payload in CAR proof');
    }

    blocks.push({ cid, bytes: blockBytes });
    offset = sectionEnd;
  }

  return { rootCid, blocks };
}

export async function verifyLexiconRecordCarProof(
  carBytes: Uint8Array,
  options: VerifyLexiconCarProofOptions,
): Promise<{ readonly record: unknown; readonly recordCid: CID; readonly commitCid: CID }> {
  const { expectedDid, nsid, signingKey, refreshSigningKey } = options;
  const { rootCid, blocks } = parseStrictProofCar(carBytes, nsid);

  const verifiedBlocks = new Map<string, Uint8Array>();
  for (const block of blocks) {
    if (
      block.cid.version !== 1 ||
      block.cid.code !== dagCbor.code ||
      block.cid.multihash.code !== sha256.code
    ) {
      throw createLexiconResolutionError(nsid, 'Unsupported block CID codec or hash in CAR proof');
    }
    const digest = await sha256.digest(block.bytes);
    const computedCid = CID.createV1(dagCbor.code, digest);
    if (!computedCid.equals(block.cid)) {
      throw createLexiconResolutionError(nsid, 'Block CID hash mismatch in CAR proof');
    }
    const cidText = block.cid.toString();
    const existing = verifiedBlocks.get(cidText);
    if (existing !== undefined && !bytesEqual(existing, block.bytes)) {
      throw createLexiconResolutionError(nsid, 'Conflicting duplicate block in CAR proof');
    }
    verifiedBlocks.set(cidText, block.bytes);
  }

  const rootBytes = verifiedBlocks.get(rootCid.toString());
  if (rootBytes === undefined) {
    throw createLexiconResolutionError(nsid, 'Root commit block missing from CAR proof');
  }

  let decodedCommit: unknown;
  try {
    decodedCommit = dagCbor.decode(rootBytes);
  } catch (error) {
    throw createLexiconResolutionError(nsid, 'Invalid CBOR in commit block', error);
  }

  if (!isPlainRecord(decodedCommit)) {
    throw createLexiconResolutionError(nsid, 'Commit block must be an object');
  }
  if (decodedCommit.did !== expectedDid) {
    throw createLexiconResolutionError(nsid, 'Commit DID does not match lexicon authority DID');
  }
  if (decodedCommit.version !== 3) {
    throw createLexiconResolutionError(nsid, 'Unsupported commit version in lexicon proof');
  }
  if (typeof decodedCommit.rev !== 'string' || decodedCommit.rev.length === 0) {
    throw createLexiconResolutionError(nsid, 'Invalid commit revision in lexicon proof');
  }
  const dataCid = CID.asCID(decodedCommit.data);
  if (dataCid === null) {
    throw createLexiconResolutionError(nsid, 'Missing MST root CID in commit');
  }
  if (decodedCommit.prev !== null && CID.asCID(decodedCommit.prev) === null) {
    throw createLexiconResolutionError(nsid, 'Invalid previous commit CID in commit');
  }
  if (!(decodedCommit.sig instanceof Uint8Array) || decodedCommit.sig.length === 0) {
    throw createLexiconResolutionError(nsid, 'Missing commit signature in lexicon proof');
  }

  const { sig: signature, ...unsignedCommit } = decodedCommit;
  const unsignedBytes = dagCbor.encode(unsignedCommit);

  let signatureValid = await verifyCommitSignatureSafely(signingKey, unsignedBytes, signature);
  if (!signatureValid && refreshSigningKey !== undefined) {
    const refreshedKey = await refreshSigningKey();
    if (refreshedKey !== null && refreshedKey !== signingKey) {
      signatureValid = await verifyCommitSignatureSafely(refreshedKey, unsignedBytes, signature);
    }
  }
  if (!signatureValid) {
    throw createLexiconResolutionError(nsid, 'Commit signature verification failed');
  }

  const targetKeyBytes = new TextEncoder().encode(`${LEXICON_SCHEMA_COLLECTION}/${nsid}`);
  const recordCid = lookupMstProofKey(verifiedBlocks, dataCid, targetKeyBytes, nsid);
  if (recordCid === null) {
    throw createLexiconResolutionError(nsid, 'Lexicon record not found in verified MST proof');
  }

  const recordBytes = verifiedBlocks.get(recordCid.toString());
  if (recordBytes === undefined) {
    throw createLexiconResolutionError(nsid, 'Lexicon record block missing from CAR proof');
  }

  try {
    const record: unknown = dagCbor.decode(recordBytes);
    return { record, recordCid, commitCid: rootCid };
  } catch (error) {
    throw createLexiconResolutionError(nsid, 'Invalid CBOR in lexicon record block', error);
  }
}

async function verifyCommitSignatureSafely(
  didKey: string,
  unsignedBytes: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    return await verifySignature(didKey, unsignedBytes, signature);
  } catch {
    return false;
  }
}

type DecodedMstEntry = {
  readonly keyBytes: Uint8Array;
  readonly valueCid: CID;
  readonly rightSubtree: CID | null;
};

function lookupMstProofKey(
  verifiedBlocks: ReadonlyMap<string, Uint8Array>,
  rootCid: CID,
  targetKeyBytes: Uint8Array,
  nsid: NsidString,
): CID | null {
  const visited = new Set<string>();
  const utf8Decoder = new TextDecoder('utf-8', { fatal: true });
  let currentCid: CID | null = rootCid;

  for (let depth = 0; depth < MAX_MST_DEPTH && currentCid !== null; depth += 1) {
    const cidText = currentCid.toString();
    if (visited.has(cidText)) {
      throw createLexiconResolutionError(nsid, 'Cycle detected in MST proof');
    }
    visited.add(cidText);

    const nodeBytes = verifiedBlocks.get(cidText);
    if (nodeBytes === undefined) {
      throw createLexiconResolutionError(nsid, 'Missing MST node block in proof');
    }

    let rawNode: unknown;
    try {
      rawNode = dagCbor.decode(nodeBytes);
    } catch (error) {
      throw createLexiconResolutionError(nsid, 'Invalid CBOR in MST node block', error);
    }

    if (!isPlainRecord(rawNode) || !Array.isArray(rawNode.e)) {
      throw createLexiconResolutionError(nsid, 'Invalid MST node structure');
    }

    const leftSubtree = rawNode.l === null ? null : CID.asCID(rawNode.l);
    if (rawNode.l !== null && leftSubtree === null) {
      throw createLexiconResolutionError(nsid, 'Invalid MST left subtree CID');
    }

    const entries: DecodedMstEntry[] = [];
    let previousKeyBytes = new Uint8Array(0);
    for (const rawEntry of rawNode.e) {
      if (!isPlainRecord(rawEntry)) {
        throw createLexiconResolutionError(nsid, 'Invalid MST entry structure');
      }
      const prefixLength = rawEntry.p;
      if (
        typeof prefixLength !== 'number' ||
        !Number.isInteger(prefixLength) ||
        prefixLength < 0 ||
        prefixLength > previousKeyBytes.length
      ) {
        throw createLexiconResolutionError(nsid, 'Invalid MST entry prefix length');
      }
      if (!(rawEntry.k instanceof Uint8Array)) {
        throw createLexiconResolutionError(nsid, 'Invalid MST entry key bytes');
      }
      const valueCid = CID.asCID(rawEntry.v);
      if (valueCid === null) {
        throw createLexiconResolutionError(nsid, 'Invalid MST entry value CID');
      }
      const rightSubtree = rawEntry.t === null ? null : CID.asCID(rawEntry.t);
      if (rawEntry.t !== null && rightSubtree === null) {
        throw createLexiconResolutionError(nsid, 'Invalid MST entry subtree CID');
      }

      const keyBytes = new Uint8Array(prefixLength + rawEntry.k.length);
      keyBytes.set(previousKeyBytes.subarray(0, prefixLength), 0);
      keyBytes.set(rawEntry.k, prefixLength);

      if (keyBytes.length === 0) {
        throw createLexiconResolutionError(nsid, 'Empty key in MST node');
      }
      try {
        utf8Decoder.decode(keyBytes);
      } catch (error) {
        throw createLexiconResolutionError(nsid, 'Invalid UTF-8 in MST entry key', error);
      }
      if (previousKeyBytes.length > 0 && compareBytes(keyBytes, previousKeyBytes) <= 0) {
        throw createLexiconResolutionError(nsid, 'Unsorted or duplicate keys in MST node');
      }

      entries.push({ keyBytes, valueCid, rightSubtree });
      previousKeyBytes = keyBytes;
    }

    let nextSubtree: CID | null = leftSubtree;
    let descended = false;
    for (let index = 0; index < entries.length; index += 1) {
      const entry = entries[index];
      const comparison = compareBytes(targetKeyBytes, entry.keyBytes);
      if (comparison === 0) {
        return entry.valueCid;
      }
      if (comparison < 0) {
        currentCid = index === 0 ? leftSubtree : entries[index - 1].rightSubtree;
        descended = true;
        break;
      }
      nextSubtree = entry.rightSubtree;
    }

    if (!descended) {
      currentCid = nextSubtree;
    }
  }

  if (currentCid !== null) {
    throw createLexiconResolutionError(nsid, 'MST proof exceeded maximum depth');
  }
  return null;
}
