import type { Secp256k1Keypair } from '@atproto/crypto';
import * as dagCbor from '@ipld/dag-cbor';
import { CID } from 'multiformats/cid';
import { sha256 } from 'multiformats/hashes/sha2';

export const AUTHORITY_DID = 'did:plc:atmoboardsauth2345672345';
export const UNVERIFIED_DID = 'did:plc:unverifiedauth2345672345';
export const USER_DID = 'did:plc:alteranuserdid2345672345';
export const FORUM = 'com.atmoboards.forum';
export const BUNDLE = 'com.atmoboards.bundle';
export const THREAD = 'com.atmoboards.thread';
export const REPLY = 'com.atmoboards.reply';
export const POLL = 'com.atmoboards.poll';
export const PDS_ORIGIN = 'https://pds.atmoboards.com';
export const CLIENT_ID = 'https://app.atmoboards.com/client-metadata.json';

function encodeVarint(value: number): Uint8Array {
  const bytes: number[] = [];
  let remaining = value;
  while (remaining >= 0x80) {
    bytes.push((remaining & 0x7f) | 0x80);
    remaining >>>= 7;
  }
  bytes.push(remaining);
  return new Uint8Array(bytes);
}

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.length;
  }
  return output;
}

export function encodeCarV1(
  roots: readonly CID[],
  blocks: readonly { readonly cid: CID; readonly bytes: Uint8Array }[],
): Uint8Array {
  const headerBytes = dagCbor.encode({ version: 1, roots: [...roots] });
  const parts: Uint8Array[] = [encodeVarint(headerBytes.length), headerBytes];
  for (const block of blocks) {
    const section = concatBytes([block.cid.bytes, block.bytes]);
    parts.push(encodeVarint(section.length), section);
  }
  return concatBytes(parts);
}

export async function cidForCborBytes(bytes: Uint8Array): Promise<CID> {
  const digest = await sha256.digest(bytes);
  return CID.createV1(dagCbor.code, digest);
}

export async function buildSignedLexiconCar(options: {
  readonly did: string;
  readonly keypair: Secp256k1Keypair;
  readonly rkey: string;
  readonly record: Record<string, unknown>;
  readonly mstKeyOverride?: string;
  readonly tamperRecordBytes?: boolean;
  readonly tamperSignature?: boolean;
  readonly commitDidOverride?: string;
}): Promise<Uint8Array> {
  const recordBytes = dagCbor.encode(options.record);
  const recordCid = await cidForCborBytes(recordBytes);
  const storedRecordBytes = options.tamperRecordBytes
    ? (() => {
      const copy = new Uint8Array(recordBytes);
      copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 0xff;
      return copy;
    })()
    : recordBytes;

  const mstKey = options.mstKeyOverride ?? `com.atproto.lexicon.schema/${options.rkey}`;
  const mstNodeBytes = dagCbor.encode({
    l: null,
    e: [{ p: 0, k: new TextEncoder().encode(mstKey), v: recordCid, t: null }],
  });
  const mstRootCid = await cidForCborBytes(mstNodeBytes);

  const unsignedCommit = {
    did: options.commitDidOverride ?? options.did,
    version: 3,
    data: mstRootCid,
    rev: '3l5a2b3c4d5e6',
    prev: null,
  };
  const sigBytes = await options.keypair.sign(dagCbor.encode(unsignedCommit));
  if (options.tamperSignature) {
    sigBytes[0] = (sigBytes[0] ?? 0) ^ 0x01;
  }
  const signedCommitBytes = dagCbor.encode({ ...unsignedCommit, sig: sigBytes });
  const commitCid = await cidForCborBytes(signedCommitBytes);

  return encodeCarV1([commitCid], [
    { cid: commitCid, bytes: signedCommitBytes },
    { cid: mstRootCid, bytes: mstNodeBytes },
    { cid: recordCid, bytes: storedRecordBytes },
  ]);
}

export function didDocumentFor(
  did: string,
  signingKeyDidKey: string,
  alsoKnownAs: readonly string[] = [],
) {
  return {
    id: did,
    alsoKnownAs: [...alsoKnownAs],
    verificationMethod: [
      {
        id: `${did}#atproto`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: signingKeyDidKey.slice('did:key:'.length),
      },
    ],
    service: [
      {
        id: '#atproto_pds',
        type: 'AtprotoPersonalDataServer',
        serviceEndpoint: PDS_ORIGIN,
      },
    ],
  };
}

function dohJsonResponse(answers: readonly Record<string, unknown>[], status = 0): Response {
  return new Response(JSON.stringify({ Status: status, TC: false, Answer: answers }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}

export function makeNetworkMock(config: {
  readonly txtByHost: Readonly<Record<string, readonly string[]>>;
  readonly didDocs?: Readonly<Record<string, unknown>>;
  readonly carsByRkey?: Readonly<Record<string, Uint8Array | null>>;
  readonly clientMetadata?: Record<string, unknown>;
  readonly wellKnownDidByHost?: Readonly<Record<string, string>>;
  readonly onRecordFetch?: (rkey: string) => void;
}): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin === 'https://cloudflare-dns.com' && url.pathname === '/dns-query') {
      const name = url.searchParams.get('name') ?? '';
      const type = url.searchParams.get('type') ?? '';
      if (type === 'TXT') {
        const entries = config.txtByHost[name] ?? [];
        return dohJsonResponse(
          entries.map((entry) => ({ type: 16, TTL: 120, data: `"${entry}"` })),
        );
      }
      if (type === 'A') {
        return dohJsonResponse([{ type: 1, TTL: 120, data: '93.184.216.34' }]);
      }
      if (type === 'AAAA') {
        return dohJsonResponse([]);
      }
    }

    if (url.origin === 'https://plc.directory') {
      const did = decodeURIComponent(url.pathname.slice(1));
      const doc = config.didDocs?.[did];
      if (doc) {
        return new Response(JSON.stringify(doc), {
          status: 200,
          headers: { 'Content-Type': 'application/did+json' },
        });
      }
      return new Response('not found', { status: 404 });
    }

    if (url.pathname === '/.well-known/atproto-did') {
      const did = config.wellKnownDidByHost?.[url.hostname];
      if (did) {
        return new Response(did, { status: 200, headers: { 'Content-Type': 'text/plain' } });
      }
      return new Response('not found', { status: 404 });
    }

    if (url.toString() === CLIENT_ID && config.clientMetadata) {
      return new Response(JSON.stringify(config.clientMetadata), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (url.origin === PDS_ORIGIN && url.pathname === '/xrpc/com.atproto.sync.getRecord') {
      const rkey = url.searchParams.get('rkey') ?? '';
      config.onRecordFetch?.(rkey);
      const carBytes = config.carsByRkey?.[rkey];
      if (carBytes) {
        return new Response(carBytes, {
          status: 200,
          headers: { 'Content-Type': 'application/vnd.ipld.car' },
        });
      }
      return new Response('missing', { status: 404 });
    }

    return new Response('not found', { status: 404 });
  }) as typeof fetch;
}
