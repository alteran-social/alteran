import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { Secp256k1Keypair } from '@atproto/crypto';
import * as dagCbor from '@ipld/dag-cbor';
import { makeEnv } from './helpers/env';
import {
  AUTHORITY_DID,
  FORUM,
  REPLY,
  THREAD,
  UNVERIFIED_DID,
  USER_DID,
  buildSignedLexiconCar,
  cidForCborBytes,
  didDocumentFor,
  encodeCarV1,
  makeNetworkMock,
} from './helpers/space-oauth';
import {
  LEXICON_MAX_STALE_MS,
  LEXICON_REFRESH_WINDOW_MS,
  isLexiconResolutionError,
  pruneExpiredNegativeLexiconCache,
  resolveLexiconSchema,
  resolvePermissionSetLexicon,
  resolveSpaceLexicon,
} from '../src/lib/oauth/lexicon-resolver';
import { materializeTokenScope } from '../src/lib/oauth/token-scope';
import { resetDidCacheForTests } from '../src/lib/space/did-resolution';
import { resetSafeClientCachesForTests } from '../src/lib/space/safe-client';
import { RepoManager } from '../src/services/repo-manager';

describe('Workers-native cryptographic lexicon resolver & caching', () => {
  it('verifies DNS TXT cardinality (0/1/2), CAR commit signature, MST proof, and tampered CAR rejection', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();

    const validForumRecord = {
      $type: 'com.atproto.lexicon.schema',
      lexicon: 1,
      id: FORUM,
      defs: {
        main: {
          type: 'space',
          key: 'any',
          title: 'AtmoBoards Forum',
          'title:lang': { es: 'Foro AtmoBoards' },
          collections: [THREAD, REPLY],
        },
      },
    };
    const validCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: validForumRecord,
    });

    // 0 TXT records -> fails closed
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({ txtByHost: {} }),
        nowMs: 1_000_000,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // 2 TXT records -> fails closed
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({
          txtByHost: {
            '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`, `did=${UNVERIFIED_DID}`],
          },
        }),
        nowMs: 1_000_000 + LEXICON_REFRESH_WINDOW_MS + 1,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Tampered record bytes (CID mismatch) -> rejected
    const tamperedBytesCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: validForumRecord,
      tamperRecordBytes: true,
    });
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({
          txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
          didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
          carsByRkey: { [FORUM]: tamperedBytesCar },
        }),
        nowMs: 1_000_000 + (LEXICON_REFRESH_WINDOW_MS + 1) * 2,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Tampered commit signature -> rejected
    const tamperedSigCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: validForumRecord,
      tamperSignature: true,
    });
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({
          txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
          didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
          carsByRkey: { [FORUM]: tamperedSigCar },
        }),
        nowMs: 1_000_000 + (LEXICON_REFRESH_WINDOW_MS + 1) * 3,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Missing MST entry for target NSID -> rejected
    const wrongMstKeyCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: validForumRecord,
      mstKeyOverride: 'com.atproto.lexicon.schema/com.atmoboards.other',
    });
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({
          txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
          didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
          carsByRkey: { [FORUM]: wrongMstKeyCar },
        }),
        nowMs: 1_000_000 + (LEXICON_REFRESH_WINDOW_MS + 1) * 4,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Space declaration containing '*' in collections -> rejected
    const wildcardCollectionsCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: {
        ...validForumRecord,
        defs: { main: { type: 'space', key: 'any', collections: ['*'] } },
      },
    });
    await expect(
      resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: makeNetworkMock({
          txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
          didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
          carsByRkey: { [FORUM]: wildcardCollectionsCar },
        }),
        nowMs: 1_000_000 + (LEXICON_REFRESH_WINDOW_MS + 1) * 5,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Exact 1 TXT record + valid signed CAR + valid MST proof -> succeeds
    const t0 = 1_000_000 + (LEXICON_REFRESH_WINDOW_MS + 1) * 6;
    let fetches = 0;
    const validFetch = makeNetworkMock({
      txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
      didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
      carsByRkey: { [FORUM]: validCar },
      onRecordFetch: () => {
        fetches += 1;
      },
    });

    const resolved = await resolveSpaceLexicon(env, FORUM, {
      fetchImplementation: validFetch,
      nowMs: t0,
    });
    expect(resolved.space.title).toBe('AtmoBoards Forum');
    expect(resolved.space.collections).toEqual([THREAD, REPLY]);
    expect(fetches).toBe(1);

    // Within 5m: cache hit with zero fetches
    const cached = await resolveSpaceLexicon(env, FORUM, {
      fetchImplementation: validFetch,
      nowMs: t0 + LEXICON_REFRESH_WINDOW_MS - 1_000,
    });
    expect(cached.space.collections).toEqual([THREAD, REPLY]);
    expect(fetches).toBe(1);

    // After 5m when upstream fails within 7d: stale-while-error returns cached lexicon
    const brokenFetch = makeNetworkMock({ txtByHost: {} });
    const stale = await resolveSpaceLexicon(env, FORUM, {
      fetchImplementation: brokenFetch,
      nowMs: t0 + LEXICON_REFRESH_WINDOW_MS + 1_000,
    });
    expect(stale.space.collections).toEqual([THREAD, REPLY]);

    // Past 7d when upstream fails: negative caches null and fails closed
    const expiredNow = t0 + LEXICON_MAX_STALE_MS + LEXICON_REFRESH_WINDOW_MS + 10_000;
    let caughtError: unknown = null;
    try {
      await resolveSpaceLexicon(env, FORUM, {
        fetchImplementation: brokenFetch,
        nowMs: expiredNow,
      });
    } catch (error) {
      caughtError = error;
    }
    expect(isLexiconResolutionError(caughtError)).toBe(true);

    // Prune expired negative cache entry after 5m
    const pruned = await pruneExpiredNegativeLexiconCache(
      env,
      expiredNow + LEXICON_REFRESH_WINDOW_MS + 1,
    );
    expect(pruned).toBe(1);
  });

  it('verifies multi-level MST inclusion proofs with prefix-compressed keys', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();

    const record = {
      $type: 'com.atproto.lexicon.schema',
      lexicon: 1,
      id: FORUM,
      defs: { main: { type: 'space', key: 'any', title: 'Nested MST Forum', collections: [THREAD] } },
    };
    const recordBytes = dagCbor.encode(record);
    const recordCid = await cidForCborBytes(recordBytes);
    const dummyCid = await cidForCborBytes(dagCbor.encode({ ok: true }));

    const childKey1 = 'com.atproto.lexicon.schema/com.atmoboards.alpha';
    const targetKey = `com.atproto.lexicon.schema/${FORUM}`;
    const commonPrefix = 'com.atproto.lexicon.schema/com.atmoboards.';
    const childNodeBytes = dagCbor.encode({
      l: null,
      e: [
        { p: 0, k: new TextEncoder().encode(childKey1), v: dummyCid, t: null },
        {
          p: commonPrefix.length,
          k: new TextEncoder().encode(targetKey.slice(commonPrefix.length)),
          v: recordCid,
          t: null,
        },
      ],
    });
    const childNodeCid = await cidForCborBytes(childNodeBytes);

    const rootKey1 = 'com.atproto.lexicon.schema/com.aaa.first';
    const rootKey2 = 'com.atproto.lexicon.schema/com.zzz.last';
    const rootPrefix = 'com.atproto.lexicon.schema/com.';
    const rootNodeBytes = dagCbor.encode({
      l: null,
      e: [
        { p: 0, k: new TextEncoder().encode(rootKey1), v: dummyCid, t: childNodeCid },
        {
          p: rootPrefix.length,
          k: new TextEncoder().encode(rootKey2.slice(rootPrefix.length)),
          v: dummyCid,
          t: null,
        },
      ],
    });
    const rootNodeCid = await cidForCborBytes(rootNodeBytes);

    const unsignedCommit = {
      did: AUTHORITY_DID,
      version: 3,
      data: rootNodeCid,
      rev: '3l5a2b3c4d5e9',
      prev: null,
    };
    const sig = await keypair.sign(dagCbor.encode(unsignedCommit));
    const commitBytes = dagCbor.encode({ ...unsignedCommit, sig });
    const commitCid = await cidForCborBytes(commitBytes);

    const multiLevelCar = encodeCarV1([commitCid], [
      { cid: commitCid, bytes: commitBytes },
      { cid: rootNodeCid, bytes: rootNodeBytes },
      { cid: childNodeCid, bytes: childNodeBytes },
      { cid: recordCid, bytes: recordBytes },
    ]);

    const resolved = await resolveSpaceLexicon(env, FORUM, {
      fetchImplementation: makeNetworkMock({
        txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
        didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
        carsByRkey: { [FORUM]: multiLevelCar },
      }),
    });
    expect(resolved.space.title).toBe('Nested MST Forum');
    expect(resolved.space.collections).toEqual([THREAD]);
  });

  it('reads local authority lexicon directly from RepoManager without remote HTTP', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const keypair = await Secp256k1Keypair.create({ exportable: true });
    const privateKeyBytes = await keypair.export();
    const privateKeyHex = Array.from(privateKeyBytes)
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('');
    const env = await makeEnv({ PDS_DID: USER_DID, REPO_SIGNING_KEY: privateKeyHex });
    const repoManager = new RepoManager(env);
    await repoManager.putRecord('com.atproto.lexicon.schema', FORUM, {
      $type: 'com.atproto.lexicon.schema',
      lexicon: 1,
      id: FORUM,
      defs: { main: { type: 'space', key: 'any', title: 'Local Forum', collections: [THREAD] } },
    });

    const resolved = await resolveLexiconSchema(env, FORUM, {
      fetchImplementation: makeNetworkMock({
        txtByHost: { '_lexicon.atmoboards.com': [`did=${USER_DID}`] },
      }),
    });
    expect(resolved.uri).toBe(`at://${USER_DID}/com.atproto.lexicon.schema/${FORUM}`);
    expect(resolved.lexicon.defs.main.type).toBe('space');
    if (resolved.lexicon.defs.main.type === 'space') {
      expect(resolved.lexicon.defs.main.collections).toEqual([THREAD]);
    }
  });

  it('resolves bare space:<nsid>?action=read_self declarations and supports empty collections', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();

    await expect(
      materializeTokenScope(env, `atproto space:${FORUM}?action=read_self`, USER_DID, {
        fetchImplementation: makeNetworkMock({ txtByHost: {} }),
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    const emptyCollectionsCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: FORUM,
        defs: { main: { type: 'space', key: 'any', collections: [] } },
      },
    });
    const materialized = await materializeTokenScope(
      env,
      `atproto space:${FORUM}?action=read_self`,
      USER_DID,
      {
        fetchImplementation: makeNetworkMock({
          txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
          didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
          carsByRkey: { [FORUM]: emptyCollectionsCar },
        }),
        nowMs: Date.now() + LEXICON_REFRESH_WINDOW_MS + 10_000,
      },
    );
    expect(materialized).toBe(`atproto space:${FORUM}?authority=${USER_DID}&action=read_self`);

    await expect(
      resolvePermissionSetLexicon(env, FORUM, {
        nowMs: Date.now() + LEXICON_REFRESH_WINDOW_MS + 10_000,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });
  });

  it('rejects truncated headers, overflowing varints, and CAR proofs exceeding MAX_PROOF_BLOCKS, and handles UTF-8 byte MST prefixes', async () => {
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();
    const { MAX_PROOF_BLOCKS, verifyLexiconRecordCarProof } = await import(
      '../src/lib/oauth/lexicon-proof'
    );

    // Truncated CAR header (declares 100 bytes, only 4 available)
    await expect(
      verifyLexiconRecordCarProof(new Uint8Array([100, 1, 2, 3, 4]), {
        expectedDid: AUTHORITY_DID,
        nsid: FORUM,
        signingKey,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Overflowing varint (>8 continuation bytes)
    await expect(
      verifyLexiconRecordCarProof(
        new Uint8Array([0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01]),
        { expectedDid: AUTHORITY_DID, nsid: FORUM, signingKey },
      ),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Exceeds MAX_PROOF_BLOCKS (257 blocks) before hashing all blocks
    const dummyBytes = dagCbor.encode({ ok: 1 });
    const dummyCid = await cidForCborBytes(dummyBytes);
    const tooManyBlocks = Array.from({ length: MAX_PROOF_BLOCKS + 1 }, () => ({
      cid: dummyCid,
      bytes: dummyBytes,
    }));
    const oversizedCar = encodeCarV1([dummyCid], tooManyBlocks);
    await expect(
      verifyLexiconRecordCarProof(oversizedCar, {
        expectedDid: AUTHORITY_DID,
        nsid: FORUM,
        signingKey,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });

    // Multi-byte UTF-8 sibling keys where byte prefix length != UTF-16 code-unit length
    const record = {
      $type: 'com.atproto.lexicon.schema',
      lexicon: 1,
      id: FORUM,
      defs: { main: { type: 'space', key: 'any', collections: [THREAD] } },
    };
    const recordBytes = dagCbor.encode(record);
    const recordCid = await cidForCborBytes(recordBytes);
    const encoder = new TextEncoder();
    const targetBytes = encoder.encode(`com.atproto.lexicon.schema/${FORUM}`);
    const siblingA = encoder.encode('com.atproto.lexicon.schema/com.atmoboards.αa');
    const siblingB = encoder.encode('com.atproto.lexicon.schema/com.atmoboards.αb');
    const utf8Prefix = encoder.encode('com.atproto.lexicon.schema/com.atmoboards.α');
    // UTF-8 byte length of '...α' is 1 byte longer than its UTF-16 string length!
    expect(utf8Prefix.length).toBe('com.atproto.lexicon.schema/com.atmoboards.α'.length + 1);
    const mstNodeBytes = dagCbor.encode({
      l: null,
      e: [
        { p: 0, k: targetBytes, v: recordCid, t: null },
        { p: 0, k: siblingA, v: dummyCid, t: null },
        { p: utf8Prefix.length, k: siblingB.subarray(utf8Prefix.length), v: dummyCid, t: null },
      ],
    });
    const mstCid = await cidForCborBytes(mstNodeBytes);
    const unsignedCommit = { did: AUTHORITY_DID, version: 3, data: mstCid, rev: '3l5a2b3c4d5e8', prev: null };
    const sig = await keypair.sign(dagCbor.encode(unsignedCommit));
    const commitBytes = dagCbor.encode({ ...unsignedCommit, sig });
    const commitCid = await cidForCborBytes(commitBytes);
    const utf8Car = encodeCarV1([commitCid], [
      { cid: commitCid, bytes: commitBytes },
      { cid: mstCid, bytes: mstNodeBytes },
      { cid: recordCid, bytes: recordBytes },
    ]);
    const verified = await verifyLexiconRecordCarProof(utf8Car, {
      expectedDid: AUTHORITY_DID,
      nsid: FORUM,
      signingKey,
    });
    expect((verified.record as { id: string }).id).toBe(FORUM);
  });
});
