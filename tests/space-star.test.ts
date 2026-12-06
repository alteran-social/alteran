import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { P256Keypair } from "@atproto/crypto";
import { encode } from "@atproto/lex-cbor";
import { type LexMap, ui8Concat } from "@atproto/lex-data";
import {
  COMMIT_MAC_PROFILE,
  RepoCommit,
  type SpaceMetaArchive,
  createCommitMacHeaders,
  decapsulate,
  encapsulate,
  formatMacRequest,
  parseMacRequest,
  readRepoStar,
  readSpaceMetaStar,
  serializeRecord,
  verifyRepoStarFull,
  writeRepoStar,
  writeSpaceMetaStar,
} from "@atproto/space";
import { type StarPair, writeStar } from "@atproto/star";
import type { DidString, SpaceRefString } from "@atproto/syntax";

const SPACE_URI =
  "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/com.example.forum/general" as SpaceRefString;
const AUTHOR_DID = "did:plc:z72i7hdynmk6r22z27h6tvur" as DidString;
const COMMIT_CONTEXT = {
  space: SPACE_URI,
  repo: AUTHOR_DID,
  rev: "3kbcq3p7ad42b",
};
const STAR_MAGIC = new Uint8Array([0x2a, 0x6c, 0x01, 0x00]);
const UTF8_ENCODER = new TextEncoder();

async function collectStream(stream: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  return ui8Concat(chunks);
}

function encodeVarint(value: number): Uint8Array {
  const bytes: number[] = [];
  let remaining = value;
  while (remaining >= 0x80) {
    bytes.push((remaining & 0x7f) | 0x80);
    remaining = Math.floor(remaining / 128);
  }
  bytes.push(remaining);
  return new Uint8Array(bytes);
}

async function readAllRepoRecords(bytes: Uint8Array) {
  await using repo = await readRepoStar([bytes]);
  const records = [];
  for await (const record of repo.records) {
    records.push(record);
  }
  return { commit: repo.commit, records };
}

function buildRawStarWithRawMeta(
  rawMetaBytes: Uint8Array,
  pairs: readonly StarPair[],
): Uint8Array {
  const parts: Uint8Array[] = [
    STAR_MAGIC,
    encodeVarint(rawMetaBytes.byteLength),
    rawMetaBytes,
  ];
  for (const pair of pairs) {
    parts.push(
      Uint8Array.of(0x01),
      encodeVarint(pair.key.byteLength),
      pair.key,
      encodeVarint(pair.value.byteLength),
      pair.value,
    );
  }
  parts.push(Uint8Array.of(0x00));
  return ui8Concat(parts);
}

describe("atproto-space-repo STAR archive round-trip and validation", () => {
  it("round-trips empty and populated repo archives and verifies commit MAC", async () => {
    const emptyCommit = new RepoCommit().toCommit(COMMIT_CONTEXT);
    const emptyArchive = await collectStream(writeRepoStar(emptyCommit, []));
    const emptyRead = await readAllRepoRecords(emptyArchive);
    expect(emptyRead.commit).toMatchObject(emptyCommit);
    expect(emptyRead.records).toEqual([]);

    const serialized = await Promise.all([
      serializeRecord("app.bsky.feed.like", "3kbcq3p7ad401", { subject: "at://x" }),
      serializeRecord("app.bsky.feed.post", "3kbcq3p7ad402", { text: "hello" }),
    ]);
    const commit = RepoCommit.fromRecords(serialized).toCommit(COMMIT_CONTEXT);
    const repoArchive = await collectStream(writeRepoStar(commit, serialized));

    const kemKeypair = await P256Keypair.create();
    const encapsulation = await encapsulate(kemKeypair.did() as DidString);
    const macRequest = parseMacRequest(
      formatMacRequest(COMMIT_MAC_PROFILE, encapsulation.keyShare),
      COMMIT_MAC_PROFILE,
    );
    expect(macRequest).toBeDefined();
    if (!macRequest) return;
    const { headers } = createCommitMacHeaders(commit, {
      ...macRequest,
      sharedSecret: decapsulate(kemKeypair, encapsulation.keyShare),
    });

    const verified = await verifyRepoStarFull([repoArchive], {
      ...COMMIT_CONTEXT,
      ...encapsulation,
      headers: new Headers(headers),
    });
    expect(verified.commit).toMatchObject(commit);
    expect(verified.records.map((entry) => `${entry.collection}/${entry.rkey}`)).toEqual([
      "app.bsky.feed.like/3kbcq3p7ad401",
      "app.bsky.feed.post/3kbcq3p7ad402",
    ]);
  });

  it("rejects non-canonical metadata CBOR (unsorted keys) and non-canonical DRISL records", async () => {
    // In DRISL/CBOR canonical order, shorter keys sort before longer keys.
    // Putting "$type" (5 bytes) before "z" (1 byte) is valid CBOR but NOT canonical DRISL.
    const keyZ = UTF8_ENCODER.encode("z");
    const keyType = UTF8_ENCODER.encode("$type");
    const valueType = UTF8_ENCODER.encode("atproto-space-repo");
    const nonCanonicalMeta = ui8Concat([
      Uint8Array.of(0xa2), // map(2)
      Uint8Array.of(0x60 + keyType.byteLength),
      keyType,
      Uint8Array.of(0x60 + valueType.byteLength),
      valueType,
      Uint8Array.of(0x60 + keyZ.byteLength),
      keyZ,
      Uint8Array.of(0x01), // unsigned(1)
    ]);
    const badMetaArchive = buildRawStarWithRawMeta(nonCanonicalMeta, []);
    await expect(readAllRepoRecords(badMetaArchive)).rejects.toThrow(
      /not canonical DRISL/,
    );

    // Non-canonical / invalid DRISL record payloads rejected by @atproto/lex-cbor:
    // 1) non-minimal integer (0x18 0x01 instead of 0x01)
    // 2) indefinite-length map (0xbf ... 0xff)
    // 3) duplicate map keys ({ "a": 1, "a": 2 })
    // 4) NaN float64 (0xfb 0x7f 0xf8 ...)
    const nonCanonicalRecords: readonly Uint8Array[] = [
      new Uint8Array([0xa1, 0x61, 0x61, 0x18, 0x01]),
      new Uint8Array([0xbf, 0x61, 0x61, 0x01, 0xff]),
      new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),
      new Uint8Array([0xa1, 0x61, 0x61, 0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    ];
    const commit = new RepoCommit().toCommit(COMMIT_CONTEXT);
    for (const payload of nonCanonicalRecords) {
      const badRecordArchive = await collectStream(
        writeStar(
          { $type: "atproto-space-repo", ...commit },
          [{ key: UTF8_ENCODER.encode("app.bsky.feed.post/3kbcq3p7ad401"), value: payload }],
        ),
      );
      await expect(readAllRepoRecords(badRecordArchive)).rejects.toThrow(
        /invalid record cbor/,
      );
    }
  });

  it("rejects out-of-order keys, duplicate keys, trailing bytes, and archive size limits", async () => {
    const first = await serializeRecord("app.bsky.feed.like", "3kbcq3p7ad401", { n: 1 });
    const second = await serializeRecord("app.bsky.feed.post", "3kbcq3p7ad402", { n: 2 });
    const commit = RepoCommit.fromRecords([first, second]).toCommit(COMMIT_CONTEXT);
    const firstPair: StarPair = {
      key: UTF8_ENCODER.encode(`${first.collection}/${first.rkey}`),
      value: first.bytes,
    };
    const secondPair: StarPair = {
      key: UTF8_ENCODER.encode(`${second.collection}/${second.rkey}`),
      value: second.bytes,
    };

    const outOfOrder = await collectStream(
      writeStar({ $type: "atproto-space-repo", ...commit }, [secondPair, firstPair]),
    );
    await expect(readAllRepoRecords(outOfOrder)).rejects.toThrow(/out of order/);

    const duplicateKey = await collectStream(
      writeStar({ $type: "atproto-space-repo", ...commit }, [firstPair, firstPair]),
    );
    await expect(readAllRepoRecords(duplicateKey)).rejects.toThrow(/out of order/);

    // Trailing byte after 0x00 end-of-archive marker must be rejected.
    const validStar = await collectStream(writeRepoStar(commit, [first, second]));
    const withTrailingBytes = ui8Concat([validStar, Uint8Array.of(0x00)]);
    await expect(readAllRepoRecords(withTrailingBytes)).rejects.toThrow(
      /unexpected bytes after end of archive/,
    );

    // 64 KiB metadata limit.
    const oversizedMeta = await collectStream(
      writeStar(
        { $type: "atproto-space-repo", ...commit, filler: "x".repeat(64 * 1024) },
        [],
      ),
    );
    await expect(readAllRepoRecords(oversizedMeta)).rejects.toThrow(
      /exceeds limit of 65536/,
    );

    // 4 KiB key limit.
    const oversizedKey = await collectStream(
      writeStar({ $type: "atproto-space-repo", ...commit }, [
        {
          key: UTF8_ENCODER.encode(`app.bsky.feed.post/${"k".repeat(4 * 1024)}`),
          value: encode({ ok: true }),
        },
      ]),
    );
    await expect(readAllRepoRecords(oversizedKey)).rejects.toThrow(
      /exceeds limit of 4096/,
    );

    // 1 MiB value limit (rejected on declared length before buffering payload).
    const oversizedValue = new Uint8Array(1024 * 1024 + 1);
    const oversizedArchive = await collectStream(
      writeStar({ $type: "atproto-space-repo", ...commit }, [
        { key: firstPair.key, value: oversizedValue },
      ]),
    );
    const truncatedHeaderOnly = oversizedArchive.subarray(
      0,
      oversizedArchive.byteLength - oversizedValue.byteLength - 1,
    );
    await expect(readAllRepoRecords(truncatedHeaderOnly)).rejects.toThrow(
      /exceeds limit of 1048576/,
    );
  });
});

describe("atproto-space-meta STAR archive round-trip and validation", () => {
  const policy: LexMap = { $type: "com.atproto.space.policy#memberspace", read: "members" };
  const memberValue: LexMap = { read: true, write: true };
  const writerData = new Uint8Array(32).fill(7);

  const sampleArchive: SpaceMetaArchive = {
    space: SPACE_URI,
    policy,
    policyState: [
      { key: "member/did:plc:zzzzzzzzzzzzzzzzzzzzzzzz", value: memberValue },
      { key: "member/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", value: memberValue },
    ],
    writers: [
      {
        did: "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz" as DidString,
        repoRev: "3kbcq3p7ad42b",
        data: writerData,
        spaceRev: "3kbcq3p7ad42c",
      },
      {
        did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" as DidString,
        repoRev: "3kbcq3p7ad42d",
        data: writerData,
        spaceRev: "3kbcq3p7ad42e",
      },
    ],
  };

  it("round-trips space metadata archives in canonical key order", async () => {
    const encoded = await collectStream(writeSpaceMetaStar(sampleArchive));
    const decoded = await readSpaceMetaStar([encoded]);
    expect(decoded).toEqual({
      space: SPACE_URI,
      policy,
      policyState: [...sampleArchive.policyState].reverse(),
      writers: [...sampleArchive.writers].reverse(),
    });
  });

  it("rejects out-of-order sections, duplicate keys, trailing bytes, and archive limits", async () => {
    const valid = await collectStream(writeSpaceMetaStar(sampleArchive));
    const withTrailing = ui8Concat([valid, Uint8Array.of(0x42)]);
    await expect(readSpaceMetaStar([withTrailing])).rejects.toThrow(
      /unexpected bytes after end of archive/,
    );

    const outOfOrderSection = await collectStream(
      writeStar(
        { $type: "atproto-space-meta", ver: 1, space: SPACE_URI },
        [
          { key: UTF8_ENCODER.encode("member/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"), value: encode(memberValue) },
          { key: UTF8_ENCODER.encode("policy"), value: encode(policy) },
        ],
      ),
    );
    await expect(readSpaceMetaStar([outOfOrderSection])).rejects.toThrow(
      /section out of order/,
    );

    const duplicateMember = await collectStream(
      writeStar(
        { $type: "atproto-space-meta", ver: 1, space: SPACE_URI },
        [
          { key: UTF8_ENCODER.encode("policy"), value: encode(policy) },
          { key: UTF8_ENCODER.encode("member/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"), value: encode(memberValue) },
          { key: UTF8_ENCODER.encode("member/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"), value: encode(memberValue) },
        ],
      ),
    );
    await expect(readSpaceMetaStar([duplicateMember])).rejects.toThrow(
      /duplicate or out-of-order key/,
    );

    const oversizedValue = await collectStream(
      writeStar(
        { $type: "atproto-space-meta", ver: 1, space: SPACE_URI },
        [
          {
            key: UTF8_ENCODER.encode("policy"),
            value: encode({ ...policy, filler: "x".repeat(1024 * 1024) }),
          },
        ],
      ),
    );
    await expect(readSpaceMetaStar([oversizedValue])).rejects.toThrow(
      /exceeds limit of 1048576/,
    );
  });
});
