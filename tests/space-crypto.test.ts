import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import {
  P256Keypair,
  P256_JWT_ALG,
  Secp256k1Keypair,
  formatDidKey,
} from "@atproto/crypto";
import { cidForLex } from "@atproto/lex-cbor";
import { fromBase64, toBase64 } from "@atproto/lex-data";
import {
  COMMIT_MAC_PROFILE,
  LtHash,
  RECORD_MAC_PROFILE,
  RepoCommit,
  createSpaceSigHeaders,
  decapsulate,
  encapsulate,
  formatMacRequest,
  verifyCommitMac,
  verifyCredentialSig,
  verifyRecordMac,
} from "@atproto/space";
import type { DidString, SpaceAtUriString, SpaceRefString } from "@atproto/syntax";
import * as uint8arrays from "uint8arrays";
import type { Env } from "../src/env";
import { BadSpaceSignature, InvalidSpaceMac } from "../src/lib/space/errors";
import {
  authenticateSpaceRead,
  type SpaceAuthPrincipal,
} from "../src/lib/space/http-auth";
import {
  buildCommitMacHeaders,
  buildRecordMacHeaders,
  prepareSpaceMac,
} from "../src/lib/space/mac";
import { mintSpaceCredential } from "../src/lib/space/tokens";
import { makeEnv } from "./helpers/env";

const SIGNING_KEY_HEX =
  "8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1";
const KEM_KEY_HEX =
  "62c3868357a464f8461d03aa0182c7cebcde841036aea7230ddc7339f1088346";
const AUTHORITY_DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz" as DidString;
const REPO_DID = "did:plc:z72i7hdynmk6r22z27h6tvur" as DidString;
const SPACE_URI =
  `at:space/${AUTHORITY_DID}/com.example.forum/general` as SpaceRefString;
const P256_ORDER =
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function buildOffCurveP256DidKey(): DidString {
  // P-256 prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
  // For x = 1: x^3 - 3x + b mod p has no square root in F_p, so 0x02 || x is off-curve.
  const compressedOffCurve = new Uint8Array(33);
  compressedOffCurve[0] = 0x02;
  compressedOffCurve[32] = 0x01;
  const multicodec = new Uint8Array(2 + compressedOffCurve.length);
  multicodec.set([0x80, 0x24], 0);
  multicodec.set(compressedOffCurve, 2);
  return `did:key:z${uint8arrays.toString(multicodec, "base58btc")}` as DidString;
}

describe("LtHash homomorphic accumulator", () => {
  it("produces the exact empty digest for zero state", () => {
    const empty = new LtHash();
    expect(empty.isEmpty()).toBe(true);
    expect(bytesToHex(empty.digest())).toBe(
      "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad",
    );
  });

  it("is commutative, invertible, and matches the known reference digest", () => {
    const forward = new LtHash().add("one").add("two");
    const reverse = new LtHash().add("two").add("one");
    expect(forward.equals(reverse)).toBe(true);
    expect(bytesToHex(forward.digest())).toBe(
      "ae05cb6d224379d9710c290c8529945c5b0e0fde9ead30b9699057ce701c63e7",
    );

    const restored = new LtHash(forward.state()).remove("one").remove("two");
    expect(restored.isEmpty()).toBe(true);
    expect(bytesToHex(restored.digest())).toBe(
      "e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad",
    );
  });
});

describe("RFC 9180 P-256 export-only HPKE KEM", () => {
  it("matches the RFC 9180 P-256 export-only HPKE test vector", async () => {
    const enc = hexToBytes(
      "04d804370b7e24b94749eb1dc8df6d4d4a5d75f9effad01739ebcad5c54a40d57aaa8b4190fc124dbde2e4f1e1d1b012a3bc4038157dc29b55533a932306d8d38d",
    );
    const expectedSecret = hexToBytes(
      "2060e0558d1b34c10086bc137f849bb79ba59fcdc30544418e35c9cd301f0d0d",
    );
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const keyShare = formatDidKey(P256_JWT_ALG, enc) as DidString;

    expect(decapsulate(kemKeypair, keyShare)).toEqual(expectedSecret);
  });

  it("round-trips fresh encapsulations and rejects off-curve and secp256k1 keys", async () => {
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const encapsulated = await encapsulate(kemKeypair.did() as DidString);
    expect(encapsulated.sharedSecret).toHaveLength(32);
    expect(decapsulate(kemKeypair, encapsulated.keyShare)).toEqual(
      encapsulated.sharedSecret,
    );

    const offCurveKey = buildOffCurveP256DidKey();
    expect(() => decapsulate(kemKeypair, offCurveKey)).toThrow();
    await expect(encapsulate(offCurveKey)).rejects.toThrow();

    const secpKey = (await Secp256k1Keypair.create()).did() as DidString;
    expect(() => decapsulate(kemKeypair, secpKey)).toThrow(
      /P-256 did:key/,
    );
  });
});

describe("RFC 9421 space credential signatures and HTTP auth wire rules", () => {
  it("accepts both low-S and high-S signatures and label-independent tags", async () => {
    const credentialKey = await P256Keypair.create();
    const authorization = "Atproto-Space-Credential sample-credential-jwt";
    const { headers } = await createSpaceSigHeaders({
      authorization,
      audience: REPO_DID,
      keypair: credentialKey,
    });

    await expect(
      verifyCredentialSig(headers, credentialKey.did() as DidString),
    ).resolves.toBeUndefined();

    // Flip S to high-S (n - S): RFC 9421 ECDSA verification must accept both.
    const rawSig = fromBase64(headers.signature.slice("sig=:".length, -1));
    const lowS = BigInt(`0x${bytesToHex(rawSig.subarray(32))}`);
    expect(lowS < P256_ORDER / 2n).toBe(true);
    const highSBytes = hexToBytes((P256_ORDER - lowS).toString(16).padStart(64, "0"));
    const highSig = new Uint8Array(64);
    highSig.set(rawSig.subarray(0, 32), 0);
    highSig.set(highSBytes, 32);

    await expect(
      verifyCredentialSig(
        { ...headers, signature: `sig=:${toBase64(highSig)}:` },
        credentialKey.did() as DidString,
      ),
    ).resolves.toBeUndefined();

    // Verify label independence with another unrelated signature present.
    const customParams =
      `("authorization" "atproto-space-audience");alg="ecdsa-p256-sha256";created=1700000000;keyid="${credentialKey.did()}";tag="atproto-space-credential"`;
    const base = new TextEncoder().encode(
      `"authorization": ${authorization}\n"atproto-space-audience": ${REPO_DID}\n"@signature-params": ${customParams}`,
    );
    const customSig = await credentialKey.sign(base);
    await expect(
      verifyCredentialSig(
        {
          authorization,
          "atproto-space-audience": REPO_DID,
          "signature-input": `ignored=("authorization"), custom=${customParams}`,
          signature: `ignored=:YWJj:, custom=:${toBase64(customSig)}:`,
        },
        credentialKey.did() as DidString,
      ),
    ).resolves.toBeUndefined();
  });

  it("preserves raw wire Authorization casing on case-insensitive scheme and rejects duplicate audience headers", async () => {
    const environment: Env = await makeEnv({
      PDS_DID: AUTHORITY_DID,
      REPO_SIGNING_KEY: SIGNING_KEY_HEX,
    });
    const authorityKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const credentialKey = await P256Keypair.create();
    const credentialJwt = await mintSpaceCredential(environment, {
      spaceRef: SPACE_URI,
      credentialKey: credentialKey.did(),
    });

    // Sign over lowercase scheme: verifier must match scheme case-insensitively
    // while keeping the exact received header text in the signature base.
    const lowercaseAuthorization = `atproto-space-credential ${credentialJwt}`;
    const signed = await createSpaceSigHeaders({
      authorization: lowercaseAuthorization,
      audience: REPO_DID,
      keypair: credentialKey,
    });

    const validRequest = new Request("https://pds.example.com/xrpc/com.atproto.space.getRepo", {
      headers: signed.headers,
    });
    const principal = await authenticateSpaceRead(validRequest, environment, {
      spaceRef: SPACE_URI,
      repoDid: REPO_DID,
      resolveSigningKey: async () => authorityKey.did(),
    });
    expect(principal.tag).toBe("spaceCredential");
    if (principal.tag === "spaceCredential") {
      expect(principal.audience).toBe(REPO_DID);
      expect(principal.space).toBe(SPACE_URI);
    }

    // Duplicate Atproto-Space-Audience header must be rejected as 401 BadSpaceSignature.
    const duplicateAudienceHeaders = new Headers(signed.headers);
    duplicateAudienceHeaders.append("atproto-space-audience", REPO_DID);
    const duplicateRequest = new Request(
      "https://pds.example.com/xrpc/com.atproto.space.getRepo",
      { headers: duplicateAudienceHeaders },
    );
    await expect(
      authenticateSpaceRead(duplicateRequest, environment, {
        spaceRef: SPACE_URI,
        repoDid: REPO_DID,
        resolveSigningKey: async () => authorityKey.did(),
      }),
    ).rejects.toThrow(BadSpaceSignature);

    // Malformed multi-part Authorization header must fail with 401 BadSpaceSignature.
    const malformedHeaders = new Headers(signed.headers);
    malformedHeaders.set("authorization", `${lowercaseAuthorization} trailing`);
    const malformedRequest = new Request(
      "https://pds.example.com/xrpc/com.atproto.space.getRepo",
      { headers: malformedHeaders },
    );
    await expect(
      authenticateSpaceRead(malformedRequest, environment, {
        spaceRef: SPACE_URI,
        repoDid: REPO_DID,
        resolveSigningKey: async () => authorityKey.did(),
      }),
    ).rejects.toThrow(BadSpaceSignature);
  });
});

describe("Commit and Record MAC preparation and verification", () => {
  it("creates verifiable Commit and Record MAC headers and enforces required MACs for space credentials", async () => {
    const environment: Env = await makeEnv({
      PDS_DID: REPO_DID,
      REPO_KEM_KEY: KEM_KEY_HEX,
    });
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const spaceAuth: SpaceAuthPrincipal = {
      tag: "spaceCredential",
      space: SPACE_URI,
      audience: REPO_DID,
      jti: "jti-mac-1",
      keyId: (await P256Keypair.create()).did(),
    };
    const selfAuth: SpaceAuthPrincipal = {
      tag: "legacyFull",
      did: REPO_DID,
      token: "legacy-token",
      access: {
        credentialType: "bearer",
        scope: "com.atproto.access",
        kind: "full",
        accountStatus: "active",
        isFullAccess: true,
        isPrivileged: true,
        isAppPassword: false,
        isOAuth: false,
        isTakendown: false,
        isSignupQueued: false,
      },
    };

    // Missing Accept-Signature is forbidden for space credentials, optional for self reads.
    const noMacRequest = new Request("https://pds.example.com/xrpc/com.atproto.space.getLatestCommit");
    await expect(
      prepareSpaceMac(noMacRequest, environment, spaceAuth, REPO_DID, COMMIT_MAC_PROFILE),
    ).rejects.toThrow(InvalidSpaceMac);

    const optionalMac = await prepareSpaceMac(
      noMacRequest,
      environment,
      selfAuth,
      REPO_DID,
      COMMIT_MAC_PROFILE,
    );
    expect(optionalMac).toBeUndefined();

    // Valid Commit MAC round-trip.
    const commitEncapsulation = await encapsulate(kemKeypair.did() as DidString);
    const commitRequest = new Request(
      "https://pds.example.com/xrpc/com.atproto.space.getLatestCommit",
      {
        headers: {
          "accept-signature": formatMacRequest(
            COMMIT_MAC_PROFILE,
            commitEncapsulation.keyShare,
          ),
        },
      },
    );
    const preparedCommitMac = await prepareSpaceMac(
      commitRequest,
      environment,
      spaceAuth,
      REPO_DID,
      COMMIT_MAC_PROFILE,
    );
    expect(preparedCommitMac).toBeDefined();

    const commit = new RepoCommit().toCommit({
      space: SPACE_URI,
      repo: REPO_DID,
      rev: "3kbcq3p7ad42b",
    });
    const commitHeaders = buildCommitMacHeaders(commit, preparedCommitMac);
    expect(commitHeaders.Vary).toBe("Authorization, Accept-Signature");
    expect(commitHeaders["Cache-Control"]).toBe("private, no-store");
    expect(commitHeaders["Access-Control-Expose-Headers"]).toContain(
      "atproto-space-commit",
    );
    expect(() =>
      verifyCommitMac(commit, {
        ...commitEncapsulation,
        headers: new Headers(commitHeaders),
      }),
    ).not.toThrow();

    // Valid Record MAC round-trip.
    const recordEncapsulation = await encapsulate(kemKeypair.did() as DidString);
    const recordRequest = new Request(
      "https://pds.example.com/xrpc/com.atproto.space.getRecord",
      {
        headers: {
          "accept-signature": formatMacRequest(
            RECORD_MAC_PROFILE,
            recordEncapsulation.keyShare,
          ),
        },
      },
    );
    const preparedRecordMac = await prepareSpaceMac(
      recordRequest,
      environment,
      spaceAuth,
      REPO_DID,
      RECORD_MAC_PROFILE,
    );
    const recordUri =
      `${SPACE_URI}/${REPO_DID}/com.example.post/3kbcq3p7ad401` as SpaceAtUriString;
    const recordCid = await cidForLex({ text: "secret" });
    const recordHeaders = buildRecordMacHeaders(
      recordUri,
      recordCid,
      preparedRecordMac,
    );
    expect(recordHeaders["Access-Control-Expose-Headers"]).toContain(
      "atproto-space-record",
    );
    expect(() =>
      verifyRecordMac(recordUri, recordCid, {
        ...recordEncapsulation,
        headers: new Headers(recordHeaders),
      }),
    ).not.toThrow();

    // Off-curve key share in Accept-Signature must map to 400 InvalidSpaceMac.
    const badMacRequest = new Request(
      "https://pds.example.com/xrpc/com.atproto.space.getLatestCommit",
      {
        headers: {
          "accept-signature": formatMacRequest(
            COMMIT_MAC_PROFILE,
            buildOffCurveP256DidKey(),
          ),
        },
      },
    );
    await expect(
      prepareSpaceMac(badMacRequest, environment, spaceAuth, REPO_DID, COMMIT_MAC_PROFILE),
    ).rejects.toThrow(InvalidSpaceMac);
  });
});
