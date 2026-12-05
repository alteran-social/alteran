import { beforeEach, describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { P256Keypair, Secp256k1Keypair } from "@atproto/crypto";
import { toBase64 } from "@atproto/lex-data";
import { CLIENT_ATTESTATION_TYP, parseSpaceToken } from "@atproto/space";
import type { DidString, SpaceRefString } from "@atproto/syntax";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { verifyClientAssertion } from "../src/lib/oauth/clients";
import {
  CredentialRevoked,
  InvalidClientAttestation,
  InvalidDelegationToken,
  InvalidSpaceUri,
} from "../src/lib/space/errors";
import {
  consumeReplayNonce,
  pruneExpiredReplayNonces,
} from "../src/lib/space/replay-nonce";
import {
  isSpaceCredentialRevoked,
  pruneExpiredRevokedSpaceCredentials,
  recordRevokedSpaceCredentials,
} from "../src/lib/space/revocation";
import { resetSafeClientCachesForTests } from "../src/lib/space/safe-client";
import {
  createSpaceServiceAuthHeader,
  spaceServiceAuthAudiences,
  verifySpaceServiceAuth,
} from "../src/lib/space/service-auth";
import {
  mintDelegationToken,
  mintSpaceCredential,
  resetClientAttestationCachesForTests,
  verifyClientAttestation,
  verifyDelegationToken,
  verifySpaceCredential,
} from "../src/lib/space/tokens";
import {
  authoritySpaceRange,
  collectionRecordRange,
  didToRecordKey,
  parseSpaceRecordUri,
  parseSpaceRef,
  rangeAfter,
  rangeBefore,
  recordKeyToDid,
  spaceHostAudience,
  spaceRecordRange,
} from "../src/lib/space/uri";
import { makeEnv } from "./helpers/env";

const SIGNING_KEY_HEX =
  "8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1";
const ROTATED_SIGNING_KEY_HEX =
  "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b";
const AUTHORITY_DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz" as DidString;
const OTHER_DID = "did:plc:z72i7hdynmk6r22z27h6tvur" as DidString;
const SPACE_A =
  `at:space/${AUTHORITY_DID}/com.example.forum/general` as SpaceRefString;
const SPACE_B =
  `at:space/${AUTHORITY_DID}/com.example.forum/other` as SpaceRefString;

const sharedEnvironmentPromise = makeEnv({
  PDS_DID: AUTHORITY_DID,
  PDS_HANDLE: "alice.myhost.com",
  PDS_HOSTNAME: "pds.myhost.com",
  REPO_SIGNING_KEY: SIGNING_KEY_HEX,
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("space URI, did<->rkey, and ASCII prefix range helpers", () => {
  it("parses space refs and record URIs, converts localhost did:web rkeys, and computes ASCII prefix ranges", () => {
    const parsedSpace = parseSpaceRef(SPACE_A);
    expect(parsedSpace.spaceDid).toBe(AUTHORITY_DID);
    expect(spaceHostAudience(AUTHORITY_DID)).toBe(`${AUTHORITY_DID}#atproto_pds`);
    expect(() => parseSpaceRef("at://did:plc:ewvi7nxzyoun6zhxrhs64oiz")).toThrow(
      InvalidSpaceUri,
    );

    const recordUri = `${SPACE_A}/${OTHER_DID}/com.example.post/3kbcq3p7ad401`;
    const parsedRecord = parseSpaceRecordUri(recordUri);
    expect(parsedRecord.authorDid).toBe(OTHER_DID);
    expect(parsedRecord.collection).toBe("com.example.post");
    expect(parsedRecord.rkey).toBe("3kbcq3p7ad401");
    expect(() => parseSpaceRecordUri(SPACE_A)).toThrow(InvalidSpaceUri);

    const localDid = "did:web:localhost%3A2583" as DidString;
    const rkey = didToRecordKey(localDid);
    expect(rkey).toBe("did:web:localhost:2583");
    expect(recordKeyToDid(rkey)).toBe(localDid);

    const recordRange = spaceRecordRange(SPACE_A);
    expect(recordRange).toEqual({
      gt: `${SPACE_A}/`,
      lt: `${SPACE_A}0`,
    });
    expect(recordUri > recordRange.gt && recordUri < recordRange.lt).toBe(true);
    expect(`${SPACE_A}2/${OTHER_DID}/com.example.post/a` < recordRange.lt).toBe(false);

    const colRange = collectionRecordRange(SPACE_A, OTHER_DID, "com.example.post");
    expect(colRange.gt).toBe(`${SPACE_A}/${OTHER_DID}/com.example.post/`);
    expect(colRange.lt).toBe(`${SPACE_A}/${OTHER_DID}/com.example.post0`);

    const authRange = authoritySpaceRange(AUTHORITY_DID);
    expect(SPACE_A > authRange.gt && SPACE_A < authRange.lt).toBe(true);
    expect(rangeAfter(recordRange, parsedRecord.uri).gt).toBe(recordUri);
    expect(rangeBefore(recordRange, parsedRecord.uri).lt).toBe(recordUri);
  });
});

describe("delegation tokens, space credentials, revocation, and client attestations", () => {
  beforeEach(() => {
    resetSafeClientCachesForTests();
    resetClientAttestationCachesForTests();
  });

  it("verifies delegation tokens, retries on key rotation, and consumes jti only after valid sig", async () => {
    const environment = await sharedEnvironmentPromise;
    const rotatedKey = await Secp256k1Keypair.import(ROTATED_SIGNING_KEY_HEX);
    const currentKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);

    const delegation = await mintDelegationToken(environment, SPACE_A);
    const parsed = parseSpaceToken("delegation", delegation);
    expect(parsed.payload.aud).toBe(`${AUTHORITY_DID}#atproto_pds`);
    expect(parsed.payload.exp - parsed.payload.iat).toBe(60);

    // Failed signature check must NOT burn the jti.
    await expect(
      verifyDelegationToken(environment, delegation, SPACE_A, {
        resolveSigningKey: async () => rotatedKey.did(),
      }),
    ).rejects.toThrow(InvalidDelegationToken);

    // Stale cached key followed by forceRefresh succeeds and consumes jti once.
    const verified = await verifyDelegationToken(environment, delegation, SPACE_A, {
      resolveSigningKey: async (_did, forceRefresh) =>
        forceRefresh ? currentKey.did() : rotatedKey.did(),
    });
    expect(verified.repo).toBe(AUTHORITY_DID);
    expect(verified.space).toBe(SPACE_A);

    // Replay of the exact delegation token is rejected.
    await expect(
      verifyDelegationToken(environment, delegation, SPACE_A, {
        resolveSigningKey: async () => currentKey.did(),
      }),
    ).rejects.toThrow(InvalidDelegationToken);

    // Wrong space ref is rejected.
    const freshDelegation = await mintDelegationToken(environment, SPACE_A);
    await expect(
      verifyDelegationToken(environment, freshDelegation, SPACE_B, {
        resolveSigningKey: async () => currentKey.did(),
      }),
    ).rejects.toThrow(InvalidDelegationToken);
  });

  it("enforces space credential verification and per-space chunked revocation", async () => {
    const environment = await sharedEnvironmentPromise;
    const authorityKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const credentialKey = await P256Keypair.create();

    const credential = await mintSpaceCredential(environment, {
      spaceRef: SPACE_A,
      credentialKey: credentialKey.did(),
    });
    const verified = await verifySpaceCredential(environment, credential, {
      resolveSigningKey: async () => authorityKey.did(),
    });
    expect(verified.space).toBe(SPACE_A);
    expect(verified.keyId).toBe(credentialKey.did());

    // Revoke in SPACE_B (different space) -> SPACE_A credential stays valid.
    await recordRevokedSpaceCredentials(environment, SPACE_B, [verified.jti]);
    expect(
      await isSpaceCredentialRevoked(environment, SPACE_A, verified.jti),
    ).toBe(false);

    // Chunked upsert (>26 rows) including verified.jti in SPACE_A triggers 401 CredentialRevoked.
    const bulkJtis = Array.from({ length: 35 }, (_, index) => `bulk-jti-${index}`);
    bulkJtis.push(verified.jti);
    await recordRevokedSpaceCredentials(environment, SPACE_A, bulkJtis);
    await expect(
      verifySpaceCredential(environment, credential, {
        resolveSigningKey: async () => authorityKey.did(),
      }),
    ).rejects.toThrow(CredentialRevoked);

    // Pruning with far-future clock removes expired revocations and replay nonces.
    const futureMs = Date.now() + 10_000_000;
    expect(
      await pruneExpiredRevokedSpaceCredentials(environment, futureMs),
    ).toBeGreaterThanOrEqual(36);
    expect(
      await consumeReplayNonce(
        environment,
        "space-delegation",
        OTHER_DID,
        "prune-jti",
        Date.now() + 1000,
      ),
    ).toBe(true);
    expect(
      await pruneExpiredReplayNonces(environment, futureMs),
    ).toBeGreaterThanOrEqual(1);
  });

  it("verifies client attestations, rejects HS256/wrong-typ/replay, and blocks cross-protocol replay in OAuth clients", async () => {
    const environment = await sharedEnvironmentPromise;
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = { ...(await exportJWK(publicKey)), kid: "attest-key-1" };
    const clientId = "https://app.example.com/client-metadata.json";
    const jwksUri = "https://app.example.com/jwks.json";
    const expectedAudience = spaceHostAudience(AUTHORITY_DID);

    let metadataFetches = 0;
    const mockFetch = (async (input: RequestInfo | URL) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.hostname === "cloudflare-dns.com") {
        return jsonResponse({
          Status: 0,
          Answer: url.searchParams.get("type") === "A"
            ? [{ type: 1, TTL: 120, data: "93.184.216.34" }]
            : [],
        });
      }
      if (url.href === clientId) {
        metadataFetches += 1;
        return jsonResponse({ client_id: clientId, jwks_uri: jwksUri });
      }
      if (url.href === jwksUri) {
        return jsonResponse({ keys: [publicJwk] });
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const now = Math.floor(Date.now() / 1000);
    const validAttestation = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: expectedAudience,
      iat: now,
      exp: now + 60,
      jti: `attest-${crypto.randomUUID()}`,
    })
      .setProtectedHeader({
        alg: "ES256",
        typ: CLIENT_ATTESTATION_TYP,
        kid: "attest-key-1",
      })
      .sign(privateKey);

    // Cross-protocol check: OAuth verifyClientAssertion MUST reject client attestation typ!
    const oauthCheck = await verifyClientAssertion(
      environment,
      clientId,
      expectedAudience,
      validAttestation,
      { keys: [publicJwk as JsonWebKey] },
    );
    expect(oauthCheck).toBeNull();

    // Valid client attestation succeeds and caches metadata/JWKS.
    const verified = await verifyClientAttestation(
      environment,
      validAttestation,
      expectedAudience,
      { fetchImplementation: mockFetch },
    );
    expect(verified.clientId).toBe(clientId);
    expect(metadataFetches).toBe(1);

    // Replay rejected as 400 InvalidClientAttestation.
    await expect(
      verifyClientAttestation(environment, validAttestation, expectedAudience, {
        fetchImplementation: mockFetch,
      }),
    ).rejects.toThrow(InvalidClientAttestation);

    // HS256 symmetric algorithm rejected.
    const hs256Token = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: expectedAudience,
      iat: now,
      exp: now + 60,
      jti: `hs256-${crypto.randomUUID()}`,
    })
      .setProtectedHeader({ alg: "HS256", typ: CLIENT_ATTESTATION_TYP })
      .sign(new TextEncoder().encode("super-secret-symmetric-key-32-bytes!"));
    await expect(
      verifyClientAttestation(environment, hs256Token, expectedAudience, {
        fetchImplementation: mockFetch,
      }),
    ).rejects.toThrow(InvalidClientAttestation);

    // Wrong typ rejected.
    const wrongTypToken = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: expectedAudience,
      iat: now,
      exp: now + 60,
      jti: `wrong-typ-${crypto.randomUUID()}`,
    })
      .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: "attest-key-1" })
      .sign(privateKey);
    await expect(
      verifyClientAttestation(environment, wrongTypToken, expectedAudience, {
        fetchImplementation: mockFetch,
      }),
    ).rejects.toThrow(InvalidClientAttestation);
  });
});

describe("space service auth", () => {
  it("supports dual-form aud, enforces exact lxm, rejects methodless/non-JWT tokens, and blocks replay", async () => {
    const environment = await sharedEnvironmentPromise;
    const signingKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const expectedLxm = "com.atproto.space.notifyRepoUpdate";
    const audiences = spaceServiceAuthAudiences(OTHER_DID);
    const endpoint = "https://remote.example.com/xrpc/com.atproto.space.notifyRepoUpdate";
    const resolveSigningKey = async () => signingKey.did();

    const bareHeader = await createSpaceServiceAuthHeader(environment, {
      audience: OTHER_DID,
      lxm: expectedLxm,
    });
    const bareRequest = new Request(endpoint, {
      method: "POST",
      headers: { authorization: bareHeader.authorization },
    });
    const verifiedBare = await verifySpaceServiceAuth(environment, bareRequest, {
      expectedLxm,
      acceptedAudiences: audiences,
      resolveSigningKey,
    });
    expect(verifiedBare.iss).toBe(AUTHORITY_DID);
    expect(verifiedBare.aud).toBe(OTHER_DID);

    // Replay of same service auth token fails with 401.
    await expect(
      verifySpaceServiceAuth(environment, bareRequest, { expectedLxm, acceptedAudiences: audiences, resolveSigningKey }),
    ).rejects.toMatchObject({ status: 401, code: "JwtReplayed" });

    // Service-qualified `did#atproto_pds` audience succeeds.
    const serviceHeader = await createSpaceServiceAuthHeader(environment, {
      audience: `${OTHER_DID}#atproto_pds`,
      lxm: expectedLxm,
    });
    const verifiedService = await verifySpaceServiceAuth(
      environment,
      new Request(endpoint, { method: "POST", headers: { authorization: serviceHeader.authorization } }),
      { expectedLxm, acceptedAudiences: audiences, resolveSigningKey },
    );
    expect(verifiedService.aud).toBe(`${OTHER_DID}#atproto_pds`);

    // Wrong lxm fails with 401.
    const wrongLxmHeader = await createSpaceServiceAuthHeader(environment, {
      audience: OTHER_DID,
      lxm: "com.atproto.space.otherMethod",
    });
    await expect(
      verifySpaceServiceAuth(
        environment,
        new Request(endpoint, { headers: { authorization: wrongLxmHeader.authorization } }),
        { expectedLxm, acceptedAudiences: audiences, resolveSigningKey },
      ),
    ).rejects.toMatchObject({ status: 401, code: "BadJwtLexiconMethod" });

    // Methodless JWT (no lxm) fails with 401.
    const now = Math.floor(Date.now() / 1000);
    const encJson = (obj: Record<string, unknown>) =>
      toBase64(new TextEncoder().encode(JSON.stringify(obj)), "base64url");
    const signingInput = `${encJson({ typ: "JWT", alg: "ES256K" })}.${encJson({
      iss: AUTHORITY_DID,
      aud: OTHER_DID,
      iat: now,
      exp: now + 60,
      jti: "no-lxm-jti",
    })}`;
    const sig = await signingKey.sign(new TextEncoder().encode(signingInput));
    await expect(
      verifySpaceServiceAuth(
        environment,
        new Request(endpoint, {
          headers: { authorization: `Bearer ${signingInput}.${toBase64(sig, "base64url")}` },
        }),
        { expectedLxm, acceptedAudiences: audiences, resolveSigningKey },
      ),
    ).rejects.toMatchObject({ status: 401, code: "BadJwtLexiconMethod" });
  });

  it("bounds delegation and attestation exp unconditionally, rejects mixed-case attestation typ in OAuth, and retains nonces across clock-skew pruning", async () => {
    const environment = await sharedEnvironmentPromise;
    const signingKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const resolveSigningKey = async () => signingKey.did();

    // Delegation token with lifetime > 300s must be rejected before burning jti.
    const longDelegation = await mintDelegationToken(environment, SPACE_A, { expiresInSeconds: 3600 });
    await expect(
      verifyDelegationToken(environment, longDelegation, SPACE_A, { resolveSigningKey }),
    ).rejects.toThrow(InvalidDelegationToken);

    // Service auth nonce must survive pruneExpiredReplayNonces during [exp, exp + 5s] skew window.
    const expectedLxm = "com.atproto.space.notifyRepoUpdate";
    const audiences = spaceServiceAuthAudiences(OTHER_DID);
    const shortHeader = await createSpaceServiceAuthHeader(environment, {
      audience: OTHER_DID,
      lxm: expectedLxm,
      expiresInSeconds: 2,
    });
    const shortRequest = new Request("https://remote.example.com/xrpc/com.atproto.space.notifyRepoUpdate", {
      headers: { authorization: shortHeader.authorization },
    });
    const verifiedShort = await verifySpaceServiceAuth(environment, shortRequest, {
      expectedLxm,
      acceptedAudiences: audiences,
      resolveSigningKey,
    });
    await pruneExpiredReplayNonces(environment, (verifiedShort.exp + 4) * 1000);
    await expect(
      verifySpaceServiceAuth(environment, shortRequest, {
        expectedLxm,
        acceptedAudiences: audiences,
        nowSeconds: verifiedShort.exp + 4,
        resolveSigningKey,
      }),
    ).rejects.toMatchObject({ status: 401, code: "JwtReplayed" });

    // Attestation omitting iat with far-future exp must be rejected; mixed-case typ blocked in OAuth.
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicJwk = { ...(await exportJWK(publicKey)), kid: "k-skew" };
    const clientId = "https://skew-app.example.com/client-metadata.json";
    const expectedAudience = spaceHostAudience(AUTHORITY_DID);
    const now = Math.floor(Date.now() / 1000);

    const unboundedAttestation = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: expectedAudience,
      exp: now + 86_400 * 365,
      jti: `unbounded-${crypto.randomUUID()}`,
    })
      .setProtectedHeader({ alg: "ES256", typ: CLIENT_ATTESTATION_TYP, kid: "k-skew" })
      .sign(privateKey);
    await expect(
      verifyClientAttestation(environment, unboundedAttestation, expectedAudience),
    ).rejects.toThrow(InvalidClientAttestation);

    const mixedCaseTypJwt = await new SignJWT({
      iss: clientId,
      sub: clientId,
      aud: expectedAudience,
      iat: now,
      exp: now + 60,
      jti: `mixed-${crypto.randomUUID()}`,
    })
      .setProtectedHeader({ alg: "ES256", typ: "ATPROTO-CLIENT-ATTESTATION+JWT", kid: "k-skew" })
      .sign(privateKey);
    expect(
      await verifyClientAssertion(environment, clientId, expectedAudience, mixedCaseTypJwt, {
        keys: [publicJwk as JsonWebKey],
      }),
    ).toBeNull();
  });
});
