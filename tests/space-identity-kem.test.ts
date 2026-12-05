import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { formatMultikey, P256Keypair, Secp256k1Keypair } from "@atproto/crypto";
import type { APIContext } from "astro";
import type { DurableObjectNamespace } from "@cloudflare/workers-types";
import type { Env } from "../src/env";
import { makeEnv } from "./helpers/env";
import { setAccountState } from "../src/db/dal";
import { getConfig, validateConfig } from "../src/lib/config";
import { buildDidDocument, buildDidWebDocumentUrl, isValidDidDocumentForService } from "../src/lib/did-document";
import { ServerMisconfigured } from "../src/lib/errors";
import { resolveEnvSecrets } from "../src/lib/secrets";
import { issueSessionTokens } from "../src/lib/session-tokens";
import { formatVerificationMethodMultikey, loadKemKeypair, loadSigningKeypair } from "../src/lib/space/keys";
import { GET as didJsonHandler } from "../src/entrypoints/well-known/did.json.ts";
import { GET as getRecommendedDidCredentials } from "../src/pages/xrpc/com.atproto.identity.getRecommendedDidCredentials";
import { POST as signPlcOperation } from "../src/pages/xrpc/com.atproto.identity.signPlcOperation";
import { POST as submitPlcOperation } from "../src/pages/xrpc/com.atproto.identity.submitPlcOperation";
import { GET as checkAccountStatus } from "../src/pages/xrpc/com.atproto.server.checkAccountStatus";
import { POST as catchallPost } from "../src/pages/xrpc/[...nsid]";
import { parseCommandArguments } from "../scripts/publish-kem-key";

const SIGNING_KEY_HEX = "8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1";
const KEM_KEY_HEX = "1f2e3d4c5b6a798807162534435261708f9ea0b1c2d3e4f5061728394a5b6c7d";
const OTHER_KEM_KEY_HEX = "2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70819";
const ROTATION_KEY_HEX = "3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b";
const PLC_DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz";
const ENCODED_PLC_DID = encodeURIComponent(PLC_DID);
const WEB_DID = "did:web:alice.example.com";
const HANDLE = "alice.example.com";
const PDS_HOST = "pds.example.com";
const PDS_ORIGIN = `https://${PDS_HOST}`;

function hexToBase64(hex: string): string {
  let binary = "";
  for (let index = 0; index < hex.length; index += 2) {
    binary += String.fromCharCode(parseInt(hex.slice(index, index + 2), 16));
  }
  return btoa(binary);
}

function makeApiContext(environment: Env, request: Request, extra: Record<string, unknown> = {}): APIContext {
  return { locals: { env: environment }, request, ...extra } as unknown as APIContext;
}

function jsonResponse(payload: unknown, contentType = "application/json"): Response {
  return new Response(JSON.stringify(payload), { headers: { "Content-Type": contentType } });
}

async function withMockedFetch<T>(mockFetch: typeof fetch, action: () => Promise<T>): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = mockFetch;
  try {
    return await action();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function rawPostRequest(path: string, accessToken: string, rawBody: string): Request {
  return new Request(`${PDS_ORIGIN}${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${accessToken}`, "content-type": "application/json" },
    body: rawBody,
  });
}

function jsonPostRequest(path: string, accessToken: string, body: unknown): Request {
  return rawPostRequest(path, accessToken, JSON.stringify(body));
}

async function makeIdentityEnvironment(overrides: Partial<Env> = {}): Promise<Env> {
  return makeEnv({
    PDS_DID: PLC_DID,
    PDS_HANDLE: HANDLE,
    PDS_HOSTNAME: PDS_HOST,
    REPO_SIGNING_KEY: SIGNING_KEY_HEX,
    REPO_KEM_KEY: KEM_KEY_HEX,
    PDS_PLC_ROTATION_KEY: ROTATION_KEY_HEX,
    ...overrides,
  });
}

describe("space key loaders and config wiring", () => {
  it("returns null when key secrets are unset or blank", async () => {
    const environment = await makeEnv({ REPO_SIGNING_KEY: undefined, REPO_KEM_KEY: "   " });
    expect(await loadSigningKeypair(environment)).toBeNull();
    expect(await loadKemKeypair(environment)).toBeNull();
  });

  it("imports hex, padded/unpadded base64, and SecretsStoreSecret KEM keys identically", async () => {
    const expected = await P256Keypair.import(KEM_KEY_HEX);
    const expectedMultikey = formatMultikey(expected.jwtAlg, expected.publicKeyBytes());
    const paddedBase64 = hexToBase64(KEM_KEY_HEX);
    const baseEnvironment = await makeEnv();

    for (const candidate of [KEM_KEY_HEX, paddedBase64, paddedBase64.replace(/=+$/, ""), { get: async () => KEM_KEY_HEX }]) {
      const loaded = await loadKemKeypair({ ...baseEnvironment, REPO_KEM_KEY: candidate });
      expect(loaded).not.toBeNull();
      if (loaded) {
        expect(loaded.did()).toBe(expected.did());
        expect(formatVerificationMethodMultikey(loaded)).toBe(expectedMultikey);
      }
    }
  });

  it("throws ServerMisconfigured on malformed REPO_KEM_KEY or REPO_SIGNING_KEY", async () => {
    const baseEnvironment = await makeEnv();
    for (const malformed of ["not-a-key", "abcd", "0".repeat(64), btoa("short")]) {
      await expect(loadKemKeypair({ ...baseEnvironment, REPO_KEM_KEY: malformed })).rejects.toThrow(ServerMisconfigured);
      await expect(loadSigningKeypair({ ...baseEnvironment, REPO_SIGNING_KEY: malformed })).rejects.toThrow(ServerMisconfigured);
    }
  });

  it("warns without failing startup when REPO_KEM_KEY is unset and exposes repoKemKey", async () => {
    const baseEnvironment = await makeEnv({ REPO_KEM_KEY: undefined });
    const validation = validateConfig(baseEnvironment);
    expect(validation.valid).toBe(true);
    expect(validation.warnings.some((warning) => warning.includes("REPO_KEM_KEY"))).toBe(true);

    const resolved = await resolveEnvSecrets({ ...baseEnvironment, REPO_KEM_KEY: { get: async () => KEM_KEY_HEX } });
    expect(resolved.REPO_KEM_KEY).toBe(KEM_KEY_HEX);
    expect(getConfig(resolved).repoKemKey).toBe(KEM_KEY_HEX);
  });
});

describe("unified DID document, /.well-known/did.json, and SSRF hardening", () => {
  it("publishes #atproto and #atproto_kem Multikey entries consistently and omits context when empty", async () => {
    const signingKeypair = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const emptyEnvironment = await makeEnv({ PDS_DID: WEB_DID, PDS_HANDLE: HANDLE, PDS_HOSTNAME: PDS_HOST });
    const emptyDocument = await buildDidDocument(emptyEnvironment, WEB_DID, HANDLE);
    expect(emptyDocument["@context"]).toEqual(["https://www.w3.org/ns/did/v1"]);
    expect(emptyDocument.verificationMethod).toEqual([]);

    const environment = await makeIdentityEnvironment({ PDS_DID: WEB_DID });
    const built = await buildDidDocument(environment, WEB_DID, HANDLE);
    const response = await didJsonHandler(makeApiContext(environment, new Request(`${PDS_ORIGIN}/.well-known/did.json`)));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual(built);
    expect(built["@context"]).toEqual(["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"]);
    expect(built.verificationMethod).toEqual([
      { id: `${WEB_DID}#atproto`, type: "Multikey", controller: WEB_DID, publicKeyMultibase: formatVerificationMethodMultikey(signingKeypair) },
      { id: `${WEB_DID}#atproto_kem`, type: "Multikey", controller: WEB_DID, publicKeyMultibase: formatVerificationMethodMultikey(kemKeypair) },
    ]);
  });

  it("blocks SSRF, URL injection, dot-segments, and 3xx redirects during DID validation", async () => {
    const environment = await makeIdentityEnvironment();
    const unsafeWebDids = [
      "did:web:user%40127.0.0.1", "did:web:example.com%3Ffoo", "did:web:example.com%23frag",
      "did:web:example.com%5Cadmin", "did:web:example.com:..:admin", "did:web:example.com:%2e%2e:admin",
      "did:web:example.com:.", "did:web:localhost", "did:web:127.0.0.1", "did:web:169.254.169.254",
      "did:web:metadata.internal", "did:web:printer.local", "did:web:alice.example.com%3A8443",
    ];
    let fetchCount = 0;
    await withMockedFetch(
      async () => {
        fetchCount += 1;
        return new Response(null, { status: 302, headers: { location: "https://127.0.0.1/" } });
      },
      async () => {
        for (const unsafeDid of unsafeWebDids) {
          expect(buildDidWebDocumentUrl(unsafeDid)).toBeNull();
          expect(await isValidDidDocumentForService(environment, unsafeDid)).toBe(false);
        }
        expect(fetchCount).toBe(0);
        expect(await isValidDidDocumentForService(environment, WEB_DID)).toBe(false);
        expect(await isValidDidDocumentForService(environment, PLC_DID)).toBe(false);
        expect(fetchCount).toBe(2);
      },
    );
  });
});

describe("PLC identity endpoints with #atproto_kem and prototype hardening", () => {
  it("includes atproto_kem in getRecommendedDidCredentials only when REPO_KEM_KEY is set", async () => {
    const signingKeypair = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const withKem = await makeIdentityEnvironment();
    const { accessJwt } = await issueSessionTokens(withKem, PLC_DID);
    const buildRequest = () =>
      new Request(`${PDS_ORIGIN}/xrpc/com.atproto.identity.getRecommendedDidCredentials`, {
        headers: { authorization: `Bearer ${accessJwt}` },
      });

    await withMockedFetch(
      async (input, init) => {
        expect(String(input)).toBe(`https://plc.directory/${ENCODED_PLC_DID}/data`);
        expect(init?.redirect).toBe("manual");
        return jsonResponse({ rotationKeys: ["did:key:zRot"] });
      },
      async () => {
        const present = await getRecommendedDidCredentials(makeApiContext(withKem, buildRequest()));
        expect(present.status).toBe(200);
        expect((await present.json() as { verificationMethods: unknown }).verificationMethods)
          .toEqual({ atproto: signingKeypair.did(), atproto_kem: kemKeypair.did() });

        const absent = await getRecommendedDidCredentials(
          makeApiContext({ ...withKem, REPO_KEM_KEY: undefined }, buildRequest()),
        );
        expect(absent.status).toBe(200);
        expect((await absent.json() as { verificationMethods: unknown }).verificationMethods)
          .toEqual({ atproto: signingKeypair.did() });
      },
    );
  });

  it("enforces signing/KEM keys and rejects prototype keys in signPlcOperation", async () => {
    const signingKeypair = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const otherKemKeypair = await P256Keypair.import(OTHER_KEM_KEY_HEX);
    const rotationKeypair = await Secp256k1Keypair.import(ROTATION_KEY_HEX);
    const environment = await makeIdentityEnvironment();
    const { accessJwt } = await issueSessionTokens(environment, PLC_DID);

    const baseData = {
      rotationKeys: [rotationKeypair.did()],
      verificationMethods: { atproto: signingKeypair.did() },
      alsoKnownAs: [`at://${HANDLE}`],
      services: { atproto_pds: { type: "AtprotoPersonalDataServer", endpoint: PDS_ORIGIN } },
    };
    const callSign = (targetEnvironment: Env, body: unknown) =>
      signPlcOperation(makeApiContext(targetEnvironment, jsonPostRequest("/xrpc/com.atproto.identity.signPlcOperation", accessJwt, body)));

    await withMockedFetch(
      async (input, init) => {
        expect(init?.redirect).toBe("manual");
        return String(input).endsWith("/log/last")
          ? jsonResponse({ type: "plc_operation", ...baseData, prev: null, sig: "existing" })
          : jsonResponse({ did: PLC_DID, ...baseData });
      },
      async () => {
        const filled = await callSign(environment, {});
        expect(filled.status).toBe(200);
        const signed = await filled.json() as { operation: { verificationMethods: Record<string, string> } };
        expect(signed.operation.verificationMethods.atproto_kem).toBe(kemKeypair.did());

        const rejections: readonly [Env, unknown, string][] = [
          [environment, { verificationMethods: { atproto: signingKeypair.did() } }, "IncorrectKemKey"],
          [environment, { verificationMethods: { atproto: signingKeypair.did(), atproto_kem: otherKemKeypair.did() } }, "IncorrectKemKey"],
          [{ ...environment, REPO_KEM_KEY: undefined }, { verificationMethods: { atproto: signingKeypair.did(), atproto_kem: otherKemKeypair.did() } }, "IncorrectKemKey"],
          [environment, { verificationMethods: { atproto: rotationKeypair.did(), atproto_kem: kemKeypair.did() } }, "InvalidRequest"],
        ];
        for (const [targetEnvironment, payload, expectedError] of rejections) {
          const response = await callSign(targetEnvironment, payload);
          expect(response.status).toBe(400);
          expect(await response.json()).toMatchObject({ error: expectedError });
        }

        const prototypeResponse = await signPlcOperation(
          makeApiContext(
            environment,
            rawPostRequest(
              "/xrpc/com.atproto.identity.signPlcOperation",
              accessJwt,
              `{"verificationMethods":{"__proto__":"bad","atproto":"${signingKeypair.did()}","atproto_kem":"${kemKeypair.did()}"}}`,
            ),
          ),
        );
        expect(prototypeResponse.status).toBe(400);
        expect(await prototypeResponse.json()).toMatchObject({ error: "InvalidRequest" });
      },
    );
  });

  it("validates PLC operations in submitPlcOperation, rejects prototype keys, and emits non-empty #identity", async () => {
    const signingKeypair = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const otherKemKeypair = await P256Keypair.import(OTHER_KEM_KEY_HEX);
    const rotationKeypair = await Secp256k1Keypair.import(ROTATION_KEY_HEX);
    const sequencerCalls: { url: string; body: unknown }[] = [];
    const mockSequencer = {
      idFromName: (name: string) => ({ toString: () => name }),
      get: () => ({
        fetch: async (url: string, init?: RequestInit) => {
          sequencerCalls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null });
          return new Response("ok");
        },
      }),
    } as unknown as DurableObjectNamespace;

    const environment = await makeIdentityEnvironment({ ALTERAN_SEQUENCER: mockSequencer });
    const { accessJwt } = await issueSessionTokens(environment, PLC_DID);
    const validOperation = {
      type: "plc_operation",
      rotationKeys: [rotationKeypair.did()],
      verificationMethods: { atproto: signingKeypair.did(), atproto_kem: kemKeypair.did() },
      alsoKnownAs: ["at://"],
      services: { atproto_pds: { type: "AtprotoPersonalDataServer", endpoint: PDS_ORIGIN } },
      prev: "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
      sig: "signed-payload",
    };

    const callSubmit = (targetEnvironment: Env, operation: unknown) =>
      submitPlcOperation(makeApiContext(targetEnvironment, jsonPostRequest("/xrpc/com.atproto.identity.submitPlcOperation", accessJwt, { operation })));

    let upstreamCalls = 0;
    await withMockedFetch(
      async (input, init) => {
        upstreamCalls += 1;
        expect(String(input)).toBe(`https://plc.directory/${ENCODED_PLC_DID}`);
        expect(init?.method).toBe("POST");
        expect(init?.redirect).toBe("manual");
        return new Response("ok", { status: 200 });
      },
      async () => {
        const rejections: readonly [Env, unknown, string][] = [
          [environment, { ...validOperation, verificationMethods: { atproto: signingKeypair.did() } }, "IncorrectKemKey"],
          [environment, { ...validOperation, verificationMethods: { atproto: signingKeypair.did(), atproto_kem: otherKemKeypair.did() } }, "IncorrectKemKey"],
          [{ ...environment, REPO_KEM_KEY: undefined }, validOperation, "IncorrectKemKey"],
          [environment, { ...validOperation, services: { atproto_pds: { type: "AtprotoPersonalDataServer", endpoint: "https://evil.example" } } }, "InvalidRequest"],
        ];
        for (const [targetEnvironment, candidateOperation, expectedError] of rejections) {
          const response = await callSubmit(targetEnvironment, candidateOperation);
          expect(response.status).toBe(400);
          expect(await response.json()).toMatchObject({ error: expectedError });
        }

        const prototypeResponse = await submitPlcOperation(
          makeApiContext(
            environment,
            rawPostRequest(
              "/xrpc/com.atproto.identity.submitPlcOperation",
              accessJwt,
              `{"operation":{"type":"plc_operation","rotationKeys":["${rotationKeypair.did()}"],"verificationMethods":{"constructor":"bad","atproto":"${signingKeypair.did()}","atproto_kem":"${kemKeypair.did()}"},"alsoKnownAs":[],"services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"${PDS_ORIGIN}"}},"prev":null,"sig":"ok"}}`,
            ),
          ),
        );
        expect(prototypeResponse.status).toBe(400);
        expect(await prototypeResponse.json()).toMatchObject({ error: "InvalidRequest" });
        expect(upstreamCalls).toBe(0);

        const accepted = await callSubmit(environment, validOperation);
        expect(accepted.status).toBe(200);
        expect(upstreamCalls).toBe(1);
        expect(sequencerCalls).toEqual([{ url: "https://sequencer/identity", body: { did: PLC_DID, handle: HANDLE } }]);
      },
    );
  });
});

describe("checkAccountStatus, reserveKemKey, and publish script", () => {
  it("evaluates activated and validDid strictly across did:plc, did:web, offline, and masked 500 paths", async () => {
    const signingKeypair = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const kemKeypair = await P256Keypair.import(KEM_KEY_HEX);
    const otherKemKeypair = await P256Keypair.import(OTHER_KEM_KEY_HEX);
    const rotationKeypair = await Secp256k1Keypair.import(ROTATION_KEY_HEX);
    const plcEnvironment = await makeIdentityEnvironment();
    const { accessJwt: plcToken } = await issueSessionTokens(plcEnvironment, PLC_DID);

    const checkStatus = (environment: Env, token: string) =>
      checkAccountStatus(makeApiContext(environment, new Request(`${PDS_ORIGIN}/xrpc/com.atproto.server.checkAccountStatus`, { headers: { authorization: `Bearer ${token}` } })));

    const validPlc = {
      did: PLC_DID,
      rotationKeys: [rotationKeypair.did()],
      verificationMethods: { atproto: signingKeypair.did(), atproto_kem: kemKeypair.did() },
      services: { atproto_pds: { type: "AtprotoPersonalDataServer", endpoint: PDS_ORIGIN } },
    };
    const plcCases: readonly [unknown, boolean][] = [
      [validPlc, true],
      [{ ...validPlc, rotationKeys: undefined }, false],
      [{ ...validPlc, services: { atproto_pds: { endpoint: PDS_ORIGIN } } }, false],
      [{ ...validPlc, verificationMethods: { atproto: signingKeypair.did() } }, false],
    ];
    for (const [plcPayload, expectedValid] of plcCases) {
      await withMockedFetch(async () => jsonResponse(plcPayload), async () => {
        const response = await checkStatus(plcEnvironment, plcToken);
        expect(response.status).toBe(200);
        expect(await response.json()).toMatchObject({ activated: true, validDid: expectedValid });
      });
    }

    await setAccountState(plcEnvironment, "did:example:test", { tag: "deactivated" });
    const offlineEnvironment = { ...plcEnvironment, PDS_DID: "did:example:test" };
    const { accessJwt: offlineToken } = await issueSessionTokens(offlineEnvironment, "did:example:test");
    const offlineResponse = await checkStatus(offlineEnvironment, offlineToken);
    expect(offlineResponse.status).toBe(200);
    expect(await offlineResponse.json()).toMatchObject({ active: false, activated: false, status: "deactivated", validDid: false });

    const webEnvironment = { ...plcEnvironment, PDS_DID: WEB_DID };
    const { accessJwt: webToken } = await issueSessionTokens(webEnvironment, WEB_DID);
    const matchingWebDocument = await buildDidDocument(webEnvironment, WEB_DID, HANDLE);
    const webCases: readonly [unknown, boolean][] = [
      [matchingWebDocument, true],
      [{ ...matchingWebDocument, verificationMethod: matchingWebDocument.verificationMethod.slice(0, 1) }, true],
      [
        {
          ...matchingWebDocument,
          verificationMethod: [
            matchingWebDocument.verificationMethod[0],
            { id: `${WEB_DID}#atproto_kem`, type: "Multikey", controller: WEB_DID, publicKeyMultibase: formatVerificationMethodMultikey(otherKemKeypair) },
          ],
        },
        false,
      ],
    ];
    for (const [document, expectedValid] of webCases) {
      await withMockedFetch(async () => jsonResponse(document, "application/did+json"), async () => {
        const response = await checkStatus(webEnvironment, webToken);
        expect(response.status).toBe(200);
        expect(await response.json()).toMatchObject({ activated: true, validDid: expectedValid });
      });
    }

    const brokenDatabase = {
      prepare: (sql: string) => {
        if (sql.includes("repo_root")) {
          throw new Error("secret-internal-sqlite-detail");
        }
        return plcEnvironment.ALTERAN_DB.prepare(sql);
      },
    } as unknown as Env["ALTERAN_DB"];
    const errorResponse = await checkStatus({ ...plcEnvironment, ALTERAN_DB: brokenDatabase }, plcToken);
    expect(errorResponse.status).toBe(500);
    expect(await errorResponse.json()).toEqual({ error: "InternalServerError", message: "Failed to check account status" });
  });

  it("returns 501 NotImplemented for com.atproto.server.reserveKemKey and parses CLI args", async () => {
    const environment = await makeEnv();
    const response = await catchallPost(
      makeApiContext(environment, new Request(`${PDS_ORIGIN}/xrpc/com.atproto.server.reserveKemKey`, { method: "POST" }), {
        params: { nsid: "com.atproto.server.reserveKemKey" },
      }),
    );
    expect(response.status).toBe(501);
    expect(await response.json()).toEqual({
      error: "NotImplemented",
      message: "com.atproto.server.reserveKemKey is intentionally unsupported by Alteran single-user PDS",
    });
    expect(parseCommandArguments(["--pds", "https://pds.example.com", "--identifier=alice.example.com", "--dry-run"]))
      .toEqual({ pds: "https://pds.example.com", identifier: "alice.example.com", "dry-run": true });
  });
});
