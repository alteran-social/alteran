import { existsSync, readFileSync } from "node:fs";
import { describe, it, expect } from "bun:test";
import { SignJWT } from "jose";
import { makeEnv } from "./helpers/env";
import { makeDpopKey, mockClientMetadata, signResourceDpop } from "./helpers/oauth";
import { createOAuthSession, storeRefreshToken } from "../src/db/account";
import type { Env } from "../src/env";
import { authenticateRequest } from "../src/lib/auth";
import {
  AuthScope,
  bearerAccessContext,
  canMakeRpcCall,
  isTransitionGenericBlockedRpc,
  oauthAccessContext,
} from "../src/lib/auth-scope";
import { proxyAppView } from "../src/lib/appview";
import { isProtectedMethod } from "../src/lib/appview/auth-policy";
import {
  appendVaryHeader,
  createCorsPreflightResponse,
  handleCorsMiddleware,
  mergeHeaderTokens,
} from "../src/lib/cors";
import { verifyJwt } from "../src/lib/jwt";
import { isLocalDebugAllowed } from "../src/lib/local-debug";
import {
  ResourceAuthError,
  verifyResourceRequest,
  verifyResourceRequestHybrid,
} from "../src/lib/oauth/resource";
import { savePar } from "../src/lib/oauth/store";
import { issueSessionTokens } from "../src/lib/session-tokens";
import { GET as debugSequencerGet } from "../src/pages/debug/sequencer";
import { GET as consentGet, POST as consentPost } from "../src/pages/oauth/consent";
import { GET as getServiceAuth } from "../src/pages/xrpc/com.atproto.server.getServiceAuth";

const TEST_DID = "did:example:test";
const OTHER_DID = "did:example:other";
const CLIENT_ID = "https://client.example/metadata";
const SIGNING_KEY = "8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1";
const EXPECTED_CONSENT_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
// The consent page also lets its form redirect to the client's redirect_uri.
const EXPECTED_CONSENT_PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://client.example; frame-ancestors 'none'";

function apiContext(environment: Env, request: Request) {
  return { locals: { env: environment }, request } as never;
}

async function issueOAuthAccessToken(
  environment: Env,
  subjectDid: string,
  key: Awaited<ReturnType<typeof makeDpopKey>>,
  scope: string,
): Promise<string> {
  const sessionId = crypto.randomUUID().replace(/-/g, "");
  const accessJti = crypto.randomUUID().replace(/-/g, "");
  const issued = await issueSessionTokens(environment, subjectDid, {
    accessScope: scope,
    clientId: CLIENT_ID,
    dpopJkt: key.jkt,
    oauthSessionId: sessionId,
    accessJti,
  });
  const shared = {
    did: subjectDid,
    clientId: CLIENT_ID,
    clientAuthMethod: "none" as const,
    dpopJkt: key.jkt,
    accessJti: String(issued.accessPayload.jti),
    expiresAt: issued.refreshExpiry,
  };
  await createOAuthSession(environment, {
    ...shared,
    id: sessionId,
    clientAuthKeyId: null,
    scope,
    currentRefreshTokenId: issued.refreshPayload.jti,
  });
  await storeRefreshToken(environment, {
    ...shared,
    id: issued.refreshPayload.jti,
    tokenKind: "oauth",
    oauthSessionId: sessionId,
    oauthScope: scope,
  });
  return issued.accessJwt;
}

function expectConsentSecurityHeaders(response: Response, csp: string = EXPECTED_CONSENT_CSP): void {
  expect(response.headers.get("X-Frame-Options")).toBe("DENY");
  expect(response.headers.get("Content-Security-Policy")).toBe(csp);
  expect(response.headers.get("Referrer-Policy")).toBe("same-origin");
}

describe("Phase 1 pre-Spaces security hardening", () => {
  describe("debug endpoint removal and gating", () => {
    it("removes unauthenticated R2 debug blob endpoint and legacy handlers/debug.ts", () => {
      expect(existsSync("src/pages/debug/blob/[...key].ts")).toBe(false);
      expect(existsSync("src/handlers/debug.ts")).toBe(false);
      expect(readFileSync("index.js", "utf8")).not.toContain("/debug/blob/[...key]");
    });

    it("disables debugRoutes and declares optional REPO_KEM_KEY secret in astro.config.mjs", () => {
      const astroConfig = readFileSync("astro.config.mjs", "utf8");
      expect(astroConfig).toContain("debugRoutes: false");
      expect(astroConfig).not.toContain("debugRoutes: true");
      expect(astroConfig).toMatch(/REPO_KEM_KEY:\s*envField\.string\(/);
    });

    it("gates /debug/sequencer behind non-production loopback checks in page handler and worker runtime", async () => {
      const runtimeSource = readFileSync("src/worker/runtime.ts", "utf8");
      expect(runtimeSource).toContain("isLocalDebugAllowed");
      expect(runtimeSource).toContain("createCorsPreflightResponse");

      const blockedConfigs = [
        { ENVIRONMENT: "production", PDS_HOSTNAME: "localhost" },
        { ENVIRONMENT: "staging" },
        { ENVIRONMENT: "development", PDS_HOSTNAME: "evil-localhost.example" },
        { ENVIRONMENT: "development", PDS_HOSTNAME: "127.evil.com" },
        {},
      ] as const;
      for (const config of blockedConfigs) {
        const environment = await makeEnv(config);
        const response = await debugSequencerGet(
          apiContext(environment, new Request("https://pds.example/debug/sequencer")),
        );
        expect(response.status).toBe(404);
      }

      const localDevEnv = await makeEnv({ ENVIRONMENT: "development", PDS_HOSTNAME: "127.0.0.1:4321" });
      // Allowed by local-debug guard; returns 503 because test env has no Sequencer DO bound.
      expect(
        (await debugSequencerGet(
          apiContext(localDevEnv, new Request("http://127.0.0.1:4321/debug/sequencer")),
        )).status,
      ).toBe(503);
      expect(isLocalDebugAllowed({ ENVIRONMENT: "development" } as Env)).toBe(false);
      expect(isLocalDebugAllowed({ ENVIRONMENT: "staging", PDS_HOSTNAME: "localhost" } as Env)).toBe(false);
      expect(isLocalDebugAllowed({ ENVIRONMENT: "development", PDS_HOSTNAME: "::1" } as Env)).toBe(true);
    });
  });

  describe("legacy JWT fallback removal and PDS_DID subject enforcement", () => {
    it("rejects forged legacy HS256 typ:JWT tokens signed with dev-access, dev-refresh, or REFRESH_TOKEN", async () => {
      const environment = await makeEnv({
        REFRESH_TOKEN: "configured-refresh-token",
        REFRESH_TOKEN_SECRET: "configured-refresh-secret",
      });
      const now = Math.floor(Date.now() / 1000);

      for (const secret of ["dev-access", "dev-refresh", "configured-refresh-token", "configured-refresh-secret"]) {
        const forgedToken = await new SignJWT({ sub: TEST_DID, scope: AuthScope.Access, t: "access" })
          .setProtectedHeader({ alg: "HS256", typ: "JWT" })
          .setIssuedAt(now)
          .setExpirationTime(now + 3600)
          .sign(new TextEncoder().encode(secret));

        expect(await verifyJwt(environment, forgedToken)).toBeNull();
        expect(
          await authenticateRequest(
            new Request("https://pds.example/xrpc/com.atproto.server.getSession", {
              headers: { authorization: `Bearer ${forgedToken}` },
            }),
            environment,
          ),
        ).toBeNull();
        await expect(
          verifyResourceRequestHybrid(
            environment,
            new Request("https://pds.example/xrpc/com.atproto.repo.createRecord", {
              method: "POST",
              headers: { authorization: `Bearer ${forgedToken}` },
            }),
          ),
        ).rejects.toBeInstanceOf(ResourceAuthError);
      }
    });

    it("rejects Bearer and OAuth DPoP tokens whose sub does not equal configured PDS_DID", async () => {
      const environment = await makeEnv({ PDS_DID: TEST_DID });
      const { accessJwt: mismatchedBearer } = await issueSessionTokens(environment, OTHER_DID, {
        accessScope: AuthScope.Access,
      });

      const bearerRequest = new Request("https://pds.example/xrpc/com.atproto.server.getSession", {
        headers: { authorization: `Bearer ${mismatchedBearer}` },
      });
      expect(await authenticateRequest(bearerRequest, environment)).toBeNull();
      await expect(verifyResourceRequest(environment, bearerRequest)).rejects.toMatchObject({ code: "invalid_token" });
      await expect(verifyResourceRequestHybrid(environment, bearerRequest)).rejects.toMatchObject({ code: "invalid_token" });

      const dpopKey = await makeDpopKey();
      const mismatchedOAuth = await issueOAuthAccessToken(environment, OTHER_DID, dpopKey, "atproto transition:generic");
      const dpopUrl = "https://pds.example/xrpc/com.atproto.repo.createRecord";
      const dpopProof = await signResourceDpop(environment, dpopKey, "POST", dpopUrl, mismatchedOAuth);
      const dpopRequest = new Request(dpopUrl, {
        method: "POST",
        headers: { authorization: `DPoP ${mismatchedOAuth}`, dpop: dpopProof },
      });
      await expect(verifyResourceRequest(environment, dpopRequest)).rejects.toMatchObject({ code: "invalid_token" });
      await expect(authenticateRequest(dpopRequest, environment)).rejects.toMatchObject({ code: "invalid_token" });
    });
  });

  describe("getServiceAuth, proxy, and scope protection for Spaces", () => {
    const spaceMethods = [
      "com.atproto.space.createSpace",
      "COM.ATPROTO.SPACE.notifyRepoUpdate",
      "com.atproto.space.notifyCredentialsRevoked",
      "com.atproto.memberspace.putMember",
      "Com.Atproto.MemberSpace.ListMembers",
      "com.atproto.managedspace.checkAccess",
      "COM.ATPROTO.MANAGEDSPACE.FutureMethod",
    ] as const;

    it("blocks all space, memberspace, and managedspace namespaces in protected method and scope policies", async () => {
      const environment = await makeEnv({ REPO_SIGNING_KEY: SIGNING_KEY });
      const genericOAuth = oauthAccessContext("atproto transition:generic", "active");
      const wildcardRpcOAuth = oauthAccessContext("atproto rpc:*?aud=did%3Aweb%3Aspace-host.example", "active");
      const privilegedAppPass = bearerAccessContext(AuthScope.AppPassPrivileged, "active");

      for (const method of spaceMethods) {
        expect(isProtectedMethod(method)).toBe(true);
        expect(isTransitionGenericBlockedRpc(method)).toBe(true);
        expect(canMakeRpcCall(genericOAuth, method, "did:web:space-host.example")).toBe(false);
        expect(canMakeRpcCall(wildcardRpcOAuth, method, "did:web:space-host.example")).toBe(false);
        expect(canMakeRpcCall(privilegedAppPass, method, "did:web:space-host.example")).toBe(false);

        const proxyResponse = await proxyAppView({
          env: environment,
          lxm: method,
          request: new Request(`https://pds.example/xrpc/${method}`),
          auth: {
            token: "full-token",
            claims: { sub: TEST_DID, scope: AuthScope.Access, t: "access" },
            access: bearerAccessContext(AuthScope.Access, "active"),
          },
        });
        expect(proxyResponse.status).toBe(400);
        expect(await proxyResponse.json()).toMatchObject({ error: "InvalidToken" });
      }
    });

    it("blocks space namespaces in getServiceAuth for full access and OAuth rpc:*", async () => {
      const environment = await makeEnv({ REPO_SIGNING_KEY: SIGNING_KEY });
      const { accessJwt: fullAccess } = await issueSessionTokens(environment, TEST_DID);
      const dpopKey = await makeDpopKey();
      const wildcardOAuth = await issueOAuthAccessToken(
        environment,
        TEST_DID,
        dpopKey,
        "atproto rpc:*?aud=did%3Aweb%3Aspace-host.example",
      );

      for (const method of spaceMethods) {
        const params = new URLSearchParams({ aud: "did:web:space-host.example", lxm: method });
        const requestUrl = `https://pds.example/xrpc/com.atproto.server.getServiceAuth?${params.toString()}`;

        const bearerResponse = await getServiceAuth(
          apiContext(environment, new Request(requestUrl, { headers: { authorization: `Bearer ${fullAccess}` } })),
        );
        expect(bearerResponse.status).toBe(401);

        const proof = await signResourceDpop(environment, dpopKey, "GET", requestUrl, wildcardOAuth);
        const oauthResponse = await getServiceAuth(
          apiContext(environment, new Request(requestUrl, {
            headers: { authorization: `DPoP ${wildcardOAuth}`, dpop: proof },
          })),
        );
        expect(oauthResponse.status).toBe(401);
      }
    });

    it("rejects self-targeting aud variants including PDS_DID, #atproto_pds, did:web hostname, and did:web handle", async () => {
      const environment = await makeEnv({
        REPO_SIGNING_KEY: SIGNING_KEY,
        PDS_DID: TEST_DID,
        PDS_HOSTNAME: "https://host.example:8443",
        PDS_HANDLE: "user.example",
      });
      const { accessJwt } = await issueSessionTokens(environment, TEST_DID);
      const selfAudiences = [
        TEST_DID,
        `${TEST_DID}#atproto_pds`,
        "did:web:host.example",
        "did:web:HOST.EXAMPLE#atproto_pds",
        "did:web:host.example%3A8443",
        "did:web:%68ost.example",
        "did:web:host%2eexample",
        "did:web:host.example.",
        "did:web:host.example.%3A8443#atproto_pds",
        "did:web:user.example",
        "did:web:user%2eexample.",
        "did:web:user.example#atproto_pds",
        "did:web:pds.example",
        "did:web:%70ds.example.",
      ];
      expect(isProtectedMethod(" com.atproto.space.createSpace ")).toBe(true);

      for (const audience of selfAudiences) {
        const params = new URLSearchParams({ aud: audience, lxm: "app.bsky.feed.getTimeline" });
        const response = await getServiceAuth(
          apiContext(
            environment,
            new Request(`https://pds.example/xrpc/com.atproto.server.getServiceAuth?${params.toString()}`, {
              headers: { authorization: `Bearer ${accessJwt}` },
            }),
          ),
        );
        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({ error: "InvalidRequest" });
      }
    });

    it("denies methodless service auth for non-full-access credentials while allowing full access", async () => {
      const environment = await makeEnv({ REPO_SIGNING_KEY: SIGNING_KEY });
      const requestUrl = "https://pds.example/xrpc/com.atproto.server.getServiceAuth?aud=did%3Aweb%3Aspace-host.example";

      for (const scope of [AuthScope.AppPass, AuthScope.AppPassPrivileged]) {
        const { accessJwt } = await issueSessionTokens(environment, TEST_DID, { accessScope: scope });
        const response = await getServiceAuth(
          apiContext(environment, new Request(requestUrl, { headers: { authorization: `Bearer ${accessJwt}` } })),
        );
        expect(response.status).toBe(403);
      }

      const dpopKey = await makeDpopKey();
      const oauth = await issueOAuthAccessToken(environment, TEST_DID, dpopKey, "atproto transition:generic");
      const proof = await signResourceDpop(environment, dpopKey, "GET", requestUrl, oauth);
      expect(
        (await getServiceAuth(
          apiContext(environment, new Request(requestUrl, { headers: { authorization: `DPoP ${oauth}`, dpop: proof } })),
        )).status,
      ).toBe(403);

      const { accessJwt: fullAccess } = await issueSessionTokens(environment, TEST_DID);
      expect(
        (await getServiceAuth(
          apiContext(environment, new Request(requestUrl, { headers: { authorization: `Bearer ${fullAccess}` } })),
        )).status,
      ).toBe(200);
    });
  });

  describe("CORS header merging, OAuth exemption, consent headers, and 500 masking", () => {
    it("merges and deduplicates Access-Control-Expose-Headers and Vary without clobbering Space MAC headers", async () => {
      const response = await handleCorsMiddleware(
        new Request("https://pds.example/xrpc/com.atproto.space.getRecord"),
        async () => {
          const headers = new Headers({
            "DPoP-Nonce": "nonce-123",
            "Atproto-Space-Record": 'uri="at:space/..."',
            "Signature-Input": "mac=...",
            "Signature": "mac=:abc=:",
            "Access-Control-Expose-Headers": "atproto-space-commit, signature-input, signature, Signature-Input",
            "Vary": "Accept-Signature, Accept-Encoding, accept-signature",
          });
          appendVaryHeader(headers, ["Accept-Signature"]);
          mergeHeaderTokens(headers, "Access-Control-Expose-Headers", ["atproto-space-record"]);
          return new Response("{}", { headers });
        },
      );

      expect(response.headers.get("Access-Control-Allow-Origin")).toBe("*");
      const exposed = (response.headers.get("Access-Control-Expose-Headers") ?? "")
        .split(",")
        .map((item) => item.trim().toLowerCase());
      for (const name of ["atproto-space-commit", "atproto-space-record", "signature-input", "signature", "dpop-nonce"]) {
        expect(exposed).toContain(name);
      }
      expect(new Set(exposed).size).toBe(exposed.length);

      const vary = (response.headers.get("Vary") ?? "").split(",").map((item) => item.trim().toLowerCase());
      expect(vary).toEqual(["accept-signature", "accept-encoding"]);
    });

    it("exempts /oauth/authorize and /oauth/consent from wildcard CORS on GET, POST, and OPTIONS", async () => {
      for (const path of [
        "/oauth/authorize",
        "/oauth/consent",
        "/OAUTH/CONSENT",
        "/oauth/%63onsent",
        "/oauth/%61uthorize",
        "//oauth/consent",
        "/oauth//consent",
      ]) {
        const preflight = createCorsPreflightResponse(
          new Request(`https://pds.example${path}`, { method: "OPTIONS" }),
        );
        expect(preflight.status).toBe(204);
        expect(preflight.headers.get("Access-Control-Allow-Origin")).toBeNull();
        expect(preflight.headers.get("Access-Control-Allow-Headers")).toBeNull();

        const handled = await handleCorsMiddleware(
          new Request(`https://pds.example${path}`, { method: "GET" }),
          async () => new Response("ok"),
        );
        expect(handled.headers.get("Access-Control-Allow-Origin")).toBeNull();
      }
    });

    it("explicitly lists Space and auth headers on OPTIONS preflight", () => {
      const preflight = createCorsPreflightResponse(
        new Request("https://pds.example/xrpc/com.atproto.space.getRepo", { method: "OPTIONS" }),
      );
      expect(preflight.status).toBe(204);
      const allowHeaders = preflight.headers.get("Access-Control-Allow-Headers") ?? "";
      for (const header of [
        "Authorization",
        "DPoP",
        "Accept-Signature",
        "Signature",
        "Signature-Input",
        "Atproto-Space-Audience",
        "Content-Type",
      ]) {
        expect(allowHeaders).toContain(header);
      }
      expect(allowHeaders).not.toContain("*");
    });

    it("returns a generic 500 message instead of leaking internal error details", async () => {
      let capturedError: unknown = null;
      const response = await handleCorsMiddleware(
        new Request("https://pds.example/xrpc/com.atproto.repo.getRecord"),
        async () => {
          throw new Error("D1_ERROR: secret_table constraint failed at /internal/path");
        },
        (error) => {
          capturedError = error;
        },
      );

      expect(response.status).toBe(500);
      expect(capturedError).toBeInstanceOf(Error);
      expect(await response.json()).toEqual({ error: "InternalError", message: "Internal server error" });
    });

    it("sets X-Frame-Options, CSP, and Referrer-Policy on all /oauth/consent GET and POST responses", async () => {
      const restore = mockClientMetadata(CLIENT_ID);
      try {
        const environment = await makeEnv();
        await savePar(environment, "sec123", {
          client_id: CLIENT_ID,
          redirect_uri: "https://client.example/callback",
          code_challenge: "challenge",
          code_challenge_method: "S256",
          scope: "atproto",
          state: "state123",
          dpopJkt: "jkt123",
          clientAuthMethod: "none",
          clientAuthKeyId: null,
          createdAt: Math.floor(Date.now() / 1000),
          expiresAt: Math.floor(Date.now() / 1000) + 300,
        });

        const requestUri = "urn:ietf:params:oauth:request_uri:sec123";
        const getResponse = await consentGet(
          apiContext(environment, new Request(`https://pds.example/oauth/consent?request_uri=${encodeURIComponent(requestUri)}`)),
        );
        expect(getResponse.status).toBe(200);
        expectConsentSecurityHeaders(getResponse, EXPECTED_CONSENT_PAGE_CSP);

        const csrf = (await getResponse.text()).match(/name="csrf" value="([^"]+)"/)?.[1] ?? "";
        const badOriginResponse = await consentPost(
          apiContext(environment, new Request("https://pds.example/oauth/consent", {
            method: "POST",
            headers: { origin: "https://attacker.example", "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ request_uri: requestUri, client_id: CLIENT_ID, csrf, decision: "allow", password: "pwd" }).toString(),
          })),
        );
        expect(badOriginResponse.status).toBe(403);
        expectConsentSecurityHeaders(badOriginResponse);

        const denyRedirectResponse = await consentPost(
          apiContext(environment, new Request("https://pds.example/oauth/consent", {
            method: "POST",
            headers: { origin: "https://pds.example", "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ request_uri: requestUri, client_id: CLIENT_ID, csrf, decision: "deny" }).toString(),
          })),
        );
        expect(denyRedirectResponse.status).toBe(302);
        expectConsentSecurityHeaders(denyRedirectResponse);
      } finally {
        restore();
      }
    });
  });
});
