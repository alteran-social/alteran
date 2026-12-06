import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { P256Keypair, Secp256k1Keypair } from "@atproto/crypto";
import { createSpaceSigHeaders } from "@atproto/space";
import type { DidString, SpaceRefString } from "@atproto/syntax";
import { createOAuthSession } from "../src/db/account";
import { setAccountState } from "../src/db/dal";
import type { Env } from "../src/env";
import { AuthScope } from "../src/lib/auth-scope";
import { InvalidToken, XRPCError } from "../src/lib/errors";
import { issueSessionTokens } from "../src/lib/session-tokens";
import {
  AccountDeactivated,
  AccountTakedown,
  BadSpaceAudience,
  InvalidCredential,
  RepoDeactivated,
  RepoNotFound,
  RepoSuspended,
  RepoTakendown,
  SpaceNotFound,
  spaceErrorResponse,
} from "../src/lib/space/errors";
import {
  assertActiveSpaceHost,
  assertSpaceHost,
  assertSpaceRepoAvailability,
  authenticateSpaceCredentialOnly,
  authenticateSpaceRead,
  authenticateSpaceWriteOrManage,
} from "../src/lib/space/http-auth";
import { mintSpaceCredential } from "../src/lib/space/tokens";
import { makeEnv } from "./helpers/env";
import { makeDpopKey, signResourceDpop } from "./helpers/oauth";

const SIGNING_KEY_HEX =
  "8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1";
const AUTHORITY_DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz" as DidString;
const OTHER_DID = "did:plc:z72i7hdynmk6r22z27h6tvur" as DidString;
const SPACE_A =
  `at:space/${AUTHORITY_DID}/com.example.forum/general` as SpaceRefString;
const SPACE_B =
  `at:space/${AUTHORITY_DID}/com.example.forum/other` as SpaceRefString;

describe("space HTTP auth, app-password rejection, and host/repo availability", () => {
  it("rejects app passwords, enforces OAuth space scopes, and checks space credential audience and space", async () => {
    const environment: Env = await makeEnv({
      PDS_DID: AUTHORITY_DID,
      PDS_HANDLE: "alice.myhost.com",
      PDS_HOSTNAME: "pds.myhost.com",
      REPO_SIGNING_KEY: SIGNING_KEY_HEX,
    });
    await setAccountState(environment, AUTHORITY_DID, { tag: "active" });

    const authorityKey = await Secp256k1Keypair.import(SIGNING_KEY_HEX);
    const url = "https://pds.myhost.com/xrpc/com.atproto.space.getRepo";

    // App passwords (regular & privileged) MUST be rejected with 401!
    const { accessJwt: appPassJwt } = await issueSessionTokens(
      environment,
      AUTHORITY_DID,
      { accessScope: AuthScope.AppPass },
    );
    const { accessJwt: privAppPassJwt } = await issueSessionTokens(
      environment,
      AUTHORITY_DID,
      { accessScope: AuthScope.AppPassPrivileged },
    );
    for (const token of [appPassJwt, privAppPassJwt]) {
      const request = new Request(url, {
        headers: { authorization: `Bearer ${token}` },
      });
      await expect(
        authenticateSpaceRead(request, environment, {
          spaceRef: SPACE_A,
          repoDid: AUTHORITY_DID,
        }),
      ).rejects.toThrow(InvalidToken);
      await expect(
        authenticateSpaceWriteOrManage(request, environment),
      ).rejects.toThrow(InvalidToken);
    }

    // Legacy full-access Bearer succeeds for own repo, returns 400 RepoNotFound for another repo.
    const { accessJwt } = await issueSessionTokens(environment, AUTHORITY_DID);
    const fullRequest = new Request(url, {
      headers: { authorization: `Bearer ${accessJwt}` },
    });
    const selfRead = await authenticateSpaceRead(fullRequest, environment, {
      spaceRef: SPACE_A,
      repoDid: AUTHORITY_DID,
    });
    expect(selfRead.tag).toBe("legacyFull");
    await expect(
      authenticateSpaceRead(fullRequest, environment, {
        spaceRef: SPACE_A,
        repoDid: OTHER_DID,
      }),
    ).rejects.toThrow(RepoNotFound);

    // OAuth DPoP token with transition:generic MUST be rejected (403 ScopeMissingError).
    const dpopKey = await makeDpopKey();
    const clientId = "https://app.example.com/client-metadata.json";
    const genericSessionId = crypto.randomUUID();
    const genericJti = crypto.randomUUID();
    const nowSec = Math.floor(Date.now() / 1000);
    await createOAuthSession(environment, {
      id: genericSessionId,
      did: AUTHORITY_DID,
      clientId,
      clientAuthMethod: "none",
      dpopJkt: dpopKey.jkt,
      scope: "atproto transition:generic",
      currentRefreshTokenId: "ref-1",
      accessJti: genericJti,
      expiresAt: nowSec + 3600,
    });
    const { accessJwt: genericAccess } = await issueSessionTokens(
      environment,
      AUTHORITY_DID,
      {
        accessScope: "atproto transition:generic",
        accessJti: genericJti,
        oauthSessionId: genericSessionId,
        clientId,
        dpopJkt: dpopKey.jkt,
      },
    );
    const genericProof = await signResourceDpop(
      environment,
      dpopKey,
      "GET",
      url,
      genericAccess,
    );
    await expect(
      authenticateSpaceRead(
        new Request(url, {
          headers: {
            authorization: `DPoP ${genericAccess}`,
            dpop: genericProof,
          },
        }),
        environment,
        { spaceRef: SPACE_A, repoDid: AUTHORITY_DID },
      ),
    ).rejects.toMatchObject({ status: 403, code: "ScopeMissingError" });

    // OAuth DPoP token with explicit space read_self scope succeeds.
    const spaceSessionId = crypto.randomUUID();
    const spaceJti = crypto.randomUUID();
    const spaceScope =
      `atproto space:com.example.forum?authority=${AUTHORITY_DID}&skey=general&action=read_self`;
    await createOAuthSession(environment, {
      id: spaceSessionId,
      did: AUTHORITY_DID,
      clientId,
      clientAuthMethod: "none",
      dpopJkt: dpopKey.jkt,
      scope: spaceScope,
      currentRefreshTokenId: "ref-2",
      accessJti: spaceJti,
      expiresAt: nowSec + 3600,
    });
    const { accessJwt: spaceAccess } = await issueSessionTokens(
      environment,
      AUTHORITY_DID,
      {
        accessScope: spaceScope,
        accessJti: spaceJti,
        oauthSessionId: spaceSessionId,
        clientId,
        dpopJkt: dpopKey.jkt,
      },
    );
    const spaceProof = await signResourceDpop(
      environment,
      dpopKey,
      "GET",
      url,
      spaceAccess,
    );
    const oauthRead = await authenticateSpaceRead(
      new Request(url, {
        headers: {
          authorization: `DPoP ${spaceAccess}`,
          dpop: spaceProof,
        },
      }),
      environment,
      { spaceRef: SPACE_A, repoDid: AUTHORITY_DID },
    );
    expect(oauthRead.tag).toBe("oauth");

    // Space credential checks: wrong audience -> 401 BadSpaceAudience, wrong space -> 400 InvalidCredential.
    const credentialKey = await P256Keypair.create();
    const credential = await mintSpaceCredential(environment, {
      spaceRef: SPACE_A,
      credentialKey: credentialKey.did(),
    });
    const signedForOtherAudience = await createSpaceSigHeaders({
      authorization: `Atproto-Space-Credential ${credential}`,
      audience: OTHER_DID,
      keypair: credentialKey,
    });
    await expect(
      authenticateSpaceCredentialOnly(
        new Request(url, { headers: signedForOtherAudience.headers }),
        environment,
        SPACE_A,
        { resolveSigningKey: async () => authorityKey.did() },
      ),
    ).rejects.toThrow(BadSpaceAudience);

    const signedForAuthority = await createSpaceSigHeaders({
      authorization: `Atproto-Space-Credential ${credential}`,
      audience: AUTHORITY_DID,
      keypair: credentialKey,
    });
    await expect(
      authenticateSpaceCredentialOnly(
        new Request(url, { headers: signedForAuthority.headers }),
        environment,
        SPACE_B,
        { resolveSigningKey: async () => authorityKey.did() },
      ),
    ).rejects.toThrow(InvalidCredential);

    // Account status enforcement on writes, host assertions, and owner export bypass.
    await setAccountState(environment, AUTHORITY_DID, { tag: "deactivated" });
    await expect(
      authenticateSpaceWriteOrManage(fullRequest, environment),
    ).rejects.toThrow(AccountDeactivated);
    await expect(assertActiveSpaceHost(environment, SPACE_A)).rejects.toThrow(
      RepoDeactivated,
    );
    await expect(
      assertSpaceRepoAvailability(environment, AUTHORITY_DID, { isOwner: false }),
    ).rejects.toThrow(RepoDeactivated);
    await expect(
      assertSpaceRepoAvailability(environment, AUTHORITY_DID, { isOwner: true }),
    ).resolves.toBeUndefined();

    await setAccountState(environment, AUTHORITY_DID, { tag: "takendown" });
    await expect(
      authenticateSpaceWriteOrManage(fullRequest, environment),
    ).rejects.toThrow(AccountTakedown);
    await expect(assertActiveSpaceHost(environment, SPACE_A)).rejects.toThrow(
      RepoTakendown,
    );
    const { accessJwt: takendownJwt } = await issueSessionTokens(
      environment,
      AUTHORITY_DID,
      { accessScope: AuthScope.Takendown },
    );
    const takendownRequest = new Request(url, {
      headers: { authorization: `Bearer ${takendownJwt}` },
    });
    await expect(
      authenticateSpaceRead(takendownRequest, environment, {
        spaceRef: SPACE_A,
        repoDid: AUTHORITY_DID,
      }),
    ).rejects.toThrow(AccountTakedown);
    const allowedExport = await authenticateSpaceRead(
      takendownRequest,
      environment,
      { spaceRef: SPACE_A, repoDid: AUTHORITY_DID, allowTakendown: true },
    );
    expect(allowedExport.tag).toBe("legacyFull");

    await setAccountState(environment, AUTHORITY_DID, { tag: "suspended" });
    await expect(
      authenticateSpaceWriteOrManage(fullRequest, environment),
    ).rejects.toThrow(AccountTakedown);
    await expect(
      assertSpaceRepoAvailability(environment, AUTHORITY_DID, { isOwner: false }),
    ).rejects.toThrow(RepoSuspended);

    await expect(
      assertSpaceHost(
        environment,
        `at:space/${OTHER_DID}/com.example.forum/general` as SpaceRefString,
      ),
    ).rejects.toThrow(SpaceNotFound);

    // spaceErrorResponse preserves XRPC codes and masks unexpected internal errors.
    const xrpcResp = spaceErrorResponse(
      new XRPCError("BadSpaceAudience", "mismatch", 401),
      "req-1",
    );
    expect(xrpcResp.status).toBe(401);
    expect(xrpcResp.headers.get("X-Request-ID")).toBe("req-1");
    expect(await xrpcResp.json()).toEqual({
      error: "BadSpaceAudience",
      message: "mismatch",
    });

    const maskedResp = spaceErrorResponse(new Error("secret db detail"));
    expect(maskedResp.status).toBe(500);
    expect(await maskedResp.json()).toEqual({
      error: "InternalServerError",
      message: "Internal server error",
    });
  });
});
