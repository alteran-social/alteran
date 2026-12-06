import { afterAll, beforeAll, describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { P256Keypair } from '@atproto/crypto';
import { parseCid } from '@atproto/lex-data';
import {
  COMMIT_MAC_PROFILE,
  RECORD_MAC_PROFILE,
  createSpaceSigHeaders,
  encapsulate,
  formatMacRequest,
  readSpaceMetaStar,
  verifyRecordMac,
  verifyRepoStarFull,
} from '@atproto/space';
import { type AtUriString, type DidString, type SpaceRefString } from '@atproto/syntax';
import { type JWK, SignJWT } from 'jose';
import { sha256b64url } from '../src/lib/oauth/dpop';
import {
  type AstroTestServer,
  startAstroDev,
  stopAstroDev,
} from './helpers/astro-server';
import { makeDpopKey } from './helpers/oauth';

const runAppIntegrationTests = process.env.RUN_APP_TESTS === 'true';
const describeE2E = runAppIntegrationTests ? describe : describe.skip;

const TEST_SIGNING_KEY_HEX =
  '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
const TEST_KEM_KEY_HEX =
  '3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b';
const TEST_AUTHORITY_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
const TEST_HANDLE = 'space-e2e.alteran.test';
const TEST_PASSWORD = 'pwd';

let server: AstroTestServer | undefined;
let baseUrl = '';
let accessJwt = '';
let authorityDid = TEST_AUTHORITY_DID;

async function parseJson(response: Response): Promise<Record<string, unknown>> {
  const text = await response.text();
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

async function signHttpDpop(
  key: Awaited<ReturnType<typeof makeDpopKey>>,
  method: string,
  url: string,
  options?: { readonly nonce?: string; readonly accessToken?: string },
): Promise<string> {
  const claims: Record<string, unknown> = {
    htm: method,
    htu: url.split('#')[0],
    iat: Math.floor(Date.now() / 1000),
    jti: crypto.randomUUID(),
  };
  if (options?.nonce) claims.nonce = options.nonce;
  if (options?.accessToken) {
    claims.ath = await sha256b64url(options.accessToken);
  }
  return new SignJWT(claims)
    .setProtectedHeader({
      typ: 'dpop+jwt',
      alg: 'ES256',
      jwk: key.jwk as JWK,
    })
    .sign(key.privateKey);
}

async function fetchWithDpopRetry(
  key: Awaited<ReturnType<typeof makeDpopKey>>,
  url: string,
  init: RequestInit,
  accessToken?: string,
): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase();
  const buildHeaders = async (nonce?: string): Promise<Headers> => {
    const headers = new Headers(init.headers);
    headers.set(
      'dpop',
      await signHttpDpop(key, method, url, { nonce, accessToken }),
    );
    if (accessToken) {
      headers.set('authorization', `DPoP ${accessToken}`);
    }
    return headers;
  };

  const first = await fetch(url, { ...init, headers: await buildHeaders() });
  const nonce = first.headers.get('dpop-nonce');
  if ((first.status === 400 || first.status === 401) && nonce) {
    await first.arrayBuffer();
    return fetch(url, { ...init, headers: await buildHeaders(nonce) });
  }
  return first;
}

beforeAll(async () => {
  if (!runAppIntegrationTests) return;
  server = await startAstroDev({
    applyLocalMigrations: true,
    devVars: {
      ENVIRONMENT: 'development',
      PDS_DID: TEST_AUTHORITY_DID,
      PDS_HANDLE: TEST_HANDLE,
      PDS_HOSTNAME: 'localhost',
      USER_PASSWORD: TEST_PASSWORD,
      ACCESS_TOKEN: 'e2e-access-secret-0123456789abcdef',
      REFRESH_TOKEN: 'e2e-refresh-secret-0123456789abcdef',
      REFRESH_TOKEN_SECRET: 'e2e-refresh-jwt-secret-0123456789abcdef',
      SESSION_JWT_SECRET: 'e2e-session-jwt-secret-0123456789abcdef',
      REPO_SIGNING_KEY: TEST_SIGNING_KEY_HEX,
      REPO_KEM_KEY: TEST_KEM_KEY_HEX,
    },
  });
  baseUrl = server.url;

  const sessionResponse = await fetch(
    `${baseUrl}/xrpc/com.atproto.server.createSession`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ identifier: TEST_HANDLE, password: TEST_PASSWORD }),
    },
  );
  const sessionBody = await parseJson(sessionResponse);
  if (!sessionResponse.ok) {
    throw new Error(`createSession failed: ${JSON.stringify(sessionBody)}`);
  }
  accessJwt = String(sessionBody.accessJwt);
  authorityDid = String(sessionBody.did) as DidString;
});

afterAll(async () => {
  if (server) {
    await stopAstroDev(server);
  }
});

describeE2E('ATProto Spaces live Astro E2E flow', () => {
  it('runs space creation, OAuth space: flow, CRUD, credential exchange, MAC-verified sync, and STAR export/import', async () => {
    const bearerHeaders = {
      authorization: `Bearer ${accessJwt}`,
      'content-type': 'application/json',
    };

    // 1. Create a personal space and verify getSpace + cache headers.
    const createSpaceResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.createSpace`,
      {
        method: 'POST',
        headers: bearerHeaders,
        body: JSON.stringify({
          spaceType: 'com.example.forum',
          policy: { $type: 'com.atproto.personalspace.policy' },
        }),
      },
    );
    expect(createSpaceResponse.status).toBe(200);
    const createdSpace = await parseJson(createSpaceResponse);
    const spaceUri = String(createdSpace.space) as SpaceRefString;
    expect(spaceUri.startsWith(`at:space/${authorityDid}/com.example.forum/`)).toBe(true);

    const getSpaceResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.getSpace?space=${encodeURIComponent(spaceUri)}`,
      { headers: { authorization: `Bearer ${accessJwt}` } },
    );
    expect(getSpaceResponse.status).toBe(200);
    expect(getSpaceResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(getSpaceResponse.headers.get('vary')).toBe('Authorization');
    expect(await parseJson(getSpaceResponse)).toEqual({
      space: spaceUri,
      policy: { $type: 'com.atproto.personalspace.policy' },
    });

    // 2. Complete loopback OAuth flow with space: scope and verify DPoP CRUD.
    const dpopKey = await makeDpopKey();
    const spaceScope =
      'atproto space:com.example.forum?action=read&action=create&action=update&action=delete&collection=com.example.post';
    const clientId = `http://localhost?${new URLSearchParams({
      redirect_uri: 'http://127.0.0.1/callback',
      scope: spaceScope,
    })}`;
    const redirectUri = 'http://127.0.0.1:51999/callback';
    const codeVerifier = 'space-e2e-pkce-verifier-0123456789abcdef';

    const parResponse = await fetchWithDpopRetry(
      dpopKey,
      `${baseUrl}/oauth/par`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: clientId,
          response_type: 'code',
          redirect_uri: redirectUri,
          scope: spaceScope,
          state: 'e2e-state',
          code_challenge: await sha256b64url(codeVerifier),
          code_challenge_method: 'S256',
        }).toString(),
      },
    );
    expect(parResponse.status).toBe(201);
    const { request_uri: requestUri } = (await parseJson(parResponse)) as {
      readonly request_uri: string;
    };

    const consentHtml = await (
      await fetch(
        `${baseUrl}/oauth/consent?request_uri=${encodeURIComponent(requestUri)}`,
      )
    ).text();
    const csrf = consentHtml.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
    const consentResponse = await fetch(`${baseUrl}/oauth/consent`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        origin: baseUrl,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        request_uri: requestUri,
        client_id: clientId,
        csrf,
        password: TEST_PASSWORD,
        decision: 'allow',
      }).toString(),
    });
    expect(consentResponse.status).toBe(302);
    const authCode =
      new URL(consentResponse.headers.get('location') ?? '').searchParams.get('code') ?? '';
    expect(authCode.length).toBeGreaterThan(0);

    const tokenResponse = await fetchWithDpopRetry(
      dpopKey,
      `${baseUrl}/oauth/token`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'authorization_code',
          client_id: clientId,
          redirect_uri: redirectUri,
          code: authCode,
          code_verifier: codeVerifier,
        }).toString(),
      },
    );
    expect(tokenResponse.status).toBe(200);
    const oauthAccessToken = String((await parseJson(tokenResponse)).access_token);

    // 3. Space CRUD via OAuth DPoP token.
    const createRecordResponse = await fetchWithDpopRetry(
      dpopKey,
      `${baseUrl}/xrpc/com.atproto.space.createRecord`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          space: spaceUri,
          repo: authorityDid,
          collection: 'com.example.post',
          record: { $type: 'com.example.post', text: 'hello spaces' },
        }),
      },
      oauthAccessToken,
    );
    expect(createRecordResponse.status).toBe(200);
    const createdRecord = await parseJson(createRecordResponse);
    const recordUri = String(createdRecord.uri) as AtUriString;
    const recordCid = String(createdRecord.cid);
    const rkey = recordUri.split('/').pop() ?? '';

    // 4. Delegation token -> authorizeSpaceSync -> MAC-verified sync.
    const delegationResponse = await fetchWithDpopRetry(
      dpopKey,
      `${baseUrl}/xrpc/com.atproto.space.getDelegationToken?space=${encodeURIComponent(spaceUri)}`,
      { method: 'GET' },
      oauthAccessToken,
    );
    expect(delegationResponse.status).toBe(200);
    const delegationToken = String((await parseJson(delegationResponse)).token);

    const syncerKeypair = await P256Keypair.create({ exportable: true });
    const authorizeResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.authorizeSpaceSync`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          space: spaceUri,
          credentialKey: syncerKeypair.did(),
          delegationToken,
        }),
      },
    );
    expect(authorizeResponse.status).toBe(200);
    expect(authorizeResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(authorizeResponse.headers.get('vary')).toBe('Authorization');
    const { credential } = (await parseJson(authorizeResponse)) as {
      readonly credential: string;
    };

    const kemKeypair = await P256Keypair.import(TEST_KEM_KEY_HEX);
    const buildCredHeaders = async (
      profile: typeof COMMIT_MAC_PROFILE | typeof RECORD_MAC_PROFILE,
    ) => {
      const encapsulation = await encapsulate(kemKeypair.did() as DidString);
      const { headers: sigHeaders } = await createSpaceSigHeaders({
        authorization: `Atproto-Space-Credential ${credential}`,
        audience: authorityDid,
        keypair: syncerKeypair,
      });
      return {
        encapsulation,
        headers: {
          ...sigHeaders,
          'accept-signature': formatMacRequest(profile, encapsulation.keyShare),
        },
      };
    };

    const recordMac = await buildCredHeaders(RECORD_MAC_PROFILE);
    const getRecordResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.getRecord?space=${encodeURIComponent(spaceUri)}&repo=${encodeURIComponent(authorityDid)}&collection=com.example.post&rkey=${encodeURIComponent(rkey)}`,
      { headers: recordMac.headers },
    );
    expect(getRecordResponse.status).toBe(200);
    verifyRecordMac(recordUri, parseCid(recordCid), {
      ...recordMac.encapsulation,
      headers: getRecordResponse.headers,
    });

    const commitMac = await buildCredHeaders(COMMIT_MAC_PROFILE);
    const getRepoResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.getRepo?space=${encodeURIComponent(spaceUri)}&repo=${encodeURIComponent(authorityDid)}`,
      { headers: commitMac.headers },
    );
    expect(getRepoResponse.status).toBe(200);
    const repoArchiveBytes = new Uint8Array(await getRepoResponse.arrayBuffer());
    const verifiedRepo = await verifyRepoStarFull([repoArchiveBytes], {
      ...commitMac.encapsulation,
      headers: getRepoResponse.headers,
      space: spaceUri,
      repo: authorityDid,
    });
    expect(verifiedRepo.records).toHaveLength(1);

    // 5. Export space meta, clear repo, and round-trip STAR importSpaceMeta -> importRepo.
    const exportMetaResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.exportSpaceMeta?space=${encodeURIComponent(spaceUri)}`,
      { headers: { authorization: `Bearer ${accessJwt}` } },
    );
    expect(exportMetaResponse.status).toBe(200);
    const metaArchiveBytes = new Uint8Array(await exportMetaResponse.arrayBuffer());
    const parsedMeta = await readSpaceMetaStar([metaArchiveBytes]);
    expect(parsedMeta.space).toBe(spaceUri);

    const clearResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.clearRecords`,
      {
        method: 'POST',
        headers: bearerHeaders,
        body: JSON.stringify({ space: spaceUri, repo: authorityDid }),
      },
    );
    expect(clearResponse.status).toBe(200);

    const importMetaResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.importSpaceMeta`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${accessJwt}`,
          'content-type': 'application/vnd.dasl.star',
        },
        body: metaArchiveBytes,
      },
    );
    expect(importMetaResponse.status).toBe(200);

    const importRepoResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.importRepo`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${accessJwt}`,
          'content-type': 'application/vnd.dasl.star',
        },
        body: repoArchiveBytes,
      },
    );
    expect(importRepoResponse.status).toBe(200);

    const postImportRecordResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.getRecord?space=${encodeURIComponent(spaceUri)}&repo=${encodeURIComponent(authorityDid)}&collection=com.example.post&rkey=${encodeURIComponent(rkey)}`,
      { headers: { authorization: `Bearer ${accessJwt}` } },
    );
    expect(postImportRecordResponse.status).toBe(200);
    expect((await parseJson(postImportRecordResponse)).cid).toBe(recordCid);

    const deleteResponse = await fetch(
      `${baseUrl}/xrpc/com.atproto.space.deleteSpace`,
      {
        method: 'POST',
        headers: bearerHeaders,
        body: JSON.stringify({ space: spaceUri }),
      },
    );
    expect(deleteResponse.status).toBe(200);
  });
});
