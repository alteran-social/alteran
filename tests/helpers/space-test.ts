import { P256Keypair, Secp256k1Keypair } from '@atproto/crypto';
import { ui8Concat } from '@atproto/lex-data';
import { RepoCommit, serializeRecord, writeRepoStar } from '@atproto/space';
import { type DidString, SpaceRef, type SpaceRefString } from '@atproto/syntax';
import { createOAuthSession, storeRefreshToken } from '../../src/db/account';
import { setAccountState } from '../../src/db/dal';
import type { Env } from '../../src/env';
import { issueSessionTokens } from '../../src/lib/session-tokens';
import { makeEnv } from './env';
import { makeDpopKey, signResourceDpop } from './oauth';

export const SPACE_TEST_SIGNING_KEY_HEX =
  '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
export const SPACE_TEST_KEM_KEY_HEX =
  '1f2e3d4c5b6a79887766554433221100fedcba98765432100123456789abcdef';
export const SPACE_TEST_USER_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
export const SPACE_TEST_REMOTE_DID = 'did:plc:remotetestauth2345672345' as DidString;
export const SPACE_TEST_BASE_URL = 'https://pds.myhost.com';

export async function makeSpaceTestEnv(
  overrides: Record<string, string> = {},
): Promise<{
  readonly env: Env;
  readonly kemPublicDidKey: DidString;
  readonly signingKeyDidKey: string;
}> {
  const kemKeypair = await P256Keypair.import(SPACE_TEST_KEM_KEY_HEX);
  const signingKeypair = await Secp256k1Keypair.import(SPACE_TEST_SIGNING_KEY_HEX);
  const env = await makeEnv({
    PDS_DID: SPACE_TEST_USER_DID,
    PDS_HANDLE: 'alice.myhost.com',
    PDS_HOSTNAME: 'pds.myhost.com',
    REPO_SIGNING_KEY: SPACE_TEST_SIGNING_KEY_HEX,
    REPO_KEM_KEY: SPACE_TEST_KEM_KEY_HEX,
    ...overrides,
  });
  await setAccountState(env, SPACE_TEST_USER_DID, { tag: 'active' });
  return {
    env,
    kemPublicDidKey: kemKeypair.did() as DidString,
    signingKeyDidKey: signingKeypair.did(),
  };
}

export async function seedHostedSpace(
  env: Env,
  spaceUri: SpaceRefString,
  policy: Record<string, unknown> = { $type: 'com.atproto.personalspace.policy' },
): Promise<void> {
  const parsed = SpaceRef.parse(spaceUri);
  await env.ALTERAN_DB.batch([
    env.ALTERAN_DB.prepare(
      'INSERT OR REPLACE INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
    ).bind(spaceUri, parsed.spaceType, new Date().toISOString()),
    env.ALTERAN_DB.prepare(
      'INSERT OR REPLACE INTO space_policy (uri, policy_json) VALUES (?, ?)',
    ).bind(spaceUri, JSON.stringify(policy)),
    env.ALTERAN_DB.prepare(
      'INSERT OR REPLACE INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, NULL, NULL, NULL)',
    ).bind(spaceUri),
  ]);
}

export async function bearerHeaders(
  env: Env,
  did: DidString = SPACE_TEST_USER_DID,
): Promise<Record<string, string>> {
  const { accessJwt } = await issueSessionTokens(env, did);
  return { authorization: `Bearer ${accessJwt}` };
}

export async function oauthSpaceHeaders(
  env: Env,
  scope: string,
  method: string,
  url: string,
): Promise<Record<string, string>> {
  const key = await makeDpopKey();
  const sessionId = crypto.randomUUID().replace(/-/g, '');
  const accessJti = crypto.randomUUID().replace(/-/g, '');
  const { accessJwt, refreshPayload, refreshExpiry, accessPayload } =
    await issueSessionTokens(env, SPACE_TEST_USER_DID, {
      accessScope: scope,
      clientId: 'https://app.example.com/client-metadata.json',
      dpopJkt: key.jkt,
      oauthSessionId: sessionId,
      accessJti,
    });
  await createOAuthSession(env, {
    id: sessionId,
    did: SPACE_TEST_USER_DID,
    clientId: 'https://app.example.com/client-metadata.json',
    clientAuthMethod: 'none',
    clientAuthKeyId: null,
    dpopJkt: key.jkt,
    scope,
    currentRefreshTokenId: refreshPayload.jti,
    accessJti: String(accessPayload.jti),
    expiresAt: refreshExpiry,
  });
  await storeRefreshToken(env, {
    id: refreshPayload.jti,
    did: SPACE_TEST_USER_DID,
    expiresAt: refreshExpiry,
    tokenKind: 'oauth',
    oauthSessionId: sessionId,
    clientId: 'https://app.example.com/client-metadata.json',
    clientAuthMethod: 'none',
    dpopJkt: key.jkt,
    oauthScope: scope,
    accessJti: String(accessPayload.jti),
  });
  return {
    authorization: `DPoP ${accessJwt}`,
    dpop: await signResourceDpop(env, key, method, url, accessJwt),
  };
}

export function makePostContext(
  env: Env,
  path: string,
  body: unknown,
  headers: Record<string, string>,
) {
  const request = new Request(`${SPACE_TEST_BASE_URL}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
  // Supply a no-op cfContext.waitUntil so remote notification background fetches
  // never block unit tests or leak unhandled background work.
  const cfContext = {
    waitUntil: (_promise: Promise<unknown>) => {},
    passThroughOnException: () => {},
  };
  return { locals: { env, cfContext }, request, url: new URL(request.url) } as any;
}

export function makeGetContext(
  env: Env,
  pathWithQuery: string,
  headers: Record<string, string>,
  signal?: AbortSignal,
) {
  const request = new Request(`${SPACE_TEST_BASE_URL}${pathWithQuery}`, {
    method: 'GET',
    headers,
    signal,
  });
  return { locals: { env }, request, url: new URL(request.url) } as any;
}

export function callSpacePost(
  route: { readonly POST: (context: any) => Promise<Response> },
  env: Env,
  path: string,
  body: unknown,
  headers: Record<string, string>,
): Promise<Response> {
  return route.POST(makePostContext(env, path, body, headers));
}

export function callSpaceGet(
  route: { readonly GET: (context: any) => Promise<Response> },
  env: Env,
  pathWithQuery: string,
  headers: Record<string, string>,
  signal?: AbortSignal,
): Promise<Response> {
  return route.GET(makeGetContext(env, pathWithQuery, headers, signal));
}

export async function readJsonResponse(response: Response): Promise<any> {
  const text = await response.text();
  return text ? JSON.parse(text) : null;
}

export async function collectStreamBytes(
  stream: ReadableStream<Uint8Array>,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  while (true) {
    const step = await reader.read();
    if (step.done) break;
    chunks.push(step.value);
  }
  return ui8Concat(chunks);
}

export async function buildTestRepoStar(
  space: SpaceRefString,
  repo: DidString,
  rev: string,
  entries: ReadonlyArray<{
    readonly collection: `${string}.${string}.${string}`;
    readonly rkey: string;
    readonly record: Record<string, any>;
  }>,
): Promise<Uint8Array> {
  const serialized = await Promise.all(
    entries.map((entry) =>
      serializeRecord(entry.collection, entry.rkey, entry.record),
    ),
  );
  serialized.sort((left, right) =>
    `${left.collection}/${left.rkey}`.localeCompare(
      `${right.collection}/${right.rkey}`,
    ),
  );
  const commit = RepoCommit.fromRecords(serialized).toCommit({ space, repo, rev });
  const chunks: Uint8Array[] = [];
  for await (const chunk of writeRepoStar(commit, serialized)) {
    chunks.push(chunk);
  }
  return ui8Concat(chunks);
}
