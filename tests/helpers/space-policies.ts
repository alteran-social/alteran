import { P256Keypair, Secp256k1Keypair } from '@atproto/crypto';
import type { DidString, NsidString } from '@atproto/syntax';
import type { APIContext } from 'astro';
import { createOAuthSession } from '../../src/db/account';
import { setAccountState } from '../../src/db/dal';
import type { Env } from '../../src/env';
import { AuthScope } from '../../src/lib/auth-scope';
import { issueSessionTokens } from '../../src/lib/session-tokens';
import { resetDidCacheForTests } from '../../src/lib/space/did-resolution';
import { resetClientAttestationCachesForTests } from '../../src/lib/space/tokens';
import { makeEnv } from './env';
import { buildHandlerContext } from './handler-context';
import { makeDpopKey, signResourceDpop } from './oauth';

export const AUTHORITY_KEY_HEX =
  '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
export const MEMBER_KEY_HEX =
  '2f3b5c7d9e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c';
export const AUTHORITY_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
export const BOB_DID = 'did:plc:z72i7hdynmk6r22z27h6tvur' as DidString;
export const CAROL_DID = 'did:plc:ragtjsm2j2vknwkz3zp4oxrd' as DidString;
export const MANAGING_APP_REF = `${CAROL_DID}#atproto_forum`;
export const CLIENT_ID = 'https://app.atmoboards.org/client-metadata.json';
export const SYNCER_ENDPOINT = 'https://syncer.atmoboards.org';
export const SPACE_TYPE = 'com.example.forum' as NsidString;
export const BASE_ORIGIN = 'https://pds.myhost.com';

export async function setupSpaceTestEnv(
  status: 'active' | 'deactivated' | 'takendown' = 'active',
): Promise<{
  readonly env: Env;
  readonly authorityKey: Secp256k1Keypair;
  readonly memberKey: Secp256k1Keypair;
  readonly credentialKeypair: P256Keypair;
  readonly token: string;
}> {
  resetDidCacheForTests();
  resetClientAttestationCachesForTests();
  const env = await makeEnv({
    PDS_DID: AUTHORITY_DID,
    PDS_HANDLE: 'alice.myhost.com',
    PDS_HOSTNAME: 'pds.myhost.com',
    REPO_SIGNING_KEY: AUTHORITY_KEY_HEX,
  });
  await setAccountState(env, AUTHORITY_DID, { tag: status });
  const authorityKey = await Secp256k1Keypair.import(AUTHORITY_KEY_HEX);
  const memberKey = await Secp256k1Keypair.import(MEMBER_KEY_HEX);
  const credentialKeypair = await P256Keypair.create();
  const { accessJwt } = await issueSessionTokens(env, AUTHORITY_DID, {
    accessScope: status === 'takendown' ? AuthScope.Takendown : AuthScope.Access,
  });
  return { env, authorityKey, memberKey, credentialKeypair, token: accessJwt };
}

export function postContext(
  env: Env,
  nsid: string,
  body: unknown,
  options?: { readonly token?: string; readonly ip?: string },
): APIContext {
  return buildHandlerContext(env, {
    method: 'POST',
    url: `${BASE_ORIGIN}/xrpc/${nsid}`,
    bearerToken: options?.token,
    ip: options?.ip,
    body,
  });
}

export function getContext(
  env: Env,
  nsid: string,
  params: Readonly<Record<string, string>>,
  token?: string,
): APIContext {
  const query = new URLSearchParams(params).toString();
  return buildHandlerContext(env, {
    method: 'GET',
    url: `${BASE_ORIGIN}/xrpc/${nsid}?${query}`,
    bearerToken: token,
  });
}

export async function buildOAuthPostContext(
  env: Env,
  nsid: string,
  scope: string,
  body: unknown,
): Promise<APIContext> {
  const dpopKey = await makeDpopKey();
  const sessionId = crypto.randomUUID();
  const jti = crypto.randomUUID();
  await createOAuthSession(env, {
    id: sessionId,
    did: AUTHORITY_DID,
    clientId: CLIENT_ID,
    clientAuthMethod: 'none',
    dpopJkt: dpopKey.jkt,
    scope,
    currentRefreshTokenId: `ref-${jti}`,
    accessJti: jti,
    expiresAt: Math.floor(Date.now() / 1000) + 3600,
  });
  const { accessJwt } = await issueSessionTokens(env, AUTHORITY_DID, {
    accessScope: scope,
    accessJti: jti,
    dpopJkt: dpopKey.jkt,
    clientId: CLIENT_ID,
    oauthSessionId: sessionId,
  });
  const url = `${BASE_ORIGIN}/xrpc/${nsid}`;
  const dpop = await signResourceDpop(env, dpopKey, 'POST', url, accessJwt);
  return {
    request: new Request(url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `DPoP ${accessJwt}`,
        dpop,
      },
      body: JSON.stringify(body),
    }),
    url: new URL(url),
    locals: { env, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
  } as unknown as APIContext;
}

export function makeSpaceExternalFetch(options: {
  readonly authoritySigningKeyDid?: string;
  readonly managingDecision?: { readonly status: number; readonly body: unknown };
  readonly clientJwks?: readonly Record<string, unknown>[];
  readonly confirmBehavior?: 'echo' | 'wrong' | 'fail';
  readonly onConfirm?: () => void;
}): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.origin === 'https://cloudflare-dns.com' && url.pathname === '/dns-query') {
      const type = url.searchParams.get('type');
      return new Response(
        JSON.stringify({
          Status: 0,
          Answer: type === 'A' ? [{ type: 1, TTL: 60, data: '93.184.216.34' }] : [],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (
      url.toString() === `https://plc.directory/${AUTHORITY_DID}` &&
      options.authoritySigningKeyDid
    ) {
      return new Response(
        JSON.stringify({
          id: AUTHORITY_DID,
          verificationMethod: [
            {
              id: `${AUTHORITY_DID}#atproto`,
              type: 'Multikey',
              controller: AUTHORITY_DID,
              publicKeyMultibase: options.authoritySigningKeyDid.slice('did:key:'.length),
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/did+json' } },
      );
    }

    if (url.toString() === `https://plc.directory/${CAROL_DID}`) {
      return new Response(
        JSON.stringify({
          id: CAROL_DID,
          service: [
            {
              id: '#atproto_forum',
              type: 'AtprotoForum',
              serviceEndpoint: 'https://manager.atmoboards.org',
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/did+json' } },
      );
    }

    if (url.toString() === CLIENT_ID && options.clientJwks) {
      return new Response(
        JSON.stringify({ client_id: CLIENT_ID, jwks: { keys: options.clientJwks } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }

    if (
      url.origin === 'https://manager.atmoboards.org' &&
      url.pathname === '/xrpc/com.atproto.managedspace.checkAccess'
    ) {
      const decision = options.managingDecision ?? {
        status: 200,
        body: { read: true, write: true },
      };
      return new Response(JSON.stringify(decision.body), {
        status: decision.status,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (
      url.origin === SYNCER_ENDPOINT &&
      url.pathname === '/xrpc/com.atproto.space.confirmRegistration'
    ) {
      options.onConfirm?.();
      if (options.confirmBehavior === 'fail') {
        return new Response('down', { status: 500 });
      }
      const raw = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
      const challenge =
        options.confirmBehavior === 'wrong' ? 'wrong-challenge' : raw.challenge;
      return new Response(JSON.stringify({ challenge }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response('not found', { status: 404 });
  }) as typeof fetch;
}
