import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { Secp256k1Keypair } from '@atproto/crypto';
import { makeEnv } from './helpers/env';
import { makeDpopKey, signAuthzDpop } from './helpers/oauth';
import {
  AUTHORITY_DID,
  BUNDLE,
  CLIENT_ID,
  FORUM,
  POLL,
  THREAD,
  UNVERIFIED_DID,
  USER_DID,
  buildSignedLexiconCar,
  didDocumentFor,
  makeNetworkMock,
} from './helpers/space-oauth';
import { getOAuthSession } from '../src/db/account';
import { sha256b64url } from '../src/lib/oauth/dpop';
import {
  LEXICON_MAX_STALE_MS,
  LEXICON_REFRESH_WINDOW_MS,
} from '../src/lib/oauth/lexicon-resolver';
import { saveCode, savePar } from '../src/lib/oauth/store';
import { verifyAccessToken } from '../src/lib/session-tokens';
import { resetDidCacheForTests } from '../src/lib/space/did-resolution';
import { resetSafeClientCachesForTests } from '../src/lib/space/safe-client';
import { GET as authorizeGet } from '../src/pages/oauth/authorize';
import { GET as consentGet } from '../src/pages/oauth/consent';
import { POST as parPost } from '../src/pages/oauth/par';
import { POST as tokenPost } from '../src/pages/oauth/token';

describe('OAuth PAR, authorize, consent UI, and dynamic token refresh for space scopes', () => {
  it('enforces oauth_par rate limit and validates lexicons at PAR time', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({
      PDS_DID: USER_DID,
      PDS_OAUTH_CLIENT_HOSTS: 'app.atmoboards.com',
    });
    const dpopKey = await makeDpopKey();
    const parUrl = 'https://pds.example/oauth/par';
    const originalFetch = globalThis.fetch;

    globalThis.fetch = makeNetworkMock({
      txtByHost: {},
      clientMetadata: {
        client_id: CLIENT_ID,
        client_name: 'AtmoBoards Web',
        redirect_uris: ['https://app.atmoboards.com/callback'],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: `atproto space:${FORUM} space:${FORUM}?collection=${THREAD}`,
        dpop_bound_access_tokens: true,
      },
    });

    try {
      const invalidBare = await parPost({
        locals: { env },
        request: new Request(parUrl, {
          method: 'POST',
          headers: {
            dpop: await signAuthzDpop(env, dpopKey, 'POST', parUrl),
            'content-type': 'application/x-www-form-urlencoded',
            'cf-connecting-ip': '198.51.100.1',
          },
          body: new URLSearchParams({
            client_id: CLIENT_ID,
            response_type: 'code',
            redirect_uri: 'https://app.atmoboards.com/callback',
            scope: `atproto space:${FORUM}`,
            state: 'state1',
            code_challenge: 'challenge',
            code_challenge_method: 'S256',
          }).toString(),
        }),
      } as any);
      expect(invalidBare.status).toBe(400);
      expect(((await invalidBare.json()) as { error: string }).error).toBe('invalid_scope');

      const explicitOk = await parPost({
        locals: { env },
        request: new Request(parUrl, {
          method: 'POST',
          headers: {
            dpop: await signAuthzDpop(env, dpopKey, 'POST', parUrl),
            'content-type': 'application/x-www-form-urlencoded',
            'cf-connecting-ip': '198.51.100.1',
          },
          body: new URLSearchParams({
            client_id: CLIENT_ID,
            response_type: 'code',
            redirect_uri: 'https://app.atmoboards.com/callback',
            scope: `atproto space:${FORUM}?collection=${THREAD}`,
            state: 'state2',
            code_challenge: 'challenge',
            code_challenge_method: 'S256',
          }).toString(),
        }),
      } as any);
      expect(explicitOk.status).toBe(201);

      const rateIp = '198.51.100.99';
      for (let attempt = 0; attempt < 30; attempt += 1) {
        const response = await parPost({
          locals: { env },
          request: new Request(parUrl, {
            method: 'POST',
            headers: { 'cf-connecting-ip': rateIp },
          }),
        } as any);
        expect(response.status).not.toBe(429);
      }
      const limited = await parPost({
        locals: { env },
        request: new Request(parUrl, {
          method: 'POST',
          headers: { 'cf-connecting-ip': rateIp },
        }),
      } as any);
      expect(limited.status).toBe(429);
    } finally {
      globalThis.fetch = originalFetch;
      resetSafeClientCachesForTests();
      resetDidCacheForTests();
    }
  });

  it('redirects invalid_scope from authorize when a required bare space lexicon fails to resolve', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const originalFetch = globalThis.fetch;
    globalThis.fetch = makeNetworkMock({ txtByHost: {} });

    try {
      const scope = `atproto space:${FORUM}`;
      const loopbackClient = `http://localhost?${new URLSearchParams({ scope })}`;
      await savePar(env, 'authfail1', {
        client_id: loopbackClient,
        redirect_uri: 'http://127.0.0.1/callback',
        code_challenge: 'challenge',
        code_challenge_method: 'S256',
        scope,
        state: 'st1',
        dpopJkt: 'jkt1',
        clientAuthMethod: 'none',
        clientAuthKeyId: null,
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 300,
      });

      const response = await authorizeGet({
        locals: { env },
        request: new Request(
          `https://pds.example/oauth/authorize?client_id=${encodeURIComponent(loopbackClient)}&request_uri=${encodeURIComponent('urn:ietf:params:oauth:request_uri:authfail1')}`,
        ),
      } as any);
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get('location') ?? '');
      expect(location.searchParams.get('error')).toBe('invalid_scope');
    } finally {
      globalThis.fetch = originalFetch;
      resetSafeClientCachesForTests();
      resetDidCacheForTests();
    }
  });

  it('renders localized space titles, verified/invalid handles, and wildcard/manage warnings on consent UI', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();

    const forumCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: FORUM,
        defs: {
          main: {
            type: 'space',
            key: 'any',
            title: 'AtmoBoards Forum',
            'title:lang': { es: 'Foro AtmoBoards' },
            collections: [THREAD],
          },
        },
      },
    });

    const originalFetch = globalThis.fetch;
    globalThis.fetch = makeNetworkMock({
      txtByHost: {
        '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`],
        '_atproto.forum.atmoboards.com': [`did=${AUTHORITY_DID}`],
      },
      didDocs: {
        [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey, ['at://forum.atmoboards.com']),
        [UNVERIFIED_DID]: didDocumentFor(UNVERIFIED_DID, signingKey, [
          'at://spoofed.atmoboards.com',
        ]),
      },
      carsByRkey: { [FORUM]: forumCar },
    });

    try {
      const scope = [
        'atproto',
        `space:${FORUM}?authority=${AUTHORITY_DID}&collection=*&manage=update`,
        `space:${FORUM}?authority=${UNVERIFIED_DID}&collection=${THREAD}`,
        'space:*?authority=*',
      ].join(' ');
      await savePar(env, 'spaceconsent1', {
        client_id: `http://localhost?${new URLSearchParams({ scope })}`,
        redirect_uri: 'http://127.0.0.1/callback',
        code_challenge: 'challenge',
        code_challenge_method: 'S256',
        scope,
        state: 'state1',
        dpopJkt: 'jkt1',
        clientAuthMethod: 'none',
        clientAuthKeyId: null,
        createdAt: Math.floor(Date.now() / 1000),
        expiresAt: Math.floor(Date.now() / 1000) + 300,
      });

      const esResponse = await consentGet({
        locals: { env },
        request: new Request(
          'https://pds.example/oauth/consent?request_uri=urn:ietf:params:oauth:request_uri:spaceconsent1',
          { headers: { 'accept-language': 'es-MX, en;q=0.5' } },
        ),
      } as any);
      expect(esResponse.status).toBe(200);
      const esHtml = await esResponse.text();
      expect(esHtml).toContain('Foro AtmoBoards');
      expect(esHtml).toContain('@forum.atmoboards.com');
      expect(esHtml).toContain(AUTHORITY_DID);
      expect(esHtml).toContain('handle.invalid');
      expect(esHtml).toContain(UNVERIFIED_DID);
      expect(esHtml).toContain('Warning: Universal Space Access');
      expect(esHtml).toContain('Warning: All collections (*)');
      expect(esHtml).toContain('Warning: Space management');

      // Non-matching Accept-Language falls back to default title
      const frResponse = await consentGet({
        locals: { env },
        request: new Request(
          'https://pds.example/oauth/consent?request_uri=urn:ietf:params:oauth:request_uri:spaceconsent1',
          { headers: { 'accept-language': 'fr-FR' } },
        ),
      } as any);
      expect(frResponse.status).toBe(200);
      expect(await frResponse.text()).toContain('AtmoBoards Forum');
    } finally {
      globalThis.fetch = originalFetch;
      resetSafeClientCachesForTests();
      resetDidCacheForTests();
    }
  });

  it('expands scopes in token exchange & refresh, picks up dynamic lexicon updates, and handles failures', async () => {
    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();
    const dpopKey = await makeDpopKey();
    const tokenUrl = 'https://pds.example/oauth/token';

    const bundleCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: BUNDLE,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: BUNDLE,
        defs: {
          main: {
            type: 'permission-set',
            title: 'AtmoBoards',
            permissions: [{ type: 'permission', resource: 'space', spaceType: FORUM }],
          },
        },
      },
    });
    const forumCarV1 = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: FORUM,
        defs: {
          main: { type: 'space', key: 'any', title: 'AtmoBoards Forum', collections: [THREAD] },
        },
      },
    });
    const forumCarV2 = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: FORUM,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: FORUM,
        defs: {
          main: {
            type: 'space',
            key: 'any',
            title: 'AtmoBoards Forum',
            collections: [THREAD, POLL],
          },
        },
      },
    });

    let activeForumCar: Uint8Array | null = forumCarV1;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const mock = makeNetworkMock({
        txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
        didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
        carsByRkey: { [BUNDLE]: bundleCar, [FORUM]: activeForumCar },
      });
      return mock(input, init);
    }) as typeof fetch;

    const postTokenForm = async (params: Record<string, string>) =>
      tokenPost({
        locals: { env },
        request: new Request(tokenUrl, {
          method: 'POST',
          headers: {
            dpop: await signAuthzDpop(env, dpopKey, 'POST', tokenUrl),
            'content-type': 'application/x-www-form-urlencoded',
          },
          body: new URLSearchParams(params).toString(),
        }),
      } as any);

    try {
      const rawScope = `atproto include:${BUNDLE}`;
      const loopbackClientId = `http://localhost?${new URLSearchParams({ scope: rawScope })}`;
      const codeVerifier = 'space-oauth-code-verifier-0123456789';
      const now = Math.floor(Date.now() / 1000);
      await saveCode(env, 'spacecode1', {
        code: 'spacecode1',
        client_id: loopbackClientId,
        redirect_uri: 'http://127.0.0.1/callback',
        code_challenge: await sha256b64url(codeVerifier),
        scope: rawScope,
        dpopJkt: dpopKey.jkt,
        clientAuthMethod: 'none',
        clientAuthKeyId: null,
        did: USER_DID,
        createdAt: now,
        expiresAt: now + 300,
      });

      const exchangeResponse = await postTokenForm({
        grant_type: 'authorization_code',
        code: 'spacecode1',
        client_id: loopbackClientId,
        redirect_uri: 'http://127.0.0.1/callback',
        code_verifier: codeVerifier,
      });
      expect(exchangeResponse.status).toBe(200);
      const exchangeBody = (await exchangeResponse.json()) as {
        access_token: string;
        refresh_token: string;
        scope: string;
      };

      const expectedV1 = `atproto space:${FORUM}?authority=${USER_DID}&collection=${THREAD}`;
      expect(exchangeBody.scope).toBe(expectedV1);
      const accessClaimsV1 = await verifyAccessToken(env, exchangeBody.access_token);
      expect(accessClaimsV1.scope).toBe(expectedV1);

      const storedSession = await getOAuthSession(env, String(accessClaimsV1.oauth_session));
      expect(storedSession?.scope).toBe(rawScope);

      // Dynamic lexicon update picked up on refresh
      activeForumCar = forumCarV2;
      await env.ALTERAN_DB.prepare('UPDATE lexicon_cache SET updated_at = ? WHERE nsid = ?')
        .bind(Date.now() - LEXICON_REFRESH_WINDOW_MS - 10_000, FORUM)
        .run();

      const refreshResponse = await postTokenForm({
        grant_type: 'refresh_token',
        refresh_token: exchangeBody.refresh_token,
        client_id: loopbackClientId,
      });
      expect(refreshResponse.status).toBe(200);
      const refreshBody = (await refreshResponse.json()) as {
        access_token: string;
        refresh_token: string;
        scope: string;
      };

      const expectedV2 = `atproto space:${FORUM}?authority=${USER_DID}&collection=${POLL}&collection=${THREAD}`;
      expect(refreshBody.scope).toBe(expectedV2);
      const accessClaimsV2 = await verifyAccessToken(env, refreshBody.access_token);
      expect(accessClaimsV2.scope).toBe(expectedV2);

      // Past 7d + broken upstream: refresh returns 500 server_error WITHOUT burning refresh token
      activeForumCar = null;
      await env.ALTERAN_DB.prepare(
        'UPDATE lexicon_cache SET updated_at = ?, last_succeeded_at = ? WHERE nsid = ?',
      )
        .bind(
          Date.now() - LEXICON_MAX_STALE_MS - 60_000,
          Date.now() - LEXICON_MAX_STALE_MS - 60_000,
          FORUM,
        )
        .run();

      const failedRefresh = await postTokenForm({
        grant_type: 'refresh_token',
        refresh_token: refreshBody.refresh_token,
        client_id: loopbackClientId,
      });
      expect(failedRefresh.status).toBe(500);
      expect(((await failedRefresh.json()) as { error: string }).error).toBe('server_error');

      // Recovery proves refresh token stayed valid
      activeForumCar = forumCarV2;
      await env.ALTERAN_DB.prepare('UPDATE lexicon_cache SET updated_at = ? WHERE nsid = ?')
        .bind(Date.now() - LEXICON_REFRESH_WINDOW_MS - 10_000, FORUM)
        .run();
      const recoveredRefresh = await postTokenForm({
        grant_type: 'refresh_token',
        refresh_token: refreshBody.refresh_token,
        client_id: loopbackClientId,
      });
      expect(recoveredRefresh.status).toBe(200);
      expect(((await recoveredRefresh.json()) as { scope: string }).scope).toBe(expectedV2);

      // Authorization code exchange failure returns 400 invalid_request
      activeForumCar = null;
      await env.ALTERAN_DB.prepare(
        'UPDATE lexicon_cache SET updated_at = ?, last_succeeded_at = ? WHERE nsid = ?',
      )
        .bind(
          Date.now() - LEXICON_MAX_STALE_MS - 60_000,
          Date.now() - LEXICON_MAX_STALE_MS - 60_000,
          FORUM,
        )
        .run();
      await saveCode(env, 'spacecodefail', {
        code: 'spacecodefail',
        client_id: loopbackClientId,
        redirect_uri: 'http://127.0.0.1/callback',
        code_challenge: await sha256b64url(codeVerifier),
        scope: rawScope,
        dpopJkt: dpopKey.jkt,
        clientAuthMethod: 'none',
        clientAuthKeyId: null,
        did: USER_DID,
        createdAt: now,
        expiresAt: now + 300,
      });
      const failedExchange = await postTokenForm({
        grant_type: 'authorization_code',
        code: 'spacecodefail',
        client_id: loopbackClientId,
        redirect_uri: 'http://127.0.0.1/callback',
        code_verifier: codeVerifier,
      });
      expect(failedExchange.status).toBe(400);
      expect(((await failedExchange.json()) as { error: string }).error).toBe('invalid_request');
    } finally {
      globalThis.fetch = originalFetch;
      resetSafeClientCachesForTests();
      resetDidCacheForTests();
    }
  });
});
