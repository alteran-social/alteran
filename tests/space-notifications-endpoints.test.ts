import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { P256Keypair } from '@atproto/crypto';
import { toBase64 } from '@atproto/lex-data';
import { createSpaceSigHeaders, parseSpaceToken } from '@atproto/space';
import { SpaceRef, type SpaceRefString } from '@atproto/syntax';
import { setAccountState } from '../src/db/dal';
import { generateTid } from '../src/lib/commit';
import { isSpaceCredentialRevoked } from '../src/lib/space/revocation';
import { mintSpaceCredential } from '../src/lib/space/tokens';
import { spaceHostAudience } from '../src/lib/space/uri';
import { GET as listWritersGet } from '../src/pages/xrpc/com.atproto.space.listWriters';
import { POST as notifyCredentialsRevokedPost } from '../src/pages/xrpc/com.atproto.space.notifyCredentialsRevoked';
import { POST as notifyRepoUpdatePost } from '../src/pages/xrpc/com.atproto.space.notifyRepoUpdate';
import { dispatchRepoUpdateNotification } from '../src/services/space/notifications/delivery';
import { nextSpaceTid } from '../src/services/space/writers/tid';
import {
  AUTHORITY_DID,
  AUTHORITY_KEY_HEX,
  LOCAL_SPACE_URI,
  REMOTE_AUTHORITY_DID,
  REMOTE_SPACE_URI,
  WRITER_DID,
  WRITER_KEY_HEX,
  createNotificationTestEnv,
  createRoutedPublicFetch,
  jsonResponse,
  makeDigest,
  makeMockDidDocument,
  seedActiveMemberspace,
  signServiceAuthToken,
  withStubbedGlobalFetch,
} from './helpers/space-notifications';

describe('space notification XRPC endpoints', () => {
  it('enforces uniform 403 oracle defense, FutureRev, and iss===repo on notifyRepoUpdate', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI, [
      { did: WRITER_DID, read: true, write: true },
    ]);
    const writerDoc = await makeMockDidDocument(WRITER_DID, WRITER_KEY_HEX);
    const mockFetch = createRoutedPublicFetch((url) => {
      if (url.pathname === `/${WRITER_DID}`) return jsonResponse(writerDoc);
      return new Response(null, { status: 404 });
    });

    await withStubbedGlobalFetch(mockFetch, async () => {
      const invokeNotifyRepoUpdate = async (
        space: SpaceRefString,
        repoRev: string,
        repo = WRITER_DID,
        aud: string = spaceHostAudience(AUTHORITY_DID),
      ) => {
        const token = await signServiceAuthToken({
          keyHex: WRITER_KEY_HEX,
          iss: WRITER_DID,
          aud,
          lxm: 'com.atproto.space.notifyRepoUpdate',
        });
        const response = await notifyRepoUpdatePost({
          locals: { env: environment, cfContext: undefined },
          request: new Request(
            'https://pds.myhost.org/xrpc/com.atproto.space.notifyRepoUpdate',
            {
              method: 'POST',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/json',
              },
              body: JSON.stringify({
                space,
                repo,
                repoRev,
                data: { $bytes: toBase64(makeDigest(3)) },
              }),
            },
          ),
        } as unknown as Parameters<typeof notifyRepoUpdatePost>[0]);
        return { status: response.status, body: await response.text() };
      };

      // Accepts updates while authority is deactivated (assertSpaceHost).
      await setAccountState(environment, AUTHORITY_DID, { tag: 'deactivated' });
      expect((await invokeNotifyRepoUpdate(LOCAL_SPACE_URI, generateTid())).status).toBe(200);
      await setAccountState(environment, AUTHORITY_DID, { tag: 'active' });

      // Accepts bare authority DID audience as well as did#atproto_pds.
      expect(
        (await invokeNotifyRepoUpdate(LOCAL_SPACE_URI, generateTid(), WRITER_DID, AUTHORITY_DID))
          .status,
      ).toBe(200);

      // Rejects iss !== repo with 403 Forbidden.
      const mismatchedIss = await invokeNotifyRepoUpdate(
        LOCAL_SPACE_URI,
        generateTid(),
        AUTHORITY_DID,
      );
      expect(mismatchedIss.status).toBe(403);

      // Rejects FutureRev with 400 FutureRev.
      const futureResponse = await invokeNotifyRepoUpdate(
        LOCAL_SPACE_URI,
        'jzzzzzzzzzzzz',
      );
      expect(futureResponse.status).toBe(400);
      expect(JSON.parse(futureResponse.body).error).toBe('FutureRev');

      // Uniform 403 Forbidden across nonexistent space, deleted space, foreign spaceDid, and unauthorized writer.
      const missing = await invokeNotifyRepoUpdate(
        `at:space/${AUTHORITY_DID}/com.example.forum/missing` as SpaceRefString,
        generateTid(),
      );
      const foreign = await invokeNotifyRepoUpdate(REMOTE_SPACE_URI, generateTid());
      await environment.ALTERAN_DB.prepare(
        'UPDATE memberspace_member SET write = 0 WHERE space = ? AND did = ?',
      )
        .bind(LOCAL_SPACE_URI, WRITER_DID)
        .run();
      const denied = await invokeNotifyRepoUpdate(LOCAL_SPACE_URI, generateTid());
      await environment.ALTERAN_DB.prepare(
        'UPDATE space SET deleted_at = ? WHERE uri = ?',
      )
        .bind(new Date().toISOString(), LOCAL_SPACE_URI)
        .run();
      const deleted = await invokeNotifyRepoUpdate(LOCAL_SPACE_URI, generateTid());

      expect(missing.status).toBe(403);
      expect(foreign).toEqual(missing);
      expect(denied).toEqual(missing);
      expect(deleted).toEqual(missing);
    });
  });

  it('returns silent 200 without D1 writes on unknown space and validates input on notifyCredentialsRevoked', async () => {
    const environment = await createNotificationTestEnv();
    const remoteAuthDoc = await makeMockDidDocument(
      REMOTE_AUTHORITY_DID,
      WRITER_KEY_HEX,
    );
    const mockFetch = createRoutedPublicFetch((url) => {
      if (url.pathname === `/${REMOTE_AUTHORITY_DID}`) {
        return jsonResponse(remoteAuthDoc);
      }
      return new Response(null, { status: 404 });
    });

    await withStubbedGlobalFetch(mockFetch, async () => {
      const invokeRevoke = async (
        space: SpaceRefString,
        credentials: readonly string[],
      ) => {
        const token = await signServiceAuthToken({
          keyHex: WRITER_KEY_HEX,
          iss: REMOTE_AUTHORITY_DID,
          aud: AUTHORITY_DID,
          lxm: 'com.atproto.space.notifyCredentialsRevoked',
        });
        return notifyCredentialsRevokedPost({
          locals: { env: environment, cfContext: undefined },
          request: new Request(
            'https://pds.myhost.org/xrpc/com.atproto.space.notifyCredentialsRevoked',
            {
              method: 'POST',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/json',
              },
              body: JSON.stringify({ space, credentials }),
            },
          ),
        } as unknown as Parameters<typeof notifyCredentialsRevokedPost>[0]);
      };

      // Rejects empty credentials array and iss !== spaceDid.
      expect((await invokeRevoke(REMOTE_SPACE_URI, [])).status).toBe(400);
      expect((await invokeRevoke(LOCAL_SPACE_URI, ['jti-1'])).status).toBe(403);

      // Silent 200 without DB insert when PDS holds no space_repo for the space.
      const silent = await invokeRevoke(REMOTE_SPACE_URI, ['jti-unknown-space']);
      expect(silent.status).toBe(200);
      expect(silent.headers.get('cache-control')).toBe('private, no-store');
      expect(silent.headers.get('vary')).toBe('Authorization');
      expect(
        await isSpaceCredentialRevoked(environment, REMOTE_SPACE_URI, 'jti-unknown-space'),
      ).toBe(false);

      // Persists revoked credentials once PDS holds a space_repo for the space.
      await environment.ALTERAN_DB.prepare(
        'INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, ?, ?, NULL)',
      )
        .bind(REMOTE_SPACE_URI, 'hash', generateTid())
        .run();
      const recorded = await invokeRevoke(REMOTE_SPACE_URI, ['jti-real-space']);
      expect(recorded.status).toBe(200);
      expect(recorded.headers.get('cache-control')).toBe('private, no-store');
      expect(recorded.headers.get('vary')).toBe('Authorization');
      expect(
        await isSpaceCredentialRevoked(environment, REMOTE_SPACE_URI, 'jti-real-space'),
      ).toBe(true);
    });
  });

  it('enforces pre-auth fail-closed per-IP rate limits and forwards request.signal on notification endpoints', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI, [
      { did: WRITER_DID, read: true, write: true },
    ]);
    const windowStart = Math.floor(Date.now() / 60_000) * 60_000;
    const saturatedIp = '203.0.113.99';
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO rate_limit (bucket, key, window_start, count) VALUES (?, ?, ?, 60)',
    )
      .bind('space_notify', `ip:${saturatedIp}`, windowStart)
      .run();

    let outboundDidFetches = 0;
    const countingFetch = createRoutedPublicFetch(() => {
      outboundDidFetches += 1;
      return new Response(null, { status: 404 });
    });

    await withStubbedGlobalFetch(countingFetch, async () => {
      // Forged bearer tokens from a saturated IP must hit 429 BEFORE any DID fetch.
      const buildForgedContext = (nsid: string) => ({
        locals: { env: environment, cfContext: undefined },
        request: new Request(`https://pds.myhost.org/xrpc/${nsid}`, {
          method: 'POST',
          headers: {
            'cf-connecting-ip': saturatedIp,
            authorization: 'Bearer forged.jwt.token',
            'content-type': 'application/json',
          },
          body: '{}',
        }),
      });
      const forgedRepoUpdate = await notifyRepoUpdatePost(
        buildForgedContext('com.atproto.space.notifyRepoUpdate') as unknown as Parameters<
          typeof notifyRepoUpdatePost
        >[0],
      );
      expect(forgedRepoUpdate.status).toBe(429);
      expect(forgedRepoUpdate.headers.get('cache-control')).toBe('private, no-store');
      expect(forgedRepoUpdate.headers.get('vary')).toBe('Authorization');

      const forgedRevoke = await notifyCredentialsRevokedPost(
        buildForgedContext('com.atproto.space.notifyCredentialsRevoked') as unknown as Parameters<
          typeof notifyCredentialsRevokedPost
        >[0],
      );
      expect(forgedRevoke.status).toBe(429);
      expect(forgedRevoke.headers.get('cache-control')).toBe('private, no-store');
      expect(forgedRevoke.headers.get('vary')).toBe('Authorization');
      expect(outboundDidFetches).toBe(0);
    });

    // Forwarded request.signal aborts checkManagedSpaceAccess cleanly.
    const managedSpaceUri =
      `at:space/${AUTHORITY_DID}/com.example.forum/managed-signal` as SpaceRefString;
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
      ).bind(managedSpaceUri, 'com.example.forum', new Date().toISOString()),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_policy (uri, policy_json) VALUES (?, ?)',
      ).bind(
        managedSpaceUri,
        JSON.stringify({
          $type: 'com.atproto.managedspace.policy',
          managingApp: 'did:plc:ragtjsm2j2vknwkz3zp4oxrd#app',
          publishPolicy: false,
        }),
      ),
    ]);

    const writerDoc = await makeMockDidDocument(WRITER_DID, WRITER_KEY_HEX);
    const controller = new AbortController();
    let seenCheckAccessSignalAborted = false;
    const abortingFetch = createRoutedPublicFetch((url, init) => {
      if (url.pathname === `/${WRITER_DID}`) {
        return jsonResponse(writerDoc);
      }
      if (url.pathname === '/did:plc:ragtjsm2j2vknwkz3zp4oxrd') {
        controller.abort(new Error('client disconnected'));
        seenCheckAccessSignalAborted = init?.signal?.aborted === true;
        return new Response(null, { status: 500 });
      }
      return new Response(null, { status: 404 });
    });

    await withStubbedGlobalFetch(abortingFetch, async () => {
      const token = await signServiceAuthToken({
        keyHex: WRITER_KEY_HEX,
        iss: WRITER_DID,
        aud: spaceHostAudience(AUTHORITY_DID),
        lxm: 'com.atproto.space.notifyRepoUpdate',
      });
      const response = await notifyRepoUpdatePost({
        locals: { env: environment, cfContext: undefined },
        request: new Request(
          'https://pds.myhost.org/xrpc/com.atproto.space.notifyRepoUpdate',
          {
            method: 'POST',
            signal: controller.signal,
            headers: {
              'cf-connecting-ip': '203.0.113.100',
              authorization: `Bearer ${token}`,
              'content-type': 'application/json',
            },
            body: JSON.stringify({
              space: managedSpaceUri,
              repo: WRITER_DID,
              repoRev: generateTid(),
              data: { $bytes: toBase64(makeDigest(12)) },
            }),
          },
        ),
      } as unknown as Parameters<typeof notifyRepoUpdatePost>[0]);
      expect(response.status).toBe(502);
      expect(response.headers.get('cache-control')).toBe('private, no-store');
      expect(response.headers.get('vary')).toBe('Authorization');
      expect(seenCheckAccessSignalAborted).toBe(true);
    });
  });

  it('persists credential revocations for active authority spaces without space_repo and rejects listWriters, while skipping deleted spaces', async () => {
    const environment = await createNotificationTestEnv();
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    const spaceReference = SpaceRef.parse(LOCAL_SPACE_URI);

    const repoCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM space_repo WHERE space = ?',
    )
      .bind(LOCAL_SPACE_URI)
      .first<{ readonly count: number }>();
    expect(repoCount?.count).toBe(0);

    const credentialKeypair = await P256Keypair.create();
    const credential = await mintSpaceCredential(environment, {
      spaceRef: spaceReference,
      credentialKey: credentialKeypair.did(),
    });
    const credentialJti = parseSpaceToken('credential', credential).payload.jti;
    const authorityDocument = await makeMockDidDocument(AUTHORITY_DID, AUTHORITY_KEY_HEX);
    const mockFetch = createRoutedPublicFetch((url) => {
      if (url.pathname === `/${AUTHORITY_DID}`) {
        return jsonResponse(authorityDocument);
      }
      return new Response(null, { status: 404 });
    });

    await withStubbedGlobalFetch(mockFetch, async () => {
      const invokeAuthorityRevoke = async (credentials: readonly string[]) => {
        const token = await signServiceAuthToken({
          keyHex: AUTHORITY_KEY_HEX,
          iss: AUTHORITY_DID,
          aud: AUTHORITY_DID,
          lxm: 'com.atproto.space.notifyCredentialsRevoked',
        });
        return notifyCredentialsRevokedPost({
          locals: { env: environment, cfContext: undefined },
          request: new Request(
            'https://pds.myhost.org/xrpc/com.atproto.space.notifyCredentialsRevoked',
            {
              method: 'POST',
              headers: {
                authorization: `Bearer ${token}`,
                'content-type': 'application/json',
              },
              body: JSON.stringify({ space: LOCAL_SPACE_URI, credentials }),
            },
          ),
        } as unknown as Parameters<typeof notifyCredentialsRevokedPost>[0]);
      };

      const revokeResponse = await invokeAuthorityRevoke([credentialJti]);
      expect(revokeResponse.status).toBe(200);
      expect(
        await isSpaceCredentialRevoked(environment, LOCAL_SPACE_URI, credentialJti),
      ).toBe(true);

      const { headers: signatureHeaders } = await createSpaceSigHeaders({
        authorization: `Atproto-Space-Credential ${credential}`,
        audience: AUTHORITY_DID,
        keypair: credentialKeypair,
      });
      const listWritersUrl = `https://pds.myhost.org/xrpc/com.atproto.space.listWriters?space=${encodeURIComponent(LOCAL_SPACE_URI)}`;
      const listResponse = await listWritersGet({
        request: new Request(listWritersUrl, { method: 'GET', headers: signatureHeaders }),
        url: new URL(listWritersUrl),
        locals: { env: environment, cfContext: undefined },
      } as unknown as Parameters<typeof listWritersGet>[0]);
      expect(listResponse.status).toBe(401);
      expect((await listResponse.json()).error).toBe('CredentialRevoked');

      // Deleted authority space with no space_repo returns silent 200 without D1 writes.
      await environment.ALTERAN_DB.prepare(
        'UPDATE space SET deleted_at = ? WHERE uri = ?',
      )
        .bind(new Date().toISOString(), LOCAL_SPACE_URI)
        .run();
      const deletedResponse = await invokeAuthorityRevoke(['jti-deleted-authority']);
      expect(deletedResponse.status).toBe(200);
      expect(
        await isSpaceCredentialRevoked(
          environment,
          LOCAL_SPACE_URI,
          'jti-deleted-authority',
        ),
      ).toBe(false);
    });
  });

  it('prevents stale local repo-update retry resurrection when space_writer already holds a newer revision', async () => {
    const environment = await createNotificationTestEnv();
    const managedSpaceUri =
      `at:space/${AUTHORITY_DID}/com.example.forum/local-retry-race` as SpaceRefString;
    const managedSpaceReference = SpaceRef.parse(managedSpaceUri);
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)',
      ).bind(managedSpaceUri, 'com.example.forum', new Date().toISOString()),
      environment.ALTERAN_DB.prepare(
        'INSERT INTO space_policy (uri, policy_json) VALUES (?, ?)',
      ).bind(
        managedSpaceUri,
        JSON.stringify({
          $type: 'com.atproto.managedspace.policy',
          managingApp: 'did:plc:ragtjsm2j2vknwkz3zp4oxrd#app',
          publishPolicy: false,
        }),
      ),
    ]);

    let checkAccessStatus = 200;
    const mockFetch = createRoutedPublicFetch((url) => {
      if (url.pathname === '/did:plc:ragtjsm2j2vknwkz3zp4oxrd') {
        return jsonResponse({
          id: 'did:plc:ragtjsm2j2vknwkz3zp4oxrd',
          service: [
            {
              id: '#app',
              type: 'AtprotoForum',
              serviceEndpoint: 'https://manager.public-host.org',
            },
          ],
        });
      }
      if (url.pathname === '/xrpc/com.atproto.managedspace.checkAccess') {
        return checkAccessStatus === 200
          ? jsonResponse({ read: true, write: true })
          : new Response(null, { status: checkAccessStatus });
      }
      return new Response(null, { status: 404 });
    });

    const rev1 = nextSpaceTid();
    const rev2 = nextSpaceTid(rev1);
    const rev3 = nextSpaceTid(rev2);
    const emptyHash = new Uint8Array(2048);

    // Newer rev2 succeeds and records in space_writer.
    await dispatchRepoUpdateNotification(environment, undefined, {
      spaceReference: managedSpaceReference,
      writerDid: WRITER_DID,
      commit: { rev: rev2, setHash: emptyHash, data: makeDigest(2) },
      fetchImplementation: mockFetch,
    });

    // Slower stale rev1 hits retryable 500 UpstreamFailure: must NOT insert into retry queue.
    checkAccessStatus = 500;
    await dispatchRepoUpdateNotification(environment, undefined, {
      spaceReference: managedSpaceReference,
      writerDid: WRITER_DID,
      commit: { rev: rev1, setHash: emptyHash, data: makeDigest(1) },
      fetchImplementation: mockFetch,
    });
    const afterStale = await environment.ALTERAN_DB.prepare(
      'SELECT repo_rev AS repoRev FROM space_notification_retry WHERE repo = ? AND space = ?',
    )
      .bind(WRITER_DID, managedSpaceUri)
      .first<{ readonly repoRev: string }>();
    expect(afterStale).toBeNull();

    // Genuinely newer rev3 hitting retryable 500 IS queued for retry.
    await dispatchRepoUpdateNotification(environment, undefined, {
      spaceReference: managedSpaceReference,
      writerDid: WRITER_DID,
      commit: { rev: rev3, setHash: emptyHash, data: makeDigest(3) },
      fetchImplementation: mockFetch,
    });
    const afterNewer = await environment.ALTERAN_DB.prepare(
      'SELECT repo_rev AS repoRev FROM space_notification_retry WHERE repo = ? AND space = ?',
    )
      .bind(WRITER_DID, managedSpaceUri)
      .first<{ readonly repoRev: string }>();
    expect(afterNewer?.repoRev).toBe(rev3);
  });
});
