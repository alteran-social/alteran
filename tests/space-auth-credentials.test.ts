import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import {
  CLIENT_ATTESTATION_TYP,
  createSpaceSigHeaders,
} from '@atproto/space';
import { SpaceRef } from '@atproto/syntax';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import {
  AppNotAuthorized,
  FutureRev,
  InvalidClientAttestation,
  InvalidDelegationToken,
  RegistrationNotConfirmed,
  SpaceDeleted,
  SpaceNotFound,
  UpstreamFailure,
} from '../src/lib/space/errors';
import {
  mintDelegationToken,
  mintSpaceCredential,
} from '../src/lib/space/tokens';
import { spaceHostAudience } from '../src/lib/space/uri';
import { POST as authorizeSpaceSyncPost } from '../src/pages/xrpc/com.atproto.space.authorizeSpaceSync';
import { POST as createSpacePost } from '../src/pages/xrpc/com.atproto.space.createSpace';
import { POST as deleteSpacePost } from '../src/pages/xrpc/com.atproto.space.deleteSpace';
import { GET as getSpaceGet } from '../src/pages/xrpc/com.atproto.space.getSpace';
import { GET as listWritersGet } from '../src/pages/xrpc/com.atproto.space.listWriters';
import { POST as removeWriterPost } from '../src/pages/xrpc/com.atproto.space.removeWriter';
import { POST as updateSpacePost } from '../src/pages/xrpc/com.atproto.space.updateSpace';
import {
  authorizeSpaceSync,
  parseAuthorizeSpaceSyncBody,
} from '../src/services/space/lifecycle/authorize-sync';
import {
  createHostedSpace,
  deleteHostedSpace,
} from '../src/services/space/lifecycle/manager';
import { putSpaceMembers } from '../src/services/space/members/manager';
import { getSyncerNotifyRegistration } from '../src/services/space/notifications/outbox';
import {
  MANAGED_SPACE_POLICY_TYPE,
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
  authorizeSpaceWriterRepo,
  normalizeSpacePolicy,
} from '../src/services/space/policies/policy';
import {
  listSpaceWriters,
  recordSpaceWriter,
} from '../src/services/space/writers/writer-set';
import {
  formatTidFromTimestampMicros,
  nextSpaceTid,
} from '../src/services/space/writers/tid';
import {
  AUTHORITY_DID,
  BASE_ORIGIN,
  BOB_DID,
  CLIENT_ID,
  MANAGING_APP_REF,
  MEMBER_KEY_HEX,
  SPACE_TYPE,
  SYNCER_ENDPOINT,
  buildOAuthPostContext,
  getContext,
  makeSpaceExternalFetch,
  postContext,
  setupSpaceTestEnv,
} from './helpers/space-policies';

const DIGEST_A = new Uint8Array(32).fill(11);

describe('authorizeSpaceSync precedence, baseline policies, and registration lifecycle', () => {
  it('returns SpaceDeleted before validating delegationToken or clientAttestation', async () => {
    const { env, credentialKeypair } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'deleted-first',
      policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
    });
    await deleteHostedSpace(env, { spaceReference: SpaceRef.parse(space) });

    await expect(
      authorizeSpaceSync(
        env,
        parseAuthorizeSpaceSyncBody({
          space,
          credentialKey: credentialKeypair.did(),
          delegationToken: 'not-even-a-jwt',
          clientAttestation: 'also-invalid',
        }),
      ),
    ).rejects.toThrow(SpaceDeleted);
  });

  it('enforces account check before allowedApps, verifies client attestation, and admits authority locally', async () => {
    const { env, authorityKey, memberKey, credentialKeypair } = await setupSpaceTestEnv();
    const { publicKey, privateKey } = await generateKeyPair('ES256');
    const publicJwk = { ...(await exportJWK(publicKey)), kid: 'client-1', alg: 'ES256' };

    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'app-gated',
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publicRead: false,
        allowedApps: [CLIENT_ID],
      },
    });
    const spaceRef = SpaceRef.parse(space);
    await putSpaceMembers(env, {
      spaceReference: spaceRef,
      members: [{ did: BOB_DID, read: true, write: false }],
    });

    const mockFetch = makeSpaceExternalFetch({ clientJwks: [publicJwk] });
    const resolveSigningKey = async (did: string) =>
      did === AUTHORITY_DID ? authorityKey.did() : did === BOB_DID ? memberKey.did() : null;
    const callAuthorize = (
      extra: Readonly<Record<string, unknown>>,
      fetchImplementation: typeof fetch = mockFetch,
    ) =>
      authorizeSpaceSync(
        env,
        parseAuthorizeSpaceSyncBody({
          space,
          credentialKey: credentialKeypair.did(),
          ...extra,
        }),
        { fetchImplementation, resolveSigningKey },
      );

    await expect(callAuthorize({})).rejects.toThrow(SpaceNotFound);

    const authorityDelegation = await mintDelegationToken(env, spaceRef);
    await expect(callAuthorize({ delegationToken: authorityDelegation })).rejects.toThrow(
      AppNotAuthorized,
    );
    await expect(callAuthorize({ delegationToken: authorityDelegation })).rejects.toThrow(
      InvalidDelegationToken,
    );

    const memberEnv: Env = { ...env, PDS_DID: BOB_DID, REPO_SIGNING_KEY: MEMBER_KEY_HEX };
    const memberDelegation = await mintDelegationToken(memberEnv, spaceRef, {
      issuerDid: BOB_DID,
    });
    const nowSeconds = Math.floor(Date.now() / 1000);
    const attestation = await new SignJWT({
      iss: CLIENT_ID,
      sub: CLIENT_ID,
      aud: spaceHostAudience(AUTHORITY_DID),
      iat: nowSeconds,
      exp: nowSeconds + 60,
      jti: crypto.randomUUID(),
    })
      .setProtectedHeader({ typ: CLIENT_ATTESTATION_TYP, alg: 'ES256', kid: 'client-1' })
      .sign(privateKey);

    let confirmCount = 0;
    const confirmFetch = makeSpaceExternalFetch({
      clientJwks: [publicJwk],
      onConfirm: () => {
        confirmCount += 1;
      },
    });
    const notify = { endpoint: SYNCER_ENDPOINT, token: 'sync-secret' };

    const authorized = await callAuthorize(
      { delegationToken: memberDelegation, clientAttestation: attestation, notify },
      confirmFetch,
    );
    expect(authorized.credential.split('.')).toHaveLength(3);
    expect(confirmCount).toBe(1);
    expect(await getSyncerNotifyRegistration(env, space, notify)).not.toBeNull();

    await expect(
      callAuthorize({ clientAttestation: 'malformed-attestation' }, confirmFetch),
    ).rejects.toThrow(InvalidClientAttestation);
  });

  it('fails closed with 502 UpstreamFailure on managedspace outage without dropping notify registration, but drops on 400 refusal', async () => {
    const { env, authorityKey, memberKey, credentialKeypair } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'managed-outage',
      policy: { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF },
    });
    const spaceRef = SpaceRef.parse(space);
    const notify = { endpoint: SYNCER_ENDPOINT, token: 'managed-token' };
    const memberEnv: Env = { ...env, PDS_DID: BOB_DID, REPO_SIGNING_KEY: MEMBER_KEY_HEX };
    const resolveSigningKey = async (did: string) =>
      did === AUTHORITY_DID ? authorityKey.did() : did === BOB_DID ? memberKey.did() : null;

    const runAuthorize = (
      delegationToken: string,
      fetchImplementation: typeof fetch,
      overrideNotify?: { readonly endpoint: string; readonly token: string },
    ) =>
      authorizeSpaceSync(
        env,
        parseAuthorizeSpaceSyncBody({
          space,
          credentialKey: credentialKeypair.did(),
          delegationToken,
          ...(overrideNotify !== undefined ? { notify: overrideNotify } : {}),
        }),
        { fetchImplementation, resolveSigningKey },
      );

    const outageFetch = makeSpaceExternalFetch({
      managingDecision: { status: 500, body: { error: 'Down' } },
    });
    const authorityResult = await runAuthorize(
      await mintDelegationToken(env, spaceRef),
      outageFetch,
      notify,
    );
    expect(authorityResult.credential).toBeTruthy();

    await expect(
      runAuthorize(
        await mintDelegationToken(memberEnv, spaceRef, { issuerDid: BOB_DID }),
        outageFetch,
        notify,
      ),
    ).rejects.toThrow(UpstreamFailure);
    expect(await getSyncerNotifyRegistration(env, space, notify)).not.toBeNull();

    // Writer check also fails closed with 502 UpstreamFailure on outage.
    const managedPolicy = normalizeSpacePolicy({
      $type: MANAGED_SPACE_POLICY_TYPE,
      managingApp: MANAGING_APP_REF,
    });
    await expect(
      authorizeSpaceWriterRepo(env, {
        spaceReference: spaceRef,
        policy: managedPolicy,
        repoDid: BOB_DID,
        fetchImplementation: outageFetch,
      }),
    ).rejects.toThrow(UpstreamFailure);

    const denyFetch = makeSpaceExternalFetch({
      managingDecision: { status: 200, body: { read: false, write: false } },
    });
    await expect(
      runAuthorize(
        await mintDelegationToken(memberEnv, spaceRef, { issuerDid: BOB_DID }),
        denyFetch,
        notify,
      ),
    ).rejects.toThrow(SpaceNotFound);
    expect(await getSyncerNotifyRegistration(env, space, notify)).toBeNull();

    const wrongConfirmFetch = makeSpaceExternalFetch({
      managingDecision: { status: 200, body: { read: true, write: true } },
      confirmBehavior: 'wrong',
    });
    await expect(
      runAuthorize(
        await mintDelegationToken(memberEnv, spaceRef, { issuerDid: BOB_DID }),
        wrongConfirmFetch,
        notify,
      ),
    ).rejects.toThrow(RegistrationNotConfirmed);
  });

  it('throws SpaceDeleted when space is concurrently deleted during managed checkAccess with or without notify', async () => {
    const { env, authorityKey, memberKey, credentialKeypair } = await setupSpaceTestEnv();
    const memberEnv: Env = { ...env, PDS_DID: BOB_DID, REPO_SIGNING_KEY: MEMBER_KEY_HEX };
    const resolveSigningKey = async (did: string) =>
      did === AUTHORITY_DID ? authorityKey.did() : did === BOB_DID ? memberKey.did() : null;

    for (const withNotify of [false, true] as const) {
      const { space } = await createHostedSpace(env, {
        authorityDid: AUTHORITY_DID,
        spaceType: SPACE_TYPE,
        skey: withNotify ? 'delete-race-notify' : 'delete-race-no-notify',
        policy: { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF },
      });
      const spaceReference = SpaceRef.parse(space);
      const notify = withNotify
        ? { endpoint: SYNCER_ENDPOINT, token: 'race-token' }
        : undefined;
      const baseFetch = makeSpaceExternalFetch({
        managingDecision: { status: 200, body: { read: true, write: true } },
      });
      const racingFetch: typeof fetch = async (input, init) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if (url.pathname === '/xrpc/com.atproto.managedspace.checkAccess') {
          await deleteHostedSpace(env, { spaceReference });
        }
        return baseFetch(input, init);
      };

      await expect(
        authorizeSpaceSync(
          env,
          parseAuthorizeSpaceSyncBody({
            space,
            credentialKey: credentialKeypair.did(),
            delegationToken: await mintDelegationToken(memberEnv, spaceReference, {
              issuerDid: BOB_DID,
            }),
            ...(notify !== undefined ? { notify } : {}),
          }),
          { fetchImplementation: racingFetch, resolveSigningKey },
        ),
      ).rejects.toThrow(SpaceDeleted);

      if (notify !== undefined) {
        expect(await getSyncerNotifyRegistration(env, space, notify)).toBeNull();
      }
    }
  });
});

describe('writer-set CAS, listWriters cursor invariant, and account status/scope matrix', () => {
  it('enforces FutureRev, monotonic no-op on stale repoRev, always emits cursor on listWriters, and supports removeWriter', async () => {
    const { env, authorityKey, credentialKeypair, token } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'writers-test',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: true },
    });
    const spaceRef = SpaceRef.parse(space);

    const farFutureRev = formatTidFromTimestampMicros((Date.now() + 10 * 60 * 1000) * 1000);
    await expect(
      recordSpaceWriter(env, spaceRef, BOB_DID, farFutureRev, DIGEST_A),
    ).rejects.toThrow(FutureRev);

    const rev1 = nextSpaceTid();
    const recorded = await recordSpaceWriter(env, spaceRef, BOB_DID, rev1, DIGEST_A);
    expect(recorded?.spaceRev).toBeTruthy();
    expect(recorded?.prevSpaceRev).toBeUndefined();
    expect(await recordSpaceWriter(env, spaceRef, BOB_DID, rev1, DIGEST_A)).toBeNull();

    const credential = await mintSpaceCredential(env, {
      spaceRef,
      credentialKey: credentialKeypair.did(),
    });
    const { headers: sigHeaders } = await createSpaceSigHeaders({
      authorization: `Atproto-Space-Credential ${credential}`,
      audience: AUTHORITY_DID,
      keypair: credentialKeypair,
    });
    const listUrl = `${BASE_ORIGIN}/xrpc/com.atproto.space.listWriters?space=${encodeURIComponent(space)}&limit=100`;
    const originalFetch = globalThis.fetch;
    globalThis.fetch = makeSpaceExternalFetch({ authoritySigningKeyDid: authorityKey.did() });

    try {
      const listResponse = await listWritersGet({
        request: new Request(listUrl, { method: 'GET', headers: sigHeaders }),
        url: new URL(listUrl),
        locals: { env, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
      } as unknown as Parameters<typeof listWritersGet>[0]);
      expect(listResponse.status).toBe(200);
      const listed = (await listResponse.json()) as {
        cursor?: string;
        repos: readonly Record<string, unknown>[];
      };
      expect(listed.repos).toHaveLength(1);
      expect(listed.cursor).toBe(recorded?.spaceRev);
      expect(listed.repos[0]).toMatchObject({
        $type: 'com.atproto.space.defs#repoWrite',
        repo: BOB_DID,
        repoRev: rev1,
        spaceRev: recorded?.spaceRev,
        data: { $bytes: expect.any(String) },
      });

      const badCursorUrl = `${BASE_ORIGIN}/xrpc/com.atproto.space.listWriters?space=${encodeURIComponent(space)}&cursor=not-a-tid`;
      const badCursorResponse = await listWritersGet({
        request: new Request(badCursorUrl, { method: 'GET', headers: sigHeaders }),
        url: new URL(badCursorUrl),
        locals: { env, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
      } as unknown as Parameters<typeof listWritersGet>[0]);
      expect(badCursorResponse.status).toBe(400);
      expect((await badCursorResponse.json()).error).toBe('InvalidCursor');
    } finally {
      globalThis.fetch = originalFetch;
    }

    const removeResponse = await removeWriterPost(
      postContext(env, 'com.atproto.space.removeWriter', { space, repo: BOB_DID }, { token }),
    );
    expect(removeResponse.status).toBe(200);

    const afterRemove = await listSpaceWriters(env, spaceRef, { limit: 10 });
    expect(afterRemove.repos).toHaveLength(1);
    expect(afterRemove.repos[0]?.$type).toBe('com.atproto.space.defs#repoRemoved');
    expect(afterRemove.cursor).toBe(afterRemove.repos[0]?.spaceRev);
  });

  it('enforces account status matrix and OAuth manage scopes across endpoints', async () => {
    const { env, credentialKeypair, token } = await setupSpaceTestEnv();
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'status-matrix',
      policy: { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: true },
    });

    await setAccountState(env, AUTHORITY_DID, { tag: 'deactivated' });
    expect(
      (await getSpaceGet(getContext(env, 'com.atproto.space.getSpace', { space }, token))).status,
    ).toBe(200);

    const updateDeactivated = await updateSpacePost(
      postContext(
        env,
        'com.atproto.space.updateSpace',
        { space, policy: { $type: PERSONAL_SPACE_POLICY_TYPE } },
        { token },
      ),
    );
    expect(updateDeactivated.status).toBe(401);
    expect((await updateDeactivated.json()).error).toBe('AccountDeactivated');

    const authDeactivated = await authorizeSpaceSyncPost(
      postContext(env, 'com.atproto.space.authorizeSpaceSync', { space, credentialKey: credentialKeypair.did() }),
    );
    expect(authDeactivated.status).toBe(400);
    expect((await authDeactivated.json()).error).toBe('RepoDeactivated');

    await setAccountState(env, AUTHORITY_DID, { tag: 'takendown' });
    const deleteTakendown = await deleteSpacePost(
      postContext(env, 'com.atproto.space.deleteSpace', { space }, { token }),
    );
    expect(deleteTakendown.status).toBe(401);
    expect((await deleteTakendown.json()).error).toBe('AccountTakedown');

    const authTakendown = await authorizeSpaceSyncPost(
      postContext(env, 'com.atproto.space.authorizeSpaceSync', { space, credentialKey: credentialKeypair.did() }),
    );
    expect(authTakendown.status).toBe(400);
    expect((await authTakendown.json()).error).toBe('RepoTakendown');

    await setAccountState(env, AUTHORITY_DID, { tag: 'active' });
    const oauthCreateResponse = await createSpacePost(
      await buildOAuthPostContext(
        env,
        'com.atproto.space.createSpace',
        `atproto space:${SPACE_TYPE}?authority=${AUTHORITY_DID}&manage=update`,
        { spaceType: SPACE_TYPE, policy: { $type: PERSONAL_SPACE_POLICY_TYPE } },
      ),
    );
    expect(oauthCreateResponse.status).toBe(403);
    expect((await oauthCreateResponse.json()).error).toBe('ScopeMissingError');

    const getOk = await getSpaceGet(getContext(env, 'com.atproto.space.getSpace', { space }, token));
    expect(getOk.headers.get('cache-control')).toBe('private, no-store');
    expect(getOk.headers.get('vary')).toBe('Authorization');

    // Invalid schema body on authorizeSpaceSync returns 400 InvalidRequest AND consumes per-IP rate limit.
    const badSchema = await authorizeSpaceSyncPost(
      postContext(env, 'com.atproto.space.authorizeSpaceSync', { space, credentialKey: 'not-a-did-key' }),
    );
    expect(badSchema.status).toBe(400);
    expect((await badSchema.json()).error).toBe('InvalidRequest');
    expect(badSchema.headers.get('cache-control')).toBe('private, no-store');
    expect(badSchema.headers.get('vary')).toBe('Authorization');

    // Saturated per-IP bucket blocks authorizeSpaceSync BEFORE parsing even for rotating spaces.
    const windowStart = Math.floor(Date.now() / 60_000) * 60_000;
    await env.ALTERAN_DB.prepare(
      'INSERT INTO rate_limit (bucket, key, window_start, count) VALUES (?, ?, ?, 60)',
    )
      .bind('space_authorize', 'ip:198.51.100.7', windowStart)
      .run();
    const rateLimited = await authorizeSpaceSyncPost({
      request: new Request(`${BASE_ORIGIN}/xrpc/com.atproto.space.authorizeSpaceSync`, {
        method: 'POST',
        headers: {
          'cf-connecting-ip': '198.51.100.7',
          'content-type': 'application/json',
        },
        body: 'invalid-json{',
      }),
      url: new URL(`${BASE_ORIGIN}/xrpc/com.atproto.space.authorizeSpaceSync`),
      locals: { env, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
    } as unknown as Parameters<typeof authorizeSpaceSyncPost>[0]);
    expect(rateLimited.status).toBe(429);
    expect(rateLimited.headers.get('cache-control')).toBe('private, no-store');
    expect(rateLimited.headers.get('vary')).toBe('Authorization');
  });
});
