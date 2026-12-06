import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import {
  readSpaceMetaStar,
  writeSpaceMetaStar,
} from '@atproto/space';
import {
  type DidString,
  type NsidString,
  SpaceRef,
  type SpaceRefString,
} from '@atproto/syntax';
import { createOAuthSession } from '../src/db/account';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import { AuthScope } from '../src/lib/auth-scope';
import { issueSessionTokens } from '../src/lib/session-tokens';
import { GET as exportSpaceMetaGet } from '../src/pages/xrpc/com.atproto.space.exportSpaceMeta';
import { POST as importSpaceMetaPost } from '../src/pages/xrpc/com.atproto.space.importSpaceMeta';
import { createHostedSpace } from '../src/services/space/lifecycle/manager';
import {
  listSpaceMembers,
  putSpaceMembers,
} from '../src/services/space/members/manager';
import {
  MAX_SPACE_META_ARCHIVE_BYTES,
  SPACE_META_MEDIA_TYPE,
} from '../src/services/space/migration/meta-archive';
import {
  MEMBER_SPACE_POLICY_TYPE,
  PERSONAL_SPACE_POLICY_TYPE,
  getActiveSpacePolicy,
} from '../src/services/space/policies/policy';
import { MEMBER_RECORD_COLLECTION } from '../src/services/space/policies/publish';
import {
  getSpaceCurrentRev,
  recordSpaceWriter,
  removeSpaceWriter,
} from '../src/services/space/writers/writer-set';
import { nextSpaceTid } from '../src/services/space/writers/tid';
import { makeEnv } from './helpers/env';
import { buildHandlerContext } from './helpers/handler-context';
import { makeDpopKey, signResourceDpop } from './helpers/oauth';

const SIGNING_KEY_HEX =
  '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
const AUTHORITY_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
const BOB_DID = 'did:plc:z72i7hdynmk6r22z27h6tvur' as DidString;
const LOCALHOST_MEMBER_DID = 'did:web:localhost%3A2583' as DidString;
const SPACE_TYPE = 'com.example.forum' as NsidString;
const DIGEST_BOB = new Uint8Array(32).fill(21);
const DIGEST_REMOVED = new Uint8Array(32).fill(22);

async function collectStar(iterable: AsyncIterable<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of iterable) {
    chunks.push(chunk);
    total += chunk.byteLength;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

async function setupEnv(status: 'active' | 'deactivated' | 'takendown' = 'active') {
  const env = await makeEnv({
    PDS_DID: AUTHORITY_DID,
    PDS_HANDLE: 'alice.myhost.com',
    PDS_HOSTNAME: 'pds.myhost.com',
    REPO_SIGNING_KEY: SIGNING_KEY_HEX,
  });
  await setAccountState(env, AUTHORITY_DID, { tag: status });
  const { accessJwt } = await issueSessionTokens(env, AUTHORITY_DID, {
    accessScope: status === 'takendown' ? AuthScope.Takendown : AuthScope.Access,
  });
  return { env, token: accessJwt };
}

function buildStarPostContext(
  env: Env,
  bytes: Uint8Array,
  headers: Readonly<Record<string, string>>,
) {
  const url = 'https://pds.myhost.com/xrpc/com.atproto.space.importSpaceMeta';
  return {
    request: new Request(url, {
      method: 'POST',
      headers: {
        'content-type': SPACE_META_MEDIA_TYPE,
        ...headers,
      },
      body: bytes,
    }),
    url: new URL(url),
    locals: { env, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
  } as unknown as Parameters<typeof importSpaceMetaPost>[0];
}

describe('space metadata STAR export and import', () => {
  it('exports policy, did:web%3A members, and active writers only, and round-trips cleanly onto a deactivated host', async () => {
    const { env: sourceEnv, token: sourceToken } = await setupEnv('active');
    const { space } = await createHostedSpace(sourceEnv, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'migration-roundtrip',
      policy: {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publicRead: true,
        publishPolicy: true,
        publishMembers: true,
      },
    });
    const spaceRef = SpaceRef.parse(space);

    await putSpaceMembers(sourceEnv, {
      spaceReference: spaceRef,
      members: [
        { did: BOB_DID, read: true, write: true },
        { did: LOCALHOST_MEMBER_DID, read: true, write: false },
      ],
    });
    const bobRev = nextSpaceTid();
    const removedRev = nextSpaceTid();
    await recordSpaceWriter(sourceEnv, spaceRef, BOB_DID, bobRev, DIGEST_BOB);
    await recordSpaceWriter(
      sourceEnv,
      spaceRef,
      LOCALHOST_MEMBER_DID,
      removedRev,
      DIGEST_REMOVED,
    );
    await removeSpaceWriter(sourceEnv, spaceRef, LOCALHOST_MEMBER_DID);

    const exportResponse = await exportSpaceMetaGet(
      buildHandlerContext(sourceEnv, {
        method: 'GET',
        url: `https://pds.myhost.com/xrpc/com.atproto.space.exportSpaceMeta?space=${encodeURIComponent(space)}`,
        bearerToken: sourceToken,
      }),
    );
    expect(exportResponse.status).toBe(200);
    expect(exportResponse.headers.get('content-type')).toBe(SPACE_META_MEDIA_TYPE);
    expect(exportResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(exportResponse.headers.get('vary')).toBe('Authorization');

    const exportedBytes = new Uint8Array(await exportResponse.arrayBuffer());
    const exportedArchive = await readSpaceMetaStar([exportedBytes]);
    expect(exportedArchive.writers.map((writer) => writer.did)).toEqual([
      AUTHORITY_DID,
      BOB_DID,
    ]);
    expect(exportedArchive.policyState.map((entry) => entry.key)).toContain(
      'com.atproto.memberspace.member/did:web:localhost:2583',
    );

    // Import onto a deactivated destination PDS (migration target!).
    const { env: targetEnv, token: targetToken } = await setupEnv('deactivated');
    const importResponse = await importSpaceMetaPost(
      buildStarPostContext(targetEnv, exportedBytes, {
        authorization: `Bearer ${targetToken}`,
      }),
    );
    expect(importResponse.status).toBe(200);
    expect(importResponse.headers.get('cache-control')).toBe('private, no-store');
    expect(importResponse.headers.get('vary')).toBe('Authorization');

    // Policy, members (including %3A localhost DID), and space_rev arrived intact.
    expect(await getActiveSpacePolicy(targetEnv, space)).toEqual({
      $type: MEMBER_SPACE_POLICY_TYPE,
      publicRead: true,
      publicWrite: false,
      publishPolicy: true,
      publishMembers: true,
    });
    const importedMembers = await listSpaceMembers(targetEnv, spaceRef, { limit: 10 });
    expect(importedMembers.members).toEqual([
      { did: BOB_DID, read: true, write: true },
      { did: LOCALHOST_MEMBER_DID, read: true, write: false },
    ]);

    const expectedMaxSpaceRev = exportedArchive.writers
      .map((writer) => writer.spaceRev)
      .sort()
      .at(-1);
    expect(await getSpaceCurrentRev(targetEnv, spaceRef)).toBe(expectedMaxSpaceRev);

    // Per Proposal 0016, importSpaceMeta must NOT publish policy/member records
    // or advance space_repo.rev before importRepo arrives.
    const publishedRecords = await targetEnv.ALTERAN_DB.prepare(
      'SELECT collection FROM space_record WHERE space = ?',
    )
      .bind(space)
      .all<{ collection: string }>();
    expect(publishedRecords.results).toEqual([]);
    const oplogRows = await targetEnv.ALTERAN_DB.prepare(
      'SELECT rev FROM space_record_oplog WHERE space = ?',
    )
      .bind(space)
      .all();
    expect(oplogRows.results).toEqual([]);
    const repoState = await targetEnv.ALTERAN_DB.prepare(
      'SELECT rev FROM space_repo WHERE space = ?',
    )
      .bind(space)
      .first<{ rev: string | null }>();
    expect(repoState?.rev).toBeNull();

    // Re-exporting from target matches the original archive!
    const reexportResponse = await exportSpaceMetaGet(
      buildHandlerContext(targetEnv, {
        method: 'GET',
        url: `https://pds.myhost.com/xrpc/com.atproto.space.exportSpaceMeta?space=${encodeURIComponent(space)}`,
        bearerToken: targetToken,
      }),
    );
    expect(reexportResponse.status).toBe(200);
    const reexportedArchive = await readSpaceMetaStar([
      new Uint8Array(await reexportResponse.arrayBuffer()),
    ]);
    expect(reexportedArchive).toEqual(exportedArchive);
  });

  it('allows exportSpaceMeta for takendown accounts and blocks importSpaceMeta for takendown accounts', async () => {
    const { env } = await setupEnv('active');
    const { space } = await createHostedSpace(env, {
      authorityDid: AUTHORITY_DID,
      spaceType: SPACE_TYPE,
      skey: 'takendown-export',
      policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
    });

    await setAccountState(env, AUTHORITY_DID, { tag: 'takendown' });
    const { accessJwt: takendownJwt } = await issueSessionTokens(env, AUTHORITY_DID, {
      accessScope: AuthScope.Takendown,
    });

    const exportResponse = await exportSpaceMetaGet(
      buildHandlerContext(env, {
        method: 'GET',
        url: `https://pds.myhost.com/xrpc/com.atproto.space.exportSpaceMeta?space=${encodeURIComponent(space)}`,
        bearerToken: takendownJwt,
      }),
    );
    expect(exportResponse.status).toBe(200);
    const bytes = new Uint8Array(await exportResponse.arrayBuffer());

    const importResponse = await importSpaceMetaPost(
      buildStarPostContext(env, bytes, {
        authorization: `Bearer ${takendownJwt}`,
      }),
    );
    expect(importResponse.status).toBe(401);
    expect((await importResponse.json()).error).toBe('AccountTakedown');
  });

  it('requires both manage=create and manage=update OAuth grants and rejects invalid archives or Content-Encoding', async () => {
    const { env, token } = await setupEnv('active');
    const space = `at:space/${AUTHORITY_DID}/${SPACE_TYPE}/oauth-import` as SpaceRefString;
    const validBytes = await collectStar(
      writeSpaceMetaStar({
        space,
        policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
        policyState: [],
        writers: [],
      }),
    );

    // Reject Content-Encoding.
    const encodedResponse = await importSpaceMetaPost(
      buildStarPostContext(env, validBytes, {
        authorization: `Bearer ${token}`,
        'content-encoding': 'gzip',
      }),
    );
    expect(encodedResponse.status).toBe(400);
    expect((await encodedResponse.json()).error).toBe('InvalidRequest');

    // Reject oversized archive (> 4 MiB).
    const oversizedResponse = await importSpaceMetaPost(
      buildStarPostContext(env, new Uint8Array(MAX_SPACE_META_ARCHIVE_BYTES + 1), {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(oversizedResponse.status).toBe(413);

    // Reject unsupported policy.
    const unsupportedBytes = await collectStar(
      writeSpaceMetaStar({
        space,
        policy: { $type: 'com.example.unsupportedPolicy' },
        policyState: [],
        writers: [],
      }),
    );
    const unsupportedResponse = await importSpaceMetaPost(
      buildStarPostContext(env, unsupportedBytes, {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(unsupportedResponse.status).toBe(400);
    expect((await unsupportedResponse.json()).error).toBe('UnsupportedPolicy');

    // Reject unrecognized policy state key.
    const badStateBytes = await collectStar(
      writeSpaceMetaStar({
        space,
        policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
        policyState: [
          {
            key: `com.atproto.memberspace.member/${BOB_DID}`,
            value: { $type: MEMBER_RECORD_COLLECTION, read: true, write: true },
          },
        ],
        writers: [],
      }),
    );
    const badStateResponse = await importSpaceMetaPost(
      buildStarPostContext(env, badStateBytes, {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(badStateResponse.status).toBe(400);
    expect((await badStateResponse.json()).error).toBe('InvalidSpaceMeta');

    // Reject remote authority archive with NotAuthorized.
    const remoteBytes = await collectStar(
      writeSpaceMetaStar({
        space: `at:space/${BOB_DID}/${SPACE_TYPE}/not-mine` as SpaceRefString,
        policy: { $type: PERSONAL_SPACE_POLICY_TYPE },
        policyState: [],
        writers: [],
      }),
    );
    const remoteResponse = await importSpaceMetaPost(
      buildStarPostContext(env, remoteBytes, {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(remoteResponse.status).toBe(400);
    expect((await remoteResponse.json()).error).toBe('NotAuthorized');

    // OAuth token with ONLY manage=create fails with ScopeMissingError; create+update succeeds.
    const dpopKey = await makeDpopKey();
    const createOnlyId = crypto.randomUUID();
    const createOnlyJti = crypto.randomUUID();
    const createOnlyScope = `atproto space:${SPACE_TYPE}?authority=${AUTHORITY_DID}&manage=create`;
    await createOAuthSession(env, {
      id: createOnlyId,
      did: AUTHORITY_DID,
      clientId: 'https://client.example/metadata',
      clientAuthMethod: 'none',
      dpopJkt: dpopKey.jkt,
      scope: createOnlyScope,
      currentRefreshTokenId: 'ref-import-1',
      accessJti: createOnlyJti,
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    const { accessJwt: createOnlyToken } = await issueSessionTokens(env, AUTHORITY_DID, {
      accessScope: createOnlyScope,
      accessJti: createOnlyJti,
      dpopJkt: dpopKey.jkt,
      clientId: 'https://client.example/metadata',
      oauthSessionId: createOnlyId,
    });
    const importUrl = 'https://pds.myhost.com/xrpc/com.atproto.space.importSpaceMeta';
    const dpop1 = await signResourceDpop(env, dpopKey, 'POST', importUrl, createOnlyToken);
    const createOnlyResponse = await importSpaceMetaPost(
      buildStarPostContext(env, validBytes, {
        authorization: `DPoP ${createOnlyToken}`,
        dpop: dpop1,
      }),
    );
    expect(createOnlyResponse.status).toBe(403);
    expect((await createOnlyResponse.json()).error).toBe('ScopeMissingError');

    const bothId = crypto.randomUUID();
    const bothJti = crypto.randomUUID();
    const bothScope = `atproto space:${SPACE_TYPE}?authority=${AUTHORITY_DID}&manage=create&manage=update`;
    await createOAuthSession(env, {
      id: bothId,
      did: AUTHORITY_DID,
      clientId: 'https://client.example/metadata',
      clientAuthMethod: 'none',
      dpopJkt: dpopKey.jkt,
      scope: bothScope,
      currentRefreshTokenId: 'ref-import-2',
      accessJti: bothJti,
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    const { accessJwt: bothToken } = await issueSessionTokens(env, AUTHORITY_DID, {
      accessScope: bothScope,
      accessJti: bothJti,
      dpopJkt: dpopKey.jkt,
      clientId: 'https://client.example/metadata',
      oauthSessionId: bothId,
    });
    const dpop2 = await signResourceDpop(env, dpopKey, 'POST', importUrl, bothToken);
    const bothResponse = await importSpaceMetaPost(
      buildStarPostContext(env, validBytes, {
        authorization: `DPoP ${bothToken}`,
        dpop: dpop2,
      }),
    );
    expect(bothResponse.status).toBe(200);
  });

  it('rejects duplicate member DIDs and duplicate writer DIDs with 400 InvalidSpaceMeta', async () => {
    const { env, token } = await setupEnv('active');
    const space = `at:space/${AUTHORITY_DID}/${SPACE_TYPE}/dup-check` as SpaceRefString;

    const dupMembersBytes = await collectStar(
      writeSpaceMetaStar({
        space,
        policy: { $type: MEMBER_SPACE_POLICY_TYPE },
        policyState: [
          {
            key: `com.atproto.memberspace.member/${BOB_DID}`,
            value: { $type: MEMBER_RECORD_COLLECTION, read: true, write: false },
          },
          {
            key: `com.atproto.memberspace.member/${BOB_DID}`,
            value: { $type: MEMBER_RECORD_COLLECTION, read: true, write: true },
          },
        ],
        writers: [],
      }),
    );
    const dupMembersResponse = await importSpaceMetaPost(
      buildStarPostContext(env, dupMembersBytes, {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(dupMembersResponse.status).toBe(400);
    expect((await dupMembersResponse.json()).error).toBe('InvalidSpaceMeta');

    const dupWritersBytes = await collectStar(
      writeSpaceMetaStar({
        space,
        policy: { $type: MEMBER_SPACE_POLICY_TYPE },
        policyState: [],
        writers: [
          {
            did: BOB_DID,
            spaceRev: nextSpaceTid(),
            repoRev: nextSpaceTid(),
            data: DIGEST_BOB,
          },
          {
            did: BOB_DID,
            spaceRev: nextSpaceTid(),
            repoRev: nextSpaceTid(),
            data: DIGEST_REMOVED,
          },
        ],
      }),
    );
    const dupWritersResponse = await importSpaceMetaPost(
      buildStarPostContext(env, dupWritersBytes, {
        authorization: `Bearer ${token}`,
      }),
    );
    expect(dupWritersResponse.status).toBe(400);
    expect((await dupWritersResponse.json()).error).toBe('InvalidSpaceMeta');
  });
});
