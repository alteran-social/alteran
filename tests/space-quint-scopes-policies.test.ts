import { P256Keypair } from '@atproto/crypto';
import {
  COMMIT_MAC_PROFILE, RECORD_MAC_PROFILE, createSpaceSigHeaders, encapsulate, formatMacRequest,
} from '@atproto/space';
import { type DidString, type NsidString, SpaceRef, type SpaceRefString, type UriString } from '@atproto/syntax';
import { expect } from '@std/expect';
import type { APIContext } from 'astro';
import { createOAuthSession } from '../src/db/account';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import type { AccountState } from '../src/lib/account-state';
import {
  type AuthAccessContext, AuthScope, bearerAccessContext, canAccessSpace,
  canDeleteAnyCollectionInSpace, canMakeRpcCall, oauthAccessContext, withAccountStatus,
} from '../src/lib/auth-scope';
import { type PermissionSetDefinition, expandPermissionSet } from '../src/lib/oauth/permission-set';
import {
  type ParsedSpaceScope, type SpaceAction, type SpaceManageOperation,
  type SpaceScopeOperation, formatSpaceScope, matchesSpaceScope, parseSpaceScope,
} from '../src/lib/oauth/space-scope';
import { materializeTokenScope } from '../src/lib/oauth/token-scope';
import { issueSessionTokens } from '../src/lib/session-tokens';
import { resetDidCacheForTests } from '../src/lib/space/did-resolution';
import { AppNotAuthorized, SpaceNotFound, UpstreamFailure } from '../src/lib/space/errors';
import { resetSafeClientCachesForTests } from '../src/lib/space/safe-client';
import { mintSpaceCredential, resetClientAttestationCachesForTests } from '../src/lib/space/tokens';
import { GET as listMembersGet } from '../src/pages/xrpc/com.atproto.memberspace.listMembers';
import { POST as clearRecordsPost } from '../src/pages/xrpc/com.atproto.space.clearRecords';
import { POST as createRecordPost } from '../src/pages/xrpc/com.atproto.space.createRecord';
import { GET as exportSpaceMetaGet } from '../src/pages/xrpc/com.atproto.space.exportSpaceMeta';
import { GET as getBlobGet } from '../src/pages/xrpc/com.atproto.space.getBlob';
import { GET as getRecordGet } from '../src/pages/xrpc/com.atproto.space.getRecord';
import { GET as getRepoGet } from '../src/pages/xrpc/com.atproto.space.getRepo';
import { GET as getSpaceGet } from '../src/pages/xrpc/com.atproto.space.getSpace';
import { POST as importRepoPost } from '../src/pages/xrpc/com.atproto.space.importRepo';
import { POST as importSpaceMetaPost } from '../src/pages/xrpc/com.atproto.space.importSpaceMeta';
import { GET as listBlobsGet } from '../src/pages/xrpc/com.atproto.space.listBlobs';
import { GET as listSpacesGet } from '../src/pages/xrpc/com.atproto.space.listSpaces';
import { POST as updateSpacePost } from '../src/pages/xrpc/com.atproto.space.updateSpace';
import { createHostedSpace } from '../src/services/space/lifecycle/manager';
import { putSpaceMembers } from '../src/services/space/members/manager';
import { createSpaceMetaStarStream, exportSpaceMetaArchive } from '../src/services/space/migration/meta-archive';
import {
  MANAGED_SPACE_POLICY_TYPE, MEMBER_SPACE_POLICY_TYPE, PERSONAL_SPACE_POLICY_TYPE,
  type SpacePolicy, authorizeSpaceAccountAndApp, authorizeSpaceWriterRepo,
} from '../src/services/space/policies/policy';
import { applySpaceWrites } from '../src/services/space/records/store';
import { prepareSpaceCreate } from '../src/services/space/records/validation';
import { nextSpaceTid } from '../src/services/space/writers/tid';
import { describe, it } from './helpers/bdd';
import { makeEnv } from './helpers/env';
import { makeDpopKey, signResourceDpop } from './helpers/oauth';
import { createVirtualClock, resetSpaceTables } from './helpers/quint-harness';
import {
  type ItfState, type ItfTrace, decodeStepLog, generateRandomMbtTraces,
  generateWitnessItfTraces, itfAsBoolean, itfAsRecord, itfAsString, itfRecordField,
} from './helpers/quint-itf';
import { createRoutedPublicFetch, jsonResponse } from './helpers/space-notifications';
import { SPACE_TEST_KEM_KEY_HEX, buildTestRepoStar, collectStreamBytes } from './helpers/space-test';

const SPECIFICATION_PATH = decodeURIComponent(
  new URL('../specs/quint/space_scopes_policies.qnt', import.meta.url).pathname,
);
const BASE_TIME_MS = Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000);
const AUTHORITY_KEY_HEX = '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
const ALICE_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
const BOB_DID = 'did:plc:z72i7hdynmk6r22z27h6tvur' as DidString;
const CAROL_DID = 'did:plc:ragtjsm2j2vknwkz3zp4oxrd' as DidString;
const MANAGING_APP_REF = `${CAROL_DID}#atproto_forum`;
const APP1_CLIENT_ID = 'https://app1.public-host.org/client-metadata.json' as UriString;
const APP2_CLIENT_ID = 'https://app2.public-host.org/client-metadata.json' as UriString;
const BASE_ORIGIN = 'https://pds.myhost.org';
const MATRIX_SPACE_TYPE = 'app.a.chat' as NsidString;
const MATRIX_COLLECTION = 'app.a.msg' as NsidString;
const MATRIX_SPACE_URI = `at:space/${ALICE_DID}/${MATRIX_SPACE_TYPE}/k1` as SpaceRefString;
const MATRIX_BLOB_CID = 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku';
const FULL_OAUTH_SPACE_SCOPE =
  'atproto space:*?authority=*&collection=*&action=read&action=create&action=update&action=delete&manage=create&manage=update&manage=delete';
const TAKENDOWN_EXPORT_ENDPOINTS = new Set(['listSpaces', 'exportSpaceMeta', 'getRepo', 'listBlobs', 'getBlob']);

const ACTIONS_BY_PRESET: Readonly<Record<string, readonly SpaceAction[]>> = {
  default: ['read', 'create', 'update', 'delete'],
  readOnly: ['read'],
  readSelfOnly: ['read_self'],
  writeOnly: ['create', 'update', 'delete'],
  deleteOnly: ['delete'],
};
const MANAGE_BY_PRESET: Readonly<Record<string, readonly SpaceManageOperation[] | undefined>> = {
  none: undefined, create: ['create'], update: ['update'], delete: ['delete'], all: ['create', 'update', 'delete'],
};

type MatrixFixtures = {
  readonly repoStarBytes: Uint8Array;
  readonly metaStarBytes: Uint8Array;
  readonly kemPublicDidKey: DidString;
};

const mapDid = (modelDid: string): DidString => (modelDid === 'didAlice' ? ALICE_DID : BOB_DID);
const mapClientId = (client: string): UriString | undefined =>
  client === 'app1' ? APP1_CLIENT_ID : client === 'app2' ? APP2_CLIENT_ID : undefined;
const mapAccountState = (status: string): AccountState =>
  status === 'suspended' ? { tag: 'suspended' } : { tag: status as Exclude<AccountState['tag'], 'suspended'> };

function mapScopeOperation(operationKind: string, collection: string): SpaceScopeOperation {
  if (operationKind === 'read' || operationKind === 'read_self') return { action: operationKind };
  if (operationKind === 'create' || operationKind === 'update' || operationKind === 'delete') return { action: operationKind, collection };
  if (operationKind === 'manageCreate') return { manage: 'create' };
  if (operationKind === 'manageUpdate') return { manage: 'update' };
  return { manage: 'delete' };
}

async function seedLexiconCache(environment: Env, nowMs: number): Promise<void> {
  const declarations = [
    { nsid: 'app.a.chat', collections: ['app.a.msg'] },
    { nsid: 'app.b.notes', collections: ['app.b.note'] },
  ];
  await environment.ALTERAN_DB.batch(
    declarations.map((declaration) =>
      environment.ALTERAN_DB.prepare(
        `INSERT OR REPLACE INTO lexicon_cache (nsid, uri, lexicon_json, created_at, updated_at, last_succeeded_at) VALUES (?, ?, ?, ?, ?, ?)`,
      ).bind(
        declaration.nsid, `at://${ALICE_DID}/com.atproto.lexicon.schema/${declaration.nsid}`,
        JSON.stringify({ lexicon: 1, id: declaration.nsid, defs: { main: { type: 'space', key: 'any', collections: declaration.collections } } }),
        nowMs, nowMs, nowMs,
      )
    ),
  );
}

async function seedMatrixFixtures(environment: Env, kemPublicDidKey: DidString): Promise<MatrixFixtures> {
  await setAccountState(environment, ALICE_DID, { tag: 'active' });
  const spaceReference = SpaceRef.parse(MATRIX_SPACE_URI);
  await createHostedSpace(environment, {
    authorityDid: ALICE_DID, spaceType: MATRIX_SPACE_TYPE, skey: 'k1',
    policy: { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: true, publishPolicy: false, publishMembers: false },
  });
  await putSpaceMembers(environment, { spaceReference, members: [{ did: BOB_DID, read: true, write: false }] });
  const prepared = await prepareSpaceCreate({
    did: ALICE_DID, space: spaceReference, collection: MATRIX_COLLECTION, rkey: 'rec1',
    record: { $type: MATRIX_COLLECTION, text: 'hello' }, validate: false, environment,
  });
  await applySpaceWrites(environment, ALICE_DID, spaceReference, [prepared]);

  const blobBytes = new TextEncoder().encode('space-matrix-blob');
  const blobKey = `${ALICE_DID}/${MATRIX_BLOB_CID}`;
  await environment.ALTERAN_BLOBS.put(blobKey, blobBytes, { httpMetadata: { contentType: 'text/plain' } });
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `INSERT OR REPLACE INTO blob (cid, did, key, mime, size, uploaded_at, public_eligible) VALUES (?, ?, ?, ?, ?, ?, 0)`,
    ).bind(MATRIX_BLOB_CID, ALICE_DID, blobKey, 'text/plain', blobBytes.byteLength, Date.now()),
    environment.ALTERAN_DB.prepare(
      `INSERT OR REPLACE INTO space_record_blob (did, blob_cid, record_uri, blob_key, space) VALUES (?, ?, ?, ?, ?)`,
    ).bind(ALICE_DID, MATRIX_BLOB_CID, prepared.uri, blobKey, MATRIX_SPACE_URI),
  ]);
  const repoStarBytes = await buildTestRepoStar(MATRIX_SPACE_URI, ALICE_DID, nextSpaceTid(), [
    { collection: MATRIX_COLLECTION, rkey: 'rec1', record: { $type: MATRIX_COLLECTION, text: 'hello' } },
  ]);
  const metaStarBytes = await collectStreamBytes(
    createSpaceMetaStarStream(await exportSpaceMetaArchive(environment, spaceReference)),
  );
  return { repoStarBytes, metaStarBytes, kemPublicDidKey };
}

async function buildMatrixAuthHeaders(
  environment: Env, authKind: string, endpoint: string, method: 'GET' | 'POST',
  requestUrl: string, credentialKeypair: P256Keypair, kemPublicDidKey: DidString,
): Promise<Record<string, string>> {
  if (authKind === 'legacyFull' || authKind === 'legacyTakendown' || authKind === 'appPassword') {
    const scope = authKind === 'legacyFull' ? AuthScope.Access : authKind === 'legacyTakendown' ? AuthScope.Takendown : AuthScope.AppPass;
    const { accessJwt } = await issueSessionTokens(environment, ALICE_DID, { accessScope: scope });
    return { authorization: `Bearer ${accessJwt}` };
  }
  if (authKind === 'oauthSpace' || authKind === 'oauthTransitionGeneric') {
    const scope = authKind === 'oauthSpace' ? FULL_OAUTH_SPACE_SCOPE : 'atproto transition:generic';
    const dpopKey = await makeDpopKey();
    const sessionId = crypto.randomUUID().replace(/-/g, '');
    const accessJti = crypto.randomUUID().replace(/-/g, '');
    const { accessJwt } = await issueSessionTokens(environment, ALICE_DID, {
      accessScope: scope, accessJti, dpopJkt: dpopKey.jkt, clientId: APP1_CLIENT_ID, oauthSessionId: sessionId,
    });
    await createOAuthSession(environment, {
      id: sessionId, did: ALICE_DID, clientId: APP1_CLIENT_ID, clientAuthMethod: 'none', dpopJkt: dpopKey.jkt,
      scope, currentRefreshTokenId: `refresh-${accessJti}`, accessJti, expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    return { authorization: `DPoP ${accessJwt}`, dpop: await signResourceDpop(environment, dpopKey, method, requestUrl, accessJwt) };
  }
  const credential = await mintSpaceCredential(environment, { spaceRef: MATRIX_SPACE_URI, credentialKey: credentialKeypair.did() });
  const { headers } = await createSpaceSigHeaders({
    authorization: `Atproto-Space-Credential ${credential}`, audience: ALICE_DID, keypair: credentialKeypair,
  });
  const macProfile = endpoint === 'getRecord' ? RECORD_MAC_PROFILE : endpoint === 'getRepo' ? COMMIT_MAC_PROFILE : null;
  if (macProfile === null) return { ...headers };
  const encapsulation = await encapsulate(kemPublicDidKey);
  return { ...headers, 'accept-signature': formatMacRequest(macProfile, encapsulation.keyShare) };
}

const buildContext = (environment: Env, request: Request): APIContext => ({
  request, url: new URL(request.url),
  locals: { env: environment, cfContext: { waitUntil: (_promise: Promise<unknown>) => {}, passThroughOnException: () => {} } },
}) as unknown as APIContext;

function buildManagedFetch(decision: string): typeof fetch {
  return createRoutedPublicFetch((url) => {
    if (url.toString() === `https://plc.directory/${CAROL_DID}`) {
      return jsonResponse({ id: CAROL_DID, service: [{ id: '#atproto_forum', type: 'AtprotoForum', serviceEndpoint: 'https://manager.public-host.org' }] });
    }
    if (url.origin === 'https://manager.public-host.org' && url.pathname === '/xrpc/com.atproto.managedspace.checkAccess') {
      if (decision === 'outage') return jsonResponse({ error: 'Down' }, 500);
      return jsonResponse({ read: decision === 'allowBoth' || decision === 'readOnly', write: decision === 'allowBoth' });
    }
    return new Response('not found', { status: 404 });
  });
}

async function replayScopeStep(environment: Env, state: ItfState, nowMs: number): Promise<void> {
  const fields = itfAsRecord(state.variables.scopeEval, 'scopeEval');
  const readString = (name: string) => itfAsString(itfRecordField(fields, name, 'scopeEval'), name);
  const readBoolean = (name: string) => itfAsBoolean(itfRecordField(fields, name, 'scopeEval'), name);
  const rawAuth = readString('rawAuthority');
  const rawCollection = readString('rawCollection');
  const rawGrant: ParsedSpaceScope = {
    resource: 'space',
    spaceType: readString('rawSpaceType') as '*' | NsidString,
    authority: rawAuth === '*' || rawAuth === 'self' ? rawAuth : mapDid(rawAuth),
    skey: readString('rawSkey'),
    collection: rawCollection === 'none' ? undefined : [rawCollection as '*' | NsidString],
    action: ACTIONS_BY_PRESET[readString('rawActions')] ?? ['read'],
    manage: MANAGE_BY_PRESET[readString('rawManage')],
  };
  const formatted = formatSpaceScope(rawGrant);
  const parsedRaw = parseSpaceScope(formatted);
  expect(parsedRaw).not.toBeNull();
  if (parsedRaw === null) return;

  const target = { spaceType: readString('targetSpaceType'), authority: mapDid(readString('targetAuthority')), skey: readString('targetSkey') };
  const operation = mapScopeOperation(readString('scopeOp'), readString('scopeCol'));
  expect(matchesSpaceScope(parsedRaw, target, operation)).toBe(readBoolean('rawMatched'));

  const materialized = await materializeTokenScope(environment, `atproto ${formatted}`, ALICE_DID, { nowMs });
  expect(await materializeTokenScope(environment, materialized, ALICE_DID, { nowMs })).toBe(materialized);
  const parsedMaterialized = materialized.split(' ').slice(1).map(parseSpaceScope).find((item) => item !== null) ?? null;
  expect(parsedMaterialized).not.toBeNull();
  if (parsedMaterialized === null) return;
  expect(matchesSpaceScope(parsedMaterialized, target, operation)).toBe(readBoolean('matMatched'));
  expect(matchesSpaceScope(parsedMaterialized, target, { action: 'read' })).toBe(readBoolean('matReadMatched'));
  expect(matchesSpaceScope(parsedMaterialized, target, { action: 'read_self' })).toBe(readBoolean('matReadSelfMatched'));
}

function replayPermSetStep(state: ItfState): void {
  const fields = itfAsRecord(state.variables.permEval, 'permEval');
  const parentNsid = itfAsString(itfRecordField(fields, 'parent', 'permEval'), 'parent');
  const resource = itfAsString(itfRecordField(fields, 'resource', 'permEval'), 'resource');
  const child = itfAsString(itfRecordField(fields, 'child', 'permEval'), 'child');
  const entry: Record<string, unknown> =
    resource === 'space' ? { type: 'permission', resource: 'space', spaceType: child }
      : resource === 'repo' ? { type: 'permission', resource: 'repo', collection: [child] }
      : resource === 'rpc' ? { type: 'permission', resource: 'rpc', lxm: [child], aud: '*' }
      : { type: 'permission', resource, nsid: child, attr: 'email', accept: ['*/*'] };
  const definition: PermissionSetDefinition = { type: 'permission-set', permissions: [entry as PermissionSetDefinition['permissions'][number]] };
  expect(expandPermissionSet(parentNsid, definition, { aud: `${CAROL_DID}#svc` }).length > 0)
    .toBe(itfAsBoolean(itfRecordField(fields, 'emitted', 'permEval'), 'emitted'));
}

async function replayPolicyStep(environment: Env, state: ItfState): Promise<void> {
  const fields = itfAsRecord(state.variables.policyEval, 'policyEval');
  const readString = (name: string) => itfAsString(itfRecordField(fields, name, 'policyEval'), name);
  const readBoolean = (name: string) => itfAsBoolean(itfRecordField(fields, name, 'policyEval'), name);
  const kind = readString('kind');
  const bobMember = readString('bobMember');
  const rawRepoDid = readString('repoDid');
  const repoDid = rawRepoDid === 'none' ? undefined : mapDid(rawRepoDid);
  const clientId = mapClientId(readString('clientId'));
  const spaceReference = SpaceRef.parse(`at:space/${ALICE_DID}/app.a.chat/pol1`);
  const policy: SpacePolicy = kind === 'personal'
    ? { $type: PERSONAL_SPACE_POLICY_TYPE }
    : kind === 'memberspace'
    ? {
      $type: MEMBER_SPACE_POLICY_TYPE, publicRead: readBoolean('publicRead'), publicWrite: readBoolean('publicWrite'),
      ...(readBoolean('restrictApp1') ? { allowedApps: [APP1_CLIENT_ID] } : {}), publishPolicy: false, publishMembers: false,
    }
    : { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF, publishPolicy: false };

  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare('DELETE FROM memberspace_member WHERE space = ?').bind(spaceReference.toString()),
    ...(bobMember !== 'absent'
      ? [environment.ALTERAN_DB.prepare('INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, ?, ?)').bind(
        spaceReference.toString(), BOB_DID, bobMember === 'readOnly' || bobMember === 'readWrite' ? 1 : 0, bobMember === 'writeOnly' || bobMember === 'readWrite' ? 1 : 0,
      )]
      : []),
  ]);
  const fetchImplementation = buildManagedFetch(readString('managedDecision'));
  let actualRead = 'Allowed';
  try {
    await authorizeSpaceAccountAndApp(environment, { spaceReference, policy, repoDid, clientId, fetchImplementation });
  } catch (error) {
    if (error instanceof SpaceNotFound) actualRead = 'SpaceNotFound';
    else if (error instanceof AppNotAuthorized) actualRead = 'AppNotAuthorized';
    else if (error instanceof UpstreamFailure) actualRead = 'UpstreamFailure';
    else throw error;
  }
  expect(actualRead).toBe(readString('readOutcome'));
  if (repoDid !== undefined) {
    let actualWrite: string;
    try {
      actualWrite = (await authorizeSpaceWriterRepo(environment, { spaceReference, policy, repoDid, fetchImplementation })) ? 'Allowed' : 'Denied';
    } catch (error) {
      if (error instanceof UpstreamFailure) actualWrite = 'UpstreamFailure';
      else throw error;
    }
    expect(actualWrite).toBe(readString('writeOutcome'));
  }
}

function endpointTarget(endpoint: string): { readonly method: 'GET' | 'POST'; readonly url: string } {
  const encodedSpace = encodeURIComponent(MATRIX_SPACE_URI);
  const routes: Readonly<Record<string, { readonly method: 'GET' | 'POST'; readonly url: string }>> = {
    listSpaces: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.listSpaces` },
    exportSpaceMeta: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.exportSpaceMeta?space=${encodedSpace}` },
    getRepo: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.getRepo?space=${encodedSpace}&repo=${ALICE_DID}` },
    listBlobs: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.listBlobs?space=${encodedSpace}&repo=${ALICE_DID}` },
    getBlob: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.getBlob?space=${encodedSpace}&repo=${ALICE_DID}&cid=${MATRIX_BLOB_CID}` },
    getSpace: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.getSpace?space=${encodedSpace}` },
    listMembers: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.memberspace.listMembers?space=${encodedSpace}` },
    getRecord: { method: 'GET', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.getRecord?space=${encodedSpace}&repo=${ALICE_DID}&collection=${MATRIX_COLLECTION}&rkey=rec1` },
    createRecord: { method: 'POST', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.createRecord` },
    clearRecords: { method: 'POST', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.clearRecords` },
    manageSpace: { method: 'POST', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.updateSpace` },
    importRepo: { method: 'POST', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.importRepo` },
    importSpaceMeta: { method: 'POST', url: `${BASE_ORIGIN}/xrpc/com.atproto.space.importSpaceMeta` },
  };
  const found = routes[endpoint];
  if (found === undefined) throw new Error(`Unhandled endpoint: ${endpoint}`);
  return found;
}

async function invokeMatrixEndpoint(
  environment: Env, endpoint: string, headers: Record<string, string>, fixtures: MatrixFixtures,
): Promise<Response> {
  const { url } = endpointTarget(endpoint);
  const runGet = (handler: (context: APIContext) => Promise<Response>) =>
    handler(buildContext(environment, new Request(url, { method: 'GET', headers })));
  const runJson = (handler: (context: APIContext) => Promise<Response>, payload: unknown) =>
    handler(buildContext(environment, new Request(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(payload) })));
  const runStar = (handler: (context: APIContext) => Promise<Response>, bytes: Uint8Array) =>
    handler(buildContext(environment, new Request(url, { method: 'POST', headers: { 'content-type': 'application/vnd.dasl.star', ...headers }, body: new Uint8Array(bytes) })));
  switch (endpoint) {
    case 'listSpaces': return runGet(listSpacesGet);
    case 'exportSpaceMeta': return runGet(exportSpaceMetaGet);
    case 'getRepo': return runGet(getRepoGet);
    case 'listBlobs': return runGet(listBlobsGet);
    case 'getBlob': return runGet(getBlobGet);
    case 'getSpace': return runGet(getSpaceGet);
    case 'listMembers': return runGet(listMembersGet);
    case 'getRecord': return runGet(getRecordGet);
    case 'createRecord': return runJson(createRecordPost, { space: MATRIX_SPACE_URI, repo: ALICE_DID, collection: MATRIX_COLLECTION, record: { $type: MATRIX_COLLECTION, text: 'created' }, validate: false });
    case 'clearRecords': return runJson(clearRecordsPost, { space: MATRIX_SPACE_URI, repo: ALICE_DID });
    case 'manageSpace': return runJson(updateSpacePost, { space: MATRIX_SPACE_URI, policy: { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: true } });
    case 'importRepo': return runStar(importRepoPost, fixtures.repoStarBytes);
    case 'importSpaceMeta': return runStar(importSpaceMetaPost, fixtures.metaStarBytes);
    default: throw new Error(`Unhandled endpoint: ${endpoint}`);
  }
}

async function replayMatrixStep(
  environment: Env, state: ItfState, credentialKeypair: P256Keypair, fixtures: MatrixFixtures,
): Promise<void> {
  const fields = itfAsRecord(state.variables.matrixEval, 'matrixEval');
  const status = itfAsString(itfRecordField(fields, 'status', 'matrixEval'), 'status');
  const auth = itfAsString(itfRecordField(fields, 'auth', 'matrixEval'), 'auth');
  const endpoint = itfAsString(itfRecordField(fields, 'endpoint', 'matrixEval'), 'endpoint');
  const expectedAllowed = itfAsBoolean(itfRecordField(fields, 'allowed', 'matrixEval'), 'allowed');
  await setAccountState(environment, ALICE_DID, mapAccountState(status));

  if (auth !== 'spaceCredential') {
    const baseAccess: AuthAccessContext = auth === 'legacyFull' ? bearerAccessContext(AuthScope.Access)
      : auth === 'legacyTakendown' ? bearerAccessContext(AuthScope.Takendown)
      : auth === 'appPassword' ? bearerAccessContext(AuthScope.AppPass)
      : auth === 'oauthSpace' ? oauthAccessContext(FULL_OAUTH_SPACE_SCOPE)
      : oauthAccessContext('atproto transition:generic');
    const access = withAccountStatus(baseAccess, status as AccountState['tag']);
    const target = { authority: ALICE_DID, spaceType: MATRIX_SPACE_TYPE, skey: 'k1' };
    expect(canAccessSpace(access, target, { action: 'read_self' }, { allowTakendown: TAKENDOWN_EXPORT_ENDPOINTS.has(endpoint) }))
      .toBe(itfAsBoolean(itfRecordField(fields, 'canAccessSpace', 'matrixEval'), 'canAccessSpace'));
    expect(canDeleteAnyCollectionInSpace(access, target))
      .toBe(itfAsBoolean(itfRecordField(fields, 'canDeleteAny', 'matrixEval'), 'canDeleteAny'));
    expect(canMakeRpcCall(access, 'com.atproto.space.getRecord', `${CAROL_DID}#svc`))
      .toBe(itfAsBoolean(itfRecordField(fields, 'rpcProtected', 'matrixEval'), 'rpcProtected'));
  }
  if (endpoint === 'rpcProtectedSpace') return;

  const targetRequest = endpointTarget(endpoint);
  const headers = await buildMatrixAuthHeaders(environment, auth, endpoint, targetRequest.method, targetRequest.url, credentialKeypair, fixtures.kemPublicDidKey);
  const response = await invokeMatrixEndpoint(environment, endpoint, headers, fixtures);
  if (expectedAllowed) {
    if (response.status !== 200) throw new Error(`Expected 200 for ${status}/${auth}/${endpoint}, got ${response.status}: ${await response.text()}`);
    if (endpoint === 'clearRecords' || endpoint === 'importRepo') {
      await resetSpaceTables(environment);
      await seedLexiconCache(environment, Date.now());
      await seedMatrixFixtures(environment, fixtures.kemPublicDidKey);
    }
  } else {
    expect(response.status).toBeGreaterThanOrEqual(400);
    if ((endpoint === 'getSpace' || endpoint === 'listMembers') && (status === 'takendown' || status === 'suspended') && (auth === 'legacyFull' || auth === 'oauthSpace')) {
      expect(response.status).toBe(401);
      expect(((await response.json()) as { readonly error?: string }).error).toBe('AccountTakedown');
    }
  }
}

async function replayTrace(environment: Env, trace: ItfTrace, credentialKeypair: P256Keypair, kemPublicDidKey: DidString): Promise<void> {
  resetClientAttestationCachesForTests();
  resetDidCacheForTests();
  resetSafeClientCachesForTests();
  await resetSpaceTables(environment);
  await seedLexiconCache(environment, Date.now());
  const fixtures = await seedMatrixFixtures(environment, kemPublicDidKey);

  for (let stateIndex = 1; stateIndex < trace.states.length; stateIndex += 1) {
    const state = trace.states[stateIndex];
    const step = decodeStepLog(state);
    if (step.operation === 'evalScope') await replayScopeStep(environment, state, Date.now());
    else if (step.operation === 'evalPermSet') replayPermSetStep(state);
    else if (step.operation === 'evalPolicy') await replayPolicyStep(environment, state);
    else if (step.operation === 'evalMatrix') await replayMatrixStep(environment, state, credentialKeypair, fixtures);
    else throw new Error(`Unexpected operation in scopes/policies trace: ${step.operation}`);
  }
}

describe('Quint MBT: space_scopes_policies (OAuth scope algebra, policies & access matrix)', () => {
  it('replays Tier 1 witness traces and Tier 2 randomized traces against real Alteran services and route handlers', async () => {
    const clock = createVirtualClock(BASE_TIME_MS);
    try {
      const kemKeypair = await P256Keypair.import(SPACE_TEST_KEM_KEY_HEX);
      const environment = await makeEnv({
        PDS_DID: ALICE_DID, PDS_HANDLE: 'alice.myhost.org', PDS_HOSTNAME: 'pds.myhost.org',
        REPO_SIGNING_KEY: AUTHORITY_KEY_HEX, REPO_KEM_KEY: SPACE_TEST_KEM_KEY_HEX,
      });
      const credentialKeypair = await P256Keypair.create();
      const kemPublicDidKey = kemKeypair.did() as DidString;

      const witnessTraces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: '0x1' });
      expect(witnessTraces.length).toBeGreaterThanOrEqual(3);
      for (const namedTrace of witnessTraces) await replayTrace(environment, namedTrace.trace, credentialKeypair, kemPublicDidKey);

      // Explicitly verify wildcard oauthSpace covers unfiltered listSpaces and importRepo.
      await resetSpaceTables(environment);
      await seedLexiconCache(environment, Date.now());
      const explicitFixtures = await seedMatrixFixtures(environment, kemPublicDidKey);
      for (const endpoint of ['listSpaces', 'importRepo'] as const) {
        const target = endpointTarget(endpoint);
        const headers = await buildMatrixAuthHeaders(
          environment, 'oauthSpace', endpoint, target.method, target.url, credentialKeypair, kemPublicDidKey,
        );
        const response = await invokeMatrixEndpoint(environment, endpoint, headers, explicitFixtures);
        expect(response.status).toBe(200);
      }

      const randomTraces = await generateRandomMbtTraces(SPECIFICATION_PATH, { seed: '0x5c09e5', traces: 5, maxSamples: 30, maxSteps: 12 });
      expect(randomTraces.length).toBeGreaterThanOrEqual(1);
      for (const namedTrace of randomTraces) await replayTrace(environment, namedTrace.trace, credentialKeypair, kemPublicDidKey);
    } finally {
      clock.restore();
    }
  });
});
