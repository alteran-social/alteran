import { P256Keypair, Secp256k1Keypair, formatMultikey } from '@atproto/crypto';
import { toBase64 } from '@atproto/lex-data';
import {
  CLIENT_ATTESTATION_TYP, DELEGATION_TOKEN_TYP, SPACE_CREDENTIAL_TYP,
  createSpaceSigHeaders, parseSpaceToken,
} from '@atproto/space';
import { type DidString, type NsidString, SpaceRef, type SpaceRefString, type UriString } from '@atproto/syntax';
import { expect } from '@std/expect';
import type { APIContext } from 'astro';
import { type KeyLike, SignJWT, exportJWK, generateKeyPair } from 'jose';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import type { AccountState } from '../src/lib/account-state';
import { InvalidToken, XRPCError } from '../src/lib/errors';
import { resetDidCacheForTests } from '../src/lib/space/did-resolution';
import {
  AppNotAuthorized, BadSpaceAudience, BadSpaceSignature, CredentialRevoked, InvalidClientAttestation,
  InvalidCredential, InvalidDelegationToken, RegistrationNotConfirmed, RepoDeactivated,
  RepoSuspended, RepoTakendown, SpaceDeleted, SpaceNotFound, UpstreamFailure,
} from '../src/lib/space/errors';
import { authenticateSpaceRead, authenticateSpaceWriteOrManage } from '../src/lib/space/http-auth';
import { consumeReplayNonce, pruneExpiredReplayNonces } from '../src/lib/space/replay-nonce';
import {
  SPACE_CREDENTIAL_REVOCATION_TTL_MS, isSpaceCredentialRevoked,
  pruneExpiredRevokedSpaceCredentials, recordRevokedSpaceCredentials,
} from '../src/lib/space/revocation';
import { resetSafeClientCachesForTests } from '../src/lib/space/safe-client';
import { verifySpaceServiceAuth } from '../src/lib/space/service-auth';
import {
  mintDelegationToken, mintSpaceCredential, resetClientAttestationCachesForTests,
  verifyClientAttestation, verifyDelegationToken, verifySpaceCredential,
} from '../src/lib/space/tokens';
import { spaceHostAudience } from '../src/lib/space/uri';
import { POST as notifyCredentialsRevokedPost } from '../src/pages/xrpc/com.atproto.space.notifyCredentialsRevoked';
import { authorizeSpaceSync, parseAuthorizeSpaceSyncBody } from '../src/services/space/lifecycle/authorize-sync';
import { deleteHostedSpace } from '../src/services/space/lifecycle/manager';
import { getSyncerNotifyRegistration } from '../src/services/space/notifications/outbox';
import {
  MANAGED_SPACE_POLICY_TYPE, MEMBER_SPACE_POLICY_TYPE, PERSONAL_SPACE_POLICY_TYPE,
} from '../src/services/space/policies/policy';
import { describe, it } from './helpers/bdd';
import { makeEnv } from './helpers/env';
import { createVirtualClock, resetSpaceTables, type VirtualClock } from './helpers/quint-harness';
import {
  type ItfState, type ItfTrace, type StepLog, decodeStepLog, generateRandomMbtTraces,
  generateWitnessItfTraces, itfAsBoolean, itfAsMap, itfAsNumber, itfAsRecord, itfAsString, itfRecordField,
} from './helpers/quint-itf';
import { createRoutedPublicFetch, jsonResponse, withStubbedGlobalFetch } from './helpers/space-notifications';

const SPECIFICATION_PATH = decodeURIComponent(
  new URL('../specs/quint/space_auth_credentials.qnt', import.meta.url).pathname,
);
const BASE_TIME_SECONDS = Math.floor(Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000) / 1000);
const TRACE_STRIDE_SECONDS = 86_400;
const TICK_SECONDS = 5;
const AUTH_KEY_HEX = '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
const BOB_KEY_HEX = '2f3b5c7d9e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c';
const AUTH_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
const BOB_DID = 'did:plc:z72i7hdynmk6r22z27h6tvur' as DidString;
const CAROL_DID = 'did:plc:ragtjsm2j2vknwkz3zp4oxrd' as DidString;
const MANAGING_APP_REF = `${CAROL_DID}#atproto_forum`;
const APP1_ID = 'https://app1.public-host.org/client-metadata.json' as UriString;
const APP2_ID = 'https://app2.public-host.org/client-metadata.json' as UriString;
const SYNCER_ENDPOINT = 'https://syncer.public-host.org';
const SYNCER_NOTIFY = { endpoint: SYNCER_ENDPOINT, token: 'sync-secret' } as const;
const SPACE_TYPE = 'app.a.chat' as NsidString;
const SPACE_S1 = `at:space/${AUTH_DID}/${SPACE_TYPE}/s1` as SpaceRefString;
const SPACE_S2 = `at:space/${AUTH_DID}/${SPACE_TYPE}/s2` as SpaceRefString;
const BASE_ORIGIN = 'https://pds.myhost.org';
const UTF8_ENCODER = new TextEncoder();
const PRE_DELEGATION_ERRORS = new Set(['SpaceNotFound', 'RepoTakendown', 'RepoDeactivated', 'RepoSuspended', 'SpaceDeleted', 'InvalidDelegationToken']);

type CryptoBundle = {
  readonly authorityKey: Secp256k1Keypair;
  readonly bobKey: Secp256k1Keypair;
  readonly wrongSigningKey: Secp256k1Keypair;
  readonly credentialKeypair: P256Keypair;
  readonly wrongCredentialKeypair: P256Keypair;
  readonly app1PrivateKey: KeyLike;
  readonly app2PrivateKey: KeyLike;
  readonly wrongAttestationKey: KeyLike;
  readonly app1Jwk: Record<string, unknown>;
  readonly app2Jwk: Record<string, unknown>;
};
type StoredCredential = { readonly token: string; readonly realJti: string; readonly realExpSeconds: number };
type PendingManagedHandle = { readonly promise: Promise<unknown>; readonly release: () => void };

const mapSpaceUri = (space: string): SpaceRefString => (space === 's1' ? SPACE_S1 : SPACE_S2);
const mapDid = (actor: string): DidString => (actor === 'didAuth' ? AUTH_DID : BOB_DID);
const mapAppId = (app: string): UriString => (app === 'app1' ? APP1_ID : APP2_ID);
const mapAccountState = (status: string): AccountState =>
  status === 'suspended' ? { tag: 'suspended' } : { tag: status as Exclude<AccountState['tag'], 'suspended'> };
const encodeBase64Url = (value: unknown): string => toBase64(UTF8_ENCODER.encode(JSON.stringify(value)), 'base64url');

async function signEs256kJwt(
  keypair: Secp256k1Keypair, header: Readonly<Record<string, unknown>>, payload: Readonly<Record<string, unknown>>,
): Promise<string> {
  const signingInput = `${encodeBase64Url({ alg: keypair.jwtAlg, ...header })}.${encodeBase64Url(payload)}`;
  return `${signingInput}.${toBase64(await keypair.sign(UTF8_ENCODER.encode(signingInput)), 'base64url')}`;
}

async function signAttestationJwt(
  privateKey: KeyLike, kid: string, clientId: string, jti: string, iat: number, exp: number,
): Promise<string> {
  return await new SignJWT({ iss: clientId, sub: clientId, aud: spaceHostAudience(AUTH_DID), iat, exp, jti })
    .setProtectedHeader({ typ: CLIENT_ATTESTATION_TYP, alg: 'ES256', kid }).sign(privateKey);
}

async function seedSpace(environment: Env, spaceUri: SpaceRefString, policyName: string): Promise<void> {
  const policyJson = JSON.stringify(
    policyName === 'personal' ? { $type: PERSONAL_SPACE_POLICY_TYPE }
      : policyName === 'memberDenied' || policyName === 'memberAllowedApp1'
      ? { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, allowedApps: [APP1_ID], publishPolicy: false, publishMembers: false }
      : { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF, publishPolicy: false },
  );
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare('DELETE FROM memberspace_member WHERE space = ?').bind(spaceUri),
    environment.ALTERAN_DB.prepare('DELETE FROM space_notify_registration WHERE space = ?').bind(spaceUri),
    environment.ALTERAN_DB.prepare(`INSERT OR REPLACE INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)`)
      .bind(spaceUri, SPACE_TYPE, new Date().toISOString()),
    environment.ALTERAN_DB.prepare(`INSERT OR REPLACE INTO space_policy (uri, policy_json) VALUES (?, ?)`).bind(spaceUri, policyJson),
    environment.ALTERAN_DB.prepare(`INSERT OR REPLACE INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, NULL, NULL, NULL)`).bind(spaceUri),
    ...(policyName === 'memberAllowedApp1'
      ? [environment.ALTERAN_DB.prepare(`INSERT INTO memberspace_member (space, did, read, write) VALUES (?, ?, 1, 0)`).bind(spaceUri, BOB_DID)]
      : []),
  ]);
}

function buildOfflineFetch(
  cryptoBundle: CryptoBundle,
  options: { readonly managedMode: 'allow' | 'outage'; readonly confirmOk: boolean; readonly onManagedStart?: () => Promise<void> },
): typeof fetch {
  return createRoutedPublicFetch(async (url, init) => {
    const href = url.toString();
    if (href === `https://plc.directory/${AUTH_DID}` || href === `https://plc.directory/${BOB_DID}`) {
      const did = href.endsWith(AUTH_DID) ? AUTH_DID : BOB_DID;
      const key = did === AUTH_DID ? cryptoBundle.authorityKey : cryptoBundle.bobKey;
      return jsonResponse({ id: did, verificationMethod: [{ id: `${did}#atproto`, type: 'Multikey', controller: did, publicKeyMultibase: formatMultikey('ES256K', key.publicKeyBytes()) }] });
    }
    if (href === `https://plc.directory/${CAROL_DID}`) {
      return jsonResponse({ id: CAROL_DID, service: [{ id: '#atproto_forum', type: 'AtprotoForum', serviceEndpoint: 'https://manager.public-host.org' }] });
    }
    if (href === APP1_ID) return jsonResponse({ client_id: APP1_ID, jwks: { keys: [cryptoBundle.app1Jwk] } });
    if (href === APP2_ID) return jsonResponse({ client_id: APP2_ID, jwks: { keys: [cryptoBundle.app2Jwk] } });
    if (url.origin === 'https://manager.public-host.org' && url.pathname === '/xrpc/com.atproto.managedspace.checkAccess') {
      if (options.onManagedStart) await options.onManagedStart();
      return options.managedMode === 'outage' ? jsonResponse({ error: 'Down' }, 500) : jsonResponse({ read: true, write: true });
    }
    if (url.origin === SYNCER_ENDPOINT && url.pathname === '/xrpc/com.atproto.space.confirmRegistration') {
      if (!options.confirmOk) return jsonResponse({ challenge: 'wrong-challenge' });
      const parsed = typeof init?.body === 'string' ? (JSON.parse(init.body) as { readonly challenge?: string }) : {};
      return jsonResponse({ challenge: parsed.challenge ?? '' });
    }
    return new Response('not found', { status: 404 });
  });
}

function classifyAuthorizeError(error: unknown): string {
  if (error instanceof SpaceNotFound) return 'SpaceNotFound';
  if (error instanceof RepoTakendown) return 'RepoTakendown';
  if (error instanceof RepoDeactivated) return 'RepoDeactivated';
  if (error instanceof RepoSuspended) return 'RepoSuspended';
  if (error instanceof SpaceDeleted) return 'SpaceDeleted';
  if (error instanceof InvalidDelegationToken) return 'InvalidDelegationToken';
  if (error instanceof InvalidClientAttestation) return 'InvalidClientAttestation';
  if (error instanceof AppNotAuthorized) return 'AppNotAuthorized';
  if (error instanceof RegistrationNotConfirmed) return 'RegistrationNotConfirmed';
  if (error instanceof UpstreamFailure) return 'UpstreamFailure';
  throw error;
}

async function assertReplayNonceParity(environment: Env, state: ItfState): Promise<void> {
  const prunedAt = itfAsNumber(state.variables.prunedAt, 'prunedAt');
  const expectedPresent = new Set<string>();
  for (const mapName of ['replayNonces', 'attNonces'] as const) {
    for (const [rawKey, rawSlot] of itfAsMap(state.variables[mapName], mapName)) {
      const nonceExp = itfAsNumber(itfRecordField(itfAsRecord(rawSlot, mapName), 'nonceExp', mapName), 'nonceExp');
      if (nonceExp > prunedAt) expectedPresent.add(itfAsString(rawKey, `${mapName}.key`));
    }
  }
  const rows = await environment.ALTERAN_DB.prepare(`SELECT namespace, issuer, jti FROM replay_nonce WHERE jti IN ('jti1', 'jti2')`)
    .all<{ readonly namespace: string; readonly issuer: string; readonly jti: string }>();
  const actualPresent = new Set<string>();
  for (const row of rows.results ?? []) {
    const namespace = row.namespace === 'space-service-auth' ? 'service' : row.namespace === 'space-delegation' ? 'delegation' : 'attestation';
    const issuer = row.issuer === AUTH_DID ? 'didAuth' : row.issuer === BOB_DID ? 'didBob' : row.issuer === APP1_ID ? 'app1' : 'app2';
    actualPresent.add(`${namespace}:${issuer}:${row.jti}`);
  }
  expect(actualPresent).toEqual(expectedPresent);
}

async function assertSyncerRegParity(environment: Env, state: ItfState, space: string): Promise<void> {
  let expected = false;
  for (const [rawKey, rawRecord] of itfAsMap(state.variables.spaces, 'spaces')) {
    if (itfAsString(rawKey, 'spaces.key') === space) {
      expected = itfAsBoolean(itfRecordField(itfAsRecord(rawRecord, 'spaceRec'), 'regPresent', 'spaceRec'), 'regPresent');
    }
  }
  expect((await getSyncerNotifyRegistration(environment, mapSpaceUri(space), SYNCER_NOTIFY)) !== null).toBe(expected);
}

async function replayVerifyToken(
  environment: Env, cryptoBundle: CryptoBundle, step: StepLog, state: ItfState, nowSeconds: number,
  traceBaseSeconds: number, issuedTokens: Map<string, string>, resolveSigningKey: (did: string) => Promise<string | null>,
): Promise<void> {
  const key = `${step.target}:${step.actor}:${step.arg1}`;
  const expSeconds = traceBaseSeconds + step.num1 * TICK_SECONDS;
  const iatSeconds = expSeconds - TICK_SECONDS;
  let token = step.arg2 === 'replay' ? issuedTokens.get(key) : undefined;
  if (token === undefined) {
    if (step.target === 'service' || step.target === 'delegation') {
      const signer = step.flag1 ? (step.actor === 'didAuth' ? cryptoBundle.authorityKey : cryptoBundle.bobKey) : cryptoBundle.wrongSigningKey;
      token = step.target === 'service'
        ? await signEs256kJwt(signer, { typ: 'JWT' }, { iss: mapDid(step.actor), aud: AUTH_DID, lxm: 'com.atproto.space.test', iat: iatSeconds, exp: expSeconds, jti: step.arg1 })
        : await signEs256kJwt(signer, { typ: DELEGATION_TOKEN_TYP, kid: '#atproto' }, { iss: mapDid(step.actor), sub: SPACE_S1, aud: spaceHostAudience(AUTH_DID), iat: iatSeconds, exp: expSeconds, jti: step.arg1 });
    } else {
      const privateKey = step.flag1 ? (step.actor === 'app1' ? cryptoBundle.app1PrivateKey : cryptoBundle.app2PrivateKey) : cryptoBundle.wrongAttestationKey;
      token = await signAttestationJwt(privateKey, step.actor === 'app1' ? 'app1-k' : 'app2-k', mapAppId(step.actor), step.arg1, iatSeconds, expSeconds);
    }
  }
  let actualOutcome = 'Ok';
  try {
    if (step.target === 'service') {
      await verifySpaceServiceAuth(environment, new Request(`${BASE_ORIGIN}/xrpc/com.atproto.space.test`, { headers: { authorization: `Bearer ${token}` } }), {
        expectedLxm: 'com.atproto.space.test', acceptedAudiences: [AUTH_DID], nowSeconds, resolveSigningKey,
      });
    } else if (step.target === 'delegation') {
      const expectedSpace = step.arg2 === 'replay' ? SpaceRef.parse(parseSpaceToken('delegation', token).payload.sub) : SPACE_S1;
      await verifyDelegationToken(environment, token, expectedSpace, { resolveSigningKey });
    } else {
      await verifyClientAttestation(environment, token, spaceHostAudience(AUTH_DID), { fetchImplementation: buildOfflineFetch(cryptoBundle, { managedMode: 'allow', confirmOk: true }) });
    }
  } catch (error) {
    if (error instanceof XRPCError && (error.code === 'JwtExpired' || error.code === 'BadJwtSignature' || error.code === 'JwtReplayed')) actualOutcome = error.code;
    else if (error instanceof InvalidDelegationToken || error instanceof InvalidClientAttestation) {
      actualOutcome = error.message.includes('already been used') ? 'JwtReplayed'
        : error.message.includes('expired') || error.message.includes('timestamps') ? 'JwtExpired' : 'BadJwtSignature';
    } else throw error;
  }
  expect(actualOutcome).toBe(step.outcome);
  if (actualOutcome === 'Ok' && !issuedTokens.has(key)) issuedTokens.set(key, token);
  await assertReplayNonceParity(environment, state);
}

async function replayUseCredential(
  environment: Env, clock: VirtualClock, cryptoBundle: CryptoBundle, step: StepLog,
  credentials: Map<string, StoredCredential>, resolveSigningKey: (did: string) => Promise<string | null>,
): Promise<void> {
  const entry = credentials.get(`${step.target}:${step.arg1}`);
  if (entry === undefined) throw new Error(`Missing minted credential for ${step.target}:${step.arg1}`);
  const nowSeconds = Math.floor(clock.now() / 1000);
  const restoreTimeMs = clock.now();
  if (step.outcome === 'JwtExpired' && nowSeconds - TICK_SECONDS < entry.realExpSeconds) {
    clock.set((entry.realExpSeconds + TICK_SECONDS) * 1000);
  }
  try {
    if (step.flag1) {
      const request = new Request(`${BASE_ORIGIN}/xrpc/com.atproto.space.createRecord`, {
        method: 'POST', headers: { authorization: `Atproto-Space-Credential ${entry.token}` },
      });
      await expect(authenticateSpaceWriteOrManage(request, environment)).rejects.toThrow(InvalidToken);
      return;
    }
    const { headers } = await createSpaceSigHeaders({
      authorization: `Atproto-Space-Credential ${entry.token}`,
      audience: step.arg2 === 'badAud' ? BOB_DID : AUTH_DID,
      keypair: step.arg2 === 'badSig' ? cryptoBundle.wrongCredentialKeypair : cryptoBundle.credentialKeypair,
    });
    let actualOutcome = 'Ok';
    try {
      await authenticateSpaceRead(new Request(`${BASE_ORIGIN}/xrpc/com.atproto.space.getRepo`, { method: 'GET', headers }), environment, {
        spaceRef: step.arg2 === 'wrongSpace' ? (step.target === 's1' ? SPACE_S2 : SPACE_S1) : mapSpaceUri(step.target),
        repoDid: AUTH_DID, resolveSigningKey,
      });
    } catch (error) {
      if (error instanceof BadSpaceSignature) actualOutcome = 'BadSpaceSignature';
      else if (error instanceof CredentialRevoked) actualOutcome = 'CredentialRevoked';
      else if (error instanceof BadSpaceAudience) actualOutcome = 'BadSpaceAudience';
      else if (error instanceof InvalidCredential) actualOutcome = 'InvalidCredential';
      else if (error instanceof XRPCError && error.code === 'JwtExpired') actualOutcome = 'JwtExpired';
      else throw error;
    }
    expect(actualOutcome).toBe(step.outcome);
  } finally {
    clock.set(restoreTimeMs);
  }
}

async function replayTrace(
  environment: Env, clock: VirtualClock, cryptoBundle: CryptoBundle, trace: ItfTrace, traceBaseSeconds: number,
): Promise<void> {
  resetClientAttestationCachesForTests();
  resetDidCacheForTests();
  resetSafeClientCachesForTests();
  await resetSpaceTables(environment);
  clock.set(traceBaseSeconds * 1000);
  await setAccountState(environment, AUTH_DID, { tag: 'active' });
  await seedSpace(environment, SPACE_S1, 'memberAllowedApp1');

  const resolveSigningKey = async (did: string): Promise<string | null> =>
    did === AUTH_DID ? cryptoBundle.authorityKey.did() : did === BOB_DID ? cryptoBundle.bobKey.did() : null;
  const managedModes = new Map<string, 'allow' | 'outage'>([['s1', 'allow'], ['s2', 'allow']]);
  const issuedTokens = new Map<string, string>();
  const credentials = new Map<string, StoredCredential>();
  let pendingManaged: PendingManagedHandle | null = null;
  const pickFreshSlot = (space: string): string => (!credentials.has(`${space}:jti1`) ? 'jti1' : !credentials.has(`${space}:jti2`) ? 'jti2' : '');

  try {
    for (let stateIndex = 1; stateIndex < trace.states.length; stateIndex += 1) {
      const state = trace.states[stateIndex];
      const step = decodeStepLog(state);
      const nowSeconds = Math.floor(clock.now() / 1000);

      if (step.operation === 'idle') continue;
      if (step.operation === 'jumpClock') { clock.set((traceBaseSeconds + step.num1 * TICK_SECONDS) * 1000); continue; }
      if (step.operation === 'setHostStatus') { await setAccountState(environment, AUTH_DID, mapAccountState(step.arg1)); continue; }
      if (step.operation === 'setupSpace') { managedModes.set(step.target, step.arg1 === 'managedOutage' ? 'outage' : 'allow'); await seedSpace(environment, mapSpaceUri(step.target), step.arg1); continue; }
      if (step.operation === 'pruneEmptySpaceRepo') { await environment.ALTERAN_DB.prepare('DELETE FROM space_repo WHERE space = ?').bind(mapSpaceUri(step.target)).run(); continue; }
      if (step.operation === 'deleteSpace') { await deleteHostedSpace(environment, { spaceReference: SpaceRef.parse(mapSpaceUri(step.target)) }); continue; }
      if (step.operation === 'pruneExpired') {
        await pruneExpiredReplayNonces(environment, clock.now());
        await pruneExpiredRevokedSpaceCredentials(environment, clock.now());
        await assertReplayNonceParity(environment, state);
        continue;
      }
      if (step.operation === 'mintSpaceCred') {
        const expSeconds = traceBaseSeconds + step.num1 * TICK_SECONDS;
        const realJti = `${step.target}-${step.arg1}`;
        const token = await signEs256kJwt(cryptoBundle.authorityKey, { typ: SPACE_CREDENTIAL_TYP, kid: '#atproto' }, {
          iss: AUTH_DID, sub: mapSpaceUri(step.target), cnf: { kid: cryptoBundle.credentialKeypair.did() }, iat: expSeconds - 2 * TICK_SECONDS, exp: expSeconds, jti: realJti,
        });
        credentials.set(`${step.target}:${step.arg1}`, { token, realJti, realExpSeconds: expSeconds });
        continue;
      }
      if (step.operation === 'notifyRevoked') {
        const spaceUri = mapSpaceUri(step.target);
        const targetJti = credentials.get(`${step.target}:${step.arg1}`)?.realJti ?? `${step.target}-${step.arg1}`;
        const serviceToken = await signEs256kJwt(step.flag1 ? cryptoBundle.authorityKey : cryptoBundle.bobKey, { typ: 'JWT' }, {
          iss: step.flag1 ? AUTH_DID : BOB_DID, aud: AUTH_DID, lxm: 'com.atproto.space.notifyCredentialsRevoked', iat: nowSeconds, exp: nowSeconds + 60, jti: crypto.randomUUID(),
        });
        const response = await withStubbedGlobalFetch(buildOfflineFetch(cryptoBundle, { managedMode: 'allow', confirmOk: true }), () =>
          notifyCredentialsRevokedPost({
            request: new Request(`${BASE_ORIGIN}/xrpc/com.atproto.space.notifyCredentialsRevoked`, {
              method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${serviceToken}` },
              body: JSON.stringify({ space: spaceUri, credentials: [targetJti] }),
            }),
            url: new URL(`${BASE_ORIGIN}/xrpc/com.atproto.space.notifyCredentialsRevoked`),
            locals: { env: environment, cfContext: { waitUntil: () => {}, passThroughOnException: () => {} } },
          } as unknown as APIContext)
        );
        expect(response.status).toBe(step.outcome === 'Forbidden' ? 403 : 200);
        if (step.outcome === 'OkPersisted') expect(await isSpaceCredentialRevoked(environment, spaceUri, targetJti, clock.now())).toBe(true);
        continue;
      }
      if (step.operation === 'useSpaceCredential') { await replayUseCredential(environment, clock, cryptoBundle, step, credentials, resolveSigningKey); continue; }
      if (step.operation === 'verifyToken') { await replayVerifyToken(environment, cryptoBundle, step, state, nowSeconds, traceBaseSeconds, issuedTokens, resolveSigningKey); continue; }
      if (step.operation === 'authorizeSpaceSync') {
        const spaceUri = mapSpaceUri(step.target);
        const appName = step.arg1 === 'app1' || step.arg1 === 'app1BadSig' ? 'app1' : step.arg1 === 'app2' ? 'app2' : 'none';
        const delegationToken = step.actor === 'none' ? undefined : (issuedTokens.get(`delegation:${step.actor}:${step.arg2}`) ??
          await signEs256kJwt(step.flag1 ? (step.actor === 'didAuth' ? cryptoBundle.authorityKey : cryptoBundle.bobKey) : cryptoBundle.wrongSigningKey, { typ: DELEGATION_TOKEN_TYP, kid: '#atproto' }, {
            iss: mapDid(step.actor), sub: spaceUri, aud: spaceHostAudience(AUTH_DID), iat: nowSeconds, exp: nowSeconds + TICK_SECONDS, jti: step.arg2,
          }));
        const clientAttestation = appName === 'none' ? undefined : (issuedTokens.get(`attestation:${appName}:jti1`) ??
          await signAttestationJwt(step.arg1 !== 'app1BadSig' ? (appName === 'app1' ? cryptoBundle.app1PrivateKey : cryptoBundle.app2PrivateKey) : cryptoBundle.wrongAttestationKey, appName === 'app1' ? 'app1-k' : 'app2-k', mapAppId(appName), 'jti1', nowSeconds, nowSeconds + TICK_SECONDS));
        const parsedInput = parseAuthorizeSpaceSyncBody({
          space: spaceUri, credentialKey: cryptoBundle.credentialKeypair.did(),
          ...(delegationToken !== undefined ? { delegationToken } : {}),
          ...(clientAttestation !== undefined ? { clientAttestation } : {}),
          ...(step.num1 > 0 ? { notify: SYNCER_NOTIFY } : {}),
        });
        const managedMode = managedModes.get(step.target) ?? 'allow';
        const confirmOk = step.num1 !== 2;

        if (step.outcome === 'PendingManaged') {
          let notifyStarted: () => void = () => {};
          const startedPromise = new Promise<void>((resolve) => { notifyStarted = resolve; });
          let releaseGate: () => void = () => {};
          const gatePromise = new Promise<void>((resolve) => { releaseGate = resolve; });
          const promise = authorizeSpaceSync(environment, parsedInput, {
            fetchImplementation: buildOfflineFetch(cryptoBundle, { managedMode, confirmOk, onManagedStart: async () => { notifyStarted(); await gatePromise; } }),
            resolveSigningKey,
          });
          await startedPromise;
          pendingManaged = { promise, release: releaseGate };
          if (delegationToken !== undefined && !issuedTokens.has(`delegation:${step.actor}:${step.arg2}`)) issuedTokens.set(`delegation:${step.actor}:${step.arg2}`, delegationToken);
          if (clientAttestation !== undefined && appName !== 'none' && !issuedTokens.has(`attestation:${appName}:jti1`)) issuedTokens.set(`attestation:${appName}:jti1`, clientAttestation);
          await assertReplayNonceParity(environment, state);
          continue;
        }
        let actualOutcome = 'Authorized';
        let mintedToken: string | null = null;
        try {
          mintedToken = (await authorizeSpaceSync(environment, parsedInput, { fetchImplementation: buildOfflineFetch(cryptoBundle, { managedMode, confirmOk }), resolveSigningKey })).credential;
        } catch (error) {
          actualOutcome = classifyAuthorizeError(error);
        }
        expect(actualOutcome).toBe(step.outcome);
        if (delegationToken !== undefined && !PRE_DELEGATION_ERRORS.has(actualOutcome) && !issuedTokens.has(`delegation:${step.actor}:${step.arg2}`)) {
          issuedTokens.set(`delegation:${step.actor}:${step.arg2}`, delegationToken);
        }
        if (clientAttestation !== undefined && appName !== 'none' && !PRE_DELEGATION_ERRORS.has(actualOutcome) && actualOutcome !== 'InvalidClientAttestation' && !issuedTokens.has(`attestation:${appName}:jti1`)) {
          issuedTokens.set(`attestation:${appName}:jti1`, clientAttestation);
        }
        if (mintedToken !== null) {
          const verified = await verifySpaceCredential(environment, mintedToken, { resolveSigningKey });
          const slot = pickFreshSlot(step.target);
          if (slot !== '') credentials.set(`${step.target}:${slot}`, { token: mintedToken, realJti: verified.jti, realExpSeconds: verified.exp });
        }
        await assertSyncerRegParity(environment, state, step.target);
        await assertReplayNonceParity(environment, state);
        continue;
      }
      if (step.operation === 'authorizeSyncFinish') {
        if (pendingManaged === null) throw new Error('Expected pendingManaged handle for authorizeSyncFinish');
        const activeHandle = pendingManaged;
        pendingManaged = null;
        activeHandle.release();
        let actualOutcome = 'Authorized';
        let mintedToken: string | null = null;
        try {
          mintedToken = ((await activeHandle.promise) as { readonly credential: string }).credential;
        } catch (error) {
          actualOutcome = classifyAuthorizeError(error);
        }
        expect(actualOutcome).toBe(step.outcome);
        if (mintedToken !== null && step.arg2 !== '') {
          const parsed = parseSpaceToken('credential', mintedToken).payload;
          credentials.set(`${step.target}:${step.arg2}`, { token: mintedToken, realJti: parsed.jti, realExpSeconds: parsed.exp });
        }
        await assertSyncerRegParity(environment, state, step.target);
        continue;
      }
      throw new Error(`Unexpected operation in auth trace: ${step.operation}`);
    }
  } finally {
    if (pendingManaged !== null) {
      pendingManaged.release();
      await pendingManaged.promise.catch(() => { /* Drain cancelled in-flight managed sync promise during cleanup. */ });
    }
  }
}

describe('Quint MBT: space_auth_credentials (replay nonces, revocations & authorizeSpaceSync)', () => {
  it('replays Tier 1 witness traces and Tier 2 randomized traces against real Alteran services and D1', async () => {
    const clock = createVirtualClock(BASE_TIME_SECONDS * 1000);
    try {
      const environment = await makeEnv({
        PDS_DID: AUTH_DID, PDS_HANDLE: 'alice.myhost.org', PDS_HOSTNAME: 'pds.myhost.org', REPO_SIGNING_KEY: AUTH_KEY_HEX,
      });
      const [app1Pair, app2Pair, wrongAttPair] = await Promise.all([generateKeyPair('ES256'), generateKeyPair('ES256'), generateKeyPair('ES256')]);
      const cryptoBundle: CryptoBundle = {
        authorityKey: await Secp256k1Keypair.import(AUTH_KEY_HEX),
        bobKey: await Secp256k1Keypair.import(BOB_KEY_HEX),
        wrongSigningKey: await Secp256k1Keypair.create(),
        credentialKeypair: await P256Keypair.create(),
        wrongCredentialKeypair: await P256Keypair.create(),
        app1PrivateKey: app1Pair.privateKey,
        app2PrivateKey: app2Pair.privateKey,
        wrongAttestationKey: wrongAttPair.privateKey,
        app1Jwk: { ...(await exportJWK(app1Pair.publicKey)), kid: 'app1-k', alg: 'ES256' },
        app2Jwk: { ...(await exportJWK(app2Pair.publicKey)), kid: 'app2-k', alg: 'ES256' },
      };

      await resetSpaceTables(environment);
      expect(await consumeReplayNonce(environment, 'space-service-auth', AUTH_DID, 'smoke', clock.now() + 5_000)).toBe(true);
      expect(await consumeReplayNonce(environment, 'space-delegation', AUTH_DID, 'smoke', clock.now() + 5_000)).toBe(true);
      expect(await consumeReplayNonce(environment, 'space-attestation', AUTH_DID, 'smoke', clock.now() + 5_000)).toBe(true);
      expect((await verifyDelegationToken(environment, await mintDelegationToken(environment, SPACE_S1), SPACE_S1)).repo).toBe(AUTH_DID);
      const verifiedCredential = await verifySpaceCredential(environment, await mintSpaceCredential(environment, { spaceRef: SPACE_S1, credentialKey: cryptoBundle.credentialKeypair.did() }));
      await recordRevokedSpaceCredentials(environment, SPACE_S1, [verifiedCredential.jti], clock.now());
      expect(await pruneExpiredRevokedSpaceCredentials(environment, clock.now() + SPACE_CREDENTIAL_REVOCATION_TTL_MS - 1_000)).toBe(0);
      expect(await isSpaceCredentialRevoked(environment, SPACE_S1, verifiedCredential.jti, clock.now() + SPACE_CREDENTIAL_REVOCATION_TTL_MS - 1_000)).toBe(true);
      expect(await pruneExpiredRevokedSpaceCredentials(environment, clock.now() + SPACE_CREDENTIAL_REVOCATION_TTL_MS)).toBe(1);

      let nextTraceBaseSeconds = BASE_TIME_SECONDS;
      const witnessTraces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: '0x1' });
      expect(witnessTraces.length).toBeGreaterThanOrEqual(5);
      for (const namedTrace of witnessTraces) {
        nextTraceBaseSeconds += TRACE_STRIDE_SECONDS;
        await replayTrace(environment, clock, cryptoBundle, namedTrace.trace, nextTraceBaseSeconds);
      }

      const randomTraces = await generateRandomMbtTraces(SPECIFICATION_PATH, { seed: '0xa074c1', traces: 5, maxSamples: 30, maxSteps: 14 });
      expect(randomTraces.length).toBeGreaterThanOrEqual(1);
      for (const namedTrace of randomTraces) {
        nextTraceBaseSeconds += TRACE_STRIDE_SECONDS;
        await replayTrace(environment, clock, cryptoBundle, namedTrace.trace, nextTraceBaseSeconds);
      }
    } finally {
      clock.restore();
    }
  });
});
