import { afterAll, beforeAll, describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { SpaceRef } from '@atproto/syntax';
import type { D1Database, D1PreparedStatement } from '@cloudflare/workers-types';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import type { AccountState } from '../src/lib/account-state';
import { InvalidRequest } from '../src/lib/errors';
import { resetDidCacheForTests } from '../src/lib/space/did-resolution';
import { SpaceDeleted } from '../src/lib/space/errors';
import { resetSafeClientCachesForTests } from '../src/lib/space/safe-client';
import { createHostedSpace, deleteHostedSpace } from '../src/services/space/lifecycle/manager';
import { dispatchRepoUpdateNotification } from '../src/services/space/notifications/delivery';
import { buildRemoteNotifyOutboxStatements, putSyncerNotifyRegistration } from '../src/services/space/notifications/outbox';
import { REGISTRATION_EXPIRED_NOTICE_TYPE, SPACE_DELETED_NOTICE_TYPE } from '../src/services/space/notifications/retry-store';
import { drainSpaceNotificationRetries } from '../src/services/space/notifications/runner';
import { deliverSpaceUpdate } from '../src/services/space/notifications/syncer-fanout';
import { nextSpaceTid, resetSpaceTidStateForTests } from '../src/services/space/writers/tid';
import { createVirtualClock, resetSpaceTables, type VirtualClock } from './helpers/quint-harness';
import {
  decodeStepLog, generateRandomMbtTraces, generateWitnessItfTraces,
  itfAsBoolean, itfAsNumber, itfAsRecord, itfAsString, itfRecordField,
  type ItfState, type ItfValue, type NamedItfTrace,
} from './helpers/quint-itf';
import {
  AUTHORITY_DID, LOCAL_SPACE_URI, REMOTE_AUTHORITY_DID, REMOTE_HOST_ORIGIN, REMOTE_SPACE_URI,
  SYNCER_ORIGIN, WRITER_KEY_HEX, createCapturingExecutionContext, createNotificationTestEnv,
  createRoutedPublicFetch, jsonResponse, makeDigest, makeMockDidDocument, seedActiveMemberspace,
} from './helpers/space-notifications';

const SPECIFICATION_PATH = decodeURIComponent(new URL('../specs/quint/space_notifications_outbox.qnt', import.meta.url).pathname);
const BASE_MILLISECONDS = Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000);
const TRACE_STRIDE_MILLISECONDS = 10 * 24 * 60 * 60 * 1000;
const TICK_MILLISECONDS = 18 * 60 * 60 * 1000;
const BASELINE_EXPIRES_ISO = new Date(BASE_MILLISECONDS + 3650 * 24 * 60 * 60 * 1000).toISOString();
const LOCAL_SPACE_REFERENCE = SpaceRef.parse(LOCAL_SPACE_URI);
const REMOTE_SPACE_REFERENCE = SpaceRef.parse(REMOTE_SPACE_URI);
// Pre-seed 3 active registrations on SYNCER_ORIGIN so ep1 + ep2 hit the real 5/origin cap.
const BASELINE_TOKENS = ['tok-base-1', 'tok-base-2', 'tok-base-3'] as const;
const OVERFLOW_TOKEN = 'tok-overflow';
const CRASH_ABORT_ERRORS = new WeakSet<Error>();
const HTTP_STATUS_BY_OUTCOME: Readonly<Record<string, number>> = { ok: 200, permanent: 400, retryable: 503 };
const ACCOUNT_STATE_BY_STATUS: Readonly<Record<string, AccountState>> = {
  active: { tag: 'active' }, deactivated: { tag: 'deactivated' }, takendown: { tag: 'takendown' }, deleted: { tag: 'deleted' },
};

type Deferred<Value> = { readonly promise: Promise<Value>; readonly resolve: (value: Value) => void; readonly reject: (error: Error) => void };
type InFlightRepoTask = { readonly respond: (status: number) => void; readonly abort: () => void; readonly completed: Promise<void> };
type SyncerWaiter = { readonly token: string; readonly targetCount: number; readonly resolve: () => void };
type SyncerTaskGroup = { readonly abortedTokens: Set<string>; readonly completedCounts: Map<string, number>; readonly waiters: SyncerWaiter[]; completed: Promise<void> };
type InFlightSyncerHandle = { readonly token: string; readonly respond: (status: number) => void; readonly abort: () => void; readonly group: SyncerTaskGroup };
type CronSession = {
  crashed: boolean; readonly acquireCompleted: Deferred<void>; readonly gateAfterAcquire: Deferred<void>;
  readonly httpStarted: Deferred<void>; readonly arrivedBeforeRelease: Deferred<void>; readonly gateBeforeRelease: Deferred<void>;
  pendingHttp: Deferred<number> | null; completed: Promise<void>;
};
type RepoRetryDatabaseRow = { readonly repo: string; readonly space: string; readonly repoRev: string; readonly attempts: number; readonly retryAt: number; readonly expiresAt: number };
type RegistrationDatabaseRow = { readonly endpoint: string; readonly token: string; readonly expiresAt: string; readonly expiryNotified: number };
type SyncerRetryDatabaseRow = { readonly endpoint: string; readonly token: string; readonly noticeJson: string; readonly attempts: number; readonly retryAt: number; readonly expiresAt: number };

const clockToMilliseconds = (clock: number, baseMilliseconds: number): number => baseMilliseconds + clock * TICK_MILLISECONDS;
const clockToIso = (clock: number, baseMilliseconds: number): string => new Date(clockToMilliseconds(clock, baseMilliseconds)).toISOString();
const tokenForEndpoint = (endpointName: string): string => `tok-${endpointName}`;
const endpointFromToken = (token: string): string | null => (token === 'tok-ep1' ? 'ep1' : token === 'tok-ep2' ? 'ep2' : null);
const fieldBoolean = (fields: Readonly<Record<string, ItfValue>>, name: string): boolean => itfAsBoolean(itfRecordField(fields, name, name), name);
const fieldNumber = (fields: Readonly<Record<string, ItfValue>>, name: string): number => itfAsNumber(itfRecordField(fields, name, name), name);
const fieldString = (fields: Readonly<Record<string, ItfValue>>, name: string): string => itfAsString(itfRecordField(fields, name, name), name);
const ignoreCrashAbort = (error: unknown): void => { if (!(error instanceof Error) || !CRASH_ABORT_ERRORS.has(error)) throw error; };
const flushMicrotasks = async (): Promise<void> => { for (let round = 0; round < 6; round += 1) await Promise.resolve(); };
const createCrashAbortError = (label: string): Error => { const error = new Error(`Simulated worker crash abort: ${label}`); CRASH_ABORT_ERRORS.add(error); return error; };
const outcomeToHttpStatus = (outcome: string): number => { const status = HTTP_STATUS_BY_OUTCOME[outcome]; if (status === undefined) throw new Error(`Unexpected HTTP outcome: ${outcome}`); return status; };
function createDeferred<Value>(): Deferred<Value> {
  let resolveFunction: ((value: Value) => void) | null = null;
  let rejectFunction: ((error: Error) => void) | null = null;
  const promise = new Promise<Value>((resolve, reject) => { resolveFunction = resolve; rejectFunction = reject; });
  if (resolveFunction === null || rejectFunction === null) throw new Error('Failed to initialize deferred');
  return { promise, resolve: resolveFunction, reject: rejectFunction };
}

function createAbortableDatabaseProxy(
  database: D1Database,
  hooks: {
    readonly isAborted: (sql: string, bindings: readonly unknown[]) => boolean;
    readonly onCompleted?: (sql: string, bindings: readonly unknown[]) => void;
    readonly beforeExecute?: (sql: string, bindings: readonly unknown[]) => Promise<void>;
    readonly afterExecute?: (sql: string, bindings: readonly unknown[]) => Promise<void>;
  },
): D1Database {
  const wrap = (statement: D1PreparedStatement, sql: string, bindings: readonly unknown[]): D1PreparedStatement =>
    new Proxy(statement, {
      get(target, property) {
        if (property === 'bind') return (...values: unknown[]) => wrap(target.bind(...values), sql, values);
        if (property === 'run' || property === 'first' || property === 'all' || property === 'raw') {
          return async (...argumentsList: unknown[]) => {
            if (hooks.isAborted(sql, bindings)) throw createCrashAbortError(sql.slice(0, 48));
            if (hooks.beforeExecute !== undefined) await hooks.beforeExecute(sql, bindings);
            if (hooks.isAborted(sql, bindings)) throw createCrashAbortError(sql.slice(0, 48));
            const method = Reflect.get(target, property, target) as (...argumentsPassed: unknown[]) => Promise<unknown>;
            const result = await method.apply(target, argumentsList);
            if (hooks.afterExecute !== undefined) await hooks.afterExecute(sql, bindings);
            if (hooks.isAborted(sql, bindings)) throw createCrashAbortError(sql.slice(0, 48));
            hooks.onCompleted?.(sql, bindings);
            return result;
          };
        }
        const value: unknown = Reflect.get(target, property, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
  return new Proxy(database, {
    get(target, property) {
      if (property === 'prepare') return (sql: string) => wrap(target.prepare(sql), sql, []);
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

function createSyncerTaskGroup(baseEnvironment: Env): {
  readonly environment: Env;
  readonly group: SyncerTaskGroup;
  readonly waitForCount: (token: string, targetCount: number) => Promise<void>;
} {
  const group: SyncerTaskGroup = { abortedTokens: new Set<string>(), completedCounts: new Map<string, number>(), waiters: [], completed: Promise.resolve() };
  const findToken = (bindings: readonly unknown[]): string | null => bindings.find((value): value is string => typeof value === 'string' && value.startsWith('tok-')) ?? null;
  const database = createAbortableDatabaseProxy(baseEnvironment.ALTERAN_DB, {
    isAborted: (_sql, bindings) => { const token = findToken(bindings); return token !== null && group.abortedTokens.has(token); },
    onCompleted: (sql, bindings) => {
      if (!sql.includes('space_syncer_notification_retry') && !sql.includes('DELETE FROM space_notify_registration')) return;
      const token = findToken(bindings);
      if (token === null) return;
      const nextCount = (group.completedCounts.get(token) ?? 0) + 1;
      group.completedCounts.set(token, nextCount);
      for (let index = group.waiters.length - 1; index >= 0; index -= 1) {
        const waiter = group.waiters[index];
        if (waiter.token === token && nextCount >= waiter.targetCount) { group.waiters.splice(index, 1); waiter.resolve(); }
      }
    },
  });
  return {
    environment: { ...baseEnvironment, ALTERAN_DB: database }, group,
    waitForCount: (token: string, targetCount: number): Promise<void> => {
      if ((group.completedCounts.get(token) ?? 0) >= targetCount) return Promise.resolve();
      const deferred = createDeferred<void>();
      group.waiters.push({ token, targetCount, resolve: () => deferred.resolve(undefined) });
      return deferred.promise;
    },
  };
}

function createDeferredSyncerFanoutFetch(
  endpoints: readonly string[], expectedNoticeType: string | null, assertActiveAccount: () => void,
): { readonly fetchImplementation: typeof fetch; readonly collectHandles: (group: SyncerTaskGroup, prefix: string) => Promise<readonly { readonly endpointName: string; readonly handle: InFlightSyncerHandle }[]> } {
  const enteredMap = new Map<string, Deferred<void>>(endpoints.map((name) => [name, createDeferred<void>()]));
  const responseMap = new Map<string, Deferred<number>>(endpoints.map((name) => [name, createDeferred<number>()]));
  const fetchImplementation = createRoutedPublicFetch(async (url, init) => {
    if (url.pathname !== '/xrpc/com.atproto.space.notifySpaceUpdate') return new Response(null, { status: 404 });
    const payload = JSON.parse(String(init?.body ?? '{}')) as { readonly token: string; readonly update: { readonly $type: string } };
    if (payload.token.startsWith('tok-base-') || (expectedNoticeType !== null && payload.update.$type !== expectedNoticeType)) return new Response(null, { status: 200 });
    const endpointName = endpointFromToken(payload.token);
    const entered = endpointName !== null ? enteredMap.get(endpointName) : undefined;
    const responseDeferred = endpointName !== null ? responseMap.get(endpointName) : undefined;
    if (entered === undefined || responseDeferred === undefined) return new Response(null, { status: 404 });
    assertActiveAccount();
    entered.resolve(undefined);
    return new Response(null, { status: await responseDeferred.promise });
  });
  return {
    fetchImplementation,
    collectHandles: async (group: SyncerTaskGroup, prefix: string) => {
      const handles: Array<{ readonly endpointName: string; readonly handle: InFlightSyncerHandle }> = [];
      for (const endpointName of endpoints) {
        const entered = enteredMap.get(endpointName);
        const responseDeferred = responseMap.get(endpointName);
        if (entered === undefined || responseDeferred === undefined) continue;
        await entered.promise;
        handles.push({ endpointName, handle: { token: tokenForEndpoint(endpointName), group, respond: (status: number) => responseDeferred.resolve(status), abort: () => responseDeferred.reject(createCrashAbortError(`${prefix}-${endpointName}`)) } });
      }
      return handles;
    },
  };
}

async function seedBaselineOriginRegistrations(environment: Env): Promise<void> {
  for (const token of BASELINE_TOKENS) await putSyncerNotifyRegistration(environment, { space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token, expiresAt: BASELINE_EXPIRES_ISO });
}

async function assertDatabaseParity(
  environment: Env, state: ItfState, repoRevisionToTid: ReadonlyMap<number, string>,
  spaceRevisionToTid: ReadonlyMap<number, string>, traceBaseMilliseconds: number, traceLabel: string,
): Promise<void> {
  const clock = itfAsNumber(state.variables.clock, 'clock');
  const spaceState = itfAsString(state.variables.spaceState, 'spaceState');
  const nowMilliseconds = clockToMilliseconds(clock, traceBaseMilliseconds);
  const label = `${traceLabel}[state=${state.index}]`;

  const repoFields = itfAsRecord(state.variables.repoRetry, 'repoRetry');
  const repoRows: readonly RepoRetryDatabaseRow[] = (await environment.ALTERAN_DB.prepare('SELECT repo, space, repo_rev AS repoRev, attempts, retry_at AS retryAt, expires_at AS expiresAt FROM space_notification_retry').all<RepoRetryDatabaseRow>()).results ?? [];
  if (!fieldBoolean(repoFields, 'exists')) expect(repoRows, `${label} repoRetry`).toEqual([]);
  else {
    expect(repoRows.length, `${label} repoRetry`).toBe(1);
    const actual = repoRows[0];
    expect([actual.repo, actual.space, actual.repoRev, actual.attempts, actual.retryAt <= nowMilliseconds, actual.expiresAt <= nowMilliseconds], `${label} repo`).toEqual([
      AUTHORITY_DID, REMOTE_SPACE_URI, repoRevisionToTid.get(fieldNumber(repoFields, 'repoRev')), fieldNumber(repoFields, 'attempts'),
      fieldNumber(repoFields, 'retryAt') <= clock, fieldNumber(repoFields, 'expiresAt') <= clock,
    ]);
  }

  const registrationRows: readonly RegistrationDatabaseRow[] = (await environment.ALTERAN_DB.prepare('SELECT endpoint, token, expires_at AS expiresAt, expiry_notified AS expiryNotified FROM space_notify_registration WHERE space = ?').bind(LOCAL_SPACE_URI).all<RegistrationDatabaseRow>()).results ?? [];
  if (spaceState === 'deleted') expect(registrationRows, `${label} deleted regs`).toEqual([]);
  else {
    expect(registrationRows.filter((row: RegistrationDatabaseRow) => row.token.startsWith('tok-base-')).length, `${label} baseline`).toBe(BASELINE_TOKENS.length);
    for (const [endpointName, variableName] of [['ep1', 'reg1'], ['ep2', 'reg2']] as const) {
      const fields = itfAsRecord(state.variables[variableName], variableName);
      const matched = registrationRows.find((row: RegistrationDatabaseRow) => row.token === tokenForEndpoint(endpointName)) ?? null;
      if (!fieldBoolean(fields, 'exists')) expect(matched, `${label} ${endpointName} reg`).toBeNull();
      else if (matched !== null) expect([matched.endpoint, matched.expiresAt, matched.expiryNotified], `${label} ${endpointName} reg`).toEqual([SYNCER_ORIGIN, clockToIso(fieldNumber(fields, 'expiresAt'), traceBaseMilliseconds), fieldBoolean(fields, 'expiryNotified') ? 1 : 0]);
      else expect(matched, `${label} ${endpointName} reg`).not.toBeNull();
    }
  }

  const syncerRetryRows: readonly SyncerRetryDatabaseRow[] = (await environment.ALTERAN_DB.prepare('SELECT endpoint, token, notice_json AS noticeJson, attempts, retry_at AS retryAt, expires_at AS expiresAt FROM space_syncer_notification_retry WHERE space = ?').bind(LOCAL_SPACE_URI).all<SyncerRetryDatabaseRow>()).results ?? [];
  expect(syncerRetryRows.filter((row: SyncerRetryDatabaseRow) => row.token.startsWith('tok-base-')), `${label} baseline retries`).toEqual([]);
  for (const [endpointName, variableName] of [['ep1', 'sRetry1'], ['ep2', 'sRetry2']] as const) {
    const fields = itfAsRecord(state.variables[variableName], variableName);
    const matched = syncerRetryRows.find((row: SyncerRetryDatabaseRow) => row.token === tokenForEndpoint(endpointName)) ?? null;
    if (!fieldBoolean(fields, 'exists')) expect(matched, `${label} ${endpointName} sRetry`).toBeNull();
    else if (matched !== null) {
      const expectedKind = fieldString(fields, 'kind');
      const parsedNotice = JSON.parse(matched.noticeJson) as { readonly $type: string; readonly spaceRev?: string };
      expect(parsedNotice.$type, `${label} ${endpointName} kind`).toBe(expectedKind === 'deleted' ? SPACE_DELETED_NOTICE_TYPE : REGISTRATION_EXPIRED_NOTICE_TYPE);
      if (expectedKind === 'expired') expect(parsedNotice.spaceRev, `${label} ${endpointName} rev`).toBe(spaceRevisionToTid.get(fieldNumber(fields, 'spaceRev')));
      expect([matched.attempts, matched.retryAt <= nowMilliseconds, matched.expiresAt <= nowMilliseconds], `${label} ${endpointName} sched`).toEqual([
        fieldNumber(fields, 'attempts'), fieldNumber(fields, 'retryAt') <= clock, fieldNumber(fields, 'expiresAt') <= clock,
      ]);
    } else expect(matched, `${label} ${endpointName} sRetry`).not.toBeNull();
  }

  const leaseFields = itfAsRecord(state.variables.lease, 'lease');
  const leaseRow = await environment.ALTERAN_DB.prepare('SELECT owner, expires_at AS expiresAt FROM space_notification_lease WHERE id = 1').first<{ readonly owner: string; readonly expiresAt: number }>();
  if (!fieldBoolean(leaseFields, 'exists')) expect(leaseRow, `${label} lease`).toBeNull();
  else if (leaseRow !== null) {
    const expectedExpires = fieldNumber(leaseFields, 'expiresAt');
    expect([leaseRow.owner, leaseRow.expiresAt], `${label} lease`).toEqual([fieldString(leaseFields, 'owner'), expectedExpires === -1 ? 0 : clockToMilliseconds(expectedExpires, traceBaseMilliseconds)]);
  } else expect(leaseRow, `${label} lease`).not.toBeNull();
}

async function startSteppedCronSession(
  environment: Env, remoteDidDocument: Readonly<Record<string, unknown>>,
  owner: string, targetKind: string, nowMilliseconds: number, assertActiveAccount: () => void,
): Promise<CronSession> {
  const session: CronSession = {
    crashed: false, acquireCompleted: createDeferred<void>(), gateAfterAcquire: createDeferred<void>(),
    httpStarted: createDeferred<void>(), arrivedBeforeRelease: createDeferred<void>(), gateBeforeRelease: createDeferred<void>(),
    pendingHttp: null, completed: Promise.resolve(),
  };
  const cronDatabase = createAbortableDatabaseProxy(environment.ALTERAN_DB, {
    isAborted: () => session.crashed,
    beforeExecute: async (sql) => { if (sql.includes('UPDATE space_notification_lease')) { session.arrivedBeforeRelease.resolve(undefined); await session.gateBeforeRelease.promise; } },
    afterExecute: async (sql) => { if (sql.includes('INSERT INTO space_notification_lease')) { session.acquireCompleted.resolve(undefined); await session.gateAfterAcquire.promise; } },
  });
  const cronFetch = createRoutedPublicFetch(async (url) => {
    if (url.hostname === 'plc.directory') return jsonResponse(remoteDidDocument);
    if (url.pathname === '/xrpc/com.atproto.space.notifyRepoUpdate' || url.pathname === '/xrpc/com.atproto.space.notifySpaceUpdate') {
      assertActiveAccount();
      const responseDeferred = createDeferred<number>();
      session.pendingHttp = responseDeferred;
      session.httpStarted.resolve(undefined);
      return new Response(null, { status: await responseDeferred.promise });
    }
    return new Response(null, { status: 404 });
  });
  session.completed = drainSpaceNotificationRetries(
    { ...environment, ALTERAN_DB: cronDatabase },
    { nowMs: nowMilliseconds, owner, maxRepoRetries: targetKind === 'repo' ? 1 : 0, maxSyncerRetries: targetKind === 'syncer' ? 1 : 0, leaseDurationMs: TICK_MILLISECONDS, fetchImplementation: cronFetch },
  ).then(() => undefined).catch(ignoreCrashAbort);
  await session.acquireCompleted.promise;
  return session;
}

async function replayOutboxTrace(environment: Env, remoteDidDocument: Readonly<Record<string, unknown>>, namedTrace: NamedItfTrace, traceBaseMilliseconds: number): Promise<void> {
  resetDidCacheForTests();
  resetSafeClientCachesForTests();
  resetSpaceTidStateForTests();
  await resetSpaceTables(environment);
  await setAccountState(environment, AUTHORITY_DID, { tag: 'active' });

  const virtualClock: VirtualClock = createVirtualClock(traceBaseMilliseconds);
  const repoRevisionToTid = new Map<number, string>();
  const spaceRevisionToTid = new Map<number, string>();
  const inFlightRepoTasks = new Map<number, InFlightRepoTask>();
  const inFlightExpiredByEndpoint = new Map<string, InFlightSyncerHandle>();
  const inFlightDeletedQueues = new Map<string, InFlightSyncerHandle[]>([['ep1', []], ['ep2', []]]);
  const activeCronSessions = new Map<string, CronSession>();
  const allSyncerGroups: SyncerTaskGroup[] = [];
  let lastRepoTid: string | undefined;
  let lastSpaceTid: string | undefined;
  let currentAccountStatus = 'active';
  let currentClock = 0;
  const assertActiveAccount = (): void => { expect(currentAccountStatus).toBe('active'); };

  try {
    await seedActiveMemberspace(environment, LOCAL_SPACE_URI);
    await seedBaselineOriginRegistrations(environment);
    await assertDatabaseParity(environment, namedTrace.trace.states[0], repoRevisionToTid, spaceRevisionToTid, traceBaseMilliseconds, namedTrace.name);

    for (let stateIndex = 1; stateIndex < namedTrace.trace.states.length; stateIndex += 1) {
      const previousState = namedTrace.trace.states[stateIndex - 1];
      const state = namedTrace.trace.states[stateIndex];
      const step = decodeStepLog(state);

      switch (step.operation) {
        case 'commitRemoteWrite': {
          const tid = nextSpaceTid(lastRepoTid, virtualClock.now());
          lastRepoTid = tid;
          repoRevisionToTid.set(step.num1, tid);
          const digest = makeDigest(step.num1);
          await environment.ALTERAN_DB.batch([
            environment.ALTERAN_DB.prepare('INSERT INTO space_repo (space, set_hash, rev, emptied_at) VALUES (?, ?, ?, NULL) ON CONFLICT(space) DO UPDATE SET set_hash = excluded.set_hash, rev = excluded.rev, emptied_at = NULL').bind(REMOTE_SPACE_URI, `hash-${step.num1}`, tid),
            ...buildRemoteNotifyOutboxStatements(environment, { repo: AUTHORITY_DID, space: REMOTE_SPACE_URI, repoRev: tid, data: digest, nowMs: virtualClock.now() }),
          ]);
          let aborted = false;
          const entered = createDeferred<void>();
          const responseDeferred = createDeferred<number>();
          const fetchImplementation = createRoutedPublicFetch(async (url) => {
            if (url.hostname === 'plc.directory') return jsonResponse(remoteDidDocument);
            if (url.pathname === '/xrpc/com.atproto.space.notifyRepoUpdate') {
              assertActiveAccount();
              entered.resolve(undefined);
              return new Response(null, { status: await responseDeferred.promise });
            }
            return new Response(null, { status: 404 });
          });
          const capturing = createCapturingExecutionContext();
          await dispatchRepoUpdateNotification(
            { ...environment, ALTERAN_DB: createAbortableDatabaseProxy(environment.ALTERAN_DB, { isAborted: () => aborted }) },
            capturing.executionContext,
            { spaceReference: REMOTE_SPACE_REFERENCE, writerDid: AUTHORITY_DID, commit: { rev: tid, setHash: new Uint8Array(2048), data: digest }, fetchImplementation },
          );
          await entered.promise;
          inFlightRepoTasks.set(step.num1, { respond: (status: number) => responseDeferred.resolve(status), abort: () => { aborted = true; responseDeferred.reject(createCrashAbortError(`wuRepo-${step.num1}`)); }, completed: capturing.flush().catch(ignoreCrashAbort) });
          break;
        }
        case 'waitUntilRepoFinish':
        case 'waitUntilCrashRepo': {
          const task = inFlightRepoTasks.get(step.num1);
          if (task === undefined) throw new Error(`Missing repo waitUntil for revision ${step.num1}`);
          inFlightRepoTasks.delete(step.num1);
          if (step.operation === 'waitUntilCrashRepo') task.abort(); else task.respond(outcomeToHttpStatus(step.outcome));
          await task.completed;
          break;
        }
        case 'registerOrRenewSyncer':
          await putSyncerNotifyRegistration(environment, { space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: tokenForEndpoint(step.target), expiresAt: clockToIso(currentClock + step.num1, traceBaseMilliseconds) });
          break;
        case 'attemptOriginQuotaOverflow':
          await expect(putSyncerNotifyRegistration(environment, { space: LOCAL_SPACE_URI, endpoint: SYNCER_ORIGIN, token: OVERFLOW_TOKEN, expiresAt: clockToIso(currentClock + 1, traceBaseMilliseconds) }))
            .rejects.toThrow(step.outcome === 'spaceDeleted' ? SpaceDeleted : InvalidRequest);
          break;
        case 'claimLapsedAndStartWaitUntil': {
          const spaceTid = nextSpaceTid(lastSpaceTid, virtualClock.now());
          lastSpaceTid = spaceTid;
          spaceRevisionToTid.set(step.num1, spaceTid);
          const claimed = (['ep1', 'ep2'] as const).filter((name) => {
            const variableName = name === 'ep1' ? 'wuExp1' : 'wuExp2';
            return !fieldBoolean(itfAsRecord(previousState.variables[variableName], variableName), 'active') && fieldBoolean(itfAsRecord(state.variables[variableName], variableName), 'active');
          });
          const tracked = createSyncerTaskGroup(environment);
          allSyncerGroups.push(tracked.group);
          const fanout = createDeferredSyncerFanoutFetch(claimed, REGISTRATION_EXPIRED_NOTICE_TYPE, assertActiveAccount);
          tracked.group.completed = deliverSpaceUpdate(
            tracked.environment, LOCAL_SPACE_REFERENCE,
            { $type: 'com.atproto.space.defs#repoWrite', repo: AUTHORITY_DID, repoRev: spaceTid, data: { $bytes: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' }, spaceRev: spaceTid },
            { fetchImplementation: fanout.fetchImplementation },
          ).catch(ignoreCrashAbort);
          for (const entry of await fanout.collectHandles(tracked.group, 'wuExpired')) inFlightExpiredByEndpoint.set(entry.endpointName, entry.handle);
          break;
        }
        case 'deleteSpaceWithOutbox': {
          const expected = (['ep1', 'ep2'] as const).filter((name) => fieldBoolean(itfAsRecord(previousState.variables[name === 'ep1' ? 'reg1' : 'reg2'], 'reg'), 'exists'));
          const tracked = createSyncerTaskGroup(environment);
          allSyncerGroups.push(tracked.group);
          const fanout = createDeferredSyncerFanoutFetch(expected, null, assertActiveAccount);
          const capturing = createCapturingExecutionContext();
          expect((await deleteHostedSpace(tracked.environment, { spaceReference: LOCAL_SPACE_REFERENCE, executionContext: capturing.executionContext, fetchImplementation: fanout.fetchImplementation })).deleted).toBe(true);
          tracked.group.completed = capturing.flush().catch(ignoreCrashAbort);
          await Promise.all(BASELINE_TOKENS.map((token) => tracked.waitForCount(token, 1)));
          for (const entry of await fanout.collectHandles(tracked.group, 'wuDeleted')) inFlightDeletedQueues.get(entry.endpointName)?.push(entry.handle);
          break;
        }
        case 'recreateSpace':
          await createHostedSpace(environment, { authorityDid: AUTHORITY_DID, spaceType: LOCAL_SPACE_REFERENCE.spaceType, skey: LOCAL_SPACE_REFERENCE.skey, policy: { $type: 'com.atproto.memberspace.policy', publicWrite: false } });
          await seedBaselineOriginRegistrations(environment);
          break;
        case 'waitUntilExpiredFinish':
        case 'waitUntilDeletedFinish':
        case 'waitUntilCrashSyncer': {
          const isExpired = step.operation === 'waitUntilExpiredFinish' || (step.operation === 'waitUntilCrashSyncer' && step.arg1 === 'expired');
          const handle = isExpired
            ? (() => { const found = inFlightExpiredByEndpoint.get(step.target); inFlightExpiredByEndpoint.delete(step.target); return found; })()
            : (step.flag1 ? inFlightDeletedQueues.get(step.target)?.shift() : inFlightDeletedQueues.get(step.target)?.pop());
          if (handle === undefined) throw new Error(`Missing syncer handle for ${step.operation} ${step.target}`);
          if (step.operation === 'waitUntilCrashSyncer') { handle.group.abortedTokens.add(handle.token); handle.abort(); await flushMicrotasks(); }
          else {
            const previousCount = handle.group.completedCounts.get(handle.token) ?? 0;
            const taskFields = itfAsRecord(previousState.variables[step.target === 'ep1' ? 'wuExp1' : 'wuExp2'], 'wuExp');
            const retryFields = itfAsRecord(previousState.variables[step.target === 'ep1' ? 'sRetry1' : 'sRetry2'], 'sRetry');
            const expiredMatches = isExpired && fieldBoolean(retryFields, 'exists') && fieldString(retryFields, 'kind') === 'expired' &&
              fieldNumber(retryFields, 'spaceRev') === fieldNumber(taskFields, 'spaceRev') &&
              fieldNumber(retryFields, 'retryAt') === fieldNumber(taskFields, 'expectedRetryAt') && fieldNumber(retryFields, 'attempts') === 0;
            // Bug 12 fix: removeLapsedSyncerNotifyRegistration runs only when clearSyncerNoticeRetry matched.
            const expectedStatements = isExpired && step.outcome === 'permanent' ? (expiredMatches ? 2 : 1)
              : isExpired && step.outcome === 'retryable' ? (currentClock < fieldNumber(taskFields, 'expiresAt') ? 1 : 0) : 1;
            const statementsDone = expectedStatements > 0 ? new Promise<void>((resolve) => { handle.group.waiters.push({ token: handle.token, targetCount: previousCount + expectedStatements, resolve }); }) : null;
            handle.respond(outcomeToHttpStatus(step.outcome));
            if (statementsDone !== null) await statementsDone; else await flushMicrotasks();
          }
          break;
        }
        case 'cronAcquireLease':
          activeCronSessions.set(step.actor, await startSteppedCronSession(environment, remoteDidDocument, step.actor, step.target, virtualClock.now(), assertActiveAccount));
          break;
        case 'cronReadDueRow': {
          const session = activeCronSessions.get(step.actor);
          if (session === undefined) throw new Error(`Missing cron session for ${step.actor}`);
          session.gateAfterAcquire.resolve(undefined);
          await (step.outcome === 'httpStarted' ? session.httpStarted.promise : session.arrivedBeforeRelease.promise);
          break;
        }
        case 'cronDeliverRepoResult':
        case 'cronDeliverSyncerResult': {
          const session = activeCronSessions.get(step.actor);
          if (session === undefined || session.pendingHttp === null) throw new Error(`Missing HTTP fetch for ${step.actor}`);
          const pending = session.pendingHttp;
          session.pendingHttp = null;
          pending.resolve(outcomeToHttpStatus(step.outcome));
          await session.arrivedBeforeRelease.promise;
          break;
        }
        case 'cronReleaseLease':
        case 'cronCrash': {
          const session = activeCronSessions.get(step.actor);
          if (session === undefined) throw new Error(`Missing cron session for ${step.actor}`);
          activeCronSessions.delete(step.actor);
          if (step.operation === 'cronCrash') { session.crashed = true; session.gateAfterAcquire.resolve(undefined); session.pendingHttp?.reject(createCrashAbortError(`cron-${step.actor}`)); }
          session.gateBeforeRelease.resolve(undefined);
          await session.completed;
          break;
        }
        case 'changeAccountStatus': {
          const nextState = ACCOUNT_STATE_BY_STATUS[step.target];
          if (nextState === undefined) throw new Error(`Unknown accountStatus: ${step.target}`);
          currentAccountStatus = step.target;
          await setAccountState(environment, AUTHORITY_DID, nextState);
          break;
        }
        case 'tickClock': currentClock = step.num1; virtualClock.set(clockToMilliseconds(currentClock, traceBaseMilliseconds)); break;
        case 'idleAtHorizon': break;
        default: throw new Error(`Unhandled Quint operation: ${step.operation}`);
      }
      await assertDatabaseParity(environment, state, repoRevisionToTid, spaceRevisionToTid, traceBaseMilliseconds, namedTrace.name);
    }
  } finally {
    for (const task of inFlightRepoTasks.values()) { task.abort(); await task.completed; }
    for (const handle of inFlightExpiredByEndpoint.values()) { handle.group.abortedTokens.add(handle.token); handle.abort(); }
    for (const queue of inFlightDeletedQueues.values()) for (const handle of queue) { handle.group.abortedTokens.add(handle.token); handle.abort(); }
    for (const group of allSyncerGroups) await group.completed;
    for (const session of activeCronSessions.values()) {
      session.crashed = true; session.gateAfterAcquire.resolve(undefined); session.gateBeforeRelease.resolve(undefined);
      session.pendingHttp?.reject(createCrashAbortError('cleanup'));
      await session.completed;
    }
    virtualClock.restore();
  }
}

describe('Quint MBT: space notifications outbox, retry FSMs, quotas, leases & cron races', () => {
  let environment: Env;
  let remoteDidDocument: Readonly<Record<string, unknown>>;
  let nextTraceBaseMilliseconds = BASE_MILLISECONDS;
  beforeAll(async () => {
    environment = await createNotificationTestEnv();
    remoteDidDocument = await makeMockDidDocument(REMOTE_AUTHORITY_DID, WRITER_KEY_HEX, REMOTE_HOST_ORIGIN);
  });
  afterAll(async () => { await resetSpaceTables(environment); });
  it('replays all Tier 1 witness races with exact D1 parity after every step', async () => {
    const traces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: '0x1' });
    expect(traces.length).toBeGreaterThanOrEqual(7);
    for (const namedTrace of traces) { nextTraceBaseMilliseconds += TRACE_STRIDE_MILLISECONDS; await replayOutboxTrace(environment, remoteDidDocument, namedTrace, nextTraceBaseMilliseconds); }
  });
  it('replays deterministic Tier 2 random MBT traces with exact D1 parity after every step', async () => {
    const traces = await generateRandomMbtTraces(SPECIFICATION_PATH, { seed: '0x29a', traces: 6, maxSamples: 30, maxSteps: 14 });
    expect(traces.length).toBeGreaterThanOrEqual(1);
    for (const namedTrace of traces) { nextTraceBaseMilliseconds += TRACE_STRIDE_MILLISECONDS; await replayOutboxTrace(environment, remoteDidDocument, namedTrace, nextTraceBaseMilliseconds); }
  });
});
