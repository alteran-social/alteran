import { beforeAll, describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { decode } from '@atproto/lex-cbor';
import { fromBase64, parseCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit } from '@atproto/space';
import { type DidString, type NsidString, type RecordKeyString, SpaceRef, type SpaceRefString } from '@atproto/syntax';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import { createHostedSpace, deleteHostedSpace, updateHostedSpace } from '../src/services/space/lifecycle/manager';
import { putSpaceMembers, removeSpaceMembers } from '../src/services/space/members/manager';
import { runPeriodicSpaceMaintenance } from '../src/services/space/notifications/maintenance';
import {
  MANAGED_SPACE_POLICY_TYPE, MEMBER_SPACE_POLICY_TYPE, PERSONAL_SPACE_POLICY_TYPE,
  type SpacePolicy, normalizeSpacePolicy,
} from '../src/services/space/policies/policy';
import { MEMBER_RECORD_COLLECTION, POLICY_RECORD_COLLECTION, POLICY_RECORD_KEY } from '../src/services/space/policies/publish';
import { applySpaceWrites } from '../src/services/space/records/store';
import { prepareSpaceCreate, prepareSpaceDelete, prepareSpaceUpdate } from '../src/services/space/records/validation';
import { formatTidFromTimestampMicros, resetSpaceTidStateForTests } from '../src/services/space/writers/tid';
import { recordSpaceWriter } from '../src/services/space/writers/writer-set';
import { makeEnv } from './helpers/env';
import {
  type ActorBatchGate, type ArmedBatchPause, type DeferredBatchHandle, type VirtualClock,
  createDeferredBatchGate, createVirtualClock, resetSpaceTables,
} from './helpers/quint-harness';
import {
  type ItfState, type ItfTrace, decodeStepLog, generateRandomMbtTraces, generateWitnessItfTraces,
  itfAsBoolean, itfAsNumber, itfAsRecord, itfAsString, itfRecordField,
} from './helpers/quint-itf';
import { AUTHORITY_DID, AUTHORITY_KEY_HEX, BOB_DID, CAROL_DID, MANAGING_APP_REF, SPACE_TYPE } from './helpers/space-policies';
import { createCapturingExecutionContext, makeDigest } from './helpers/space-notifications';

const SPECIFICATION_PATH = decodeURIComponent(
  new URL('../specs/quint/space_lifecycle_cas.qnt', import.meta.url).pathname,
);
const SPACE_KEY = 'quint-cas' as RecordKeyString;
const SPACE_REFERENCE = new SpaceRef(AUTHORITY_DID, SPACE_TYPE, SPACE_KEY);
const SPACE_URI: SpaceRefString = SPACE_REFERENCE.toString();
const USER_COLLECTION = 'com.example.note' as NsidString;
const USER_RECORD_KEY = 'u1' as RecordKeyString;
const STOP_AFTER_CONFLICT_MESSAGE = '__alteran_stop_after_cas_conflict__';
const TRACE_ABORT_MESSAGE = '__alteran_trace_aborted__';
const TEN_DAYS_MILLISECONDS = 10 * 24 * 60 * 60 * 1000;
const PRUNE_ADVANCE_MILLISECONDS = 73 * 60 * 60 * 1000;
const BASE_EPOCH_MILLISECONDS = Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000);

type PendingActorOperation = {
  readonly kind: 'update' | 'putMem' | 'remMem' | 'delete' | 'write' | 'writer';
  readonly handle: DeferredBatchHandle;
  readonly promise: Promise<unknown>;
  readonly actorGate: ActorBatchGate;
};

type SpaceRowView = { readonly deleted_at: string | null; readonly space_rev: string | null };
type PolicyRowView = { readonly policy_json: string };
type MemberRowView = { readonly did: string; readonly read: number; readonly write: number };
type WriterRowView = { readonly did: string; readonly space_rev: string; readonly removed_at: string | null };
type RepoRowView = { readonly set_hash: string | null; readonly rev: string | null; readonly emptied_at: number | null };
type RecordRowView = { readonly collection: NsidString; readonly rkey: RecordKeyString; readonly cid: string; readonly value: string };

function policyFromName(policyName: string): SpacePolicy {
  switch (policyName) {
    case 'personal': return { $type: PERSONAL_SPACE_POLICY_TYPE };
    case 'member_ff': return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: false, publishMembers: false };
    case 'member_tf': return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: true, publishMembers: false };
    case 'member_ft': return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: false, publishMembers: true };
    case 'member_tt': return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: true, publishMembers: true };
    case 'managed_f': return { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF, publishPolicy: false };
    case 'managed_t': return { $type: MANAGED_SPACE_POLICY_TYPE, managingApp: MANAGING_APP_REF, publishPolicy: true };
    default: throw new Error(`Unexpected Quint policy name: ${policyName}`);
  }
}

function memberDidFromName(memberName: string): DidString {
  if (memberName === 'm1') return BOB_DID;
  if (memberName === 'm2') return CAROL_DID;
  throw new Error(`Unexpected Quint member name: ${memberName}`);
}

function recordKeyFromRow(row: RecordRowView): string {
  if (row.collection === POLICY_RECORD_COLLECTION && row.rkey === POLICY_RECORD_KEY) return 'policy/self';
  if (row.collection === MEMBER_RECORD_COLLECTION && row.rkey === BOB_DID) return 'member/m1';
  if (row.collection === MEMBER_RECORD_COLLECTION && row.rkey === CAROL_DID) return 'member/m2';
  if (row.collection === USER_COLLECTION && row.rkey === USER_RECORD_KEY) return 'user/u1';
  throw new Error(`Unexpected space_record row ${row.collection}/${row.rkey}`);
}

async function awaitPauseOrThrow(
  armed: ArmedBatchPause,
  promise: Promise<unknown>,
  earlyResolveMessage: string,
): Promise<DeferredBatchHandle> {
  const outcome = await Promise.race([
    armed.paused.then((handle) => ({ tag: 'paused' as const, handle })),
    promise.then(
      () => ({ tag: 'resolved' as const }),
      (error: unknown) => ({ tag: 'rejected' as const, error }),
    ),
  ]);
  if (outcome.tag === 'paused') return outcome.handle;
  armed.cancel();
  if (outcome.tag === 'rejected') throw outcome.error;
  throw new Error(earlyResolveMessage);
}

async function assertLifecycleParity(environment: Env, state: ItfState, traceLabel: string): Promise<void> {
  const context = `${traceLabel}#${state.index}`;
  const spaceFields = itfAsRecord(state.variables.space, `${context}.space`);
  const writerFields = itfAsRecord(state.variables.writers, `${context}.writers`);
  const repoFields = itfAsRecord(state.variables.repo, `${context}.repo`);

  const expectedSpaceExists = itfAsBoolean(itfRecordField(spaceFields, 'exists', context), 'exists');
  const expectedDeletedAt = itfAsNumber(itfRecordField(spaceFields, 'deletedAt', context), 'deletedAt');
  const expectedSpaceRev = itfAsNumber(itfRecordField(spaceFields, 'spaceRev', context), 'spaceRev');
  const expectedPolicy = itfAsString(itfRecordField(spaceFields, 'policy', context), 'policy');
  const expectedMembersByName = new Map<string, { readonly exists: boolean; readonly read: boolean; readonly write: boolean }>([
    ['m1', {
      exists: itfAsBoolean(itfRecordField(spaceFields, 'm1Exists', context), 'm1Exists'),
      read: itfAsBoolean(itfRecordField(spaceFields, 'm1Read', context), 'm1Read'),
      write: itfAsBoolean(itfRecordField(spaceFields, 'm1Write', context), 'm1Write'),
    }],
    ['m2', {
      exists: itfAsBoolean(itfRecordField(spaceFields, 'm2Exists', context), 'm2Exists'),
      read: itfAsBoolean(itfRecordField(spaceFields, 'm2Read', context), 'm2Read'),
      write: itfAsBoolean(itfRecordField(spaceFields, 'm2Write', context), 'm2Write'),
    }],
  ]);
  const expectedWritersByName = new Map<string, { readonly exists: boolean; readonly removed: boolean }>([
    ['m1', {
      exists: itfAsBoolean(itfRecordField(writerFields, 'w1Exists', context), 'w1Exists'),
      removed: itfAsBoolean(itfRecordField(writerFields, 'w1Removed', context), 'w1Removed'),
    }],
    ['m2', {
      exists: itfAsBoolean(itfRecordField(writerFields, 'w2Exists', context), 'w2Exists'),
      removed: itfAsBoolean(itfRecordField(writerFields, 'w2Removed', context), 'w2Removed'),
    }],
  ]);
  const expectedAuthWriterExists = itfAsBoolean(itfRecordField(writerFields, 'authExists', context), 'authExists');
  const expectedRepoExists = itfAsBoolean(itfRecordField(repoFields, 'exists', context), 'repo.exists');
  const expectedRepoRev = itfAsNumber(itfRecordField(repoFields, 'rev', context), 'repo.rev');
  const expectedRepoEmptied = itfAsBoolean(itfRecordField(repoFields, 'emptied', context), 'repo.emptied');
  const expectedOplogCount = itfAsNumber(itfRecordField(repoFields, 'oplogCount', context), 'repo.oplogCount');

  const expectedKeys: string[] = [];
  if (itfAsNumber(itfRecordField(repoFields, 'polVer', context), 'polVer') > 0) expectedKeys.push('policy/self');
  if (itfAsNumber(itfRecordField(repoFields, 'm1Ver', context), 'm1Ver') > 0) expectedKeys.push('member/m1');
  if (itfAsNumber(itfRecordField(repoFields, 'm2Ver', context), 'm2Ver') > 0) expectedKeys.push('member/m2');
  if (itfAsNumber(itfRecordField(repoFields, 'userVer', context), 'userVer') > 0) expectedKeys.push('user/u1');
  expectedKeys.sort();

  const database = environment.ALTERAN_DB;
  const results = await database.batch([
    database.prepare('SELECT deleted_at, space_rev FROM space WHERE uri = ?').bind(SPACE_URI),
    database.prepare('SELECT policy_json FROM space_policy WHERE uri = ?').bind(SPACE_URI),
    database.prepare('SELECT did, read, write FROM memberspace_member WHERE space = ? ORDER BY did ASC').bind(SPACE_URI),
    database.prepare('SELECT did, space_rev, removed_at FROM space_writer WHERE space = ? ORDER BY did ASC').bind(SPACE_URI),
    database.prepare('SELECT set_hash, rev, emptied_at FROM space_repo WHERE space = ?').bind(SPACE_URI),
    database.prepare('SELECT collection, rkey, cid, value FROM space_record WHERE space = ? ORDER BY collection ASC, rkey ASC').bind(SPACE_URI),
    database.prepare('SELECT COUNT(*) AS count FROM space_record_oplog WHERE space = ?').bind(SPACE_URI),
  ]);

  const spaceRow = ((results[0]?.results ?? []) as readonly SpaceRowView[])[0] ?? null;
  const policyRow = ((results[1]?.results ?? []) as readonly PolicyRowView[])[0] ?? null;
  const memberRows = (results[2]?.results ?? []) as readonly MemberRowView[];
  const writerRows = (results[3]?.results ?? []) as readonly WriterRowView[];
  const repoRow = ((results[4]?.results ?? []) as readonly RepoRowView[])[0] ?? null;
  const recordRows = (results[5]?.results ?? []) as readonly RecordRowView[];
  const oplogCountRow = ((results[6]?.results ?? []) as ReadonlyArray<{ readonly count: number }>)[0];

  expect(spaceRow !== null, `${context} space exists`).toBe(expectedSpaceExists);
  if (spaceRow !== null) {
    expect(spaceRow.deleted_at !== null, `${context} deleted_at`).toBe(expectedDeletedAt !== -1);
    expect(spaceRow.space_rev !== null, `${context} space_rev`).toBe(expectedSpaceRev > 0);
  }
  if (expectedPolicy === 'none') {
    expect(policyRow, `${context} space_policy absent`).toBeNull();
  } else {
    expect(policyRow, `${context} space_policy present`).not.toBeNull();
    if (policyRow !== null) {
      expect(normalizeSpacePolicy(JSON.parse(policyRow.policy_json))).toEqual(policyFromName(expectedPolicy));
    }
  }

  const expectedMembers = (['m1', 'm2'] as const)
    .filter((name) => expectedMembersByName.get(name)?.exists === true)
    .map((name) => {
      const entry = expectedMembersByName.get(name);
      return { did: memberDidFromName(name), read: entry?.read ? 1 : 0, write: entry?.write ? 1 : 0 };
    })
    .sort((left, right) => left.did.localeCompare(right.did));
  expect(memberRows, `${context} memberspace_member`).toEqual(expectedMembers);

  const writersByDid = new Map<string, WriterRowView>(writerRows.map((row) => [row.did, row]));
  for (const name of ['m1', 'm2'] as const) {
    const actualWriter = writersByDid.get(memberDidFromName(name)) ?? null;
    const expectedWriter = expectedWritersByName.get(name);
    expect(actualWriter !== null, `${context} writer ${name} exists`).toBe(expectedWriter?.exists === true);
    if (actualWriter !== null) {
      expect(actualWriter.removed_at !== null, `${context} writer ${name} removed`).toBe(expectedWriter?.removed === true);
    }
  }
  expect(writersByDid.has(AUTHORITY_DID), `${context} authority writer`).toBe(expectedAuthWriterExists);
  if (spaceRow !== null && spaceRow.deleted_at === null && spaceRow.space_rev !== null) {
    for (const row of writerRows) {
      expect(row.space_rev <= spaceRow.space_rev, `${context} space_rev dominates ${row.did}`).toBe(true);
    }
  }

  expect(repoRow !== null, `${context} space_repo exists`).toBe(expectedRepoExists);
  if (repoRow !== null) {
    expect(repoRow.rev !== null, `${context} space_repo.rev`).toBe(expectedRepoRev > 0);
    expect(repoRow.emptied_at !== null, `${context} space_repo.emptied_at`).toBe(expectedRepoEmptied);
  }
  expect(recordRows.map(recordKeyFromRow).sort(), `${context} space_record keys`).toEqual(expectedKeys);

  const recomputedCommit = new RepoCommit();
  for (const row of recordRows) {
    recomputedCommit.add(row.collection, row.rkey, parseCid(row.cid, { flavor: 'cbor' }));
    const decodedRecord = decode(fromBase64(row.value)) as Readonly<Record<string, unknown>>;
    if (row.collection === POLICY_RECORD_COLLECTION && expectedPolicy !== 'none') {
      expect(normalizeSpacePolicy(decodedRecord.policy)).toEqual(policyFromName(expectedPolicy));
    }
    if (row.collection === MEMBER_RECORD_COLLECTION) {
      const memberName = row.rkey === BOB_DID ? 'm1' : 'm2';
      const entry = expectedMembersByName.get(memberName);
      expect(decodedRecord.read).toBe(entry?.read);
      expect(decodedRecord.write).toBe(entry?.write);
    }
  }
  if (repoRow !== null && repoRow.set_hash !== null) {
    expect(toBase64(recomputedCommit.setHash.state()), `${context} LtHash parity`).toBe(repoRow.set_hash);
  } else {
    expect(recordRows.length, `${context} zero records when set_hash null`).toBe(0);
  }
  expect(Number(oplogCountRow?.count ?? 0), `${context} space_record_oplog count`).toBe(expectedOplogCount);
}

async function replayLifecycleTrace(
  environment: Env,
  clock: VirtualClock,
  traceEpochMilliseconds: number,
  traceLabel: string,
  trace: ItfTrace,
): Promise<void> {
  await resetSpaceTables(environment);
  resetSpaceTidStateForTests();
  clock.set(traceEpochMilliseconds);

  const batchGate = createDeferredBatchGate(environment.ALTERAN_DB);
  const capturing = createCapturingExecutionContext();
  const pendingOperations = new Map<string, PendingActorOperation>();
  let writeSequence = 0;

  async function startTwoPhase(
    actor: string,
    kind: PendingActorOperation['kind'],
    runService: (actorEnvironment: Env) => Promise<unknown>,
  ): Promise<void> {
    const actorGate = batchGate.forActor(actor);
    const armed = actorGate.armPause((batchIndex) => batchIndex === 2);
    const promise = runService({ ...environment, ALTERAN_DB: actorGate.database });
    const handle = await awaitPauseOrThrow(armed, promise, `Expected ${kind} for ${actor} to pause at batch 2`);
    pendingOperations.set(actor, { kind, handle, promise, actorGate });
  }

  async function finishTwoPhase(actor: string, expectedOutcome: string): Promise<void> {
    const pending = pendingOperations.get(actor);
    if (pending === undefined) throw new Error(`Missing pending operation for actor ${actor}`);
    pendingOperations.delete(actor);

    if (pending.kind === 'delete') {
      pending.handle.release();
      const deleteResult = (await pending.promise) as { readonly deleted: boolean };
      expect(deleteResult.deleted).toBe(expectedOutcome === 'ok');
      await capturing.flush();
      return;
    }
    if (expectedOutcome === 'ok') {
      pending.handle.release();
      await pending.promise;
      await capturing.flush();
      return;
    }
    // Stop Attempt 2 at its first read batch so D1 stays in the exact post-Attempt-1 conflict state.
    const nextArmed = pending.actorGate.armPause(() => true);
    pending.handle.release();
    const retryHandle = await awaitPauseOrThrow(
      nextArmed,
      pending.promise,
      `Expected CAS conflict for ${actor} (${pending.kind}), but Attempt 1 committed`,
    );
    retryHandle.fail(new Error(STOP_AFTER_CONFLICT_MESSAGE));
    await expect(pending.promise).rejects.toThrow(STOP_AFTER_CONFLICT_MESSAGE);
    await capturing.flush();
  }

  try {
    await assertLifecycleParity(environment, trace.states[0], traceLabel);
    for (let stateIndex = 1; stateIndex < trace.states.length; stateIndex += 1) {
      const state = trace.states[stateIndex];
      const step = decodeStepLog(state);
      switch (step.operation) {
        case 'createSpace':
          await createHostedSpace(environment, {
            authorityDid: AUTHORITY_DID, spaceType: SPACE_TYPE, skey: SPACE_KEY,
            policy: policyFromName(step.arg1), executionContext: capturing.executionContext,
          });
          await capturing.flush();
          break;
        case 'updateRead':
          await startTwoPhase(step.actor, 'update', (actorEnvironment) =>
            updateHostedSpace(actorEnvironment, { spaceReference: SPACE_REFERENCE, policy: policyFromName(step.arg1), executionContext: capturing.executionContext }),
          );
          break;
        case 'updateCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'putMembersRead':
          await startTwoPhase(step.actor, 'putMem', (actorEnvironment) =>
            putSpaceMembers(actorEnvironment, {
              spaceReference: SPACE_REFERENCE,
              members: [{ did: memberDidFromName(step.target), read: step.arg1 === 'r1', write: step.flag1 }],
              executionContext: capturing.executionContext,
            }),
          );
          break;
        case 'putMembersCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'removeMembersRead':
          await startTwoPhase(step.actor, 'remMem', (actorEnvironment) =>
            removeSpaceMembers(actorEnvironment, { spaceReference: SPACE_REFERENCE, dids: [memberDidFromName(step.target)], executionContext: capturing.executionContext }),
          );
          break;
        case 'removeMembersCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'deleteRead':
          clock.advance(1_000);
          await startTwoPhase(step.actor, 'delete', (actorEnvironment) =>
            deleteHostedSpace(actorEnvironment, { spaceReference: SPACE_REFERENCE, executionContext: capturing.executionContext }),
          );
          break;
        case 'deleteCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'applyWriteRead': {
          writeSequence += 1;
          const recordPayload = { $type: USER_COLLECTION, text: `version-${writeSequence}` };
          const prepared = step.arg1 === 'delete'
            ? prepareSpaceDelete({ did: AUTHORITY_DID, space: SPACE_REFERENCE, collection: USER_COLLECTION, rkey: USER_RECORD_KEY })
            : step.arg1 === 'update'
              ? await prepareSpaceUpdate({ did: AUTHORITY_DID, space: SPACE_REFERENCE, collection: USER_COLLECTION, rkey: USER_RECORD_KEY, record: recordPayload, validate: false })
              : await prepareSpaceCreate({ did: AUTHORITY_DID, space: SPACE_REFERENCE, collection: USER_COLLECTION, rkey: USER_RECORD_KEY, record: recordPayload, validate: false });
          await startTwoPhase(step.actor, 'write', (actorEnvironment) =>
            applySpaceWrites(actorEnvironment, AUTHORITY_DID, SPACE_REFERENCE, [prepared]),
          );
          break;
        }
        case 'applyWriteCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'recordWriterRead': {
          const incomingRevision = formatTidFromTimestampMicros((traceEpochMilliseconds - 60_000 + step.num1 * 1_000) * 1000, 1);
          await startTwoPhase(step.actor, 'writer', (actorEnvironment) =>
            recordSpaceWriter(actorEnvironment, SPACE_REFERENCE, memberDidFromName(step.target), incomingRevision, makeDigest(step.num1)),
          );
          break;
        }
        case 'recordWriterCommit':
          await finishTwoPhase(step.actor, step.outcome);
          break;
        case 'pruneEmptyRepo':
          clock.advance(PRUNE_ADVANCE_MILLISECONDS);
          await runPeriodicSpaceMaintenance(environment, { nowMs: clock.now() });
          break;
        case 'idleAtHorizon':
          break;
        default:
          throw new Error(`Unhandled Quint operation in ${traceLabel}: ${step.operation}`);
      }
      await assertLifecycleParity(environment, state, traceLabel);
    }
  } finally {
    const cleanupPromises: Promise<unknown>[] = [];
    for (const pending of pendingOperations.values()) {
      pending.handle.fail(new Error(TRACE_ABORT_MESSAGE));
      cleanupPromises.push(pending.promise);
    }
    pendingOperations.clear();
    batchGate.releaseAll();
    await Promise.allSettled(cleanupPromises);
    await capturing.flush();
  }
}

describe('Quint MBT: space_lifecycle_cas (two-phase D1 CAS concurrency)', () => {
  let sharedEnvironment: Env;
  let nextTraceEpochMilliseconds = BASE_EPOCH_MILLISECONDS;

  beforeAll(async () => {
    sharedEnvironment = await makeEnv({
      PDS_DID: AUTHORITY_DID, PDS_HANDLE: 'alice.myhost.com', PDS_HOSTNAME: 'pds.myhost.com', REPO_SIGNING_KEY: AUTHORITY_KEY_HEX,
    });
    await setAccountState(sharedEnvironment, AUTHORITY_DID, { tag: 'active' });
  });

  it('replays all Tier 1 directed witness traces against real Miniflare D1 with exact table and LtHash parity', async () => {
    const witnessTraces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: '0x1' });
    expect(witnessTraces.length).toBeGreaterThanOrEqual(4);
    const clock = createVirtualClock(nextTraceEpochMilliseconds);
    try {
      for (const namedTrace of witnessTraces) {
        nextTraceEpochMilliseconds = Math.max(nextTraceEpochMilliseconds, clock.now()) + TEN_DAYS_MILLISECONDS;
        await replayLifecycleTrace(sharedEnvironment, clock, nextTraceEpochMilliseconds, namedTrace.name, namedTrace.trace);
      }
    } finally {
      clock.restore();
    }
  });

  it('replays Tier 2 deterministic random MBT traces with interleaved two-phase CAS batches', async () => {
    const randomTraces = await generateRandomMbtTraces(SPECIFICATION_PATH, { seed: '0x2a01', traces: 5, maxSamples: 25, maxSteps: 14 });
    expect(randomTraces.length).toBeGreaterThanOrEqual(1);
    const clock = createVirtualClock(nextTraceEpochMilliseconds);
    try {
      for (const namedTrace of randomTraces) {
        nextTraceEpochMilliseconds = Math.max(nextTraceEpochMilliseconds, clock.now()) + TEN_DAYS_MILLISECONDS;
        await replayLifecycleTrace(sharedEnvironment, clock, nextTraceEpochMilliseconds, namedTrace.name, namedTrace.trace);
      }
    } finally {
      clock.restore();
    }
  });
});
