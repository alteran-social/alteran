import { beforeAll, describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { decode, encode } from '@atproto/lex-cbor';
import { cidForCbor, fromBase64, parseCid, toBase64 } from '@atproto/lex-data';
import { RepoCommit, type SpaceMetaArchive } from '@atproto/space';
import { type NsidString, type RecordKeyString, type SpaceAtUriString, SpaceRef, type SpaceRefString } from '@atproto/syntax';
import { setAccountState } from '../src/db/dal';
import type { Env } from '../src/env';
import { type AuthAccessContext, AuthScope } from '../src/lib/auth-scope';
import { SpaceConflictError } from '../src/lib/space/errors';
import { buildSpaceRecordUri, didToRecordKey } from '../src/lib/space/uri';
import { deleteHostedSpace } from '../src/services/space/lifecycle/manager';
import { type StagedImportState, createStagedImportState, transitionStagedImport } from '../src/services/space/migration/import-fsm';
import { importSpaceMetaArchive } from '../src/services/space/migration/meta-archive';
import {
  type StagedImportBlobRow, type StagedImportRecordRow, cleanupImportStaging,
  commitStagedImportSwap, flushRecordStagingChunk, verifyAndStageImportBlobs,
} from '../src/services/space/migration/repo-import-stage';
import { runPeriodicSpaceMaintenance } from '../src/services/space/notifications/maintenance';
import {
  MEMBER_SPACE_POLICY_TYPE, PERSONAL_SPACE_POLICY_TYPE, type SpacePolicy, normalizeSpacePolicy,
} from '../src/services/space/policies/policy';
import { MEMBER_RECORD_COLLECTION, POLICY_RECORD_COLLECTION, POLICY_RECORD_KEY } from '../src/services/space/policies/publish';
import { applySpaceWrites, clearSpaceRecords } from '../src/services/space/records/store';
import { PUBLISHED_COLLECTIONS, prepareSpaceCreate, prepareSpaceUpdate } from '../src/services/space/records/validation';
import { formatTidFromTimestampMicros, resetSpaceTidStateForTests } from '../src/services/space/writers/tid';
import { recordSpaceWriter, removeSpaceWriter } from '../src/services/space/writers/writer-set';
import { makeEnv } from './helpers/env';
import {
  type ActorBatchGate, type ArmedBatchPause, type DeferredBatchHandle, type VirtualClock,
  createDeferredBatchGate, createVirtualClock, resetSpaceTables,
} from './helpers/quint-harness';
import {
  type ItfState, type ItfTrace, decodeStepLog, generateRandomMbtTraces, generateWitnessItfTraces,
  itfAsBoolean, itfAsNumber, itfAsRecord, itfAsString, itfRecordField,
} from './helpers/quint-itf';
import { AUTHORITY_DID, AUTHORITY_KEY_HEX, BOB_DID, SPACE_TYPE } from './helpers/space-policies';
import { REMOTE_AUTHORITY_DID, makeDigest } from './helpers/space-notifications';

const SPECIFICATION_PATH = decodeURIComponent(
  new URL('../specs/quint/space_import_maintenance_cas.qnt', import.meta.url).pathname,
);
const AUTH_SPACE_REFERENCE = new SpaceRef(AUTHORITY_DID, SPACE_TYPE, 'auth' as RecordKeyString);
const REMOTE_SPACE_REFERENCE = new SpaceRef(REMOTE_AUTHORITY_DID, SPACE_TYPE, 'remote' as RecordKeyString);
const AUTH_SPACE_URI: SpaceRefString = AUTH_SPACE_REFERENCE.toString();
const USER_COLLECTION = 'com.example.item' as NsidString;
const STOP_AFTER_CONFLICT_MESSAGE = '__alteran_stop_after_swap_conflict__';
const TRACE_ABORT_MESSAGE = '__alteran_import_trace_aborted__';
// 36h per symbolic Quint clock unit matches stagingTtl=1 (36h >= 1h) and retention=2 (36h < 72h <= 72h).
const CLOCK_TICK_MILLISECONDS = 36 * 60 * 60 * 1000;
const TRACE_EPOCH_STRIDE_MILLISECONDS = 10 * 24 * 60 * 60 * 1000;
const BASE_EPOCH_MILLISECONDS = Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000);

const FULL_ACCESS_CONTEXT: AuthAccessContext = {
  credentialType: 'bearer', scope: AuthScope.Access, kind: 'full', accountStatus: 'active',
  isFullAccess: true, isPrivileged: true, isAppPassword: false, isOAuth: false, isTakendown: false, isSignupQueued: false,
};

type PendingPausedCall<T = unknown> = {
  readonly handle: DeferredBatchHandle;
  readonly promise: Promise<T>;
  readonly actorGate: ActorBatchGate;
};

type TrackedImport = {
  readonly importIdentifier: string;
  readonly spaceReference: SpaceRef;
  readonly createdAtMilliseconds: number;
  readonly commit: RepoCommit;
  fsmState: StagedImportState;
  expectedRecordCount: number;
  expectedBlobCount: number;
  pendingSwap: PendingPausedCall<string> | null;
};

type SpaceRowView = { readonly deleted_at: string | null };
type PolicyRowView = { readonly policy_json: string };
type RepoRowView = { readonly set_hash: string | null; readonly rev: string | null; readonly emptied_at: number | null };
type RecordRowView = { readonly collection: NsidString; readonly rkey: RecordKeyString; readonly cid: string; readonly value: string };
type CountRowView = { readonly count: number };

function spaceReferenceFromName(spaceName: string): SpaceRef {
  if (spaceName === 'authSpace') return AUTH_SPACE_REFERENCE;
  if (spaceName === 'remoteSpace') return REMOTE_SPACE_REFERENCE;
  throw new Error(`Unexpected Quint space name: ${spaceName}`);
}

function policyFromName(policyName: string): SpacePolicy {
  if (policyName === 'personal') return { $type: PERSONAL_SPACE_POLICY_TYPE };
  if (policyName === 'member_tf') return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: true, publishMembers: false };
  if (policyName === 'member_tt') return { $type: MEMBER_SPACE_POLICY_TYPE, publicRead: false, publicWrite: false, publishPolicy: true, publishMembers: true };
  throw new Error(`Unexpected Quint policy name: ${policyName}`);
}

function recordKeyFromRow(row: RecordRowView): string {
  if (row.collection === POLICY_RECORD_COLLECTION && row.rkey === POLICY_RECORD_KEY) return 'policy/self';
  if (row.collection === MEMBER_RECORD_COLLECTION && row.rkey === didToRecordKey(BOB_DID)) return 'member/m1';
  if (row.collection === USER_COLLECTION && (row.rkey === 'r1' || row.rkey === 'r2')) return row.rkey;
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

async function assertSpaceParity(
  environment: Env,
  state: ItfState,
  spaceName: 'authSpace' | 'remoteSpace',
  context: string,
): Promise<void> {
  const spaceUri = spaceReferenceFromName(spaceName).toString();
  const spaceFields = itfAsRecord(state.variables[spaceName], `${context}.${spaceName}`);
  const repoFields = itfAsRecord(
    state.variables[spaceName === 'authSpace' ? 'authRepo' : 'remoteRepo'],
    `${context}.${spaceName}.repo`,
  );

  const expectedSpaceExists = itfAsBoolean(itfRecordField(spaceFields, 'exists', context), 'exists');
  const expectedDeletedAt = itfAsNumber(itfRecordField(spaceFields, 'deletedAt', context), 'deletedAt');
  const expectedPolicy = itfAsString(itfRecordField(spaceFields, 'policy', context), 'policy');
  const expectedMemberM1 = itfAsBoolean(itfRecordField(spaceFields, 'memberM1', context), 'memberM1');
  const expectedRemovedWriterAt = itfAsNumber(itfRecordField(spaceFields, 'removedWriterAt', context), 'removedWriterAt');
  const expectedRepoExists = itfAsBoolean(itfRecordField(repoFields, 'exists', context), 'repo.exists');
  const expectedRepoRev = itfAsNumber(itfRecordField(repoFields, 'rev', context), 'repo.rev');
  const expectedEmptiedAt = itfAsNumber(itfRecordField(repoFields, 'emptiedAt', context), 'repo.emptiedAt');
  const expectedOplogCount = itfAsNumber(itfRecordField(repoFields, 'oplogCount', context), 'repo.oplogCount');

  const expectedKeys: string[] = [];
  if (itfAsNumber(itfRecordField(repoFields, 'r1Ver', context), 'r1Ver') > 0) expectedKeys.push('r1');
  if (itfAsNumber(itfRecordField(repoFields, 'r2Ver', context), 'r2Ver') > 0) expectedKeys.push('r2');
  if (itfAsNumber(itfRecordField(repoFields, 'polVer', context), 'polVer') > 0) expectedKeys.push('policy/self');
  if (itfAsNumber(itfRecordField(repoFields, 'm1Ver', context), 'm1Ver') > 0) expectedKeys.push('member/m1');
  expectedKeys.sort();

  const database = environment.ALTERAN_DB;
  const results = await database.batch([
    database.prepare('SELECT deleted_at FROM space WHERE uri = ?').bind(spaceUri),
    database.prepare('SELECT policy_json FROM space_policy WHERE uri = ?').bind(spaceUri),
    database.prepare('SELECT did FROM memberspace_member WHERE space = ?').bind(spaceUri),
    database.prepare('SELECT removed_at FROM space_writer WHERE space = ? AND removed_at IS NOT NULL').bind(spaceUri),
    database.prepare('SELECT set_hash, rev, emptied_at FROM space_repo WHERE space = ?').bind(spaceUri),
    database.prepare('SELECT collection, rkey, cid, value FROM space_record WHERE space = ? ORDER BY collection ASC, rkey ASC').bind(spaceUri),
    database.prepare('SELECT COUNT(*) AS count FROM space_record_oplog WHERE space = ?').bind(spaceUri),
  ]);

  const spaceRow = ((results[0]?.results ?? []) as readonly SpaceRowView[])[0] ?? null;
  const policyRow = ((results[1]?.results ?? []) as readonly PolicyRowView[])[0] ?? null;
  const memberRows = (results[2]?.results ?? []) as ReadonlyArray<{ readonly did: string }>;
  const removedWriterRows = (results[3]?.results ?? []) as ReadonlyArray<{ readonly removed_at: string | null }>;
  const repoRow = ((results[4]?.results ?? []) as readonly RepoRowView[])[0] ?? null;
  const recordRows = (results[5]?.results ?? []) as readonly RecordRowView[];
  const oplogCountRow = ((results[6]?.results ?? []) as readonly CountRowView[])[0];

  expect(spaceRow !== null, `${context} ${spaceName} exists`).toBe(expectedSpaceExists);
  if (spaceRow !== null) expect(spaceRow.deleted_at !== null, `${context} ${spaceName} deleted_at`).toBe(expectedDeletedAt !== -1);
  if (expectedPolicy === 'none') {
    expect(policyRow, `${context} ${spaceName} policy absent`).toBeNull();
  } else {
    expect(policyRow, `${context} ${spaceName} policy present`).not.toBeNull();
    if (policyRow !== null) expect(normalizeSpacePolicy(JSON.parse(policyRow.policy_json))).toEqual(policyFromName(expectedPolicy));
  }
  expect(memberRows.map((row) => row.did), `${context} ${spaceName} members`).toEqual(expectedMemberM1 ? [BOB_DID] : []);
  expect(removedWriterRows.length > 0, `${context} ${spaceName} removed writer`).toBe(expectedRemovedWriterAt !== -1);
  expect(repoRow !== null, `${context} ${spaceName} repo exists`).toBe(expectedRepoExists);
  if (repoRow !== null) {
    expect(repoRow.rev !== null, `${context} ${spaceName} repo rev`).toBe(expectedRepoRev > 0);
    expect(repoRow.emptied_at !== null, `${context} ${spaceName} emptied_at`).toBe(expectedEmptiedAt !== -1);
  }
  expect(recordRows.map(recordKeyFromRow).sort(), `${context} ${spaceName} records`).toEqual(expectedKeys);

  const recomputedCommit = new RepoCommit();
  for (const row of recordRows) {
    recomputedCommit.add(row.collection, row.rkey, parseCid(row.cid, { flavor: 'cbor' }));
    if (row.collection === POLICY_RECORD_COLLECTION && expectedPolicy !== 'none') {
      const decoded = decode(fromBase64(row.value)) as Readonly<Record<string, unknown>>;
      const recPolCode = itfAsNumber(itfRecordField(repoFields, 'recPolCode', context), 'recPolCode');
      expect(normalizeSpacePolicy(decoded.policy)).toEqual(policyFromName(recPolCode === 2 ? 'member_tf' : 'member_tt'));
    }
  }
  if (repoRow !== null && repoRow.set_hash !== null) {
    expect(toBase64(recomputedCommit.setHash.state()), `${context} ${spaceName} LtHash`).toBe(repoRow.set_hash);
  } else {
    expect(recordRows.length, `${context} ${spaceName} zero records when set_hash null`).toBe(0);
  }
  expect(Number(oplogCountRow?.count ?? 0), `${context} ${spaceName} oplog count`).toBe(expectedOplogCount);
}

async function assertImportAndMaintenanceParity(
  environment: Env,
  state: ItfState,
  traceLabel: string,
  trackedImports: ReadonlyMap<string, TrackedImport>,
): Promise<void> {
  const context = `${traceLabel}#${state.index}`;
  await assertSpaceParity(environment, state, 'authSpace', context);
  await assertSpaceParity(environment, state, 'remoteSpace', context);

  for (const importName of ['imp1', 'imp2'] as const) {
    const importFields = itfAsRecord(state.variables[importName], `${context}.${importName}`);
    const expectedStage = itfAsString(itfRecordField(importFields, 'stage', context), 'stage');
    const expectedRecordStagingCount =
      (itfAsNumber(itfRecordField(importFields, 'stR1', context), 'stR1') > 0 ? 1 : 0) +
      (itfAsNumber(itfRecordField(importFields, 'stR2', context), 'stR2') > 0 ? 1 : 0) +
      (itfAsNumber(itfRecordField(importFields, 'stPol', context), 'stPol') > 0 ? 1 : 0) +
      (itfAsNumber(itfRecordField(importFields, 'stM1', context), 'stM1') > 0 ? 1 : 0);
    const expectedBlobStagingCount =
      (itfAsBoolean(itfRecordField(importFields, 'stBlobR1', context), 'stBlobR1') ? 1 : 0) +
      (itfAsBoolean(itfRecordField(importFields, 'stBlobR2', context), 'stBlobR2') ? 1 : 0);

    const tracked = trackedImports.get(importName);
    if (tracked === undefined) {
      expect(expectedStage).toBe('idle');
      continue;
    }
    expect(tracked.fsmState.tag, `${context} ${importName} FSM tag`).toBe(expectedStage === 'snapshotted' ? 'verified' : expectedStage);

    const stagingResults = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_staging WHERE import_id = ?').bind(tracked.importIdentifier),
      environment.ALTERAN_DB.prepare('SELECT COUNT(*) AS count FROM space_import_blob_staging WHERE import_id = ?').bind(tracked.importIdentifier),
    ]);
    expect(Number(((stagingResults[0]?.results ?? []) as readonly CountRowView[])[0]?.count ?? 0), `${context} ${importName} record staging`).toBe(expectedRecordStagingCount);
    expect(Number(((stagingResults[1]?.results ?? []) as readonly CountRowView[])[0]?.count ?? 0), `${context} ${importName} blob staging`).toBe(expectedBlobStagingCount);
  }
}

async function replayImportMaintenanceTrace(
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
  const trackedImports = new Map<string, TrackedImport>();
  let pendingClear: PendingPausedCall | null = null;
  let writerCounter = 0;

  try {
    await assertImportAndMaintenanceParity(environment, trace.states[0], traceLabel, trackedImports);

    for (let stateIndex = 1; stateIndex < trace.states.length; stateIndex += 1) {
      const state = trace.states[stateIndex];
      const step = decodeStepLog(state);
      switch (step.operation) {
        case 'importSpaceMeta': {
          const archive: SpaceMetaArchive = {
            space: AUTH_SPACE_URI,
            policy: policyFromName(step.arg1) as unknown as SpaceMetaArchive['policy'],
            policyState: step.flag1
              ? [{ key: `${MEMBER_RECORD_COLLECTION}/${didToRecordKey(BOB_DID)}`, value: { $type: MEMBER_RECORD_COLLECTION, read: true, write: true } }]
              : [],
            writers: [],
          };
          await importSpaceMetaArchive(environment, AUTH_SPACE_REFERENCE, archive);
          break;
        }
        case 'importBegin': {
          const importIdentifier = `${traceLabel}-${step.actor}`;
          trackedImports.set(step.actor, {
            importIdentifier, spaceReference: spaceReferenceFromName(step.target),
            createdAtMilliseconds: clock.now(), commit: new RepoCommit(),
            fsmState: createStagedImportState(importIdentifier), expectedRecordCount: 0, expectedBlobCount: 0, pendingSwap: null,
          });
          break;
        }
        case 'importStageRecord': {
          const tracked = trackedImports.get(step.actor);
          if (tracked === undefined) throw new Error(`Missing import ${step.actor}`);
          const recordKey = step.arg1 as RecordKeyString;
          const canonicalBytes = encode({ $type: USER_COLLECTION, text: `staged-${step.num1}` });
          const cid = await cidForCbor(canonicalBytes);
          const recordUri: SpaceAtUriString = buildSpaceRecordUri(tracked.spaceReference, AUTHORITY_DID, USER_COLLECTION, recordKey);
          const stagedRow: StagedImportRecordRow = {
            uri: recordUri, space: tracked.spaceReference.toString(), collection: USER_COLLECTION,
            rkey: recordKey, cid: cid.toString(), valueBase64: toBase64(canonicalBytes),
          };
          await flushRecordStagingChunk(environment, tracked.importIdentifier, [stagedRow], tracked.createdAtMilliseconds);
          tracked.commit.add(USER_COLLECTION, recordKey, cid);
          tracked.expectedRecordCount += 1;
          tracked.fsmState = transitionStagedImport(tracked.fsmState, { tag: 'recordStaged', bytesRead: canonicalBytes.byteLength });
          if (step.flag1) {
            const blobRow: StagedImportBlobRow = {
              did: AUTHORITY_DID, blobCid: `bafkreiquint${String(step.num1).padStart(4, '0')}`,
              recordUri, defaultBlobKey: `blobs/by-cid/quint-${step.num1}`, space: tracked.spaceReference.toString(),
            };
            const stagedBlobs = await verifyAndStageImportBlobs(environment, {
              importId: tracked.importIdentifier, did: AUTHORITY_DID, targetSpace: tracked.spaceReference.toString(),
              blobRows: [blobRow], access: FULL_ACCESS_CONTEXT, createdAtMs: tracked.createdAtMilliseconds,
            });
            tracked.expectedBlobCount += stagedBlobs.stagedBlobCount;
          }
          break;
        }
        case 'importVerifyStream': {
          const tracked = trackedImports.get(step.actor);
          if (tracked === undefined) throw new Error(`Missing import ${step.actor}`);
          tracked.fsmState = transitionStagedImport(tracked.fsmState, {
            tag: 'streamVerified', space: tracked.spaceReference.toString(), repo: AUTHORITY_DID, setHash: tracked.commit.setHash.state(),
          });
          break;
        }
        case 'importReadSwapSnapshot': {
          const tracked = trackedImports.get(step.actor);
          if (tracked === undefined) throw new Error(`Missing import ${step.actor}`);
          const actorGate = batchGate.forActor(step.actor);
          const armed = actorGate.armPause((_batchIndex, statements) => statements.length >= 9);
          const promise = commitStagedImportSwap({ ...environment, ALTERAN_DB: actorGate.database }, {
            importId: tracked.importIdentifier, did: AUTHORITY_DID, spaceReference: tracked.spaceReference,
            baseSetHash: tracked.commit.setHash.state(), expectedRecordStagingCount: tracked.expectedRecordCount,
            expectedBlobStagingCount: tracked.expectedBlobCount, createdAtMs: tracked.createdAtMilliseconds,
          });
          const handle = await awaitPauseOrThrow(armed, promise, `Expected commitStagedImportSwap for ${step.actor} to pause`);
          tracked.pendingSwap = { handle, promise, actorGate };
          break;
        }
        case 'importCommitSwap': {
          const tracked = trackedImports.get(step.actor);
          if (tracked === undefined || tracked.pendingSwap === null) throw new Error(`Missing pending swap for ${step.actor}`);
          const pendingSwap = tracked.pendingSwap;
          tracked.pendingSwap = null;
          if (step.outcome === 'ok') {
            pendingSwap.handle.release();
            const committedRev = await pendingSwap.promise;
            tracked.fsmState = transitionStagedImport(tracked.fsmState, { tag: 'swapCommitted', rev: committedRev });
          } else if (step.outcome === 'conflict_pruned') {
            pendingSwap.handle.release();
            await expect(pendingSwap.promise).rejects.toThrow(SpaceConflictError);
            tracked.fsmState = transitionStagedImport(tracked.fsmState, { tag: 'abort', reason: 'staging expired' });
            await cleanupImportStaging(environment, tracked.importIdentifier);
          } else {
            // Let postMissChecks (2 statements) run, then halt Attempt 2 at readStatements (4 or 6 statements).
            const nextArmed = pendingSwap.actorGate.armPause((_batchIndex, statements) => statements.length === 4 || statements.length === 6);
            pendingSwap.handle.release();
            const retryHandle = await awaitPauseOrThrow(nextArmed, pendingSwap.promise, `Expected swap CAS conflict for ${step.actor}`);
            retryHandle.fail(new Error(STOP_AFTER_CONFLICT_MESSAGE));
            await expect(pendingSwap.promise).rejects.toThrow(STOP_AFTER_CONFLICT_MESSAGE);
            await environment.ALTERAN_DB.prepare(
              'DELETE FROM space_import_staging WHERE import_id = ? AND collection IN (?, ?)',
            ).bind(tracked.importIdentifier, POLICY_RECORD_COLLECTION, MEMBER_RECORD_COLLECTION).run();
          }
          break;
        }
        case 'importAbortCleanup': {
          const tracked = trackedImports.get(step.actor);
          if (tracked === undefined) throw new Error(`Missing import ${step.actor}`);
          if (tracked.pendingSwap !== null) {
            const pendingSwap = tracked.pendingSwap;
            tracked.pendingSwap = null;
            pendingSwap.handle.fail(new Error(TRACE_ABORT_MESSAGE));
            await Promise.allSettled([pendingSwap.promise]);
          }
          tracked.fsmState = transitionStagedImport(tracked.fsmState, { tag: 'abort', reason: 'aborted' });
          await cleanupImportStaging(environment, tracked.importIdentifier);
          break;
        }
        case 'applySpaceWrite': {
          const spaceReference = spaceReferenceFromName(step.target);
          const recordKey = step.arg1 as RecordKeyString;
          const record = { $type: USER_COLLECTION, text: `direct-${step.num1}` };
          const prepared = step.flag1
            ? await prepareSpaceUpdate({ did: AUTHORITY_DID, space: spaceReference, collection: USER_COLLECTION, rkey: recordKey, record, validate: false })
            : await prepareSpaceCreate({ did: AUTHORITY_DID, space: spaceReference, collection: USER_COLLECTION, rkey: recordKey, record, validate: false });
          await applySpaceWrites(environment, AUTHORITY_DID, spaceReference, [prepared], { includeRemoteNotifyOutbox: false, nowMs: clock.now() });
          break;
        }
        case 'clearRead': {
          const spaceReference = spaceReferenceFromName(step.target);
          const actorGate = batchGate.forActor('cleaner');
          const armed = actorGate.armPause((batchIndex) => batchIndex === 2);
          const keepCollections: readonly string[] = step.target === 'authSpace' ? PUBLISHED_COLLECTIONS : [];
          const promise = clearSpaceRecords({ ...environment, ALTERAN_DB: actorGate.database }, AUTHORITY_DID, spaceReference, { keepCollections, nowMs: clock.now() });
          const handle = await awaitPauseOrThrow(armed, promise, `Expected clearSpaceRecords for ${step.target} to pause`);
          pendingClear = { handle, promise, actorGate };
          break;
        }
        case 'clearCommit': {
          if (pendingClear === null) throw new Error('Missing pending clearSpaceRecords');
          const currentClear = pendingClear;
          pendingClear = null;
          if (step.outcome === 'ok') {
            currentClear.handle.release();
            await currentClear.promise;
          } else {
            const nextArmed = currentClear.actorGate.armPause(() => true);
            currentClear.handle.release();
            const retryHandle = await awaitPauseOrThrow(nextArmed, currentClear.promise, 'Expected clearSpaceRecords CAS conflict');
            retryHandle.fail(new Error(STOP_AFTER_CONFLICT_MESSAGE));
            await expect(currentClear.promise).rejects.toThrow(STOP_AFTER_CONFLICT_MESSAGE);
          }
          break;
        }
        case 'markRemovedWriter': {
          writerCounter += 1;
          const pastRevision = formatTidFromTimestampMicros((clock.now() - 60_000 + writerCounter * 1_000) * 1000, 1);
          await recordSpaceWriter(environment, AUTH_SPACE_REFERENCE, BOB_DID, pastRevision, makeDigest(writerCounter), { nowMs: clock.now() });
          await removeSpaceWriter(environment, AUTH_SPACE_REFERENCE, BOB_DID);
          break;
        }
        case 'deleteAuthoritySpace':
          await deleteHostedSpace(environment, { spaceReference: AUTH_SPACE_REFERENCE });
          break;
        case 'runMaintenance':
          await runPeriodicSpaceMaintenance(environment, { nowMs: clock.now() });
          break;
        case 'advanceClock':
          clock.set(traceEpochMilliseconds + step.num1 * CLOCK_TICK_MILLISECONDS);
          break;
        case 'idleAtHorizon':
          break;
        default:
          throw new Error(`Unhandled Quint operation in ${traceLabel}: ${step.operation}`);
      }
      await assertImportAndMaintenanceParity(environment, state, traceLabel, trackedImports);
    }
  } finally {
    const cleanupPromises: Promise<unknown>[] = [];
    for (const tracked of trackedImports.values()) {
      if (tracked.pendingSwap !== null) {
        tracked.pendingSwap.handle.fail(new Error(TRACE_ABORT_MESSAGE));
        cleanupPromises.push(tracked.pendingSwap.promise);
        tracked.pendingSwap = null;
      }
    }
    if (pendingClear !== null) {
      pendingClear.handle.fail(new Error(TRACE_ABORT_MESSAGE));
      cleanupPromises.push(pendingClear.promise);
      pendingClear = null;
    }
    batchGate.releaseAll();
    await Promise.allSettled(cleanupPromises);
  }
}

describe('Quint MBT: space_import_maintenance_cas (staged import FSM, Bugs 8/9 CAS swap, meta archive & GC)', () => {
  let sharedEnvironment: Env;
  let nextTraceEpochMilliseconds = BASE_EPOCH_MILLISECONDS;

  beforeAll(async () => {
    sharedEnvironment = await makeEnv({
      PDS_DID: AUTHORITY_DID, PDS_HANDLE: 'alice.myhost.com', PDS_HOSTNAME: 'pds.myhost.com', REPO_SIGNING_KEY: AUTHORITY_KEY_HEX,
    });
    await setAccountState(sharedEnvironment, AUTHORITY_DID, { tag: 'active' });
  });

  it('replays all Tier 1 directed witness traces against real Miniflare D1 with exact staging, table, and LtHash parity', async () => {
    const witnessTraces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: '0x1' });
    expect(witnessTraces.length).toBeGreaterThanOrEqual(4);
    const clock = createVirtualClock(nextTraceEpochMilliseconds);
    try {
      for (const namedTrace of witnessTraces) {
        nextTraceEpochMilliseconds = Math.max(nextTraceEpochMilliseconds, clock.now()) + TRACE_EPOCH_STRIDE_MILLISECONDS;
        await replayImportMaintenanceTrace(sharedEnvironment, clock, nextTraceEpochMilliseconds, namedTrace.name, namedTrace.trace);
      }
    } finally {
      clock.restore();
    }
  });

  it('replays Tier 2 deterministic random MBT traces covering concurrent imports, meta restores, clears, and 72h GC', async () => {
    const randomTraces = await generateRandomMbtTraces(SPECIFICATION_PATH, { seed: '0x2b01', traces: 5, maxSamples: 25, maxSteps: 14 });
    expect(randomTraces.length).toBeGreaterThanOrEqual(1);
    const clock = createVirtualClock(nextTraceEpochMilliseconds);
    try {
      for (const namedTrace of randomTraces) {
        nextTraceEpochMilliseconds = Math.max(nextTraceEpochMilliseconds, clock.now()) + TRACE_EPOCH_STRIDE_MILLISECONDS;
        await replayImportMaintenanceTrace(sharedEnvironment, clock, nextTraceEpochMilliseconds, namedTrace.name, namedTrace.trace);
      }
    } finally {
      clock.restore();
    }
  });
});
