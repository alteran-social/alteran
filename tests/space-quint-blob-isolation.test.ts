import { beforeAll, describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { parseCid } from "@atproto/lex-data";
import { type DidString, SpaceRef, type SpaceRefString } from "@atproto/syntax";
import type { D1Database, D1PreparedStatement, R2Bucket, R2Object, R2PutOptions } from "@cloudflare/workers-types";
import type { APIContext } from "astro";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";
import {
  deleteRecord, deleteUnreferencedBlobKeys, getBlobQuota,
  purgeTombstonedBlobsFromR2, putRecord, setAccountState, setRecordBlobUsage,
} from "../src/db/dal";
import type { Env } from "../src/env";
import { oauthAccessContext } from "../src/lib/auth-scope";
import { RepoWriteError } from "../src/lib/repo-write-error";
import { BlobNotFound } from "../src/lib/space/errors";
import * as UploadBlob from "../src/pages/xrpc/com.atproto.repo.uploadBlob";
import * as GetSpaceBlob from "../src/pages/xrpc/com.atproto.space.getBlob";
import * as ImportRepo from "../src/pages/xrpc/com.atproto.space.importRepo";
import * as SyncGetBlob from "../src/pages/xrpc/com.atproto.sync.getBlob";
import { resolveRecordBlobKeys } from "../src/services/repo/blob-refs";
import { canonicalBlobKeyFromCid } from "../src/services/space/records/blob-access";
import { applySpaceWrites, clearSpaceRecords } from "../src/services/space/records/store";
import { nextTidAfter } from "../src/services/space/records/tid";
import { type PreparedSpaceCreate, prepareSpaceCreate } from "../src/services/space/records/validation";
import { makeEnv } from "./helpers/env";
import { createVirtualClock, resetSpaceTables, wrapR2BucketWithClock } from "./helpers/quint-harness";
import {
  type ItfState, type NamedItfTrace, type StepLog, decodeStepLog,
  generateRandomMbtTraces, generateWitnessItfTraces, itfAsBoolean, itfAsNumber,
} from "./helpers/quint-itf";
import { bearerHeaders, buildTestRepoStar, oauthSpaceHeaders, seedHostedSpace } from "./helpers/space-test";

const SPECIFICATION_PATH = decodeURIComponent(new URL("../specs/quint/space_blob_isolation.qnt", import.meta.url).pathname);
const USER_DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz" as DidString;
const SPACE_TYPE = "com.example.files";
const BASE_URL = "https://pds.myhost.com";
const BLOB_MIME_TYPE = "application/octet-stream";
const BLOB_BYTE_SIZE = 100;
const BASE_TIME_MILLISECONDS = Math.max(Date.UTC(2030, 0, 1, 0, 0, 0), Date.now() + 24 * 60 * 60 * 1000);
const TRACE_STRIDE_MILLISECONDS = 24 * 60 * 60 * 1000;
const TICK_MILLISECONDS = 3_600_000;
const SPACE_URIS: Readonly<Record<string, SpaceRefString>> = {
  s1: `at:space/${USER_DID}/${SPACE_TYPE}/vaulta` as SpaceRefString,
  s2: `at:space/${USER_DID}/${SPACE_TYPE}/vaultb` as SpaceRefString,
};
const SPACE_KEYS: Readonly<Record<string, string>> = { s1: "vaulta", s2: "vaultb" };

type BlobFixture = { readonly identifier: string; readonly cid: string; readonly key: string; readonly bytes: Uint8Array };
type PauseGate = {
  readonly paused: Promise<void>;
  readonly awaitContinue: () => Promise<void>;
  readonly resume: () => void;
  readonly fail: (error: Error) => void;
};
type StagedUpload = {
  stage: "registered" | "r2Written";
  readonly beforeR2: PauseGate;
  readonly beforePromote: PauseGate;
  readonly responsePromise: Promise<Response>;
};
type PendingSpaceWrite = { readonly space: string; readonly prepared: PreparedSpaceCreate };

function createPauseGate(): PauseGate {
  let resolvePaused: (() => void) | null = null;
  let resolveContinue: (() => void) | null = null;
  let rejectContinue: ((error: Error) => void) | null = null;
  let entered = false;
  let released = false;
  const paused = new Promise<void>((resolve) => { resolvePaused = resolve; });
  const continuePromise = new Promise<void>((resolve, reject) => { resolveContinue = resolve; rejectContinue = reject; });
  // Suppress unhandled rejection when fail() runs before awaitContinue() attaches.
  void continuePromise.catch(() => {});
  return {
    paused,
    awaitContinue: () => { if (!entered) { entered = true; resolvePaused?.(); } return continuePromise; },
    resume: () => { if (!released) { released = true; resolveContinue?.(); } },
    fail: (error: Error) => { if (!released) { released = true; rejectContinue?.(error); } },
  };
}

async function buildBlobFixture(identifier: string, seedText: string): Promise<BlobFixture> {
  const bytes = new Uint8Array(BLOB_BYTE_SIZE);
  const prefix = new TextEncoder().encode(seedText);
  bytes.set(prefix.subarray(0, Math.min(prefix.byteLength, BLOB_BYTE_SIZE)));
  for (let index = prefix.byteLength; index < BLOB_BYTE_SIZE; index += 1) {
    bytes[index] = 65 + ((index + identifier.charCodeAt(1)) % 26);
  }
  const cid = CID.createV1(0x55, await sha256.digest(bytes)).toString();
  return { identifier, cid, key: canonicalBlobKeyFromCid(parseCid(cid)), bytes };
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function blobReferenceJson(fixture: BlobFixture) {
  return { $type: "blob" as const, ref: { $link: fixture.cid }, mimeType: BLOB_MIME_TYPE, size: fixture.bytes.byteLength };
}

function createStagedUploadEnvironment(baseEnvironment: Env, beforeR2: PauseGate, beforePromote: PauseGate): Env {
  let sawRegisterBatch = false;
  let r2Paused = false;
  let promotePaused = false;
  const rawByProxy = new WeakMap<D1PreparedStatement, D1PreparedStatement>();
  const sqlByProxy = new WeakMap<D1PreparedStatement, string>();

  const wrapStatement = (rawStatement: D1PreparedStatement, sqlText: string): D1PreparedStatement => {
    const wrapped = new Proxy(rawStatement, {
      get(target, property) {
        if (property === "bind") return (...values: unknown[]) => wrapStatement(target.bind(...values), sqlText);
        if (property === "run" && sqlText.includes("SET public_eligible =")) {
          return async () => {
            if (!promotePaused) { promotePaused = true; await beforePromote.awaitContinue(); }
            return await target.run();
          };
        }
        const value: unknown = Reflect.get(target, property, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    rawByProxy.set(wrapped, rawStatement);
    sqlByProxy.set(wrapped, sqlText);
    return wrapped;
  };

  const databaseProxy: D1Database = new Proxy(baseEnvironment.ALTERAN_DB, {
    get(target, property) {
      if (property === "prepare") return (query: string) => wrapStatement(target.prepare(query), query);
      if (property === "batch") {
        return async <T = unknown>(statements: D1PreparedStatement[]) => {
          const isRegisterBatch = statements.some((statement) => (sqlByProxy.get(statement) ?? "").includes("DELETE FROM blob_tombstone"));
          const results = await target.batch<T>(statements.map((statement) => rawByProxy.get(statement) ?? statement));
          if (isRegisterBatch) sawRegisterBatch = true;
          return results;
        };
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });

  const pauseBeforeR2 = async (): Promise<void> => {
    if (sawRegisterBatch && !r2Paused) { r2Paused = true; await beforeR2.awaitContinue(); }
  };

  const r2Proxy: R2Bucket = new Proxy(baseEnvironment.ALTERAN_BLOBS, {
    get(target, property) {
      if (property === "head") return async (key: string): Promise<R2Object | null> => { await pauseBeforeR2(); return await target.head(key); };
      if (property === "put") {
        return async (key: string, value: Parameters<R2Bucket["put"]>[1], options?: R2PutOptions): Promise<R2Object | null> => {
          await pauseBeforeR2();
          return await target.put(key, value, options);
        };
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { ...baseEnvironment, ALTERAN_DB: databaseProxy, ALTERAN_BLOBS: r2Proxy };
}

async function awaitPauseOrThrow(pausePromise: Promise<void>, responsePromise: Promise<Response>, label: string): Promise<void> {
  const outcome = await Promise.race([
    pausePromise.then(() => "paused" as const),
    responsePromise.then((response) => ({ tag: "ended" as const, status: response.status })),
  ]);
  if (outcome !== "paused") throw new Error(`${label}: expected upload pause, exited with ${outcome.status}`);
}

async function launchStagedUpload(
  environment: Env, fixture: BlobFixture, authorizationHeaders: Record<string, string>, label: string,
): Promise<StagedUpload> {
  const beforeR2 = createPauseGate();
  const beforePromote = createPauseGate();
  const request = new Request(`${BASE_URL}/xrpc/com.atproto.repo.uploadBlob`, {
    method: "POST", headers: { "content-type": BLOB_MIME_TYPE, ...authorizationHeaders }, body: toArrayBuffer(fixture.bytes),
  });
  const responsePromise = UploadBlob.POST({
    locals: { env: createStagedUploadEnvironment(environment, beforeR2, beforePromote) }, request,
  } as unknown as APIContext);
  await awaitPauseOrThrow(beforeR2.paused, responsePromise, label);
  return { stage: "registered", beforeR2, beforePromote, responsePromise };
}

function tickToMilliseconds(tick: number, traceBaseMilliseconds: number): number | null {
  return tick === -1 ? null : traceBaseMilliseconds + tick * TICK_MILLISECONDS;
}

async function assertFullStorageParity(
  environment: Env, fixtures: Readonly<Record<string, BlobFixture>>, itfState: ItfState, traceBaseMilliseconds: number, stepLabel: string,
): Promise<void> {
  const expectedUploadedAt: Readonly<Record<string, number>> = {
    b1: itfAsNumber(itfState.variables.b1UploadedAt, "b1UploadedAt"),
    b2: itfAsNumber(itfState.variables.b2UploadedAt, "b2UploadedAt"),
  };
  const expectedPublicEligible: Readonly<Record<string, boolean>> = {
    b1: itfAsBoolean(itfState.variables.b1PublicEligible, "b1PublicEligible"),
    b2: itfAsBoolean(itfState.variables.b2PublicEligible, "b2PublicEligible"),
  };
  const expectedR2UploadedAt: Readonly<Record<string, number>> = {
    b1: itfAsNumber(itfState.variables.b1R2UploadedAt, "b1R2UploadedAt"),
    b2: itfAsNumber(itfState.variables.b2R2UploadedAt, "b2R2UploadedAt"),
  };
  const expectedTombstones: Readonly<Record<string, number>> = {
    b1: itfAsNumber(itfState.variables.b1Tombstone, "b1Tombstone"),
    b2: itfAsNumber(itfState.variables.b2Tombstone, "b2Tombstone"),
  };
  const expectedUsageCids: string[] = [];
  if (itfAsBoolean(itfState.variables.pubB1, "pubB1")) expectedUsageCids.push(fixtures.b1.cid);
  if (itfAsBoolean(itfState.variables.pubB2, "pubB2")) expectedUsageCids.push(fixtures.b2.cid);
  expectedUsageCids.sort();
  const expectedSpaceLinks: string[] = [];
  if (itfAsBoolean(itfState.variables.s1b1, "s1b1")) expectedSpaceLinks.push(`${SPACE_URIS.s1}|${fixtures.b1.cid}`);
  if (itfAsBoolean(itfState.variables.s1b2, "s1b2")) expectedSpaceLinks.push(`${SPACE_URIS.s1}|${fixtures.b2.cid}`);
  if (itfAsBoolean(itfState.variables.s2b1, "s2b1")) expectedSpaceLinks.push(`${SPACE_URIS.s2}|${fixtures.b1.cid}`);
  if (itfAsBoolean(itfState.variables.s2b2, "s2b2")) expectedSpaceLinks.push(`${SPACE_URIS.s2}|${fixtures.b2.cid}`);
  expectedSpaceLinks.sort();

  const [usageQuery, spaceQuery, quota] = await Promise.all([
    environment.ALTERAN_DB.prepare("SELECT DISTINCT cid FROM blob_usage WHERE did = ?").bind(USER_DID).all<{ readonly cid: string }>(),
    environment.ALTERAN_DB.prepare("SELECT DISTINCT space, blob_cid FROM space_record_blob WHERE did = ?").bind(USER_DID)
      .all<{ readonly space: string; readonly blob_cid: string }>(),
    getBlobQuota(environment, USER_DID),
  ]);
  for (const blobIdentifier of ["b1", "b2"]) {
    const fixture = fixtures[blobIdentifier];
    const [blobRow, tombstoneRow, r2Object] = await Promise.all([
      environment.ALTERAN_DB.prepare("SELECT public_eligible, uploaded_at FROM blob WHERE did = ? AND cid = ? LIMIT 1")
        .bind(USER_DID, fixture.cid).first<{ readonly public_eligible: number; readonly uploaded_at: number }>(),
      environment.ALTERAN_DB.prepare("SELECT deleted_at FROM blob_tombstone WHERE key = ? LIMIT 1")
        .bind(fixture.key).first<{ readonly deleted_at: number }>(),
      environment.ALTERAN_BLOBS.head(fixture.key),
    ]);
    const expectedBlobTime = tickToMilliseconds(expectedUploadedAt[blobIdentifier], traceBaseMilliseconds);
    expect(blobRow?.uploaded_at ?? null, `${stepLabel}: blob ${blobIdentifier} uploaded_at`).toBe(expectedBlobTime);
    if (expectedBlobTime !== null) {
      expect(blobRow?.public_eligible, `${stepLabel}: blob ${blobIdentifier} public_eligible`).toBe(expectedPublicEligible[blobIdentifier] ? 1 : 0);
    }
    expect(tombstoneRow?.deleted_at ?? null, `${stepLabel}: tombstone ${blobIdentifier}`).toBe(tickToMilliseconds(expectedTombstones[blobIdentifier], traceBaseMilliseconds));
    expect(r2Object?.uploaded.getTime() ?? null, `${stepLabel}: r2 ${blobIdentifier}`).toBe(tickToMilliseconds(expectedR2UploadedAt[blobIdentifier], traceBaseMilliseconds));
  }
  expect(((usageQuery.results ?? []) as ReadonlyArray<{ readonly cid: string }>).map((row) => row.cid).sort(), `${stepLabel}: blob_usage`).toEqual(expectedUsageCids);
  expect(
    ((spaceQuery.results ?? []) as ReadonlyArray<{ readonly space: string; readonly blob_cid: string }>).map((row) => `${row.space}|${row.blob_cid}`).sort(),
    `${stepLabel}: space_record_blob`,
  ).toEqual(expectedSpaceLinks);
  expect(quota.total_bytes, `${stepLabel}: quota.total_bytes`).toBe(itfAsNumber(itfState.variables.quotaBytes, "quotaBytes"));
  expect(quota.blob_count, `${stepLabel}: quota.blob_count`).toBe(itfAsNumber(itfState.variables.quotaCount, "quotaCount"));
}

async function assertBlobReadResponse(response: Response, expectedOutcome: string, expectedBytes: Uint8Array, stepLabel: string): Promise<void> {
  if (expectedOutcome === "ok") {
    expect(response.status, `${stepLabel}: status`).toBe(200);
    expect(new Uint8Array(await response.arrayBuffer())).toEqual(expectedBytes);
    return;
  }
  expect(response.status, `${stepLabel}: error status`).toBe(400);
  const body = (await response.json()) as { readonly error: string };
  expect(body.error, `${stepLabel}: error code`).toBe(expectedOutcome === "repoDeactivated" ? "RepoDeactivated" : "BlobNotFound");
}

function requireHandle<T>(collection: Map<string, T>, key: string, stepLabel: string, kind: string): T {
  const found = collection.get(key);
  if (found === undefined) throw new Error(`${stepLabel}: missing ${kind} for ${key}`);
  return found;
}

async function replayBlobIsolationTrace(
  baseEnvironment: Env, fixtures: Readonly<Record<string, BlobFixture>>, namedTrace: NamedItfTrace, traceBaseMilliseconds: number,
): Promise<void> {
  const virtualClock = createVirtualClock(traceBaseMilliseconds);
  const environment: Env = { ...baseEnvironment, ALTERAN_BLOBS: wrapR2BucketWithClock(baseEnvironment.ALTERAN_BLOBS, virtualClock) };
  const inFlightUploads = new Map<string, StagedUpload>();
  const pendingSpaceWrites = new Map<string, PendingSpaceWrite>();
  const cachedBearerByTime = new Map<number, Record<string, string>>();
  let accountDeactivated = false;
  let lastTid: string | null = null;
  const nextRecordKey = (): string => {
    const generated = nextTidAfter(lastTid);
    lastTid = generated;
    return generated;
  };
  const currentBearerHeaders = async (): Promise<Record<string, string>> => {
    const timestamp = virtualClock.now();
    const cached = cachedBearerByTime.get(timestamp);
    if (cached !== undefined) return cached;
    const minted = await bearerHeaders(environment, USER_DID);
    cachedBearerByTime.set(timestamp, minted);
    return minted;
  };

  try {
    await resetSpaceTables(environment);
    await setAccountState(environment, USER_DID, { tag: "active" });
    await seedHostedSpace(environment, SPACE_URIS.s1);
    await seedHostedSpace(environment, SPACE_URIS.s2);

    for (let stateIndex = 0; stateIndex < namedTrace.trace.states.length; stateIndex += 1) {
      const itfState = namedTrace.trace.states[stateIndex];
      const step: StepLog = decodeStepLog(itfState);
      const stepLabel = `${namedTrace.name}#${stateIndex}(${step.operation})`;

      switch (step.operation) {
        case "init":
        case "idleAtHorizon":
          break;
        case "setAccountDeactivated":
          accountDeactivated = step.flag1;
          await setAccountState(environment, USER_DID, { tag: accountDeactivated ? "deactivated" : "active" });
          break;
        case "advanceClock":
          virtualClock.set(traceBaseMilliseconds + step.num1 * TICK_MILLISECONDS);
          break;
        case "uploadStartRegister":
          inFlightUploads.set(step.actor, await launchStagedUpload(environment, fixtures[step.target], await currentBearerHeaders(), stepLabel));
          break;
        case "uploadWriteR2": {
          const handle = requireHandle(inFlightUploads, step.actor, stepLabel, "staged upload");
          handle.beforeR2.resume();
          await awaitPauseOrThrow(handle.beforePromote.paused, handle.responsePromise, stepLabel);
          handle.stage = "r2Written";
          break;
        }
        case "uploadFinishPromote": {
          const handle = requireHandle(inFlightUploads, step.actor, stepLabel, "staged upload");
          inFlightUploads.delete(step.actor);
          handle.beforePromote.resume();
          expect((await handle.responsePromise).status, `${stepLabel}: upload status`).toBe(200);
          break;
        }
        case "uploadAbortCleanup": {
          const handle = requireHandle(inFlightUploads, step.actor, stepLabel, "staged upload");
          inFlightUploads.delete(step.actor);
          (handle.stage === "registered" ? handle.beforeR2 : handle.beforePromote).fail(new Error("Injected MBT upload failure"));
          expect((await handle.responsePromise).status, `${stepLabel}: abort status`).toBe(500);
          break;
        }
        case "spaceWritePrepare": {
          const scope = step.flag1
            ? `atproto space:${SPACE_TYPE}?authority=${USER_DID}&collection=*`
            : `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=${SPACE_KEYS[step.arg1]}&collection=com.example.doc&action=create`;
          const prepareCall = () => prepareSpaceCreate({
            did: USER_DID, space: SpaceRef.parse(SPACE_URIS[step.arg1]), collection: "com.example.doc",
            rkey: nextRecordKey(), record: { attachment: blobReferenceJson(fixtures[step.target]) },
            environment, access: oauthAccessContext(scope, accountDeactivated ? "deactivated" : "active"),
          });
          if (step.outcome === "ok") pendingSpaceWrites.set(step.actor, { space: step.arg1, prepared: await prepareCall() });
          else await expect(prepareCall(), `${stepLabel}: prepare rejection`).rejects.toThrow(BlobNotFound);
          break;
        }
        case "spaceWriteCommitBatch": {
          const pending = requireHandle(pendingSpaceWrites, step.actor, stepLabel, "pending space write");
          pendingSpaceWrites.delete(step.actor);
          const commitCall = () => applySpaceWrites(environment, USER_DID, SpaceRef.parse(SPACE_URIS[pending.space]), [pending.prepared]);
          if (step.outcome === "ok") expect((await commitCall())?.rev, `${stepLabel}: commit rev`).toBeTruthy();
          else await expect(commitCall(), `${stepLabel}: atomic rejection`).rejects.toThrow(BlobNotFound);
          break;
        }
        case "spaceClearRecord":
          await clearSpaceRecords(environment, USER_DID, SpaceRef.parse(SPACE_URIS[step.arg1]));
          break;
        case "importPrelinkBlob": {
          const fixture = fixtures[step.target];
          const starBytes = await buildTestRepoStar(SPACE_URIS[step.arg1], USER_DID, nextRecordKey(), [{
            collection: "com.example.doc", rkey: nextRecordKey(),
            record: { file: { $type: "blob", ref: parseCid(fixture.cid), mimeType: BLOB_MIME_TYPE, size: fixture.bytes.byteLength } },
          }]);
          const importUrl = `${BASE_URL}/xrpc/com.atproto.space.importRepo`;
          const headers = step.flag1
            ? await currentBearerHeaders()
            : await oauthSpaceHeaders(environment, `atproto space:${SPACE_TYPE}?authority=${USER_DID}&skey=${SPACE_KEYS[step.arg1]}&collection=*`, "POST", importUrl);
          const response = await ImportRepo.POST({
            locals: { env: environment },
            request: new Request(importUrl, { method: "POST", headers: { "content-type": "application/vnd.dasl.star", ...headers }, body: toArrayBuffer(starBytes) }),
          } as unknown as APIContext);
          expect(response.status, `${stepLabel}: importRepo status`).toBe(step.outcome === "ok" ? 200 : 403);
          break;
        }
        case "publicAttachRecord": {
          const fixture = fixtures[step.target];
          const recordPayload = { $type: "com.example.public", attachment: blobReferenceJson(fixture) };
          if (step.outcome === "ok") {
            const resolvedKeys = await resolveRecordBlobKeys(environment, USER_DID, recordPayload);
            expect(resolvedKeys, `${stepLabel}: resolved keys`).toEqual([fixture.key]);
            const uri = `at://${USER_DID}/com.example.public/${step.target}`;
            await putRecord(environment, { uri, did: USER_DID, cid: fixture.cid, json: JSON.stringify(recordPayload), createdAt: virtualClock.now() });
            await setRecordBlobUsage(environment, USER_DID, uri, resolvedKeys);
          } else {
            await expect(resolveRecordBlobKeys(environment, USER_DID, recordPayload), `${stepLabel}: public attach rejected`).rejects.toThrow(RepoWriteError);
          }
          break;
        }
        case "publicDetachRecord": {
          const uri = `at://${USER_DID}/com.example.public/${step.target}`;
          await setRecordBlobUsage(environment, USER_DID, uri, []);
          await deleteRecord(environment, uri);
          break;
        }
        case "sweepUnreferencedBlob":
          expect(await deleteUnreferencedBlobKeys(environment, [{ did: USER_DID, key: fixtures[step.target].key }]), `${stepLabel}: sweep count`)
            .toBe(step.outcome === "deleted" ? 1 : 0);
          break;
        case "purgeTombstonedBlob":
          await purgeTombstonedBlobsFromR2(environment, { gracePeriodMs: TICK_MILLISECONDS, now: virtualClock.now() });
          break;
        case "readSyncGetBlob": {
          const fixture = fixtures[step.target];
          const fullUrl = `${BASE_URL}/xrpc/com.atproto.sync.getBlob?did=${USER_DID}&cid=${fixture.cid}`;
          await assertBlobReadResponse(
            await SyncGetBlob.GET({ locals: { env: environment }, request: new Request(fullUrl), url: new URL(fullUrl) } as unknown as APIContext),
            step.outcome, fixture.bytes, stepLabel,
          );
          break;
        }
        case "readSpaceGetBlob": {
          const fixture = fixtures[step.target];
          const fullUrl = `${BASE_URL}/xrpc/com.atproto.space.getBlob?space=${encodeURIComponent(SPACE_URIS[step.arg1])}&repo=${USER_DID}&cid=${fixture.cid}`;
          await assertBlobReadResponse(
            await GetSpaceBlob.GET({
              locals: { env: environment }, request: new Request(fullUrl, { headers: await currentBearerHeaders() }), url: new URL(fullUrl),
            } as unknown as APIContext),
            step.outcome, fixture.bytes, stepLabel,
          );
          break;
        }
        default:
          throw new Error(`Unhandled Quint operation "${step.operation}" at ${stepLabel}`);
      }
      await assertFullStorageParity(environment, fixtures, itfState, traceBaseMilliseconds, stepLabel);
    }
  } finally {
    const cleanupError = new Error("Trace ended with unfinished staged upload");
    for (const handle of inFlightUploads.values()) {
      handle.beforeR2.fail(cleanupError);
      handle.beforePromote.fail(cleanupError);
      await handle.responsePromise.catch(() => undefined);
    }
    inFlightUploads.clear();
    virtualClock.restore();
  }
}

describe("Quint MBT: Domain 1 blob privacy isolation, cross-space links & dual-table GC", () => {
  let baseEnvironment: Env | null = null;
  let fixtures: Readonly<Record<string, BlobFixture>> = {};
  let nextTraceBaseMilliseconds = BASE_TIME_MILLISECONDS;

  beforeAll(async () => {
    baseEnvironment = await makeEnv({
      PDS_DID: USER_DID, PDS_HANDLE: "alice.myhost.com", PDS_HOSTNAME: "pds.myhost.com", PDS_BLOB_QUOTA_BYTES: "200",
    });
    fixtures = {
      b1: await buildBlobFixture("b1", "alteran-quint-blob-one-payload-"),
      b2: await buildBlobFixture("b2", "alteran-quint-blob-two-payload-"),
    };
  });

  it("replays Tier 1 Quint witness traces against real D1/R2 with full per-step parity", async () => {
    if (baseEnvironment === null) throw new Error("Miniflare environment was not initialized");
    const witnessTraces = await generateWitnessItfTraces(SPECIFICATION_PATH, { seed: "0x1" });
    expect(witnessTraces.length).toBeGreaterThanOrEqual(4);
    for (const witnessTrace of witnessTraces) {
      nextTraceBaseMilliseconds += TRACE_STRIDE_MILLISECONDS;
      await replayBlobIsolationTrace(baseEnvironment, fixtures, witnessTrace, nextTraceBaseMilliseconds);
    }
  });

  it("replays Tier 2 deterministic random Quint MBT traces against real D1/R2", async () => {
    if (baseEnvironment === null) throw new Error("Miniflare environment was not initialized");
    const randomTraces = await generateRandomMbtTraces(SPECIFICATION_PATH, {
      seed: "0x101", traces: 5, maxSamples: 25, maxSteps: 15,
    });
    expect(randomTraces.length).toBeGreaterThanOrEqual(1);
    for (const randomTrace of randomTraces) {
      nextTraceBaseMilliseconds += TRACE_STRIDE_MILLISECONDS;
      await replayBlobIsolationTrace(baseEnvironment, fixtures, randomTrace, nextTraceBaseMilliseconds);
    }
  });
});
