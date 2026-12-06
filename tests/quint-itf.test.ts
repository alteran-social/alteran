import { beforeAll, describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import type { Env } from "../src/env";
import { setAccountState } from "../src/db/dal";
import {
  DEFAULT_MAX_STEPS,
  parseQuintPragmas,
  validateMutationResult,
} from "../scripts/quint";
import { makeEnv } from "./helpers/env";
import {
  decodeItfTrace,
  decodeStepLog,
  generateRandomMbtTraces,
  generateWitnessItfTraces,
  itfAsBigInt,
  itfAsMap,
  itfAsNumber,
  itfAsRecord,
  itfAsSet,
  itfAsString,
  itfAsTuple,
  itfAsVariant,
  itfRecordField,
} from "./helpers/quint-itf";
import {
  createDeferredBatchGate,
  createVirtualClock,
  resetSpaceTables,
  wrapR2BucketWithClock,
} from "./helpers/quint-harness";

const TEST_DID = "did:example:test";

describe("quint-itf decoder", () => {
  it("decodes bigint, set, tuple-keyed map, both unit-variant forms, deduplicated vars, and StepLog", () => {
    const rawTrace = {
      "#meta": { format: "ITF", source: "/tmp/sample.qnt", status: "ok" },
      vars: [
        "counter",
        "mbt::actionTaken",
        "mbt::nondetPicks",
        "links",
        "rustVariant",
        "apalacheVariant",
        "mbt::actionTaken",
        "mbt::nondetPicks",
      ],
      states: [
        {
          "#meta": { index: 0 },
          "mbt::actionTaken": "init",
          "mbt::nondetPicks": { actor: { tag: "None", value: { "#tup": [] } } },
          counter: { "#bigint": "9007199254740993" },
          tags: { "#set": ["alpha", "beta"] },
          links: { "#map": [[{ "#tup": ["s1", "b1"] }, { count: { "#bigint": "2" }, active: true }]] },
          history: ["step0"],
          rustVariant: { tag: "Idle", value: { "#tup": [] } },
          apalacheVariant: { tag: "Idle", value: { tag: "UNIT" } },
          payloadVariant: { tag: "Named", value: "alice" },
          lastStep: {
            operation: "init",
            actor: "system",
            target: "s1",
            arg1: "a",
            arg2: "b",
            num1: { "#bigint": "7" },
            flag1: true,
            outcome: "ok",
          },
        },
        {
          "#meta": { index: 1 },
          "mbt::actionTaken": "write",
          "mbt::nondetPicks": { actor: { tag: "Some", value: "bob" } },
          counter: { "#bigint": "1" },
          lastStep: {
            operation: "write",
            actor: "bob",
            target: "s1",
            arg1: "r1",
            arg2: "",
            num1: { "#bigint": "1" },
            flag1: false,
            outcome: "conflict",
          },
        },
      ],
    };

    const trace = decodeItfTrace(rawTrace);
    expect(trace.source).toBe("/tmp/sample.qnt");
    expect(trace.status).toBe("ok");
    expect(trace.variables).toEqual([
      "counter",
      "mbt::actionTaken",
      "mbt::nondetPicks",
      "links",
      "rustVariant",
      "apalacheVariant",
    ]);

    const stateZero = trace.states[0];
    expect(stateZero.actionTaken).toBe("init");
    expect(stateZero.nondetPicks.actor).toBeNull();
    expect(itfAsBigInt(stateZero.variables.counter, "counter")).toBe(9007199254740993n);
    expect(itfAsSet(stateZero.variables.tags, "tags").map((entry) => itfAsString(entry, "tag"))).toEqual([
      "alpha",
      "beta",
    ]);

    const mapEntries = itfAsMap(stateZero.variables.links, "links");
    expect(itfAsTuple(mapEntries[0][0], "links.key").map((part) => itfAsString(part, "part"))).toEqual([
      "s1",
      "b1",
    ]);
    const valueRecord = itfAsRecord(mapEntries[0][1], "links.value");
    expect(itfAsNumber(itfRecordField(valueRecord, "count", "value"), "count")).toBe(2);

    expect(itfAsVariant(stateZero.variables.rustVariant, "rustVariant")).toEqual({
      variantTag: "Idle",
      value: null,
    });
    expect(itfAsVariant(stateZero.variables.apalacheVariant, "apalacheVariant")).toEqual({
      variantTag: "Idle",
      value: null,
    });
    expect(itfAsVariant(stateZero.variables.payloadVariant, "payloadVariant")).toEqual({
      variantTag: "Named",
      value: "alice",
    });

    expect(decodeStepLog(stateZero)).toEqual({
      operation: "init",
      actor: "system",
      target: "s1",
      arg1: "a",
      arg2: "b",
      num1: 7,
      flag1: true,
      outcome: "ok",
    });

    expect(trace.states[1].actionTaken).toBe("write");
    expect(trace.states[1].nondetPicks.actor).toBe("bob");
    expect(decodeStepLog(trace.states[1]).outcome).toBe("conflict");
  });

  it("rejects out-of-range bigint conversions and missing StepLog fields", () => {
    const trace = decodeItfTrace({
      vars: ["huge"],
      states: [{ "#meta": { index: 0 }, huge: { "#bigint": "9007199254740993" } }],
    });
    expect(() => itfAsNumber(trace.states[0].variables.huge, "huge")).toThrow("out of safe JS number range");
    expect(() => decodeStepLog(trace.states[0])).toThrow("Missing lastStep variable");
  });

  it("generates witness and deterministic random MBT traces from a Quint specification", async () => {
    const temporaryDirectory = await Deno.makeTempDir({ prefix: "alteran-quint-itf-test-" });
    const specificationPath = `${temporaryDirectory}/mini_smoke.qnt`;
    const specificationSource = [
      "module mini_smoke {",
      "  type StepLog = {",
      "    operation: str, actor: str, target: str, arg1: str,",
      "    arg2: str, num1: int, flag1: bool, outcome: str",
      "  }",
      "  var count: int",
      "  var lastStep: StepLog",
      "  action init = all {",
      "    count' = 0,",
      '    lastStep\' = { operation: "init", actor: "sys", target: "s1", arg1: "", arg2: "", num1: 0, flag1: true, outcome: "ok" },',
      "  }",
      "  action increment = {",
      '    nondet actor = Set("a1", "a2").oneOf()',
      "    all {",
      "      count < 3,",
      "      count' = count + 1,",
      '      lastStep\' = { operation: "increment", actor: actor, target: "s1", arg1: "", arg2: "", num1: count + 1, flag1: true, outcome: "ok" },',
      "    }",
      "  }",
      "  action idleAtHorizon = all {",
      "    count == 3,",
      "    count' = count,",
      '    lastStep\' = { operation: "idle", actor: "sys", target: "s1", arg1: "", arg2: "", num1: count, flag1: false, outcome: "ok" },',
      "  }",
      "  action step = any { increment, idleAtHorizon }",
      "  invariant invCount = count >= 0 and count <= 3",
      "  run witness_reach_threeTest = {",
      "    init.then(increment).then(increment).then(increment).expect(count == 3)",
      "  }",
      "}",
      "",
    ].join("\n");

    try {
      await Deno.writeTextFile(specificationPath, specificationSource);

      const witnessTraces = await generateWitnessItfTraces(specificationPath, {
        match: "^witness_",
        seed: "0x1",
        backend: "typescript",
      });
      expect(witnessTraces.length).toBe(1);
      expect(witnessTraces[0].name).toBe("witness_reach_threeTest");
      expect(witnessTraces[0].trace.states.length).toBe(4);
      const finalWitnessStep = decodeStepLog(
        witnessTraces[0].trace.states[witnessTraces[0].trace.states.length - 1],
      );
      expect(finalWitnessStep.operation).toBe("increment");
      expect(finalWitnessStep.num1).toBe(3);

      const randomTraces = await generateRandomMbtTraces(specificationPath, {
        seed: "0x42",
        traces: 2,
        maxSamples: 10,
        maxSteps: 4,
        backend: "typescript",
      });
      expect(randomTraces.length).toBe(2);
      expect(randomTraces[0].trace.states[0].actionTaken).toBe("init");
      expect(randomTraces[0].trace.states[1].actionTaken).toBe("increment");
      expect(randomTraces[0].trace.states[1].nondetPicks.actor).toBeDefined();
    } finally {
      await Deno.remove(temporaryDirectory, { recursive: true });
    }
  });
});

describe("scripts/quint pragma parser and mutation validator", () => {
  it("parses default max-steps, pragma overrides, and @quint-mutation declarations", () => {
    const metadata = parseQuintPragmas(
      [
        "// @quint-max-steps 7",
        "// @quint-mutation mutatedStep_dropGuard inv_safety",
        "// @quint-mutation mutatedStep_deepRace inv_deep 11",
        "module sample {}",
      ].join("\n"),
      "space_blob_isolation",
    );
    expect(metadata.maxSteps).toBe(7);
    expect(metadata.mutations).toEqual([
      { step: "mutatedStep_dropGuard", invariant: "inv_safety", maxSteps: 7 },
      { step: "mutatedStep_deepRace", invariant: "inv_deep", maxSteps: 11 },
    ]);

    expect(parseQuintPragmas("module unknown {}", "unknown_spec").maxSteps).toBe(DEFAULT_MAX_STEPS);
    expect(parseQuintPragmas("module scope {}", "space_scopes_policies").maxSteps).toBe(2);
  });

  it("rejects malformed pragmas with clear errors", () => {
    expect(() => parseQuintPragmas("// @quint-max-steps 0", "sample")).toThrow("Invalid positive integer");
    expect(() => parseQuintPragmas("// @quint-mutation onlyOneArg", "sample")).toThrow("@quint-mutation expects");
    expect(() => parseQuintPragmas("// @quint-mutation bad-step inv_ok", "sample")).toThrow("Invalid Quint identifier");
  });

  it("validates genuine Apalache counterexamples and rejects deadlocks or errors", () => {
    expect(
      validateMutationResult({
        exitCode: 1,
        outputJson: { stage: "verifying", status: "violation", message: "found a counterexample", errors: [] },
        counterexampleItf: { states: [{ "#meta": { index: 0 } }, { "#meta": { index: 1 } }] },
      }),
    ).toEqual({ tag: "valid", stateCount: 2 });

    expect(
      validateMutationResult({
        exitCode: 1,
        outputJson: { stage: "verifying", status: "violation", message: "reached a deadlock", errors: [] },
        counterexampleItf: { states: [{ "#meta": { index: 0 } }] },
      }).tag,
    ).toBe("invalid");

    expect(
      validateMutationResult({
        exitCode: 0,
        outputJson: { stage: "verifying", status: "ok", message: "", errors: [] },
        counterexampleItf: null,
      }).tag,
    ).toBe("invalid");

    expect(
      validateMutationResult({
        exitCode: 1,
        outputJson: {
          stage: "verifying",
          status: "violation",
          message: "found a counterexample",
          errors: [{ explanation: "compile error" }],
        },
        counterexampleItf: { states: [{ "#meta": { index: 0 } }] },
      }).tag,
    ).toBe("invalid");
  });

  it("isolates Apalache SANY temp dirs inside its working dir and cleans up on exit", async () => {
    const { withApalacheServer } = await import("../scripts/quint-apalache.ts");
    let observedTemporaryDirectory = "";
    let observedEndpoint = "";
    await withApalacheServer(async ({ endpoint, temporaryDirectory }) => {
      observedEndpoint = endpoint;
      observedTemporaryDirectory = temporaryDirectory;
      const entries: string[] = [];
      for await (const entry of Deno.readDir(temporaryDirectory)) entries.push(entry.name);
      expect(entries.some((name) => name.startsWith("SANY"))).toBe(true);
    });
    expect(observedEndpoint.startsWith("localhost:")).toBe(true);
    const port = Number(observedEndpoint.slice("localhost:".length));
    let reachableAfterExit = false;
    try {
      const connection = await Deno.connect({ hostname: "127.0.0.1", port });
      connection.close();
      reachableAfterExit = true;
    } catch {
      // Expected: server socket closed when withApalacheServer exited.
    }
    expect(reachableAfterExit).toBe(false);
    let directoryExistsAfterExit = true;
    try {
      await Deno.stat(observedTemporaryDirectory);
    } catch (error) {
      if (error instanceof Deno.errors.NotFound) directoryExistsAfterExit = false;
    }
    expect(directoryExistsAfterExit).toBe(false);
  });
});

describe("quint-harness primitives against real Miniflare D1 and R2", () => {
  let environment: Env;

  beforeAll(async () => {
    environment = await makeEnv({ PDS_DID: TEST_DID });
    await setAccountState(environment, TEST_DID, { tag: "active" });
  });

  it("virtualizes Date.now and zero-arg new Date while preserving Date instances and restore", () => {
    const realBefore = Date.now();
    const clock = createVirtualClock(1_700_000_000_000);
    try {
      expect(clock.now()).toBe(1_700_000_000_000);
      expect(Date.now()).toBe(1_700_000_000_000);
      expect(new Date() instanceof Date).toBe(true);
      expect(new Date().getTime()).toBe(1_700_000_000_000);
      expect(new Date(12345).getTime()).toBe(12345);

      clock.advance(5_000);
      expect(Date.now()).toBe(1_700_000_005_000);
      expect(new Date().getTime()).toBe(1_700_000_005_000);

      clock.set(1_700_000_100_000);
      expect(Date.now()).toBe(1_700_000_100_000);
    } finally {
      clock.restore();
      clock.restore();
    }
    expect(Date.now()).toBeGreaterThanOrEqual(realBefore);
  });

  it("tracks virtual uploaded timestamps across R2 put, head, get, list, and delete", async () => {
    await resetSpaceTables(environment);
    const clock = createVirtualClock(1_750_000_000_000);
    const wrappedBucket = wrapR2BucketWithClock(environment.ALTERAN_BLOBS, clock);

    try {
      const putResult = await wrappedBucket.put("blobs/sample-1", "hello-quint");
      expect(putResult.uploaded.getTime()).toBe(1_750_000_000_000);

      const headResult = await wrappedBucket.head("blobs/sample-1");
      expect(headResult?.uploaded.getTime()).toBe(1_750_000_000_000);

      const getResult = await wrappedBucket.get("blobs/sample-1");
      expect(getResult?.uploaded.getTime()).toBe(1_750_000_000_000);
      expect(await getResult?.text()).toBe("hello-quint");

      clock.advance(60_000);
      await wrappedBucket.put("blobs/sample-1", "updated-quint");
      const listed = await wrappedBucket.list();
      expect(listed.objects.length).toBe(1);
      expect(listed.objects[0].uploaded.getTime()).toBe(1_750_000_060_000);

      await wrappedBucket.delete("blobs/sample-1");
      expect(await wrappedBucket.head("blobs/sample-1")).toBeNull();
    } finally {
      clock.restore();
    }
  });

  it("clears all space, blob, and ops tables plus R2 while preserving account_state by default", async () => {
    await setAccountState(environment, TEST_DID, { tag: "active" });
    await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        "INSERT OR REPLACE INTO space (uri, type, space_rev, created_at, deleted_at) VALUES (?, ?, NULL, ?, NULL)",
      ).bind("at://did:example:test/com.example.chat/s1", "com.example.chat", "2026-01-01T00:00:00Z"),
      environment.ALTERAN_DB.prepare(
        "INSERT OR REPLACE INTO blob_tombstone (key, deleted_at) VALUES (?, ?)",
      ).bind("blobs/tomb-1", 1000),
      environment.ALTERAN_DB.prepare(
        "INSERT OR REPLACE INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)",
      ).bind("space-service-auth", TEST_DID, "jti-1", 9999),
    ]);
    await environment.ALTERAN_BLOBS.put("blobs/tomb-1", "bytes");

    await resetSpaceTables(environment);

    const [spaceCount, tombstoneCount, nonceCount, accountCount] = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare("SELECT COUNT(*) AS count FROM space"),
      environment.ALTERAN_DB.prepare("SELECT COUNT(*) AS count FROM blob_tombstone"),
      environment.ALTERAN_DB.prepare("SELECT COUNT(*) AS count FROM replay_nonce"),
      environment.ALTERAN_DB.prepare("SELECT COUNT(*) AS count FROM account_state"),
    ]);
    expect((spaceCount.results[0] as { readonly count: number }).count).toBe(0);
    expect((tombstoneCount.results[0] as { readonly count: number }).count).toBe(0);
    expect((nonceCount.results[0] as { readonly count: number }).count).toBe(0);
    expect((accountCount.results[0] as { readonly count: number }).count).toBe(1);
    expect((await environment.ALTERAN_BLOBS.list()).objects.length).toBe(0);

    await resetSpaceTables(environment, { includeAccountTables: true });
    const clearedAccount = await environment.ALTERAN_DB.prepare(
      "SELECT COUNT(*) AS count FROM account_state",
    ).first<{ readonly count: number }>();
    expect(clearedAccount?.count).toBe(0);
    await setAccountState(environment, TEST_DID, { tag: "active" });
  });

  it("interleaves per-actor D1 batches cleanly via createDeferredBatchGate", async () => {
    await resetSpaceTables(environment);
    const gate = createDeferredBatchGate(environment.ALTERAN_DB);
    const actorOne = gate.forActor("actor-1");
    const actorTwo = gate.forActor("actor-2");
    const events: string[] = [];

    try {
      const armed = actorOne.armPause((batchIndex) => batchIndex === 2);

      const actorOneOperation = (async () => {
        await actorOne.database.batch([
          actorOne.database.prepare("SELECT COUNT(*) AS count FROM replay_nonce"),
        ]);
        events.push("actor1-read");
        await actorOne.database.batch([
          actorOne.database.prepare(
            "INSERT INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)",
          ).bind("ns", TEST_DID, "actor1-jti", 200),
        ]);
        events.push("actor1-wrote");
      })();

      const handle = await armed.paused;
      expect(handle.batchIndex).toBe(2);
      expect(actorOne.pendingCount()).toBe(1);
      expect(events).toEqual(["actor1-read"]);

      await actorTwo.database.batch([
        actorTwo.database.prepare(
          "INSERT INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)",
        ).bind("ns", TEST_DID, "actor2-jti", 100),
      ]);
      events.push("actor2-wrote");

      const midRow = await environment.ALTERAN_DB.prepare(
        "SELECT jti FROM replay_nonce ORDER BY jti ASC",
      ).all<{ readonly jti: string }>();
      expect(midRow.results.map((row: { readonly jti: string }) => row.jti)).toEqual(["actor2-jti"]);

      handle.release();
      await actorOneOperation;
      expect(actorOne.pendingCount()).toBe(0);
      expect(events).toEqual(["actor1-read", "actor2-wrote", "actor1-wrote"]);

      const finalRows = await environment.ALTERAN_DB.prepare(
        "SELECT jti FROM replay_nonce ORDER BY jti ASC",
      ).all<{ readonly jti: string }>();
      expect(finalRows.results.map((row: { readonly jti: string }) => row.jti)).toEqual([
        "actor1-jti",
        "actor2-jti",
      ]);

      const unawaitedArm = actorTwo.armPause();
      unawaitedArm.cancel();
      actorTwo.armPause();
      gate.releaseAll();
    } finally {
      gate.releaseAll();
    }
  });
});
