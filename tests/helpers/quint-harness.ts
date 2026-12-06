// Shared Miniflare D1/R2 harness primitives for Quint Model-Based Testing:
// virtual clock, R2 upload-timestamp clock wrapper, fast table/bucket reset,
// and per-actor deferred D1 batch interleaving gate.

import type {
  D1Database,
  D1PreparedStatement,
  D1Result,
  R2Bucket,
  R2GetOptions,
  R2ListOptions,
  R2Object,
  R2ObjectBody,
  R2Objects,
  R2PutOptions,
} from "@cloudflare/workers-types";
import type { Env } from "../../src/env";

export type VirtualClock = {
  readonly now: () => number;
  readonly set: (milliseconds: number) => number;
  readonly advance: (deltaMilliseconds: number) => number;
  readonly restore: () => void;
};

export type ResetSpaceTablesOptions = {
  readonly includeAccountTables?: boolean;
};

export type BatchPausePredicate = (
  batchIndex: number,
  statements: readonly D1PreparedStatement[],
) => boolean;

export type DeferredBatchHandle = {
  readonly batchIndex: number;
  readonly release: () => void;
  readonly fail: (error: Error) => void;
};

export type ArmedBatchPause = {
  readonly paused: Promise<DeferredBatchHandle>;
  readonly cancel: () => void;
};

export type ActorBatchGate = {
  readonly database: D1Database;
  readonly armPause: (predicate?: BatchPausePredicate) => ArmedBatchPause;
  readonly pendingCount: () => number;
  readonly releaseAll: () => void;
};

export type DeferredBatchGate = {
  readonly forActor: (actorIdentifier: string) => ActorBatchGate;
  readonly releaseAll: () => void;
};

const CORE_RESET_TABLES = [
  "space_import_blob_staging",
  "space_import_staging",
  "space_record_blob",
  "space_record_oplog",
  "space_record",
  "space_writer",
  "memberspace_member",
  "space_policy",
  "space_repo",
  "space_notify_registration",
  "space_notification_retry",
  "space_syncer_notification_retry",
  "space_notification_lease",
  "revoked_space_credential",
  "lexicon_cache",
  "replay_nonce",
  "blob_tombstone",
  "space",
  "blob_usage",
  "blob",
  "blob_quota",
  "record",
  "repo_root",
  "commit_log",
  "blockstore",
  "refresh_token",
  "oauth_session",
  "app_password",
  "rate_limit",
  "login_attempts",
] as const;

const ACCOUNT_RESET_TABLES = ["account_state", "account", "secret"] as const;

export function createVirtualClock(initialMilliseconds: number): VirtualClock {
  if (!Number.isFinite(initialMilliseconds)) {
    throw new Error(`Virtual clock requires a finite timestamp, received ${initialMilliseconds}`);
  }
  const originalDateConstructor = globalThis.Date;
  let currentMilliseconds = initialMilliseconds;
  let restored = false;

  // Proxy globalThis.Date so both Date.now() and zero-argument new Date()
  // follow virtual time while preserving real Date instances and instanceof.
  globalThis.Date = new Proxy(originalDateConstructor, {
    construct(target, argumentsList) {
      return argumentsList.length === 0
        ? Reflect.construct(target, [currentMilliseconds], target)
        : Reflect.construct(target, argumentsList, target);
    },
    apply(target, _thisArgument, argumentsList) {
      return argumentsList.length === 0
        ? new target(currentMilliseconds).toString()
        : Reflect.apply(target, undefined, argumentsList);
    },
    get(target, property, receiver) {
      if (property === "now") return () => currentMilliseconds;
      return Reflect.get(target, property, receiver);
    },
  });

  return {
    now: () => currentMilliseconds,
    set: (milliseconds: number) => {
      if (!Number.isFinite(milliseconds)) {
        throw new Error(`Virtual clock set requires a finite timestamp, received ${milliseconds}`);
      }
      currentMilliseconds = milliseconds;
      return currentMilliseconds;
    },
    advance: (deltaMilliseconds: number) => {
      if (!Number.isFinite(deltaMilliseconds) || deltaMilliseconds < 0) {
        throw new Error(
          `Virtual clock advance requires a non-negative finite delta, received ${deltaMilliseconds}`,
        );
      }
      currentMilliseconds += deltaMilliseconds;
      return currentMilliseconds;
    },
    restore: () => {
      if (restored) return;
      restored = true;
      globalThis.Date = originalDateConstructor;
    },
  };
}

function wrapR2ObjectWithTimestamp<T extends R2Object>(
  object: T,
  uploadedMilliseconds: number | undefined,
): T {
  if (uploadedMilliseconds === undefined) return object;
  return new Proxy(object, {
    get(target, property) {
      if (property === "uploaded") return new Date(uploadedMilliseconds);
      // Pass target as receiver so Miniflare/workerd getters never throw Illegal invocation.
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

// Tracks virtual `uploaded` timestamps in memory; pass the wrapped bucket to
// resetSpaceTables or recreate the wrapper per trace so deleted keys stay clear.
export function wrapR2BucketWithClock(bucket: R2Bucket, clock: VirtualClock): R2Bucket {
  const uploadedByKey = new Map<string, number>();

  return new Proxy(bucket, {
    get(target, property) {
      if (property === "put") {
        return async (
          key: string,
          value: Parameters<R2Bucket["put"]>[1],
          options?: R2PutOptions,
        ): Promise<R2Object | null> => {
          const stored = await target.put(key, value, options);
          if (stored === null) return null;
          const timestamp = clock.now();
          uploadedByKey.set(key, timestamp);
          return wrapR2ObjectWithTimestamp(stored, timestamp);
        };
      }
      if (property === "head") {
        return async (key: string): Promise<R2Object | null> => {
          const found = await target.head(key);
          return found === null ? null : wrapR2ObjectWithTimestamp(found, uploadedByKey.get(key));
        };
      }
      if (property === "get") {
        return async (
          key: string,
          options?: R2GetOptions,
        ): Promise<R2ObjectBody | R2Object | null> => {
          const found = options === undefined ? await target.get(key) : await target.get(key, options);
          return found === null ? null : wrapR2ObjectWithTimestamp(found, uploadedByKey.get(key));
        };
      }
      if (property === "delete") {
        return async (keys: string | string[]): Promise<void> => {
          for (const key of Array.isArray(keys) ? keys : [keys]) {
            uploadedByKey.delete(key);
          }
          await target.delete(keys);
        };
      }
      if (property === "list") {
        return async (options?: R2ListOptions): Promise<R2Objects> => {
          const listing: R2Objects = await target.list(options);
          const wrappedObjects = listing.objects.map((entry: R2Object) =>
            wrapR2ObjectWithTimestamp(entry, uploadedByKey.get(entry.key))
          );
          return { ...listing, objects: wrappedObjects };
        };
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export async function resetSpaceTables(
  environment: Env,
  options: ResetSpaceTablesOptions = {},
): Promise<void> {
  const tableNames: readonly string[] = options.includeAccountTables === true
    ? [...CORE_RESET_TABLES, ...ACCOUNT_RESET_TABLES]
    : CORE_RESET_TABLES;

  await environment.ALTERAN_DB.batch(
    tableNames.map((tableName) => environment.ALTERAN_DB.prepare(`DELETE FROM ${tableName}`)),
  );

  let cursor: string | undefined = undefined;
  while (true) {
    const listing: R2Objects = await environment.ALTERAN_BLOBS.list(
      cursor === undefined ? undefined : { cursor },
    );
    if (listing.objects.length > 0) {
      await environment.ALTERAN_BLOBS.delete(listing.objects.map((entry: R2Object) => entry.key));
    }
    if (!listing.truncated) break;
    cursor = listing.cursor;
  }
}

type PendingBatchControl = {
  readonly release: () => void;
  readonly fail: (error: Error) => void;
};

type ArmedPauseState = {
  readonly predicate: BatchPausePredicate;
  readonly paused: Promise<DeferredBatchHandle>;
  readonly resolvePaused: (handle: DeferredBatchHandle) => void;
  readonly rejectPaused: (error: Error) => void;
  batchCounter: number;
  active: boolean;
};

function createActorBatchGate(database: D1Database): ActorBatchGate {
  let armedPause: ArmedPauseState | null = null;
  const pendingControls = new Set<PendingBatchControl>();

  const proxiedDatabase = new Proxy(database, {
    get(target, property) {
      if (property === "batch") {
        return async <T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> => {
          const currentArm = armedPause;
          if (currentArm !== null && currentArm.active) {
            currentArm.batchCounter += 1;
            const currentBatchIndex = currentArm.batchCounter;
            if (currentArm.predicate(currentBatchIndex, statements)) {
              currentArm.active = false;
              armedPause = null;

              let resolveGate: (() => void) | null = null;
              let rejectGate: ((error: Error) => void) | null = null;
              const gatePromise = new Promise<void>((resolve, reject) => {
                resolveGate = resolve;
                rejectGate = reject;
              });

              let settled = false;
              const control: PendingBatchControl = {
                release: () => {
                  if (settled) return;
                  settled = true;
                  pendingControls.delete(control);
                  resolveGate?.();
                },
                fail: (error: Error) => {
                  if (settled) return;
                  settled = true;
                  pendingControls.delete(control);
                  rejectGate?.(error);
                },
              };
              pendingControls.add(control);
              currentArm.resolvePaused({
                batchIndex: currentBatchIndex,
                release: control.release,
                fail: control.fail,
              });
              await gatePromise;
            }
          }
          return await target.batch<T>(statements);
        };
      }
      const value: unknown = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });

  return {
    database: proxiedDatabase,
    armPause: (predicate: BatchPausePredicate = () => true): ArmedBatchPause => {
      if (armedPause !== null && armedPause.active) {
        throw new Error("Actor batch gate already has an active armed pause");
      }
      let resolvePaused: ((handle: DeferredBatchHandle) => void) | null = null;
      let rejectPaused: ((error: Error) => void) | null = null;
      const paused = new Promise<DeferredBatchHandle>((resolve, reject) => {
        resolvePaused = resolve;
        rejectPaused = reject;
      });
      if (resolvePaused === null || rejectPaused === null) {
        throw new Error("Failed to initialize deferred batch pause promise");
      }
      const nextArm: ArmedPauseState = {
        predicate,
        paused,
        resolvePaused,
        rejectPaused,
        batchCounter: 0,
        active: true,
      };
      armedPause = nextArm;

      return {
        paused,
        cancel: () => {
          if (!nextArm.active) return;
          nextArm.active = false;
          if (armedPause === nextArm) armedPause = null;
          // Suppress unhandled rejection when callers cancel an unawaited pause during cleanup.
          void nextArm.paused.catch(() => {});
          nextArm.rejectPaused(new Error("Deferred batch pause cancelled"));
        },
      };
    },
    pendingCount: () => pendingControls.size,
    releaseAll: () => {
      if (armedPause !== null && armedPause.active) {
        const activeArm = armedPause;
        activeArm.active = false;
        armedPause = null;
        void activeArm.paused.catch(() => {});
        activeArm.rejectPaused(new Error("Deferred batch gate released before pause triggered"));
      }
      for (const control of [...pendingControls]) {
        control.release();
      }
    },
  };
}

export function createDeferredBatchGate(database: D1Database): DeferredBatchGate {
  const actorGates = new Map<string, ActorBatchGate>();
  return {
    forActor: (actorIdentifier: string): ActorBatchGate => {
      const existing = actorGates.get(actorIdentifier);
      if (existing !== undefined) return existing;
      const created = createActorBatchGate(database);
      actorGates.set(actorIdentifier, created);
      return created;
    },
    releaseAll: () => {
      for (const actorGate of actorGates.values()) {
        actorGate.releaseAll();
      }
    },
  };
}
