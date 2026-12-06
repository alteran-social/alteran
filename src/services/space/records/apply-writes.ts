import type { SpaceRef } from '@atproto/syntax';
import type { Env } from '../../../env';
import { InvalidRequest } from '../../../lib/errors';
import {
  type SpaceAccountPrincipal,
  assertSpacePermission,
} from '../../../lib/space/http-auth';
import {
  isPlainObject,
  optionalBodyRecordKey,
  requireBodyNsid,
  requireBodyRecordKey,
} from './http-helpers';
import {
  type PreparedSpaceWrite,
  assertNotPolicyRecord,
  prepareSpaceCreate,
  prepareSpaceDelete,
  prepareSpaceUpdate,
} from './validation';

export const MAX_APPLY_WRITES = 200;

const CREATE_OP_TYPE = 'com.atproto.space.applyWrites#create';
const UPDATE_OP_TYPE = 'com.atproto.space.applyWrites#update';
const DELETE_OP_TYPE = 'com.atproto.space.applyWrites#delete';

export type ValidatedApplyWriteSpec =
  | {
      readonly tag: 'create';
      readonly collection: ReturnType<typeof requireBodyNsid>;
      readonly rkey: ReturnType<typeof optionalBodyRecordKey>;
      readonly value: unknown;
    }
  | {
      readonly tag: 'update';
      readonly collection: ReturnType<typeof requireBodyNsid>;
      readonly rkey: ReturnType<typeof requireBodyRecordKey>;
      readonly value: unknown;
    }
  | {
      readonly tag: 'delete';
      readonly collection: ReturnType<typeof requireBodyNsid>;
      readonly rkey: ReturnType<typeof requireBodyRecordKey>;
    };

export function validateApplyWriteOperations(
  rawWrites: unknown,
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef,
): {
  readonly operations: readonly ValidatedApplyWriteSpec[];
  readonly ratePoints: number;
} {
  if (!Array.isArray(rawWrites)) {
    throw new InvalidRequest('writes must be an array');
  }
  if (rawWrites.length > MAX_APPLY_WRITES) {
    throw new InvalidRequest(`Too many writes. Max: ${MAX_APPLY_WRITES}`);
  }

  let ratePoints = 0;
  const operations: ValidatedApplyWriteSpec[] = [];

  for (const rawOperation of rawWrites) {
    if (!isPlainObject(rawOperation)) {
      throw new InvalidRequest('Each write operation must be an object');
    }
    const operationType = rawOperation.$type;
    const collection = requireBodyNsid(rawOperation, 'collection');
    assertNotPolicyRecord(collection);

    if (operationType === CREATE_OP_TYPE) {
      assertSpacePermission(principal, spaceReference, {
        action: 'create',
        collection,
      });
      operations.push({
        tag: 'create',
        collection,
        rkey: optionalBodyRecordKey(rawOperation, 'rkey'),
        value: rawOperation.value,
      });
      ratePoints += 3;
    } else if (operationType === UPDATE_OP_TYPE) {
      assertSpacePermission(principal, spaceReference, {
        action: 'update',
        collection,
      });
      operations.push({
        tag: 'update',
        collection,
        rkey: requireBodyRecordKey(rawOperation, 'rkey'),
        value: rawOperation.value,
      });
      ratePoints += 2;
    } else if (operationType === DELETE_OP_TYPE) {
      assertSpacePermission(principal, spaceReference, {
        action: 'delete',
        collection,
      });
      operations.push({
        tag: 'delete',
        collection,
        rkey: requireBodyRecordKey(rawOperation, 'rkey'),
      });
      ratePoints += 1;
    } else {
      throw new InvalidRequest(`Action not supported: ${String(operationType)}`);
    }
  }

  return { operations, ratePoints };
}

export async function prepareApplyWriteOperations(
  environment: Env,
  principal: SpaceAccountPrincipal,
  spaceReference: SpaceRef,
  operations: readonly ValidatedApplyWriteSpec[],
  options: { readonly validate?: boolean; readonly signal?: AbortSignal },
): Promise<readonly PreparedSpaceWrite[]> {
  const prepared: PreparedSpaceWrite[] = [];
  for (const operation of operations) {
    switch (operation.tag) {
      case 'create':
        prepared.push(
          await prepareSpaceCreate({
            did: principal.did,
            space: spaceReference,
            collection: operation.collection,
            rkey: operation.rkey,
            record: operation.value,
            validate: options.validate,
            environment,
            access: principal.access,
            signal: options.signal,
          }),
        );
        break;
      case 'update':
        prepared.push(
          await prepareSpaceUpdate({
            did: principal.did,
            space: spaceReference,
            collection: operation.collection,
            rkey: operation.rkey,
            record: operation.value,
            validate: options.validate,
            environment,
            access: principal.access,
            signal: options.signal,
          }),
        );
        break;
      case 'delete':
        prepared.push(
          prepareSpaceDelete({
            did: principal.did,
            space: spaceReference,
            collection: operation.collection,
            rkey: operation.rkey,
          }),
        );
        break;
    }
  }
  return prepared;
}

export function formatApplyWriteResult(
  write: PreparedSpaceWrite,
): Readonly<Record<string, unknown>> {
  switch (write.action) {
    case 'create':
      return {
        $type: 'com.atproto.space.applyWrites#createResult',
        uri: write.uri,
        cid: write.cid.toString(),
        ...(write.validationStatus !== undefined
          ? { validationStatus: write.validationStatus }
          : {}),
      };
    case 'update':
      return {
        $type: 'com.atproto.space.applyWrites#updateResult',
        uri: write.uri,
        cid: write.cid.toString(),
        ...(write.validationStatus !== undefined
          ? { validationStatus: write.validationStatus }
          : {}),
      };
    case 'delete':
      return {
        $type: 'com.atproto.space.applyWrites#deleteResult',
      };
  }
}
