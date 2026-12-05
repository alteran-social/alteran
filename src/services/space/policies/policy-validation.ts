import { type UriString, isValidDid, isValidUri } from '@atproto/syntax';
import { InvalidRequest } from '../../../lib/errors';
import {
  InvalidSpaceMeta,
  PolicyMismatch,
  UnsupportedPolicy,
} from '../../../lib/space/errors';

export const PERSONAL_SPACE_POLICY_TYPE = 'com.atproto.personalspace.policy' as const;
export const MEMBER_SPACE_POLICY_TYPE = 'com.atproto.memberspace.policy' as const;
export const MANAGED_SPACE_POLICY_TYPE = 'com.atproto.managedspace.policy' as const;

export type PersonalSpacePolicy = {
  readonly $type: typeof PERSONAL_SPACE_POLICY_TYPE;
};

export type MemberSpacePolicy = {
  readonly $type: typeof MEMBER_SPACE_POLICY_TYPE;
  readonly publicRead: boolean;
  readonly publicWrite: boolean;
  readonly allowedApps?: readonly UriString[];
  readonly publishPolicy: boolean;
  readonly publishMembers: boolean;
};

export type ManagedSpacePolicy = {
  readonly $type: typeof MANAGED_SPACE_POLICY_TYPE;
  readonly managingApp: string;
  readonly publishPolicy: boolean;
};

export type SpacePolicy =
  | PersonalSpacePolicy
  | MemberSpacePolicy
  | ManagedSpacePolicy;

const DID_PLC_PATTERN = /^did:plc:[a-z2-7]{24}$/;
const DID_WEB_PREFIX = 'did:web:';
const FORBIDDEN_FRAGMENT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isHexDigitCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function isValidRfc3986Fragment(fragment: string): boolean {
  if (fragment.length === 0 || FORBIDDEN_FRAGMENT_KEYS.has(fragment)) {
    return false;
  }
  for (let index = 0; index < fragment.length; index += 1) {
    const code = fragment.charCodeAt(index);
    const isUnreserved =
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      (code >= 48 && code <= 57) ||
      code === 45 ||
      code === 46 ||
      code === 95 ||
      code === 126;
    const isSubDelimiter =
      code === 33 ||
      code === 36 ||
      code === 38 ||
      code === 39 ||
      code === 40 ||
      code === 41 ||
      code === 42 ||
      code === 43 ||
      code === 44 ||
      code === 59 ||
      code === 61;
    const isExtraFragmentChar =
      code === 58 || code === 64 || code === 47 || code === 63;

    if (isUnreserved || isSubDelimiter || isExtraFragmentChar) {
      continue;
    }
    if (code === 37) {
      if (
        index + 2 >= fragment.length ||
        !isHexDigitCode(fragment.charCodeAt(index + 1)) ||
        !isHexDigitCode(fragment.charCodeAt(index + 2))
      ) {
        return false;
      }
      index += 2;
      continue;
    }
    return false;
  }
  return true;
}

function isAtprotoDid(did: string): boolean {
  if (DID_PLC_PATTERN.test(did)) {
    return true;
  }
  if (!did.startsWith(DID_WEB_PREFIX) || !isValidDid(did)) {
    return false;
  }
  const methodSpecificId = did.slice(DID_WEB_PREFIX.length);
  if (methodSpecificId.length === 0 || methodSpecificId.includes(':')) {
    return false;
  }
  const isLocalhost =
    did === 'did:web:localhost' ||
    did.startsWith('did:web:localhost%3A') ||
    did.startsWith('did:web:localhost%3a');
  if (!isLocalhost && /%3a/i.test(methodSpecificId)) {
    return false;
  }
  return true;
}

export function isAtprotoDidRefAbsolute(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const hashIndex = value.indexOf('#');
  if (
    hashIndex <= 0 ||
    hashIndex === value.length - 1 ||
    value.indexOf('#', hashIndex + 1) !== -1
  ) {
    return false;
  }
  const did = value.slice(0, hashIndex);
  const fragment = value.slice(hashIndex + 1);
  return isAtprotoDid(did) && isValidRfc3986Fragment(fragment);
}

function parseOptionalBoolean(
  record: Record<string, unknown>,
  fieldName: string,
  createError: (message: string) => Error,
): boolean {
  const value = record[fieldName];
  if (value === undefined) return false;
  if (typeof value !== 'boolean') {
    throw createError(`Policy field "${fieldName}" must be a boolean`);
  }
  return value;
}

function parseOptionalAllowedApps(
  record: Record<string, unknown>,
  createError: (message: string) => Error,
): readonly UriString[] | undefined {
  const rawAllowedApps = record.allowedApps;
  if (rawAllowedApps === undefined) return undefined;
  if (!Array.isArray(rawAllowedApps)) {
    throw createError('Policy field "allowedApps" must be an array of URIs');
  }
  const allowedApps: UriString[] = [];
  for (const entry of rawAllowedApps) {
    if (typeof entry !== 'string' || !isValidUri(entry)) {
      throw createError(`Invalid URI in policy allowedApps: ${String(entry)}`);
    }
    allowedApps.push(entry);
  }
  return allowedApps;
}

function normalizePolicyInternal(
  input: unknown,
  createInvalidError: (message: string) => Error,
): SpacePolicy {
  if (!isPlainRecord(input) || typeof input.$type !== 'string' || input.$type.length === 0) {
    throw createInvalidError('Policy must be an object with a $type field');
  }

  switch (input.$type) {
    case PERSONAL_SPACE_POLICY_TYPE:
      return { $type: PERSONAL_SPACE_POLICY_TYPE };

    case MEMBER_SPACE_POLICY_TYPE: {
      const publicRead = parseOptionalBoolean(input, 'publicRead', createInvalidError);
      const publicWrite = parseOptionalBoolean(input, 'publicWrite', createInvalidError);
      const publishPolicy = parseOptionalBoolean(input, 'publishPolicy', createInvalidError);
      const publishMembers = parseOptionalBoolean(input, 'publishMembers', createInvalidError);
      const allowedApps = parseOptionalAllowedApps(input, createInvalidError);
      return {
        $type: MEMBER_SPACE_POLICY_TYPE,
        publicRead,
        publicWrite,
        ...(allowedApps !== undefined ? { allowedApps } : {}),
        publishPolicy,
        publishMembers,
      };
    }

    case MANAGED_SPACE_POLICY_TYPE: {
      const managingApp = input.managingApp;
      if (!isAtprotoDidRefAbsolute(managingApp)) {
        throw createInvalidError(
          `managingApp must be a did#serviceId reference, got: ${String(managingApp)}`,
        );
      }
      const publishPolicy = parseOptionalBoolean(input, 'publishPolicy', createInvalidError);
      return {
        $type: MANAGED_SPACE_POLICY_TYPE,
        managingApp,
        publishPolicy,
      };
    }

    default:
      throw new UnsupportedPolicy(`Unsupported policy: ${input.$type}`);
  }
}

export function normalizeSpacePolicy(input: unknown): SpacePolicy {
  return normalizePolicyInternal(input, (message) => new InvalidRequest(message));
}

export function parseArchivedSpacePolicy(value: unknown): SpacePolicy {
  return normalizePolicyInternal(value, (message) => new InvalidSpaceMeta(message));
}

export function assertMemberspacePolicy(
  policy: SpacePolicy,
): asserts policy is MemberSpacePolicy {
  if (policy.$type !== MEMBER_SPACE_POLICY_TYPE) {
    throw new PolicyMismatch('Space is not governed by the memberspace policy');
  }
}

export function isPolicyPublished(policy: SpacePolicy): boolean {
  return (
    (policy.$type === MEMBER_SPACE_POLICY_TYPE ||
      policy.$type === MANAGED_SPACE_POLICY_TYPE) &&
    policy.publishPolicy === true
  );
}

export function areMembersPublished(policy: SpacePolicy): boolean {
  return policy.$type === MEMBER_SPACE_POLICY_TYPE && policy.publishMembers === true;
}

export function isAppAuthorizedForPolicy(
  policy: SpacePolicy,
  clientId?: string,
): boolean {
  if (policy.$type !== MEMBER_SPACE_POLICY_TYPE) return true;
  if (policy.allowedApps === undefined) return true;
  return clientId !== undefined && policy.allowedApps.includes(clientId as UriString);
}
