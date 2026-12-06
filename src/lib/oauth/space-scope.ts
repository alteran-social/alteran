import {
  type DidString,
  type NsidString,
  type RecordKeyString,
  isValidDid,
  isValidNsid,
  isValidRecordKey,
} from '@atproto/syntax';

export const SPACE_ACTIONS = [
  'read_self',
  'read',
  'create',
  'update',
  'delete',
] as const;

export type SpaceAction = (typeof SPACE_ACTIONS)[number];

// `read_self` is omitted because `read` implies it.
export const SPACE_DEFAULT_ACTIONS: readonly SpaceAction[] = [
  'read',
  'create',
  'update',
  'delete',
] as const;

export const SPACE_MANAGE_OPERATIONS = [
  'create',
  'update',
  'delete',
] as const;

export type SpaceManageOperation = (typeof SPACE_MANAGE_OPERATIONS)[number];

export type SpaceTypeParameter = '*' | NsidString;
export type SpaceAuthorityParameter = '*' | 'self' | DidString;
export type SpaceKeyParameter = '*' | RecordKeyString;
export type SpaceCollectionParameter = '*' | NsidString;

export type ParsedSpaceScope = {
  readonly resource: 'space';
  readonly spaceType: SpaceTypeParameter;
  readonly authority: SpaceAuthorityParameter;
  readonly skey: SpaceKeyParameter;
  readonly collection: readonly SpaceCollectionParameter[] | undefined;
  readonly action: readonly SpaceAction[];
  readonly manage: readonly SpaceManageOperation[] | undefined;
};

export type SpaceScopeTarget = {
  readonly authority: string;
  readonly spaceType: string;
  readonly skey: string;
};

export type SpaceScopeOperation =
  | { readonly action: 'read' | 'read_self' }
  | { readonly action: 'create' | 'update' | 'delete'; readonly collection: string }
  | { readonly manage: SpaceManageOperation };

export type SpaceScopeRiskLevel = 'authority' | 'broad' | 'universal';

const SPACE_ACTION_SET: ReadonlySet<string> = new Set(SPACE_ACTIONS);
const SPACE_MANAGE_SET: ReadonlySet<string> = new Set(SPACE_MANAGE_OPERATIONS);
const ALLOWED_SPACE_QUERY_KEYS: ReadonlySet<string> = new Set([
  'spaceType',
  'authority',
  'skey',
  'collection',
  'action',
  'manage',
]);
const ALLOWED_SPACE_LEXICON_KEYS: ReadonlySet<string> = new Set([
  'type',
  'resource',
  'spaceType',
  'authority',
  'skey',
  'collection',
  'action',
  'manage',
]);

const NORMALIZABLE_PERCENT_SEQUENCES: Readonly<Record<string, string>> = {
  '%3A': ':',
  '%2F': '/',
  '%2B': '+',
  '%2C': ',',
  '%40': '@',
};

export function isSpaceAction(value: unknown): value is SpaceAction {
  return typeof value === 'string' && SPACE_ACTION_SET.has(value);
}

export function isSpaceManageOperation(value: unknown): value is SpaceManageOperation {
  return typeof value === 'string' && SPACE_MANAGE_SET.has(value);
}

export function isSpaceTypeParameter(value: unknown): value is SpaceTypeParameter {
  return value === '*' || (typeof value === 'string' && isValidNsid(value));
}

export function isSpaceAuthorityParameter(value: unknown): value is SpaceAuthorityParameter {
  return value === '*' || value === 'self' || (typeof value === 'string' && isValidDid(value));
}

export function isSpaceKeyParameter(value: unknown): value is SpaceKeyParameter {
  return value === '*' || (typeof value === 'string' && isValidRecordKey(value));
}

export function isSpaceCollectionParameter(value: unknown): value is SpaceCollectionParameter {
  return value === '*' || (typeof value === 'string' && isValidNsid(value));
}

export function normalizeScopeUrlEncoding(encoded: string): string {
  return encoded.replace(/%(?:3A|2F|2B|2C|40)/g, (sequence) => {
    return NORMALIZABLE_PERCENT_SEQUENCES[sequence] ?? sequence;
  });
}

function decodePositionalComponent(rawComponent: string): string | null {
  try {
    return decodeURIComponent(rawComponent);
  } catch {
    return null;
  }
}

function normalizeCollections(
  collections: readonly SpaceCollectionParameter[],
): readonly SpaceCollectionParameter[] {
  if (collections.includes('*')) return ['*'];
  return [...new Set(collections)].sort();
}

function normalizeActions(actions: readonly SpaceAction[]): readonly SpaceAction[] {
  return SPACE_ACTIONS.filter((candidate) => actions.includes(candidate));
}

function normalizeManageOperations(
  operations: readonly SpaceManageOperation[],
): readonly SpaceManageOperation[] {
  return SPACE_MANAGE_OPERATIONS.filter((candidate) => operations.includes(candidate));
}

function isDefaultActions(actions: readonly SpaceAction[]): boolean {
  if (actions.length !== SPACE_DEFAULT_ACTIONS.length) return false;
  for (let index = 0; index < SPACE_DEFAULT_ACTIONS.length; index += 1) {
    if (actions[index] !== SPACE_DEFAULT_ACTIONS[index]) return false;
  }
  return true;
}

export function parseSpaceScope(scope: string): ParsedSpaceScope | null {
  if (!/^[\x21-\x7e]+$/.test(scope)) return null;

  const questionIndex = scope.indexOf('?');
  const head = questionIndex === -1 ? scope : scope.slice(0, questionIndex);
  const query = questionIndex === -1 ? '' : scope.slice(questionIndex + 1);

  let positionalSpaceType: string | null = null;
  if (head === 'space') {
    positionalSpaceType = null;
  } else if (head.startsWith('space:')) {
    const rawPositional = head.slice('space:'.length);
    if (rawPositional === '') return null;
    const decoded = decodePositionalComponent(rawPositional);
    if (decoded === null || decoded === '') return null;
    positionalSpaceType = decoded;
  } else {
    return null;
  }

  const parameters = new URLSearchParams(query);
  for (const key of parameters.keys()) {
    if (!ALLOWED_SPACE_QUERY_KEYS.has(key)) return null;
  }

  const querySpaceTypes = parameters.getAll('spaceType');
  if (positionalSpaceType !== null && querySpaceTypes.length > 0) return null;
  if (querySpaceTypes.length > 1) return null;
  const rawSpaceType = positionalSpaceType ?? querySpaceTypes[0];
  if (!isSpaceTypeParameter(rawSpaceType)) return null;

  const authorities = parameters.getAll('authority');
  if (authorities.length > 1) return null;
  const rawAuthority = authorities.length === 1 ? authorities[0] : 'self';
  if (!isSpaceAuthorityParameter(rawAuthority)) return null;

  const keys = parameters.getAll('skey');
  if (keys.length > 1) return null;
  const rawKey = keys.length === 1 ? keys[0] : '*';
  if (!isSpaceKeyParameter(rawKey)) return null;

  let collection: readonly SpaceCollectionParameter[] | undefined = undefined;
  if (parameters.has('collection')) {
    const rawCollections = parameters.getAll('collection');
    if (rawCollections.length === 0 || !rawCollections.every(isSpaceCollectionParameter)) {
      return null;
    }
    collection = normalizeCollections(rawCollections);
  }

  let action: readonly SpaceAction[] = SPACE_DEFAULT_ACTIONS;
  if (parameters.has('action')) {
    const rawActions = parameters.getAll('action');
    if (rawActions.length === 0 || !rawActions.every(isSpaceAction)) {
      return null;
    }
    action = normalizeActions(rawActions);
  }

  let manage: readonly SpaceManageOperation[] | undefined = undefined;
  if (parameters.has('manage')) {
    const rawManage = parameters.getAll('manage');
    if (rawManage.length === 0 || !rawManage.every(isSpaceManageOperation)) {
      return null;
    }
    manage = normalizeManageOperations(rawManage);
  }

  return {
    resource: 'space',
    spaceType: rawSpaceType,
    authority: rawAuthority,
    skey: rawKey,
    collection,
    action,
    manage,
  };
}

export function parseSpaceScopeFromLexiconEntry(
  entry: Readonly<Record<string, unknown>>,
): ParsedSpaceScope | null {
  for (const key of Object.keys(entry)) {
    if (entry[key] !== undefined && !ALLOWED_SPACE_LEXICON_KEYS.has(key)) {
      return null;
    }
  }

  if (entry.type !== 'permission' || entry.resource !== 'space') return null;
  if (!isSpaceTypeParameter(entry.spaceType)) return null;

  const rawAuthority = entry.authority === undefined ? 'self' : entry.authority;
  if (!isSpaceAuthorityParameter(rawAuthority)) return null;

  const rawKey = entry.skey === undefined ? '*' : entry.skey;
  if (!isSpaceKeyParameter(rawKey)) return null;

  let collection: readonly SpaceCollectionParameter[] | undefined = undefined;
  if (entry.collection !== undefined) {
    if (!Array.isArray(entry.collection) || entry.collection.length === 0) return null;
    if (!entry.collection.every(isSpaceCollectionParameter)) return null;
    collection = normalizeCollections(entry.collection);
  }

  let action: readonly SpaceAction[] = SPACE_DEFAULT_ACTIONS;
  if (entry.action !== undefined) {
    if (!Array.isArray(entry.action) || entry.action.length === 0) return null;
    if (!entry.action.every(isSpaceAction)) return null;
    action = normalizeActions(entry.action);
  }

  let manage: readonly SpaceManageOperation[] | undefined = undefined;
  if (entry.manage !== undefined) {
    if (!Array.isArray(entry.manage) || entry.manage.length === 0) return null;
    if (!entry.manage.every(isSpaceManageOperation)) return null;
    manage = normalizeManageOperations(entry.manage);
  }

  return {
    resource: 'space',
    spaceType: entry.spaceType,
    authority: rawAuthority,
    skey: rawKey,
    collection,
    action,
    manage,
  };
}

export function matchesSpaceScope(
  grant: ParsedSpaceScope,
  target: SpaceScopeTarget,
  operation: SpaceScopeOperation,
): boolean {
  // An unresolved `self` authority matches nothing at runtime; it must be
  // materialized to the granting user's concrete DID at token issuance.
  if (grant.authority === 'self') return false;
  if (grant.spaceType !== '*' && grant.spaceType !== target.spaceType) return false;
  if (grant.authority !== '*' && grant.authority !== target.authority) return false;
  if (grant.skey !== '*' && grant.skey !== target.skey) return false;

  if ('manage' in operation) {
    return grant.manage !== undefined && grant.manage.includes(operation.manage);
  }

  switch (operation.action) {
    case 'read':
      return grant.action.includes('read');
    case 'read_self':
      return grant.action.includes('read') || grant.action.includes('read_self');
    case 'create':
    case 'update':
    case 'delete':
      if (!grant.action.includes(operation.action)) return false;
      if (grant.collection === undefined) return false;
      return (
        grant.collection.includes('*') ||
        (grant.collection as readonly string[]).includes(operation.collection)
      );
  }
}

export function formatSpaceScope(scope: ParsedSpaceScope): string {
  const positional = normalizeScopeUrlEncoding(encodeURIComponent(scope.spaceType));
  const parameters = new URLSearchParams();

  if (scope.authority !== 'self') {
    parameters.set('authority', scope.authority);
  }
  if (scope.skey !== '*') {
    parameters.set('skey', scope.skey);
  }
  if (scope.collection !== undefined && scope.collection.length > 0) {
    for (const item of normalizeCollections(scope.collection)) {
      parameters.append('collection', item);
    }
  }
  const normalizedActions = normalizeActions(scope.action);
  if (!isDefaultActions(normalizedActions)) {
    for (const item of normalizedActions) {
      parameters.append('action', item);
    }
  }
  if (scope.manage !== undefined && scope.manage.length > 0) {
    for (const item of normalizeManageOperations(scope.manage)) {
      parameters.append('manage', item);
    }
  }

  const serializedQuery = parameters.toString();
  if (serializedQuery === '') {
    return `space:${positional}`;
  }
  return `space:${positional}?${normalizeScopeUrlEncoding(serializedQuery)}`;
}

export function withDefaultSpaceCollections(
  scope: ParsedSpaceScope,
  collections: readonly SpaceCollectionParameter[],
): ParsedSpaceScope {
  if (scope.collection !== undefined || collections.length === 0) return scope;
  return {
    ...scope,
    collection: normalizeCollections(collections),
  };
}

export function resolveSpaceSelfAuthority(
  scope: ParsedSpaceScope,
  userDid: DidString,
): ParsedSpaceScope {
  if (scope.authority !== 'self') return scope;
  return {
    ...scope,
    authority: userDid,
  };
}

export function spaceScopeRiskLevel(
  scope: Pick<ParsedSpaceScope, 'spaceType' | 'authority'>,
): SpaceScopeRiskLevel {
  if (scope.authority === '*') {
    return scope.spaceType === '*' ? 'universal' : 'broad';
  }
  if (scope.authority === 'self') return 'broad';
  return 'authority';
}
