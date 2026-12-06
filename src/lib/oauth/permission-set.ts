import { type DidString, type NsidString, isValidDid, isValidNsid } from '@atproto/syntax';
import {
  formatSpaceScope,
  normalizeScopeUrlEncoding,
  parseSpaceScopeFromLexiconEntry,
} from './space-scope';

export type DidServiceReference = `${DidString}#${string}`;

export type ParsedIncludeScope = {
  readonly resource: 'include';
  readonly nsid: NsidString;
  readonly aud: DidServiceReference | undefined;
};

export type PermissionSetEntry = Readonly<Record<string, unknown>> & {
  readonly type: 'permission';
  readonly resource: string;
};

export type PermissionSetDefinition = {
  readonly type: 'permission-set';
  readonly permissions: readonly PermissionSetEntry[];
  readonly title?: string;
  readonly 'title:lang'?: Readonly<Record<string, string>>;
  readonly detail?: string;
  readonly 'detail:lang'?: Readonly<Record<string, string>>;
  readonly description?: string;
};

export type ExpandPermissionSetOptions = {
  readonly aud?: string;
};

const ALLOWED_INCLUDE_QUERY_KEYS: ReadonlySet<string> = new Set(['nsid', 'aud']);
const ALLOWED_REPO_LEXICON_KEYS: ReadonlySet<string> = new Set([
  'type',
  'resource',
  'collection',
  'action',
]);
const ALLOWED_RPC_LEXICON_KEYS: ReadonlySet<string> = new Set([
  'type',
  'resource',
  'lxm',
  'aud',
  'inheritAud',
]);
const REPO_ACTIONS = ['create', 'update', 'delete'] as const;
type RepoAction = (typeof REPO_ACTIONS)[number];
const REPO_ACTION_SET: ReadonlySet<string> = new Set(REPO_ACTIONS);
const RFC3986_FRAGMENT_PATTERN = /^(?:[A-Za-z0-9._~:@!$&'()*+,;=/?-]|%[0-9A-Fa-f]{2})+$/;

export function isValidDidServiceReference(value: unknown): value is DidServiceReference {
  if (typeof value !== 'string') return false;
  const hashIndex = value.indexOf('#');
  if (hashIndex <= 0 || hashIndex === value.length - 1) return false;
  if (value.indexOf('#', hashIndex + 1) !== -1) return false;
  const didPart = value.slice(0, hashIndex);
  const fragment = value.slice(hashIndex + 1);
  return isValidDid(didPart) && RFC3986_FRAGMENT_PATTERN.test(fragment);
}

function decodePositionalComponent(rawComponent: string): string | null {
  try {
    return decodeURIComponent(rawComponent);
  } catch {
    return null;
  }
}

export function parseIncludeScope(scope: string): ParsedIncludeScope | null {
  if (!/^[\x21-\x7e]+$/.test(scope)) return null;

  const questionIndex = scope.indexOf('?');
  const head = questionIndex === -1 ? scope : scope.slice(0, questionIndex);
  const query = questionIndex === -1 ? '' : scope.slice(questionIndex + 1);

  let positionalNsid: string | null = null;
  if (head === 'include') {
    positionalNsid = null;
  } else if (head.startsWith('include:')) {
    const rawPositional = head.slice('include:'.length);
    if (rawPositional === '') return null;
    const decoded = decodePositionalComponent(rawPositional);
    if (decoded === null || decoded === '') return null;
    positionalNsid = decoded;
  } else {
    return null;
  }

  const parameters = new URLSearchParams(query);
  for (const key of parameters.keys()) {
    if (!ALLOWED_INCLUDE_QUERY_KEYS.has(key)) return null;
  }

  const queryNsids = parameters.getAll('nsid');
  if (positionalNsid !== null && queryNsids.length > 0) return null;
  if (queryNsids.length > 1) return null;
  const rawNsid = positionalNsid ?? queryNsids[0];
  if (typeof rawNsid !== 'string' || !isValidNsid(rawNsid)) return null;

  const audiences = parameters.getAll('aud');
  if (audiences.length > 1) return null;
  let aud: DidServiceReference | undefined = undefined;
  if (audiences.length === 1) {
    if (!isValidDidServiceReference(audiences[0])) return null;
    aud = audiences[0];
  }

  return {
    resource: 'include',
    nsid: rawNsid,
    aud,
  };
}

export function formatIncludeScope(scope: ParsedIncludeScope): string {
  const positional = normalizeScopeUrlEncoding(encodeURIComponent(scope.nsid));
  if (scope.aud === undefined) {
    return `include:${positional}`;
  }
  const parameters = new URLSearchParams([['aud', scope.aud]]);
  return `include:${positional}?${normalizeScopeUrlEncoding(parameters.toString())}`;
}

export function isParentAuthorityOf(parentNsid: string, childNsid: string): boolean {
  if (childNsid === '*') return false;
  if (!isValidNsid(parentNsid) || !isValidNsid(childNsid)) return false;

  const groupPrefixEnd = parentNsid.lastIndexOf('.');
  if (groupPrefixEnd === -1) return false;
  if (groupPrefixEnd >= childNsid.length - 1) return false;

  for (let index = groupPrefixEnd; index >= 0; index -= 1) {
    if (parentNsid.charCodeAt(index) !== childNsid.charCodeAt(index)) {
      return false;
    }
  }
  return true;
}

export function expandPermissionSet(
  nsid: string,
  permissionSetDocument: PermissionSetDefinition,
  options?: ExpandPermissionSetOptions,
): readonly string[] {
  if (!isValidNsid(nsid) || permissionSetDocument.type !== 'permission-set') {
    return [];
  }
  const inheritedAudience =
    options?.aud !== undefined && isValidDidServiceReference(options.aud)
      ? options.aud
      : undefined;

  const expanded: string[] = [];
  for (const entry of permissionSetDocument.permissions) {
    const scope = expandPermissionEntry(nsid, entry, inheritedAudience);
    if (scope !== null) {
      expanded.push(scope);
    }
  }
  return expanded;
}

function hasOnlyAllowedKeys(
  entry: Readonly<Record<string, unknown>>,
  allowedKeys: ReadonlySet<string>,
): boolean {
  for (const key of Object.keys(entry)) {
    if (entry[key] !== undefined && !allowedKeys.has(key)) {
      return false;
    }
  }
  return true;
}

function isRepoAction(value: unknown): value is RepoAction {
  return typeof value === 'string' && REPO_ACTION_SET.has(value);
}

function expandPermissionEntry(
  parentNsid: string,
  entry: Readonly<Record<string, unknown>>,
  inheritedAudience: DidServiceReference | undefined,
): string | null {
  if (entry.type !== 'permission') return null;

  switch (entry.resource) {
    case 'repo':
      return expandRepoPermission(parentNsid, entry);
    case 'rpc':
      return expandRpcPermission(parentNsid, entry, inheritedAudience);
    case 'space':
      return expandSpacePermission(parentNsid, entry);
    default:
      // Nested include:, account:, identity:, blob:, transition: are forbidden in permission sets.
      return null;
  }
}

function expandRepoPermission(
  parentNsid: string,
  entry: Readonly<Record<string, unknown>>,
): string | null {
  if (!hasOnlyAllowedKeys(entry, ALLOWED_REPO_LEXICON_KEYS)) return null;
  if (!Array.isArray(entry.collection) || entry.collection.length === 0) return null;

  const collections: string[] = [];
  for (const candidate of entry.collection) {
    if (typeof candidate !== 'string' || !isParentAuthorityOf(parentNsid, candidate)) {
      return null;
    }
    collections.push(candidate);
  }
  const normalizedCollections = [...new Set(collections)].sort();

  let actions: readonly RepoAction[] = REPO_ACTIONS;
  if (entry.action !== undefined) {
    const rawActions = entry.action;
    if (!Array.isArray(rawActions) || rawActions.length === 0) return null;
    if (!rawActions.every(isRepoAction)) return null;
    actions = REPO_ACTIONS.filter((candidate) => rawActions.includes(candidate));
  }

  const parameters = new URLSearchParams();
  let positional: string | null = null;
  if (normalizedCollections.length === 1) {
    positional = normalizedCollections[0];
  } else {
    for (const collection of normalizedCollections) {
      parameters.append('collection', collection);
    }
  }

  const isDefaultActions = actions.length === REPO_ACTIONS.length;
  if (!isDefaultActions) {
    for (const action of actions) {
      parameters.append('action', action);
    }
  }

  const query = parameters.toString();
  const base = positional !== null ? `repo:${normalizeScopeUrlEncoding(encodeURIComponent(positional))}` : 'repo';
  return query === '' ? base : `${base}?${normalizeScopeUrlEncoding(query)}`;
}

function expandRpcPermission(
  parentNsid: string,
  entry: Readonly<Record<string, unknown>>,
  inheritedAudience: DidServiceReference | undefined,
): string | null {
  if (!hasOnlyAllowedKeys(entry, ALLOWED_RPC_LEXICON_KEYS)) return null;
  if (!Array.isArray(entry.lxm) || entry.lxm.length === 0) return null;

  const methods: string[] = [];
  for (const candidate of entry.lxm) {
    if (typeof candidate !== 'string' || !isParentAuthorityOf(parentNsid, candidate)) {
      return null;
    }
    methods.push(candidate);
  }
  const normalizedMethods = [...new Set(methods)].sort();

  if (entry.aud !== undefined && entry.aud !== '*') {
    return null;
  }

  let resolvedAudience: string;
  if (entry.inheritAud !== undefined) {
    if (
      entry.inheritAud !== true ||
      entry.aud !== undefined ||
      inheritedAudience === undefined
    ) {
      return null;
    }
    resolvedAudience = inheritedAudience;
  } else if (entry.aud === '*') {
    resolvedAudience = '*';
  } else {
    return null;
  }

  const parameters = new URLSearchParams();
  let positional: string | null = null;
  if (normalizedMethods.length === 1) {
    positional = normalizedMethods[0];
  } else {
    for (const method of normalizedMethods) {
      parameters.append('lxm', method);
    }
  }
  parameters.set('aud', resolvedAudience);

  const base = positional !== null ? `rpc:${normalizeScopeUrlEncoding(encodeURIComponent(positional))}` : 'rpc';
  return `${base}?${normalizeScopeUrlEncoding(parameters.toString())}`;
}

function expandSpacePermission(
  parentNsid: string,
  entry: Readonly<Record<string, unknown>>,
): string | null {
  const parsed = parseSpaceScopeFromLexiconEntry(entry);
  if (parsed === null) return null;
  if (parsed.spaceType === '*' || !isParentAuthorityOf(parentNsid, parsed.spaceType)) {
    return null;
  }
  return formatSpaceScope(parsed);
}
