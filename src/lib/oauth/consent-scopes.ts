import type { NsidString } from '@atproto/syntax';
import type { Env } from '../../env';
import { parsePermissionScope, type RepoWriteAction } from '../auth-scope';
import { resolveVerifiedHandle } from '../space/did-resolution';
import type { SpaceLexiconDefinition } from './lexicon-resolver';
import {
  type PermissionSetDefinition,
  expandPermissionSet,
  parseIncludeScope,
} from './permission-set';
import {
  type ParsedSpaceScope,
  type SpaceManageOperation,
  type SpaceScopeRiskLevel,
  parseSpaceScope,
  spaceScopeRiskLevel,
  withDefaultSpaceCollections,
} from './space-scope';
import { resolveScopeLexicons } from './token-scope';
import { parseAcceptLanguageHeader, selectLocalizedText } from './localization';

export { parseAcceptLanguageHeader, selectLocalizedText };

export type SpaceConsentWarning =
  | 'universal_wildcard'
  | 'wildcard_collection'
  | 'manage_spaces';

export type SpaceAuthorityDisplay =
  | { readonly tag: 'self' }
  | { readonly tag: 'any' }
  | { readonly tag: 'did'; readonly did: string; readonly handle: string | null };

export type PermissionSetSourceInfo = {
  readonly nsid: string;
  readonly title: string;
  readonly detail?: string;
};

export type SpaceConsentPermission = {
  readonly tag: 'space';
  readonly scope: ParsedSpaceScope;
  readonly displayName: string;
  readonly riskLevel: SpaceScopeRiskLevel;
  readonly authorityDisplay: SpaceAuthorityDisplay;
  readonly warnings: readonly SpaceConsentWarning[];
  readonly fromPermissionSet?: PermissionSetSourceInfo;
};

export type ConsentPermission =
  | { readonly tag: 'profile' }
  | { readonly tag: 'transition'; readonly scope: string }
  | { readonly tag: 'repo'; readonly collection: string; readonly actions: readonly RepoWriteAction[] }
  | { readonly tag: 'blob'; readonly accepts: readonly string[] }
  | { readonly tag: 'rpc'; readonly methods: readonly string[]; readonly audience: string }
  | { readonly tag: 'account'; readonly attribute: string; readonly action: 'read' | 'manage' }
  | { readonly tag: 'identity'; readonly attribute: string }
  | SpaceConsentPermission
  | { readonly tag: 'include'; readonly nsid: string; readonly title: string; readonly detail?: string };

export type ResolvedConsentPermissions = {
  readonly permissions: readonly ConsentPermission[];
  readonly hasUniversalSpaceWarning: boolean;
};

export type ResolveConsentPermissionsOptions = {
  readonly acceptLanguage?: string | null;
  readonly userDid?: string;
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
  readonly nowMs?: number;
};

const ALL_REPO_ACTIONS: readonly RepoWriteAction[] = ['create', 'update', 'delete'];

const TRANSITION_DESCRIPTIONS: Readonly<Record<string, string>> = {
  'transition:generic':
    'Full access to your repository: create, update and delete any record, upload blobs, read and change preferences, and call most services on your behalf',
  'transition:chat.bsky': 'Read and send your direct messages (only takes effect together with full repository access)',
  'transition:email': 'Read your account email address',
};

function buildSpaceConsentPermission(
  parsed: ParsedSpaceScope,
  context: {
    readonly spaces?: ReadonlyMap<NsidString, SpaceLexiconDefinition>;
    readonly authorityHandles?: ReadonlyMap<string, string | null>;
    readonly acceptLanguage?: string | null;
    readonly userDid?: string;
    readonly fromPermissionSet?: PermissionSetSourceInfo;
  },
): SpaceConsentPermission {
  const declaration =
    parsed.spaceType !== '*' ? context.spaces?.get(parsed.spaceType) : undefined;
  const effectiveScope =
    declaration !== undefined && parsed.collection === undefined
      ? withDefaultSpaceCollections(parsed, declaration.collections)
      : parsed;

  const effectiveAuthority =
    context.userDid !== undefined && effectiveScope.authority === context.userDid
      ? 'self'
      : effectiveScope.authority;

  let authorityDisplay: SpaceAuthorityDisplay;
  if (effectiveAuthority === 'self') {
    authorityDisplay = { tag: 'self' };
  } else if (effectiveAuthority === '*') {
    authorityDisplay = { tag: 'any' };
  } else {
    authorityDisplay = {
      tag: 'did',
      did: effectiveAuthority,
      handle: context.authorityHandles?.get(effectiveAuthority) ?? null,
    };
  }

  const displayName =
    effectiveScope.spaceType === '*'
      ? 'all space types'
      : selectLocalizedText(
        declaration?.title,
        declaration?.['title:lang'],
        context.acceptLanguage,
        effectiveScope.spaceType,
      );

  const riskLevel = spaceScopeRiskLevel({
    spaceType: effectiveScope.spaceType,
    authority: effectiveAuthority,
  });

  const warnings: SpaceConsentWarning[] = [];
  if (riskLevel === 'universal') {
    warnings.push('universal_wildcard');
  }
  if (effectiveScope.collection?.includes('*')) {
    warnings.push('wildcard_collection');
  }
  if (effectiveScope.manage !== undefined && effectiveScope.manage.length > 0) {
    warnings.push('manage_spaces');
  }

  return {
    tag: 'space',
    scope: effectiveScope,
    displayName,
    riskLevel,
    authorityDisplay,
    warnings,
    ...(context.fromPermissionSet !== undefined
      ? { fromPermissionSet: context.fromPermissionSet }
      : {}),
  };
}

function appendScopeTokensToConsentPermissions(
  tokens: readonly { readonly token: string; readonly fromPermissionSet?: PermissionSetSourceInfo }[],
  context: {
    readonly spaces?: ReadonlyMap<NsidString, SpaceLexiconDefinition>;
    readonly authorityHandles?: ReadonlyMap<string, string | null>;
    readonly acceptLanguage?: string | null;
    readonly userDid?: string;
  },
): readonly ConsentPermission[] {
  const permissions: ConsentPermission[] = [];
  const repoActions = new Map<string, Set<RepoWriteAction>>();

  for (const { token, fromPermissionSet } of tokens) {
    if (token === 'atproto') {
      permissions.push({ tag: 'profile' });
      continue;
    }
    if (token in TRANSITION_DESCRIPTIONS) {
      permissions.push({ tag: 'transition', scope: token });
      continue;
    }
    const parsed = parsePermissionScope(token);
    if (!parsed) continue;
    switch (parsed.resource) {
      case 'repo':
        for (const collection of parsed.collections) {
          const actions = repoActions.get(collection) ?? new Set<RepoWriteAction>();
          for (const action of parsed.actions ?? ALL_REPO_ACTIONS) actions.add(action);
          repoActions.set(collection, actions);
        }
        break;
      case 'blob':
        permissions.push({ tag: 'blob', accepts: parsed.accepts });
        break;
      case 'rpc':
        permissions.push({ tag: 'rpc', methods: parsed.lxms, audience: parsed.aud });
        break;
      case 'account':
        permissions.push({ tag: 'account', attribute: parsed.attr, action: parsed.action });
        break;
      case 'identity':
        permissions.push({ tag: 'identity', attribute: parsed.attr });
        break;
      case 'space':
        permissions.push(
          buildSpaceConsentPermission(parsed, { ...context, fromPermissionSet }),
        );
        break;
      case 'include':
        permissions.push({
          tag: 'include',
          nsid: parsed.nsid,
          title: parsed.nsid,
        });
        break;
    }
  }

  for (const [collection, actions] of repoActions) {
    permissions.push({
      tag: 'repo',
      collection,
      actions: ALL_REPO_ACTIONS.filter((action) => actions.has(action)),
    });
  }
  return permissions;
}

/**
 * Turns a granted scope string into the list of permissions shown on the
 * consent screen without performing network lexicon resolution.
 */
export function consentPermissions(scope: string): readonly ConsentPermission[] {
  const tokens = scope.split(' ').filter(Boolean).map((token) => ({ token }));
  return appendScopeTokensToConsentPermissions(tokens, {});
}

export async function resolveConsentPermissions(
  environment: Env,
  rawScope: string,
  options: ResolveConsentPermissionsOptions = {},
): Promise<ResolvedConsentPermissions> {
  const { permissionSets, spaces } = await resolveScopeLexicons(environment, rawScope, {
    signal: options.signal,
    fetchImplementation: options.fetchImplementation,
    nowMs: options.nowMs,
    includeOptionalSpaceDeclarations: true,
  });

  const expandedEntries: { readonly token: string; readonly fromPermissionSet?: PermissionSetSourceInfo }[] = [];
  const emptyPermissionSets: ConsentPermission[] = [];

  for (const token of rawScope.split(' ').filter(Boolean)) {
    const parsedInclude = parseIncludeScope(token);
    if (parsedInclude !== null) {
      const definition: PermissionSetDefinition | undefined = permissionSets.get(parsedInclude.nsid);
      if (definition === undefined) continue;
      const sourceInfo: PermissionSetSourceInfo = {
        nsid: parsedInclude.nsid,
        title: selectLocalizedText(
          definition.title,
          definition['title:lang'],
          options.acceptLanguage,
          parsedInclude.nsid,
        ),
        ...(definition.detail !== undefined || definition['detail:lang'] !== undefined
          ? {
            detail: selectLocalizedText(
              definition.detail,
              definition['detail:lang'],
              options.acceptLanguage,
              '',
            ),
          }
          : {}),
      };
      const expanded = expandPermissionSet(parsedInclude.nsid, definition, {
        aud: parsedInclude.aud,
      });
      if (expanded.length === 0) {
        emptyPermissionSets.push({
          tag: 'include',
          nsid: sourceInfo.nsid,
          title: sourceInfo.title,
          ...(sourceInfo.detail ? { detail: sourceInfo.detail } : {}),
        });
      } else {
        for (const expandedToken of expanded) {
          expandedEntries.push({ token: expandedToken, fromPermissionSet: sourceInfo });
        }
      }
    } else {
      expandedEntries.push({ token });
    }
  }

  const concreteAuthorityDids = new Set<string>();
  for (const entry of expandedEntries) {
    const parsedSpace = parseSpaceScope(entry.token);
    if (
      parsedSpace !== null &&
      parsedSpace.authority !== '*' &&
      parsedSpace.authority !== 'self' &&
      parsedSpace.authority !== options.userDid
    ) {
      concreteAuthorityDids.add(parsedSpace.authority);
    }
  }

  const MAX_CONSENT_AUTHORITY_HANDLE_LOOKUPS = 20;
  const boundedAuthorityDids = Array.from(concreteAuthorityDids).slice(
    0,
    MAX_CONSENT_AUTHORITY_HANDLE_LOOKUPS,
  );

  const handleEntries = await Promise.all(
    boundedAuthorityDids.map(async (did) => {
      try {
        const verified = await resolveVerifiedHandle(did, {
          signal: options.signal,
          environment,
          fetchImplementation: options.fetchImplementation,
        });
        return [did, verified] as const;
      } catch {
        // Failed handle verification falls back to handle.invalid on consent UI.
        return [did, null] as const;
      }
    }),
  );
  const authorityHandles = new Map<string, string | null>(handleEntries);

  const permissions = [
    ...appendScopeTokensToConsentPermissions(expandedEntries, {
      spaces,
      authorityHandles,
      acceptLanguage: options.acceptLanguage,
      userDid: options.userDid,
    }),
    ...emptyPermissionSets,
  ];

  const hasUniversalSpaceWarning = permissions.some(
    (permission) => permission.tag === 'space' && permission.riskLevel === 'universal',
  );

  return { permissions, hasUniversalSpaceWarning };
}

export function describeSpaceAuthority(authorityDisplay: SpaceAuthorityDisplay): string {
  switch (authorityDisplay.tag) {
    case 'self':
      return 'your own spaces';
    case 'any':
      return 'any authority';
    case 'did':
      return authorityDisplay.handle !== null
        ? `@${authorityDisplay.handle} (${authorityDisplay.did})`
        : `handle.invalid (${authorityDisplay.did})`;
  }
}

export function describeConsentPermission(permission: ConsentPermission): string {
  switch (permission.tag) {
    case 'profile':
      return 'Know which account you are';
    case 'transition':
      return TRANSITION_DESCRIPTIONS[permission.scope] ?? permission.scope;
    case 'repo': {
      const target = permission.collection === '*'
        ? 'any collection'
        : `the collection ${permission.collection}`;
      return `${capitalize(joinWords(permission.actions))} records in ${target}`;
    }
    case 'blob':
      return permission.accepts.includes('*/*')
        ? 'Upload files of any type'
        : `Upload files of type ${joinWords(permission.accepts)}`;
    case 'rpc': {
      const methods = permission.methods.includes('*') ? 'any method' : joinWords(permission.methods);
      const audience = permission.audience === '*' ? 'any service' : permission.audience;
      return `Call ${methods} on ${audience} on your behalf`;
    }
    case 'account':
      return `${permission.action === 'manage' ? 'Read and change' : 'Read'} your account ${permission.attribute}`;
    case 'identity':
      return permission.attribute === '*'
        ? 'Change your identity, including your handle and signing keys'
        : 'Change your handle';
    case 'include':
      return permission.detail
        ? `${permission.title}: ${permission.detail}`
        : `Permission set ${permission.title}`;
    case 'space':
      return describeSpacePermission(permission);
  }
}

function describeSpacePermission(permission: SpaceConsentPermission): string {
  const { scope, displayName, authorityDisplay } = permission;
  const capabilities: string[] = [];

  if (scope.action.includes('read')) {
    capabilities.push('read all records');
  } else if (scope.action.includes('read_self')) {
    capabilities.push('read your own records');
  }

  const writeActions = ALL_REPO_ACTIONS.filter((action) => scope.action.includes(action));
  if (writeActions.length > 0 && scope.collection !== undefined && scope.collection.length > 0) {
    const targetCollections = scope.collection.includes('*')
      ? 'any collection (*)'
      : joinWords(scope.collection);
    capabilities.push(`${joinWords(writeActions)} records in ${targetCollections}`);
  }

  if (scope.manage !== undefined && scope.manage.length > 0) {
    const manageList: readonly SpaceManageOperation[] = scope.manage;
    capabilities.push(`manage spaces (${joinWords(manageList)})`);
  }

  const capabilitySummary = capabilities.length > 0
    ? capitalize(joinWords(capabilities))
    : 'Access';
  const spaceLabel =
    scope.spaceType === '*'
      ? 'all spaces'
      : displayName !== scope.spaceType
        ? `${displayName} (${scope.spaceType}) spaces`
        : `${displayName} spaces`;
  const keyClause = scope.skey === '*' ? '' : ` (key ${scope.skey})`;
  const authorityClause =
    authorityDisplay.tag === 'self'
      ? 'under your own account'
      : `under ${describeSpaceAuthority(authorityDisplay)}`;

  return `${capabilitySummary} in ${spaceLabel}${keyClause} ${authorityClause}`;
}

function joinWords(words: readonly string[]): string {
  if (words.length <= 1) return words.join('');
  return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
