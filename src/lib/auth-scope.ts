import { isValidNsid } from '@atproto/syntax';
import { mimeMatches } from './mime';
import { isChatMethod, isPrivilegedMethod, lexiconMethodIn } from './privileged-method';
import { isProtectedSpaceMethod } from './space-protected-methods';
import {
  matchesSpaceScope,
  parseSpaceScope,
  type ParsedSpaceScope,
  type SpaceScopeOperation,
  type SpaceScopeTarget,
} from './oauth/space-scope';
import { parseIncludeScope, type ParsedIncludeScope } from './oauth/permission-set';

export const AuthScope = {
  Access: 'com.atproto.access',
  Refresh: 'com.atproto.refresh',
  AppPass: 'com.atproto.appPass',
  AppPassPrivileged: 'com.atproto.appPassPrivileged',
  SignupQueued: 'com.atproto.signupQueued',
  Takendown: 'com.atproto.takendown',
} as const;

export type AuthScope = (typeof AuthScope)[keyof typeof AuthScope];

export type BearerAccessScope =
  | typeof AuthScope.Access
  | typeof AuthScope.AppPass
  | typeof AuthScope.AppPassPrivileged
  | typeof AuthScope.SignupQueued
  | typeof AuthScope.Takendown;

export type AuthAccountStatus =
  | 'unknown'
  | 'active'
  | 'takendown'
  | 'suspended'
  | 'deactivated'
  | 'deleted';

export type AuthAccessKind =
  | 'full'
  | 'app-password'
  | 'app-password-privileged'
  | 'oauth'
  | 'signup-queued'
  | 'takendown';

export type AuthAccessContext = {
  readonly credentialType: 'bearer' | 'oauth-dpop';
  readonly scope: string;
  readonly kind: AuthAccessKind;
  readonly accountStatus: AuthAccountStatus;
  readonly isFullAccess: boolean;
  readonly isPrivileged: boolean;
  readonly isAppPassword: boolean;
  readonly isOAuth: boolean;
  readonly isTakendown: boolean;
  readonly isSignupQueued: boolean;
};

const AUTH_SCOPE_VALUES = new Set<string>(Object.values(AuthScope));
const BEARER_ACCESS_SCOPE_VALUES = new Set<string>([
  AuthScope.Access,
  AuthScope.AppPass,
  AuthScope.AppPassPrivileged,
  AuthScope.SignupQueued,
  AuthScope.Takendown,
]);
const OAUTH_PROFILE_SCOPE = 'atproto';
const OAUTH_TRANSITION_GENERIC = 'transition:generic';
const OAUTH_TRANSITION_CHAT = 'transition:chat.bsky';
const OAUTH_TRANSITION_EMAIL = 'transition:email';
const OAUTH_TRANSITION_SCOPES = new Set([
  OAUTH_TRANSITION_GENERIC,
  OAUTH_TRANSITION_CHAT,
  OAUTH_TRANSITION_EMAIL,
]);
const REPO_ACTIONS = new Set(['create', 'update', 'delete']);
const ACCOUNT_ACTIONS = new Set(['read', 'manage']);
const ACCOUNT_ATTRIBUTES = new Set(['email', 'repo', 'status']);
const IDENTITY_ATTRIBUTES = new Set(['handle', '*']);
const OAUTH_RESOURCE_TYPES = new Set(['repo', 'rpc', 'blob', 'identity', 'account', 'space', 'include']);
const TRANSITION_GENERIC_BLOCKED_RPC = new Set([
  'chat.bsky.actor.deleteAccount',
  'com.atproto.admin.sendEmail',
  'com.atproto.identity.requestPlcOperationSignature',
  'com.atproto.identity.signPlcOperation',
  'com.atproto.identity.updateHandle',
  'com.atproto.server.activateAccount',
  'com.atproto.server.confirmEmail',
  'com.atproto.server.createAccount',
  'com.atproto.server.createAppPassword',
  'com.atproto.server.deactivateAccount',
  'com.atproto.server.getAccountInviteCodes',
  'com.atproto.server.listAppPasswords',
  'com.atproto.server.requestAccountDelete',
  'com.atproto.server.requestEmailConfirmation',
  'com.atproto.server.requestEmailUpdate',
  'com.atproto.server.revokeAppPassword',
  'com.atproto.server.updateEmail',
]);

export function isAuthScope(scope: unknown): scope is AuthScope {
  return typeof scope === 'string' && AUTH_SCOPE_VALUES.has(scope);
}

export function isBearerAccessScope(scope: unknown): scope is BearerAccessScope {
  return typeof scope === 'string' && BEARER_ACCESS_SCOPE_VALUES.has(scope);
}

export function isOAuthScope(scope: unknown): scope is string {
  const parts = oauthScopeParts(scope);
  return parts !== null &&
    parts.includes(OAUTH_PROFILE_SCOPE) &&
    parts.every(isSupportedOAuthScopeValue);
}

export function bearerAccessContext(
  scope: BearerAccessScope,
  accountStatus: AuthAccountStatus = 'unknown',
): AuthAccessContext {
  switch (scope) {
    case AuthScope.Access:
      return buildAccessContext('bearer', scope, 'full', accountStatus);
    case AuthScope.AppPass:
      return buildAccessContext('bearer', scope, 'app-password', accountStatus);
    case AuthScope.AppPassPrivileged:
      return buildAccessContext('bearer', scope, 'app-password-privileged', accountStatus);
    case AuthScope.SignupQueued:
      return buildAccessContext('bearer', scope, 'signup-queued', accountStatus);
    case AuthScope.Takendown:
      return buildAccessContext('bearer', scope, 'takendown', accountStatus);
  }
}

export function oauthAccessContext(
  scope: string,
  accountStatus: AuthAccountStatus = 'unknown',
): AuthAccessContext {
  return buildAccessContext('oauth-dpop', scope, 'oauth', accountStatus);
}

export function withAccountStatus(
  context: AuthAccessContext,
  accountStatus: AuthAccountStatus,
): AuthAccessContext {
  return buildAccessContext(context.credentialType, context.scope, context.kind, accountStatus);
}

function buildAccessContext(
  credentialType: AuthAccessContext['credentialType'],
  scope: string,
  kind: AuthAccessKind,
  accountStatus: AuthAccountStatus,
): AuthAccessContext {
  return {
    credentialType,
    scope,
    kind,
    accountStatus,
    isFullAccess: kind === 'full',
    isPrivileged: kind === 'full' || kind === 'app-password-privileged',
    isAppPassword: kind === 'app-password' || kind === 'app-password-privileged',
    isOAuth: kind === 'oauth',
    isTakendown: kind === 'takendown' || accountStatus === 'takendown',
    isSignupQueued: kind === 'signup-queued',
  };
}

export type RepoWriteAction = 'create' | 'update' | 'delete';

export function canAccessActorPreferences(access: AuthAccessContext): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (access.isFullAccess || access.isAppPassword) return true;
  return access.isOAuth && oauthScopeAllowsTransitionGeneric(access.scope);
}

export function canAccessChat(access: AuthAccessContext): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (access.isPrivileged) return true;
  return access.isOAuth && oauthScopeAllowsTransitionChat(access.scope);
}

export function canAccessFullAccount(access: AuthAccessContext): boolean {
  return access.isFullAccess && !access.isTakendown && !access.isSignupQueued;
}

export function canUseAppPasswordLevelAccess(access: AuthAccessContext): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (access.isFullAccess || access.isAppPassword) return true;
  return access.isOAuth && oauthScopeAllowsTransitionGeneric(access.scope);
}

export function canWriteRepo(
  access: AuthAccessContext,
  collection: unknown,
  action: RepoWriteAction,
): boolean {
  if (access.isTakendown || access.isSignupQueued || typeof collection !== 'string') {
    return false;
  }
  if (access.isFullAccess || access.isAppPassword) return true;
  if (!access.isOAuth) return false;
  const parts = oauthScopeParts(access.scope);
  if (!parts) return false;
  if (parts.includes(OAUTH_TRANSITION_GENERIC)) return true;
  return parts.some((part) => oauthPermissionAllowsRepo(part, collection, action));
}

export function canReadAccountEmail(access: AuthAccessContext): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (!access.isOAuth) return true;
  const parts = oauthScopeParts(access.scope) ?? [];
  return parts.some((part) => {
    if (part === OAUTH_TRANSITION_EMAIL) return true;
    const parsed = parsePermissionScope(part);
    return parsed?.resource === 'account' && parsed.attr === 'email';
  });
}

export function canUploadBlob(access: AuthAccessContext, mimeType: string): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (access.isFullAccess || access.isAppPassword) return true;
  if (!access.isOAuth) return false;
  const parts = oauthScopeParts(access.scope);
  if (!parts) return false;
  if (parts.includes(OAUTH_TRANSITION_GENERIC)) return true;
  return parts.some((part) => oauthPermissionAllowsBlob(part, mimeType));
}

export function isTransitionGenericBlockedRpc(lexiconMethod: string): boolean {
  return lexiconMethodIn(TRANSITION_GENERIC_BLOCKED_RPC, lexiconMethod) ||
    isProtectedSpaceMethod(lexiconMethod);
}

export function canMakeRpcCall(
  access: AuthAccessContext,
  lxm: string | null | undefined,
  aud: string | null | undefined,
): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  if (access.isFullAccess) return true;
  if (access.isAppPassword) {
    if (!lxm || isProtectedSpaceMethod(lxm)) return false;
    return access.isPrivileged || !isPrivilegedAppPasswordMethod(lxm);
  }
  if (!access.isOAuth || !lxm || !aud) return false;
  if (isProtectedSpaceMethod(lxm)) return false;
  const parts = oauthScopeParts(access.scope);
  if (!parts) return false;
  if (oauthScopeAllowsTransitionChat(access.scope) && isChatRpc(lxm)) return true;
  if (
    parts.includes(OAUTH_TRANSITION_GENERIC) &&
    !isChatRpc(lxm) &&
    !isTransitionGenericBlockedRpc(lxm)
  ) return true;
  return parts.some((part) => oauthPermissionAllowsRpc(part, lxm, aud));
}

export type SpaceAccessTarget = SpaceScopeTarget;
export type SpaceAccessOperation = SpaceScopeOperation;
export type SpaceAccessOptions = {
  readonly allowTakendown?: boolean;
};

export function canAccessSpace(
  access: AuthAccessContext,
  target: SpaceAccessTarget,
  operation: SpaceAccessOperation,
  options?: SpaceAccessOptions,
): boolean {
  if (access.isSignupQueued || access.accountStatus === 'deleted') return false;
  if (
    (access.isTakendown || access.accountStatus === 'suspended') &&
    !options?.allowTakendown
  ) {
    return false;
  }
  if (access.isAppPassword) return false;
  if (access.isFullAccess) return true;
  if (access.kind === 'takendown' && options?.allowTakendown) {
    return 'action' in operation && (operation.action === 'read' || operation.action === 'read_self');
  }
  if (!access.isOAuth) return false;

  const parts = oauthScopeParts(access.scope);
  if (!parts) return false;
  // transition:generic intentionally never grants space access.
  return parts.some((part) => {
    const parsed = parseSpaceScope(part);
    return parsed !== null && matchesSpaceScope(parsed, target, operation);
  });
}

export function canDeleteAnyCollectionInSpace(
  access: AuthAccessContext,
  target: SpaceAccessTarget,
): boolean {
  if (access.isSignupQueued || access.accountStatus === 'deleted') return false;
  if (access.isTakendown || access.accountStatus === 'suspended') return false;
  if (access.isAppPassword) return false;
  if (access.isFullAccess) return true;
  if (!access.isOAuth) return false;

  const parts = oauthScopeParts(access.scope);
  if (!parts) return false;
  return parts.some((part) => {
    const parsed = parseSpaceScope(part);
    if (parsed === null || parsed.authority === 'self') return false;
    if (parsed.spaceType !== '*' && parsed.spaceType !== target.spaceType) return false;
    if (parsed.authority !== '*' && parsed.authority !== target.authority) return false;
    if (parsed.skey !== '*' && parsed.skey !== target.skey) return false;
    return (
      parsed.action.includes('delete') &&
      parsed.collection !== undefined &&
      parsed.collection.length > 0
    );
  });
}

function oauthScopeParts(scope: unknown): string[] | null {
  if (typeof scope !== 'string') return null;
  const parts = scope.split(/\s+/).filter(Boolean);
  return parts.length > 0 ? parts : null;
}

export function isSupportedOAuthScopeValue(scope: string): boolean {
  if (scope === OAUTH_PROFILE_SCOPE || OAUTH_TRANSITION_SCOPES.has(scope)) return true;
  return parsePermissionScope(scope) !== null;
}

function oauthScopeAllowsTransitionGeneric(scope: string): boolean {
  return oauthScopeParts(scope)?.includes(OAUTH_TRANSITION_GENERIC) ?? false;
}

function oauthScopeAllowsTransitionChat(scope: string): boolean {
  const parts = oauthScopeParts(scope);
  return !!parts?.includes(OAUTH_TRANSITION_GENERIC) && parts.includes(OAUTH_TRANSITION_CHAT);
}

export type ParsedPermissionScope =
  | { resource: 'repo'; collections: string[]; actions: RepoWriteAction[] | null }
  | { resource: 'rpc'; lxms: string[]; aud: string }
  | { resource: 'blob'; accepts: string[] }
  | { resource: 'account'; attr: string; action: 'read' | 'manage' }
  | { resource: 'identity'; attr: string }
  | ParsedSpaceScope
  | ParsedIncludeScope;

export function parsePermissionScope(scope: string): ParsedPermissionScope | null {
  if (!/^[\x21-\x7e]+$/.test(scope)) return null;
  const questionIndex = scope.indexOf('?');
  const head = questionIndex === -1 ? scope : scope.slice(0, questionIndex);
  const query = questionIndex === -1 ? '' : scope.slice(questionIndex + 1);
  if (!head) return null;

  const colonIndex = head.indexOf(':');
  const resource = colonIndex === -1 ? head : head.slice(0, colonIndex);
  const positional = colonIndex === -1 ? null : decodeScopeComponent(head.slice(colonIndex + 1));
  if (!resource || (positional !== null && positional === '') || !OAUTH_RESOURCE_TYPES.has(resource)) {
    return null;
  }

  const params = new URLSearchParams(query);
  switch (resource) {
    case 'repo':
      return parseRepoScope(positional, params);
    case 'rpc':
      return parseRpcScope(positional, params);
    case 'blob':
      return parseBlobScope(positional, params);
    case 'account':
      return parseAccountScope(positional, params);
    case 'identity':
      return parseIdentityScope(positional, params);
    case 'space':
      return parseSpaceScope(scope);
    case 'include':
      return parseIncludeScope(scope);
  }
  return null;
}

function parseRepoScope(positional: string | null, params: URLSearchParams): ParsedPermissionScope | null {
  if (!paramsHaveOnly(params, new Set(['collection', 'action']))) return null;
  if (positional !== null && params.has('collection')) return null;
  const collections = positional !== null ? [positional] : params.getAll('collection');
  // Percent-decoding can produce anything; only real NSIDs may reach the
  // consent screen and the collection comparison.
  if (!collections.length || collections.some((value) => value !== '*' && !isValidNsid(value))) return null;
  const actionsRaw = params.getAll('action');
  const actionValues = unique(actionsRaw);
  const actions = actionValues.length
    ? actionValues.filter((action): action is RepoWriteAction => REPO_ACTIONS.has(action))
    : null;
  if (actions && actions.length !== actionValues.length) return null;
  return { resource: 'repo', collections, actions };
}

function parseRpcScope(positional: string | null, params: URLSearchParams): ParsedPermissionScope | null {
  if (!paramsHaveOnly(params, new Set(['lxm', 'aud']))) return null;
  if (positional !== null && params.has('lxm')) return null;
  const lxms = positional !== null ? [positional] : params.getAll('lxm');
  const audiences = params.getAll('aud');
  if (!lxms.length || lxms.some((value) => value === '') || audiences.length !== 1 || audiences[0] === '') {
    return null;
  }
  if (lxms.includes('*') && audiences[0] === '*') return null;
  if (lxms.some((lxm) => lxm !== '*' && !isValidNsid(lxm))) return null;
  if (audiences[0] !== '*' && !/^did:[a-z]+:[\x21-\x7e]+$/.test(audiences[0])) return null;
  return { resource: 'rpc', lxms, aud: audiences[0] };
}

function parseBlobScope(positional: string | null, params: URLSearchParams): ParsedPermissionScope | null {
  if (!paramsHaveOnly(params, new Set(['accept']))) return null;
  if (positional !== null && params.has('accept')) return null;
  const accepts = positional !== null ? [positional] : params.getAll('accept');
  if (!accepts.length || accepts.some((value) => !/^(?:\*\/\*|[a-z0-9.+-]+\/(?:\*|[a-z0-9.+-]+))$/i.test(value))) return null;
  return { resource: 'blob', accepts };
}

function parseAccountScope(positional: string | null, params: URLSearchParams): ParsedPermissionScope | null {
  if (!paramsHaveOnly(params, new Set(['attr', 'action']))) return null;
  if (positional !== null && params.has('attr')) return null;
  const attrs = positional !== null ? [positional] : params.getAll('attr');
  const actions = unique(params.getAll('action'));
  if (attrs.length !== 1 || !ACCOUNT_ATTRIBUTES.has(attrs[0])) return null;
  if (!actions.every((action) => ACCOUNT_ACTIONS.has(action))) return null;
  return { resource: 'account', attr: attrs[0], action: actions.includes('manage') ? 'manage' : 'read' };
}

function parseIdentityScope(positional: string | null, params: URLSearchParams): ParsedPermissionScope | null {
  if (!paramsHaveOnly(params, new Set(['attr']))) return null;
  if (positional !== null && params.has('attr')) return null;
  const attrs = positional !== null ? [positional] : params.getAll('attr');
  if (attrs.length !== 1 || !IDENTITY_ATTRIBUTES.has(attrs[0])) return null;
  return { resource: 'identity', attr: attrs[0] };
}

function paramsHaveOnly(params: URLSearchParams, allowed: ReadonlySet<string>): boolean {
  for (const key of params.keys()) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function decodeScopeComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return '';
  }
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

function oauthPermissionAllowsRepo(scope: string, collection: string, action: RepoWriteAction): boolean {
  const parsed = parsePermissionScope(scope);
  if (!parsed || parsed.resource !== 'repo') return false;
  if (!parsed.collections.includes('*') && !parsed.collections.includes(collection)) return false;
  return !parsed.actions || parsed.actions.includes(action);
}

function oauthPermissionAllowsBlob(scope: string, mimeType: string): boolean {
  const parsed = parsePermissionScope(scope);
  if (!parsed || parsed.resource !== 'blob') return false;
  return parsed.accepts.some((accept) => mimeMatches(accept, mimeType));
}

function oauthPermissionAllowsRpc(scope: string, lxm: string, aud: string): boolean {
  const parsed = parsePermissionScope(scope);
  if (!parsed || parsed.resource !== 'rpc') return false;
  const lxmAllowed = parsed.lxms.includes('*') || parsed.lxms.includes(lxm);
  const audAllowed = parsed.aud === '*' || parsed.aud === aud;
  return lxmAllowed && audAllowed;
}

function isChatRpc(lxm: string | null | undefined): boolean {
  return typeof lxm === 'string' && isChatMethod(lxm);
}

function isPrivilegedAppPasswordMethod(lxm: string | null | undefined): boolean {
  return typeof lxm === 'string' && isPrivilegedMethod(lxm);
}
