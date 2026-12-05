import { isSupportedOAuthScopeValue } from '../auth-scope';
import { parseIncludeScope } from './permission-set';
import { parseSpaceScope } from './space-scope';

export const MAX_LEXICON_SCOPE_NSIDS = 20;
export const MAX_SPACE_AUTHORITY_DIDS = 20;

export type RequestedScopeResolution =
  | { readonly tag: 'granted'; readonly scope: string }
  | { readonly tag: 'invalid'; readonly message: string };

function isSpaceScopeAttempt(value: string): boolean {
  return value === 'space' || value.startsWith('space:') || value.startsWith('space?');
}

function isIncludeScopeAttempt(value: string): boolean {
  return value === 'include' || value.startsWith('include:') || value.startsWith('include?');
}

/**
 * Decides which scope a pushed authorization request is granted.
 *
 * Invalid `space:` and `include:` scopes are rejected explicitly rather than
 * silently dropped so PAR returns `invalid_scope`. Other unsupported scopes are
 * omitted per RFC 6749 §3.3 so the token response reports only enforced scopes.
 */
export function resolveRequestedScope(requested: string, declared: string): RequestedScopeResolution {
  if (requested === '') {
    return { tag: 'invalid', message: 'the "atproto" scope is required' };
  }
  // Enforcement tokenises on any whitespace, so a tab or newline smuggled into
  // one "value" here would become two scopes there.
  if (!/^[\x21-\x7e]+(?: [\x21-\x7e]+)*$/.test(requested)) {
    return { tag: 'invalid', message: 'scope must be printable ASCII values separated by single spaces' };
  }
  const requestedValues = [...new Set(requested.split(' '))];
  const declaredValues = new Set(declared.split(' ').filter(Boolean));

  if (!requestedValues.includes('atproto')) {
    return { tag: 'invalid', message: 'the "atproto" scope is required' };
  }
  if (requestedValues.includes('openid')) {
    return { tag: 'invalid', message: 'the "openid" scope is not supported' };
  }

  const uniqueLexiconNsids = new Set<string>();
  const uniqueAuthorityDids = new Set<string>();
  for (const value of requestedValues) {
    if (!declaredValues.has(value)) {
      return { tag: 'invalid', message: `scope "${value}" is not declared in the client metadata` };
    }
    if (isSpaceScopeAttempt(value)) {
      const parsedSpace = parseSpaceScope(value);
      if (parsedSpace === null) {
        return { tag: 'invalid', message: `invalid space scope "${value}"` };
      }
      if (parsedSpace.spaceType !== '*') {
        uniqueLexiconNsids.add(parsedSpace.spaceType);
      }
      if (parsedSpace.authority !== '*' && parsedSpace.authority !== 'self') {
        uniqueAuthorityDids.add(parsedSpace.authority);
      }
      continue;
    }
    if (isIncludeScopeAttempt(value)) {
      const parsedInclude = parseIncludeScope(value);
      if (parsedInclude === null) {
        return { tag: 'invalid', message: `invalid include scope "${value}"` };
      }
      uniqueLexiconNsids.add(parsedInclude.nsid);
    }
  }

  if (uniqueLexiconNsids.size > MAX_LEXICON_SCOPE_NSIDS) {
    return {
      tag: 'invalid',
      message: `scope references too many unique include/space lexicon NSIDs (maximum ${MAX_LEXICON_SCOPE_NSIDS})`,
    };
  }
  if (uniqueAuthorityDids.size > MAX_SPACE_AUTHORITY_DIDS) {
    return {
      tag: 'invalid',
      message: `scope references too many unique space authority DIDs (maximum ${MAX_SPACE_AUTHORITY_DIDS})`,
    };
  }

  return { tag: 'granted', scope: requestedValues.filter(isSupportedOAuthScopeValue).join(' ') };
}
