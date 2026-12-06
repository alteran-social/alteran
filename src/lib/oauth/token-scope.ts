import { type NsidString, isValidDid } from '@atproto/syntax';
import type { Env } from '../../env';
import {
  type ResolveLexiconOptions,
  type SpaceLexiconDefinition,
  createLexiconResolutionError,
  resolvePermissionSetLexicon,
  resolveSpaceLexicon,
} from './lexicon-resolver';
import {
  type ParsedIncludeScope,
  type PermissionSetDefinition,
  expandPermissionSet,
  parseIncludeScope,
} from './permission-set';
import {
  type ParsedSpaceScope,
  formatSpaceScope,
  parseSpaceScope,
  resolveSpaceSelfAuthority,
  withDefaultSpaceCollections,
} from './space-scope';

export type ResolvedScopeLexicons = {
  readonly permissionSets: ReadonlyMap<NsidString, PermissionSetDefinition>;
  readonly spaces: ReadonlyMap<NsidString, SpaceLexiconDefinition>;
  readonly expandedScopes: readonly string[];
};

const MAX_LEXICON_SCOPE_NSIDS = 20;

export async function resolveScopeLexicons(
  environment: Env,
  rawGrantedScope: string,
  options: ResolveLexiconOptions & { readonly includeOptionalSpaceDeclarations?: boolean } = {},
): Promise<ResolvedScopeLexicons> {
  const tokens = rawGrantedScope.split(' ').filter(Boolean);
  const includeScopes: ParsedIncludeScope[] = [];
  const includeNsids = new Set<NsidString>();

  for (const token of tokens) {
    const parsedInclude = parseIncludeScope(token);
    if (parsedInclude !== null) {
      includeScopes.push(parsedInclude);
      includeNsids.add(parsedInclude.nsid);
    }
  }

  if (includeNsids.size > MAX_LEXICON_SCOPE_NSIDS) {
    const firstNsid = Array.from(includeNsids)[0] ?? 'unknown';
    throw createLexiconResolutionError(
      firstNsid,
      `Scope references too many unique include/space lexicon NSIDs (maximum ${MAX_LEXICON_SCOPE_NSIDS})`,
    );
  }

  const permissionSetEntries = await Promise.all(
    Array.from(includeNsids, async (nsid) => {
      const resolved = await resolvePermissionSetLexicon(environment, nsid, options);
      return [nsid, resolved.permissionSet] as const;
    }),
  );
  const permissionSets = new Map<NsidString, PermissionSetDefinition>(permissionSetEntries);

  const expandedScopes: string[] = [];
  for (const token of tokens) {
    const parsedInclude = parseIncludeScope(token);
    if (parsedInclude !== null) {
      const permissionSet = permissionSets.get(parsedInclude.nsid);
      if (permissionSet === undefined) {
        throw createLexiconResolutionError(
          parsedInclude.nsid,
          `Missing permission set "${parsedInclude.nsid}"`,
        );
      }
      expandedScopes.push(
        ...expandPermissionSet(parsedInclude.nsid, permissionSet, {
          aud: parsedInclude.aud,
        }),
      );
    } else {
      expandedScopes.push(token);
    }
  }

  const requiredSpaceNsids = new Set<NsidString>();
  const optionalSpaceNsids = new Set<NsidString>();

  for (const token of expandedScopes) {
    const parsedSpace = parseSpaceScope(token);
    if (parsedSpace === null || parsedSpace.spaceType === '*') continue;
    if (parsedSpace.collection === undefined) {
      requiredSpaceNsids.add(parsedSpace.spaceType);
    } else if (options.includeOptionalSpaceDeclarations) {
      optionalSpaceNsids.add(parsedSpace.spaceType);
    }
  }
  for (const nsid of requiredSpaceNsids) {
    optionalSpaceNsids.delete(nsid);
  }

  const requiredLexiconNsids = new Set<string>([
    ...includeNsids,
    ...requiredSpaceNsids,
  ]);
  if (requiredLexiconNsids.size > MAX_LEXICON_SCOPE_NSIDS) {
    const firstNsid = Array.from(requiredLexiconNsids)[0] ?? 'unknown';
    throw createLexiconResolutionError(
      firstNsid,
      `Scope references too many unique include/space lexicon NSIDs (maximum ${MAX_LEXICON_SCOPE_NSIDS})`,
    );
  }

  const requiredEntries = await Promise.all(
    Array.from(requiredSpaceNsids, async (nsid) => {
      const resolved = await resolveSpaceLexicon(environment, nsid, options);
      return [nsid, resolved.space] as const;
    }),
  );

  // Optional display-only space declarations share the remaining lexicon budget
  // without failing consent; declarations beyond the budget fall back to raw NSIDs.
  const remainingOptionalBudget = Math.max(0, MAX_LEXICON_SCOPE_NSIDS - requiredLexiconNsids.size);
  const boundedOptionalSpaceNsids = Array.from(optionalSpaceNsids).slice(0, remainingOptionalBudget);

  const optionalEntries = options.includeOptionalSpaceDeclarations
    ? (
      await Promise.all(
        boundedOptionalSpaceNsids.map(async (nsid) => {
          try {
            const resolved = await resolveSpaceLexicon(environment, nsid, options);
            return [nsid, resolved.space] as const;
          } catch {
            // Explicit-collection space grants only use the declaration for
            // display titles, so a missing or non-space declaration is non-fatal.
            return null;
          }
        }),
      )
    ).filter((entry): entry is readonly [NsidString, SpaceLexiconDefinition] => entry !== null)
    : [];

  const spaces = new Map<NsidString, SpaceLexiconDefinition>([
    ...requiredEntries,
    ...optionalEntries,
  ]);

  return {
    permissionSets,
    spaces,
    expandedScopes,
  };
}

export async function validateRequiredScopeLexicons(
  environment: Env,
  rawGrantedScope: string,
  options: ResolveLexiconOptions = {},
): Promise<void> {
  await resolveScopeLexicons(environment, rawGrantedScope, {
    ...options,
    includeOptionalSpaceDeclarations: false,
  });
}

export async function materializeTokenScope(
  environment: Env,
  rawGrantedScope: string,
  userDid: string,
  options: ResolveLexiconOptions = {},
): Promise<string> {
  if (!isValidDid(userDid)) {
    throw new Error(`Cannot materialize token scope for invalid user DID "${userDid}"`);
  }

  const { spaces, expandedScopes } = await resolveScopeLexicons(
    environment,
    rawGrantedScope,
    {
      ...options,
      includeOptionalSpaceDeclarations: false,
    },
  );

  const materialized: string[] = [];
  const seen = new Set<string>();

  for (const token of expandedScopes) {
    const parsedSpace = parseSpaceScope(token);
    const resolvedToken = parsedSpace !== null
      ? formatSpaceScope(materializeSpacePermission(parsedSpace, spaces, userDid))
      : token;
    if (!seen.has(resolvedToken)) {
      seen.add(resolvedToken);
      materialized.push(resolvedToken);
    }
  }

  return materialized.join(' ');
}

function materializeSpacePermission(
  parsed: ParsedSpaceScope,
  spaces: ReadonlyMap<NsidString, SpaceLexiconDefinition>,
  userDid: string & `did:${string}:${string}`,
): ParsedSpaceScope {
  let materialized = parsed;
  if (materialized.spaceType !== '*' && materialized.collection === undefined) {
    const declaration = spaces.get(materialized.spaceType);
    if (declaration !== undefined && declaration.collections.length > 0) {
      materialized = withDefaultSpaceCollections(materialized, declaration.collections);
    }
  }
  return resolveSpaceSelfAuthority(materialized, userDid);
}
