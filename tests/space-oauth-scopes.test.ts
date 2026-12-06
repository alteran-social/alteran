import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import {
  AUTHORITY_DID,
  BUNDLE,
  FORUM,
  REPLY,
  THREAD,
  USER_DID,
} from './helpers/space-oauth';
import {
  AuthScope,
  bearerAccessContext,
  canAccessSpace,
  isOAuthScope,
  oauthAccessContext,
} from '../src/lib/auth-scope';
import { resolveLoopbackClient } from '../src/lib/oauth/loopback-client';
import {
  expandPermissionSet,
  formatIncludeScope,
  isParentAuthorityOf,
  parseIncludeScope,
} from '../src/lib/oauth/permission-set';
import { resolveRequestedScope } from '../src/lib/oauth/requested-scope';
import { OAUTH_SCOPES_SUPPORTED } from '../src/lib/oauth/scopes-supported';
import {
  formatSpaceScope,
  matchesSpaceScope,
  parseSpaceScope,
  resolveSpaceSelfAuthority,
  spaceScopeRiskLevel,
  withDefaultSpaceCollections,
} from '../src/lib/oauth/space-scope';

describe('OAuth space: scope syntax, matching, and access checks', () => {
  it('parses positional and query space: scopes and rejects specifying both', () => {
    const positional = parseSpaceScope(`space:${FORUM}`);
    expect(positional).toEqual({
      resource: 'space',
      spaceType: FORUM,
      authority: 'self',
      skey: '*',
      collection: undefined,
      action: ['read', 'create', 'update', 'delete'],
      manage: undefined,
    });

    const query = parseSpaceScope(
      `space?spaceType=${FORUM}&authority=${AUTHORITY_DID}&skey=default&collection=${THREAD}&collection=${REPLY}&action=delete&action=read_self&manage=delete&manage=update`,
    );
    expect(query).toEqual({
      resource: 'space',
      spaceType: FORUM,
      authority: AUTHORITY_DID,
      skey: 'default',
      collection: [REPLY, THREAD],
      action: ['read_self', 'delete'],
      manage: ['update', 'delete'],
    });
    expect(formatSpaceScope(query!)).toBe(
      `space:${FORUM}?authority=${AUTHORITY_DID}&skey=default&collection=${REPLY}&collection=${THREAD}&action=read_self&action=delete&manage=update&manage=delete`,
    );

    expect(parseSpaceScope(`space:${FORUM}?spaceType=${FORUM}`)).toBeNull();
    expect(parseSpaceScope('space')).toBeNull();
    expect(parseSpaceScope('space:')).toBeNull();
    expect(parseSpaceScope(`space:${FORUM}?authority=not-a-did`)).toBeNull();
    expect(parseSpaceScope(`space:${FORUM}?skey=..`)).toBeNull();
    expect(parseSpaceScope(`space:${FORUM}?skey=${'a'.repeat(513)}`)).toBeNull();
    expect(parseSpaceScope(`space:${FORUM}?manage=*`)).toBeNull();
    expect(
      parseSpaceScope(`space:${FORUM}?authority=${AUTHORITY_DID}&authority=${USER_DID}`),
    ).toBeNull();
  });

  it('defaults action to read/create/update/delete even when manage is specified', () => {
    const parsed = parseSpaceScope(`space:${FORUM}?authority=${AUTHORITY_DID}&manage=update`);
    expect(parsed?.action).toEqual(['read', 'create', 'update', 'delete']);
    expect(parsed?.manage).toEqual(['update']);

    const normalized = parseSpaceScope(`space:${FORUM}?collection=${THREAD}&collection=*`);
    expect(normalized?.collection).toEqual(['*']);
  });

  it('enforces matching rules: unresolved self, read implies read_self, collection=*, and manage', () => {
    const target = { authority: USER_DID, spaceType: FORUM, skey: 'default' };

    const unresolved = parseSpaceScope(`space:${FORUM}?collection=${THREAD}`)!;
    expect(matchesSpaceScope(unresolved, target, { action: 'read' })).toBe(false);
    expect(matchesSpaceScope(unresolved, target, { action: 'create', collection: THREAD })).toBe(
      false,
    );

    const resolved = resolveSpaceSelfAuthority(unresolved, USER_DID);
    expect(matchesSpaceScope(resolved, target, { action: 'read' })).toBe(true);
    expect(matchesSpaceScope(resolved, target, { action: 'read_self' })).toBe(true);
    expect(matchesSpaceScope(resolved, target, { action: 'create', collection: THREAD })).toBe(
      true,
    );
    expect(matchesSpaceScope(resolved, target, { action: 'create', collection: '*' })).toBe(false);

    const readSelfOnly = parseSpaceScope(`space:${FORUM}?authority=${USER_DID}&action=read_self`)!;
    expect(matchesSpaceScope(readSelfOnly, target, { action: 'read_self' })).toBe(true);
    expect(matchesSpaceScope(readSelfOnly, target, { action: 'read' })).toBe(false);

    const wildcardCollection = withDefaultSpaceCollections(
      parseSpaceScope(`space:${FORUM}?authority=${USER_DID}`)!,
      ['*'],
    );
    expect(matchesSpaceScope(wildcardCollection, target, { action: 'create', collection: '*' }))
      .toBe(true);
    expect(matchesSpaceScope(wildcardCollection, target, { action: 'delete', collection: REPLY }))
      .toBe(true);

    const manageGrant = parseSpaceScope(`space:${FORUM}?authority=${USER_DID}&manage=update`)!;
    expect(matchesSpaceScope(manageGrant, target, { manage: 'update' })).toBe(true);
    expect(matchesSpaceScope(manageGrant, target, { manage: 'delete' })).toBe(false);
    expect(matchesSpaceScope(manageGrant, target, { action: 'read' })).toBe(true);

    expect(spaceScopeRiskLevel(parseSpaceScope('space:*?authority=*')!)).toBe('universal');
    expect(spaceScopeRiskLevel(parseSpaceScope(`space:${FORUM}?authority=*`)!)).toBe('broad');
    expect(spaceScopeRiskLevel(parseSpaceScope(`space:${FORUM}`)!)).toBe('broad');
    expect(spaceScopeRiskLevel(parseSpaceScope(`space:${FORUM}?authority=${AUTHORITY_DID}`)!))
      .toBe('authority');
  });

  it('enforces canAccessSpace isolation: denies transition:generic and ALL app passwords, allows legacy full', () => {
    const target = { authority: USER_DID, spaceType: FORUM, skey: 'default' };

    expect(
      canAccessSpace(
        oauthAccessContext('atproto transition:generic', 'active'),
        target,
        { action: 'read_self' },
      ),
    ).toBe(false);
    expect(
      canAccessSpace(bearerAccessContext(AuthScope.AppPass, 'active'), target, {
        action: 'read_self',
      }),
    ).toBe(false);
    expect(
      canAccessSpace(bearerAccessContext(AuthScope.AppPassPrivileged, 'active'), target, {
        action: 'read_self',
      }),
    ).toBe(false);
    expect(
      canAccessSpace(bearerAccessContext(AuthScope.Access, 'active'), target, {
        manage: 'delete',
      }),
    ).toBe(true);

    const takendownFull = bearerAccessContext(AuthScope.Access, 'takendown');
    expect(canAccessSpace(takendownFull, target, { action: 'read_self' })).toBe(false);
    expect(
      canAccessSpace(takendownFull, target, { action: 'read_self' }, { allowTakendown: true }),
    ).toBe(true);

    const takendownScope = bearerAccessContext(AuthScope.Takendown, 'takendown');
    expect(
      canAccessSpace(takendownScope, target, { action: 'read_self' }, { allowTakendown: true }),
    ).toBe(true);
    expect(
      canAccessSpace(
        takendownScope,
        target,
        { action: 'create', collection: THREAD },
        { allowTakendown: true },
      ),
    ).toBe(false);

    expect(
      canAccessSpace(
        bearerAccessContext(AuthScope.SignupQueued, 'active'),
        target,
        { action: 'read_self' },
        { allowTakendown: true },
      ),
    ).toBe(false);

    // Deleted accounts are denied unconditionally; suspended accounts match takedown semantics
    expect(
      canAccessSpace(
        bearerAccessContext(AuthScope.Access, 'deleted'),
        target,
        { action: 'read_self' },
        { allowTakendown: true },
      ),
    ).toBe(false);
    expect(
      canAccessSpace(bearerAccessContext(AuthScope.Access, 'suspended'), target, {
        action: 'read_self',
      }),
    ).toBe(false);
    expect(
      canAccessSpace(
        bearerAccessContext(AuthScope.Access, 'suspended'),
        target,
        { action: 'read_self' },
        { allowTakendown: true },
      ),
    ).toBe(true);

    const oauthScope = `atproto space:${FORUM}?authority=${USER_DID}&collection=${THREAD}`;
    expect(isOAuthScope(oauthScope)).toBe(true);
    expect(
      canAccessSpace(oauthAccessContext(oauthScope, 'active'), target, {
        action: 'create',
        collection: THREAD,
      }),
    ).toBe(true);

    expect(OAUTH_SCOPES_SUPPORTED).not.toContain('space:*');
  });

  it('enforces >20 unique NSID cap, >20 concrete authority DID cap, and loopback duplicate rejection', () => {
    const twentyOne = Array.from(
      { length: 21 },
      (_, index) => `space:com.atmoboards.s${index}`,
    ).join(' ');
    const requested = `atproto ${twentyOne}`;
    expect(resolveRequestedScope(requested, requested).tag).toBe('invalid');

    const twentyOneAuthorities = Array.from(
      { length: 21 },
      (_, index) => `space:*?authority=did:web:auth${index}.atmoboards.com`,
    ).join(' ');
    const requestedAuthorities = `atproto ${twentyOneAuthorities}`;
    expect(resolveRequestedScope(requestedAuthorities, requestedAuthorities).tag).toBe('invalid');

    const twenty = Array.from(
      { length: 20 },
      (_, index) => `space:com.atmoboards.s${index}`,
    ).join(' ');
    expect(resolveRequestedScope(`atproto ${twenty}`, `atproto ${twenty}`).tag).toBe('granted');

    const validLoopback = `http://localhost?${new URLSearchParams({
      scope: `atproto space:${FORUM} include:${BUNDLE}`,
    })}`;
    expect(resolveLoopbackClient(validLoopback).tag).toBe('loopback');

    const duplicateLoopback = `http://localhost?${new URLSearchParams({
      scope: `atproto space:${FORUM} space:${FORUM}`,
    })}`;
    expect(resolveLoopbackClient(duplicateLoopback).tag).toBe('invalid');
  });
});

describe('include: permission set parsing and expansion', () => {
  it('parses positional and query include: scopes with optional service-ref aud', () => {
    const simple = parseIncludeScope(`include:${BUNDLE}`);
    expect(simple).toEqual({ resource: 'include', nsid: BUNDLE, aud: undefined });
    expect(formatIncludeScope(simple!)).toBe(`include:${BUNDLE}`);

    const withAud = parseIncludeScope(`include:${BUNDLE}?aud=did:web:api.atmoboards.com%23svc`);
    expect(withAud).toEqual({
      resource: 'include',
      nsid: BUNDLE,
      aud: 'did:web:api.atmoboards.com#svc',
    });
    expect(formatIncludeScope(withAud!)).toBe(
      `include:${BUNDLE}?aud=did:web:api.atmoboards.com%23svc`,
    );

    expect(parseIncludeScope(`include?nsid=${BUNDLE}&aud=did:web:api.atmoboards.com#svc`)).toEqual(
      withAud,
    );
    expect(parseIncludeScope(`include:${BUNDLE}?nsid=${BUNDLE}`)).toBeNull();
    expect(parseIncludeScope(`include:${BUNDLE}?aud=did:web:api.atmoboards.com`)).toBeNull();
  });

  it('enforces namespace authority and forbidden resources when expanding permission sets', () => {
    expect(isParentAuthorityOf('com.example.foo.auth', 'com.example.foo.forum')).toBe(true);
    expect(isParentAuthorityOf('com.example.foo.auth', 'com.example.foo.sub.forum')).toBe(true);
    expect(isParentAuthorityOf('com.example.foo.auth', 'com.example.foobar.forum')).toBe(false);
    expect(isParentAuthorityOf('com.example.foo.auth', 'com.example.bar.forum')).toBe(false);
    expect(isParentAuthorityOf('com.example.foo.auth', '*')).toBe(false);

    const expanded = expandPermissionSet(
      BUNDLE,
      {
        type: 'permission-set',
        permissions: [
          {
            type: 'permission',
            resource: 'space',
            spaceType: FORUM,
            authority: '*',
            collection: ['org.external.reaction', THREAD],
            action: ['read', 'create'],
          },
          { type: 'permission', resource: 'repo', collection: [THREAD], action: ['create'] },
          {
            type: 'permission',
            resource: 'rpc',
            lxm: ['com.atmoboards.listForums'],
            inheritAud: true,
          },
          {
            type: 'permission',
            resource: 'rpc',
            lxm: ['com.atmoboards.listForums'],
            aud: '*',
            inheritAud: false,
          },
          { type: 'permission', resource: 'space', spaceType: '*' },
          { type: 'permission', resource: 'space', spaceType: 'org.other.forum' },
          {
            type: 'permission',
            resource: 'rpc',
            lxm: ['com.atmoboards.listForums'],
            aud: 'did:web:api.atmoboards.com#svc',
          },
          { type: 'permission', resource: 'repo', collection: ['*'] },
          { type: 'permission', resource: 'include', nsid: 'com.atmoboards.other' },
          { type: 'permission', resource: 'account', attr: 'email', action: ['read'] },
          { type: 'permission', resource: 'identity', attr: 'handle' },
          { type: 'permission', resource: 'blob', accept: ['image/*'] },
          { type: 'permission', resource: 'transition', attr: 'generic' },
        ],
      },
      { aud: 'did:web:api.atmoboards.com#svc' },
    );

    expect(expanded).toEqual([
      `space:${FORUM}?authority=*&collection=${THREAD}&collection=org.external.reaction&action=read&action=create`,
      `repo:${THREAD}?action=create`,
      'rpc:com.atmoboards.listForums?aud=did:web:api.atmoboards.com%23svc',
    ]);
  });

  it('caps include: fetches before network calls and bounds optional consent display titles & authority lookups', async () => {
    const { Secp256k1Keypair } = await import('@atproto/crypto');
    const { makeEnv } = await import('./helpers/env');
    const { buildSignedLexiconCar, didDocumentFor, makeNetworkMock } = await import(
      './helpers/space-oauth'
    );
    const { resetDidCacheForTests } = await import('../src/lib/space/did-resolution');
    const { resetSafeClientCachesForTests } = await import('../src/lib/space/safe-client');
    const { resolveScopeLexicons } = await import('../src/lib/oauth/token-scope');
    const { resolveConsentPermissions } = await import('../src/lib/oauth/consent-scopes');

    resetSafeClientCachesForTests();
    resetDidCacheForTests();
    const env = await makeEnv({ PDS_DID: USER_DID });

    // >20 include: NSIDs must reject BEFORE making any network fetch
    let networkCalls = 0;
    const countingFetch = (async () => {
      networkCalls += 1;
      return new Response('should not be called', { status: 500 });
    }) as typeof fetch;
    const twentyOneIncludes = Array.from(
      { length: 21 },
      (_, index) => `include:com.atmoboards.set${index}`,
    ).join(' ');
    await expect(
      resolveScopeLexicons(env, `atproto ${twentyOneIncludes}`, {
        fetchImplementation: countingFetch,
      }),
    ).rejects.toMatchObject({ code: 'LexiconResolutionError' });
    expect(networkCalls).toBe(0);

    // 1 include: + 21 explicit-collection space: grants must NOT fail consent, and cap authority lookups <= 20
    const keypair = await Secp256k1Keypair.create();
    const signingKey = keypair.did();
    const bundleCar = await buildSignedLexiconCar({
      did: AUTHORITY_DID,
      keypair,
      rkey: BUNDLE,
      record: {
        $type: 'com.atproto.lexicon.schema',
        lexicon: 1,
        id: BUNDLE,
        defs: {
          main: {
            type: 'permission-set',
            permissions: Array.from({ length: 21 }, (_, index) => ({
              type: 'permission',
              resource: 'space',
              spaceType: `com.atmoboards.s${index}`,
              authority: `did:web:a${index}.atmoboards.com`,
              collection: [THREAD],
            })),
          },
        },
      },
    });
    const lookedUpHosts = new Set<string>();
    const baseMock = makeNetworkMock({
      txtByHost: { '_lexicon.atmoboards.com': [`did=${AUTHORITY_DID}`] },
      didDocs: { [AUTHORITY_DID]: didDocumentFor(AUTHORITY_DID, signingKey) },
      carsByRkey: { [BUNDLE]: bundleCar },
    });
    const trackingFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.hostname.endsWith('.atmoboards.com') && url.pathname === '/.well-known/did.json') {
        lookedUpHosts.add(url.hostname);
      }
      return baseMock(input, init);
    }) as typeof fetch;

    const consent = await resolveConsentPermissions(env, `atproto include:${BUNDLE}`, {
      fetchImplementation: trackingFetch,
    });
    expect(consent.permissions.filter((item) => item.tag === 'space')).toHaveLength(21);
    expect(lookedUpHosts.size).toBeLessThanOrEqual(20);
  });
});
