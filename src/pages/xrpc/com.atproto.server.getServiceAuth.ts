import type { APIContext } from 'astro';
import { NSID, ensureValidDid } from '@atproto/syntax';
import type { Env } from '../../env';
import { verifyResourceRequestHybrid, dpopResourceUnauthorized, handleResourceAuthError, insufficientScopeResponse, scopeMissingResponse } from '../../lib/oauth/resource';
import { createServiceAuthToken } from '../../lib/appview';
import { canMakeRpcCall, type AuthAccessContext } from '../../lib/auth-scope';
import { PROTECTED_METHODS, isProtectedSpaceMethod } from '../../lib/appview/auth-policy';
import { isPrivilegedMethod, lexiconMethodIn } from '../../lib/privileged-method';
import { getRuntimeString, resolveSecret } from '../../lib/secrets';

export const prerender = false;

const METHOD_SCOPED_MAX_EXPIRATION_SECONDS = 60 * 60;
const METHODLESS_MAX_EXPIRATION_SECONDS = 60;

const SERVICE_AUTH_PROTECTED_METHODS: ReadonlySet<string> = new Set([
  ...PROTECTED_METHODS,
  'com.atproto.admin.deleteAccount',
  'com.atproto.identity.submitPlcOperation',
  'com.atproto.repo.importRepo',
  'com.atproto.server.deleteAccount',
]);

function isServiceAuthProtectedMethod(lexiconMethod: string): boolean {
  return lexiconMethodIn(SERVICE_AUTH_PROTECTED_METHODS, lexiconMethod) ||
    isProtectedSpaceMethod(lexiconMethod);
}

export async function GET({ locals, request }: APIContext) {
  const { env } = locals;
  let auth: NonNullable<Awaited<ReturnType<typeof verifyResourceRequestHybrid>>>;
  try {
    const verified = await verifyResourceRequestHybrid(env, request);
    if (!verified) return dpopResourceUnauthorized(env);
    auth = verified;
  } catch (error) {
    const handled = await handleResourceAuthError(env, error);
    if (handled) return handled;
    throw error;
  }

  const url = new URL(request.url);
  const audienceParam = url.searchParams.get('aud');
  const lexParam = url.searchParams.get('lxm');
  const expParam = url.searchParams.get('exp');

  const audience = audienceParam?.trim();
  if (!audience) {
    return jsonError('MissingAudience', undefined, 400);
  }
  if (!isValidServiceAudience(audience)) {
    return jsonError('InvalidRequest', 'aud must be a DID or DID service reference', 400);
  }
  if (await isSelfServiceAudience(env, url, audience)) {
    return jsonError('InvalidRequest', 'aud cannot target this PDS', 400);
  }

  const lexiconMethod = lexParam && lexParam.trim() !== '' ? lexParam.trim() : null;
  if (lexiconMethod !== null && !NSID.isValid(lexiconMethod)) {
    return jsonError('InvalidRequest', 'lxm must be a valid NSID', 400);
  }
  if (!isAccountActiveForServiceAuth(auth.access)) {
    return jsonError('AccountInactive', 'Account is not active', 403);
  }
  const denial = denyServiceAuth(auth.access, lexiconMethod, audience);
  if (denial) return denial;

  let expiresIn = 60;
  const maxExpiresIn = lexiconMethod ? METHOD_SCOPED_MAX_EXPIRATION_SECONDS : METHODLESS_MAX_EXPIRATION_SECONDS;
  const now = Math.floor(Date.now() / 1000);
  if (expParam !== null) {
    if (!/^-?\d+$/.test(expParam)) {
      return jsonError('BadExpiration', 'expiration must be an integer timestamp', 400);
    }
    const exp = Number(expParam);
    if (!Number.isSafeInteger(exp)) {
      return jsonError('BadExpiration', 'expiration must be a safe integer timestamp', 400);
    }
    if (exp <= now) {
      return jsonError('BadExpiration', 'expiration is in the past', 400);
    }
    if (exp - now > maxExpiresIn) {
      return jsonError('BadExpiration', 'expiration too far in future', 400);
    }
    expiresIn = Math.max(1, exp - now);
  }

  try {
    const token = await createServiceAuthToken(env, auth.did, audience, lexiconMethod, expiresIn);
    return new Response(JSON.stringify({ token }), {
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    console.error('service auth error:', error);
    return new Response(JSON.stringify({ error: 'InternalServerError' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}

function denyServiceAuth(
  access: AuthAccessContext,
  lexiconMethod: string | null,
  audience: string,
): Response | null {
  if (lexiconMethod === null) {
    // Only full-access account sessions may mint methodless service auth tokens.
    // App passwords and OAuth clients must specify an allowed lxm so they cannot
    // bypass per-method restrictions on Space or privileged hosts.
    return access.isFullAccess ? null : scopeMissingResponse();
  }
  if (isServiceAuthProtectedMethod(lexiconMethod)) {
    return insufficientScopeResponse();
  }
  // Same predicate as the proxy. Reference PDS: InvalidRequestError with no
  // custom name, so the code is InvalidRequest and the status is 400.
  if (!access.isOAuth && isPrivilegedMethod(lexiconMethod) && !access.isPrivileged) {
    return jsonError(
      'InvalidRequest',
      `insufficient access to request a service auth token for the following method: ${lexiconMethod}`,
      400,
    );
  }
  if (!canMakeRpcCall(access, lexiconMethod, audience)) {
    return scopeMissingResponse();
  }
  return null;
}

function isAccountActiveForServiceAuth(access: AuthAccessContext): boolean {
  if (access.isTakendown || access.isSignupQueued) return false;
  return access.accountStatus === 'active';
}

function isValidServiceAudience(audience: string): boolean {
  const parts = audience.split('#');
  if (parts.length > 2) return false;
  const [did, fragment] = parts;
  if (!did) return false;
  try {
    ensureValidDid(did);
  } catch {
    return false;
  }
  return fragment === undefined || /^[A-Za-z][A-Za-z0-9._:-]*$/.test(fragment);
}

type DidWebHostResult =
  | { readonly tag: 'not-did-web' }
  | { readonly tag: 'malformed' }
  | { readonly tag: 'hostname'; readonly hostname: string };

function canonicalizeHostname(rawHost: string | undefined): string | null {
  const trimmed = rawHost?.trim();
  if (!trimmed) return null;
  const candidateUrl = trimmed.includes('://') ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidateUrl);
    const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    return hostname || null;
  } catch {
    const strippedPort = trimmed.replace(/:\d+$/, '');
    const normalized = strippedPort.toLowerCase().replace(/\/+$/, '').replace(/\.+$/, '');
    return normalized || null;
  }
}

function parseDidWebAudienceHost(did: string): DidWebHostResult {
  if (!did.toLowerCase().startsWith('did:web:')) {
    return { tag: 'not-did-web' };
  }
  const rest = did.slice('did:web:'.length);
  const firstSegment = rest.split(':')[0] ?? '';
  if (!firstSegment) {
    return { tag: 'malformed' };
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(firstSegment);
  } catch {
    return { tag: 'malformed' };
  }
  if (!decoded || /[@/\\?#\s]/.test(decoded)) {
    return { tag: 'malformed' };
  }
  const hostname = canonicalizeHostname(decoded);
  if (!hostname) {
    return { tag: 'malformed' };
  }
  return { tag: 'hostname', hostname };
}

async function resolveRuntimeValue(
  environment: Env,
  key: 'PDS_DID' | 'PDS_HANDLE' | 'PDS_HOSTNAME',
): Promise<string> {
  const direct = await resolveSecret(environment[key]);
  if (direct) return direct;
  return (await getRuntimeString(environment, key, '')) ?? '';
}

async function isSelfServiceAudience(
  environment: Env,
  requestUrl: URL,
  audience: string,
): Promise<boolean> {
  const rawDid = audience.split('#')[0] ?? '';
  const audienceDid = rawDid.toLowerCase();
  if (!audienceDid) return false;

  const configuredDid = (await resolveRuntimeValue(environment, 'PDS_DID')).trim();
  if (configuredDid && audienceDid === configuredDid.toLowerCase()) {
    return true;
  }

  const parsedAudience = parseDidWebAudienceHost(rawDid);
  if (parsedAudience.tag === 'malformed') {
    return true;
  }
  if (parsedAudience.tag !== 'hostname') {
    return false;
  }

  const selfHostnames = new Set<string>();
  const configuredDidWeb = configuredDid ? parseDidWebAudienceHost(configuredDid) : null;
  if (configuredDidWeb?.tag === 'hostname') {
    selfHostnames.add(configuredDidWeb.hostname);
  }

  const configuredHostname = await resolveRuntimeValue(environment, 'PDS_HOSTNAME');
  const configuredHandle = await resolveRuntimeValue(environment, 'PDS_HANDLE');
  for (const rawHost of [configuredHostname, configuredHandle, requestUrl.hostname]) {
    const canonical = canonicalizeHostname(rawHost);
    if (canonical) {
      selfHostnames.add(canonical);
    }
  }

  return selfHostnames.has(parsedAudience.hostname);
}

function jsonError(error: string, message: string | undefined, status: number): Response {
  return new Response(JSON.stringify(message ? { error, message } : { error }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
