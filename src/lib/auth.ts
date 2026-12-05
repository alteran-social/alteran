import type { Env } from '../env';
import { AuthTokenExpiredError, expiredToken } from './auth-errors';
import { verifyJwt, type JwtClaims } from './jwt';
import { handleResourceAuthError, verifyResourceRequestHybrid } from './oauth/resource';
import { getRuntimeString, resolveSecret } from './secrets';
import { bearerToken } from './util';
import { getAccountState } from '../db/dal';
import {
  bearerAccessContext,
  canAccessFullAccount,
  isBearerAccessScope,
  oauthAccessContext,
  withAccountStatus,
  type AuthAccessContext,
  type AuthAccountStatus,
} from './auth-scope';

export type AuthContext = {
  readonly token: string;
  readonly claims: JwtClaims;
  readonly access: AuthAccessContext;
};

function authScheme(request: Request): string | null {
  const auth = request.headers.get('authorization');
  const match = auth?.match(/^(\S+)\s+(.+)$/);
  return match?.[1]?.toLowerCase() ?? null;
}

async function resolveConfiguredPdsDid(environment: Env): Promise<string> {
  const resolved = await resolveSecret(environment.PDS_DID);
  if (resolved) return resolved;
  return (await getRuntimeString(environment, 'PDS_DID', '')) ?? '';
}

export async function isAuthorized(request: Request, env: Env): Promise<boolean> {
  const auth = await authenticateRequest(request, env);
  return !!auth && canAccessFullAccount(auth.access);
}

export function unauthorized() {
  return new Response(JSON.stringify({ error: 'AuthRequired' }), { status: 401 });
}

export async function authErrorResponse(env: Env, error: unknown): Promise<Response | null> {
  if (error instanceof AuthTokenExpiredError) {
    return expiredToken();
  }
  return handleResourceAuthError(env, error);
}

export async function authenticateRequest(request: Request, env: Env): Promise<AuthContext | null> {
  if (authScheme(request) === 'dpop') {
    const result = await verifyResourceRequestHybrid(env, request);
    if (!result) return null;
    const configuredDid = await resolveConfiguredPdsDid(env);
    if (!configuredDid || result.did !== configuredDid) return null;
    const access = await withResolvedAccountStatus(
      env,
      result.did,
      oauthAccessContext(result.scope ?? 'atproto'),
    );
    return {
      token: result.token,
      claims: {
        sub: result.did,
        scope: result.scope,
        t: 'access',
      },
      access,
    };
  }

  const token = bearerToken(request);
  if (!token) return null;
  let verified: Awaited<ReturnType<typeof verifyJwt>>;
  try {
    verified = await verifyJwt(env, token);
  } catch (error) {
    if (error instanceof AuthTokenExpiredError) {
      throw error;
    }
    console.error('JWT verification error:', error);
    return null;
  }
  if (!verified || !verified.valid) return null;
  const claims = verified.payload;
  if (claims.t !== 'access') return null;
  if (!isBearerAccessScope(claims.scope)) return null;
  const configuredDid = await resolveConfiguredPdsDid(env);
  if (!configuredDid || claims.sub !== configuredDid) return null;
  const access = await withResolvedAccountStatus(
    env,
    claims.sub,
    bearerAccessContext(claims.scope),
  );
  return { token, claims, access };
}

export { AuthTokenExpiredError, expiredToken } from './auth-errors';

async function withResolvedAccountStatus(
  env: Env,
  did: string,
  access: AuthAccessContext,
): Promise<AuthAccessContext> {
  const state = await getAccountState(env, did);
  const accountStatus: AuthAccountStatus = state?.tag ?? 'active';
  return withAccountStatus(access, accountStatus);
}
