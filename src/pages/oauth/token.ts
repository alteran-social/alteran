import type { APIContext } from 'astro';
import { errorMessage } from '../../lib/errors';
import { consumeDpopVerificationJti, verifyDpop, dpopErrorResponse, getAuthzNonce, sha256b64url } from '../../lib/oauth/dpop';
import { DpopNonceError } from '../../lib/oauth/dpop-errors';
import { publicPdsOrigin } from '../../lib/oauth/consent';
import { consumeCode } from '../../lib/oauth/store';
import { issueSessionTokens, verifyRefreshToken, verifyAccessToken } from '../../lib/session-tokens';
import { requireStoredClientAuthentication } from '../../lib/oauth/clients';
import { oauthSessionExpiresAt } from '../../lib/oauth/session-lifetime';
import {
  createOAuthSession,
  getOAuthSession,
  getRefreshToken,
  markOAuthRefreshUsed,
  revokeOAuthSession,
  storeRefreshToken,
  updateOAuthSessionCurrent,
} from '../../db/account';
import {
  logOauth,
  summarizeTokenForm,
  type OauthTokenFormSummary,
  type OauthTokenStage,
} from '../../lib/oauth/observability';
import { isLexiconResolutionError } from '../../lib/oauth/lexicon-resolver';
import { materializeTokenScope } from '../../lib/oauth/token-scope';

export const prerender = false;

export async function POST({ locals, request }: APIContext) {
  const { env } = locals;
  const requestId = (locals as { requestId?: string }).requestId ?? null;

  let formSummary: OauthTokenFormSummary | null = null;
  let clientId: string | null = null;

  const log = (
    stage: OauthTokenStage,
    extra: { error?: unknown; outcome?: 'ok' | 'error' } = {},
  ) =>
    logOauth(request, {
      endpoint: 'token',
      stage,
      outcome: extra.outcome ?? (extra.error !== undefined ? 'error' : 'ok'),
      requestId,
      error: extra.error,
      clientId,
      form: formSummary as Record<string, unknown> | null,
    });

  const fail = (stage: OauthTokenStage, code: string, desc: string, status = 400): Response => {
    log(stage, { error: new Error(desc) });
    return jsonError(code, desc, status);
  };

  try {
    const ver = await verifyDpop(env, request, { consumeJti: false, requireNonce: false });
    const form = new URLSearchParams(await request.text());
    formSummary = summarizeTokenForm(form);
    clientId = form.get('client_id') || null;
    const grant_type = form.get('grant_type') || '';
    const issuer = publicPdsOrigin(env, request);

    if (grant_type === 'authorization_code') {
      const code = form.get('code') || '';
      const client_id = form.get('client_id') || '';
      const redirect_uri = form.get('redirect_uri') || '';
      const code_verifier = form.get('code_verifier') || '';
      if (!code || !client_id || !redirect_uri || !code_verifier) {
        return fail('auth_code', 'invalid_request', 'Missing parameters');
      }

      const rec = await consumeCode(env, code);
      if (!rec) return fail('auth_code', 'invalid_grant', 'Invalid or used code');
      if (rec.client_id !== client_id) return fail('auth_code', 'invalid_grant', 'client_id mismatch');
      if (rec.redirect_uri !== redirect_uri) return fail('auth_code', 'invalid_grant', 'redirect_uri mismatch');

      const expected = await sha256b64url(code_verifier);
      if (expected !== rec.code_challenge) return fail('auth_code', 'invalid_grant', 'PKCE verification failed');
      if (ver.jkt !== rec.dpopJkt) return fail('auth_code', 'invalid_dpop', 'DPoP key mismatch');

      try {
        await requireStoredClientAuthentication(env, client_id, issuer, form, {
          method: rec.clientAuthMethod,
          keyId: rec.clientAuthKeyId ?? null,
        });
      } catch (error) {
        const wrapped = new Error(`Client authentication failed: ${errorMessage(error) ?? error}`);
        log('client_auth', { error: wrapped });
        throw wrapped;
      }

      let expandedScope: string;
      try {
        expandedScope = await materializeTokenScope(env, rec.scope, rec.did, {
          signal: request.signal,
        });
      } catch (error) {
        if (isLexiconResolutionError(error)) {
          return fail('session_issue', 'invalid_request', error.message, 400);
        }
        throw error;
      }

      await consumeDpopVerificationJti(env, ver);

      const sessionId = crypto.randomUUID().replace(/-/g, '');
      const accessJti = crypto.randomUUID().replace(/-/g, '');
      const { accessJwt, refreshJwt, accessPayload, refreshPayload, refreshExpiry } = await issueSessionTokens(env, rec.did, {
        accessScope: expandedScope,
        clientId: rec.client_id,
        dpopJkt: rec.dpopJkt,
        oauthSessionId: sessionId,
        accessJti,
      });

      const sessionExpiresAt = oauthSessionExpiresAt(rec.clientAuthMethod, refreshExpiry, {
        tag: 'created',
        now: Math.floor(Date.now() / 1000),
      });
      // Persist the raw granted scope (keeping include: and bare space: scopes)
      // so dynamic lexicon declaration updates apply on future refreshes.
      await createOAuthSession(env, {
        id: sessionId,
        did: rec.did,
        clientId: rec.client_id,
        clientAuthMethod: rec.clientAuthMethod,
        clientAuthKeyId: rec.clientAuthKeyId ?? null,
        dpopJkt: rec.dpopJkt,
        scope: rec.scope,
        currentRefreshTokenId: refreshPayload.jti,
        accessJti: String(accessPayload.jti),
        expiresAt: sessionExpiresAt,
      });
      await storeRefreshToken(env, {
        id: refreshPayload.jti,
        did: rec.did,
        expiresAt: sessionExpiresAt,
        appPasswordName: null,
        tokenKind: 'oauth',
        oauthSessionId: sessionId,
        clientId: rec.client_id,
        clientAuthMethod: rec.clientAuthMethod,
        clientAuthKeyId: rec.clientAuthKeyId ?? null,
        dpopJkt: rec.dpopJkt,
        oauthScope: rec.scope,
        accessJti: String(accessPayload.jti),
      });

      const expires_in = accessExpiresIn(accessPayload);
      log('success', { outcome: 'ok' });
      return tokenResponse({
        access_token: accessJwt,
        token_type: 'DPoP',
        expires_in,
        refresh_token: refreshJwt,
        scope: expandedScope,
        sub: rec.did,
      }, await getAuthzNonce(env));
    }

    if (grant_type === 'refresh_token') {
      const refresh_token = form.get('refresh_token') || '';
      const client_id = form.get('client_id') || '';
      if (!refresh_token || !client_id) {
        return fail('refresh_token', 'invalid_request', 'Missing refresh_token or client_id');
      }

      const verification = await verifyRefreshToken(env, refresh_token).catch(() => null);
      if (!verification || !verification.decoded) return fail('refresh_token', 'invalid_grant', 'Invalid refresh token');
      const nowSec = Math.floor(Date.now() / 1000);
      if (verification.decoded.exp <= nowSec) return fail('refresh_token', 'invalid_grant', 'Expired refresh token');

      const stored = await getRefreshToken(env, verification.decoded.jti);
      if (!stored || stored.tokenKind !== 'oauth' || !stored.oauthSessionId) {
        return fail('refresh_token', 'invalid_grant', 'Refresh token revoked');
      }
      const session = await getOAuthSession(env, stored.oauthSessionId);
      if (!session || session.revokedAt || session.expiresAt <= nowSec) {
        return fail('refresh_token', 'invalid_grant', 'OAuth session revoked');
      }

      if (stored.revokedAt || stored.nextId || stored.id !== session.currentRefreshTokenId) {
        await revokeOAuthSession(env, session.id, nowSec);
        return fail('refresh_token', 'invalid_grant', 'Refresh token replayed');
      }
      if (stored.expiresAt <= nowSec) return fail('refresh_token', 'invalid_grant', 'Expired refresh token');
      if (stored.did !== verification.decoded.sub || stored.did !== session.did) {
        await revokeOAuthSession(env, session.id, nowSec);
        return fail('refresh_token', 'invalid_grant', 'Subject mismatch');
      }
      if (client_id !== session.clientId) return fail('refresh_token', 'invalid_grant', 'client_id mismatch');
      if (ver.jkt !== session.dpopJkt) return fail('refresh_token', 'invalid_dpop', 'DPoP key mismatch');

      try {
        await requireStoredClientAuthentication(env, client_id, issuer, form, {
          method: session.clientAuthMethod,
          keyId: session.clientAuthKeyId,
        });
      } catch (error) {
        const wrapped = new Error(`Client authentication failed: ${errorMessage(error) ?? error}`);
        log('client_auth', { error: wrapped });
        throw wrapped;
      }

      let expandedScope: string;
      try {
        expandedScope = await materializeTokenScope(env, session.scope, session.did, {
          signal: request.signal,
        });
      } catch (error) {
        if (isLexiconResolutionError(error)) {
          return fail('session_issue', 'server_error', error.message, 500);
        }
        throw error;
      }

      await consumeDpopVerificationJti(env, ver);

      const accessJti = crypto.randomUUID().replace(/-/g, '');
      const { accessJwt, refreshJwt, accessPayload, refreshPayload, refreshExpiry } = await issueSessionTokens(env, session.did, {
        accessScope: expandedScope,
        clientId: session.clientId,
        dpopJkt: session.dpopJkt,
        oauthSessionId: session.id,
        accessJti,
      });
      const sessionExpiresAt = oauthSessionExpiresAt(session.clientAuthMethod, refreshExpiry, {
        tag: 'refreshed',
        currentExpiresAt: session.expiresAt,
      });
      const clientAuthMethod = session.clientAuthMethod === 'private_key_jwt'
        ? 'private_key_jwt'
        : 'none';
      await storeRefreshToken(env, {
        id: refreshPayload.jti,
        did: session.did,
        expiresAt: sessionExpiresAt,
        appPasswordName: null,
        tokenKind: 'oauth',
        oauthSessionId: session.id,
        clientId: session.clientId,
        clientAuthMethod,
        clientAuthKeyId: session.clientAuthKeyId,
        dpopJkt: session.dpopJkt,
        oauthScope: session.scope,
        accessJti: String(accessPayload.jti),
      });
      try {
        await markOAuthRefreshUsed(env, stored.id, refreshPayload.jti, nowSec);
        await updateOAuthSessionCurrent(env, session.id, {
          currentRefreshTokenId: refreshPayload.jti,
          previousRefreshTokenId: stored.id,
          accessJti: String(accessPayload.jti),
          expiresAt: sessionExpiresAt,
          now: nowSec,
        });
      } catch {
        await revokeOAuthSession(env, session.id, nowSec);
        return fail('refresh_token', 'invalid_grant', 'Refresh token replayed');
      }

      log('success', { outcome: 'ok' });
      return tokenResponse({
        access_token: accessJwt,
        token_type: 'DPoP',
        expires_in: accessExpiresIn(accessPayload),
        refresh_token: refreshJwt,
        scope: expandedScope,
        sub: session.did,
      }, await getAuthzNonce(env));
    }

    return fail('unsupported_grant', 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
  } catch (e) {
    if (e instanceof DpopNonceError) {
      log('dpop', { error: e });
      return dpopErrorResponse(env, e);
    }
    log('outer', { error: e });
    return jsonError('invalid_request', errorMessage(e) ?? 'Unknown error');
  }
}

function accessExpiresIn(payload: Awaited<ReturnType<typeof verifyAccessToken>> | Record<string, unknown>): number {
  const now = Math.floor(Date.now() / 1000);
  return typeof payload.exp === 'number' ? Math.max(0, payload.exp - now) : 7200;
}

function tokenResponse(body: Record<string, unknown>, nonce: string): Response {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  headers.set('DPoP-Nonce', nonce);
  return new Response(JSON.stringify(body), { status: 200, headers });
}

function jsonError(code: string, desc?: string, status = 400): Response {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  return new Response(JSON.stringify({ error: code, error_description: desc }), { status, headers });
}
