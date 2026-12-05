import type { APIContext } from 'astro';
import { deletePar, loadPar, saveCode, saveConsent, consumeConsent } from '../../lib/oauth/store';
import {
  authenticateSingleUserPassword,
  checkConsentPasswordLockout,
  clearConsentPasswordFailures,
  htmlEscape,
  isSameOriginPost,
  loginHintMatchesSingleUser,
  publicPdsOrigin,
  renderConsentPermissionItemHtml,
  renderUniversalSpaceWarningHtml,
  reserveConsentPasswordAttempt,
  redirectWithCode,
  redirectWithOAuthError,
} from '../../lib/oauth/consent';
import { resolveClientMetadata } from '../../lib/oauth/clients';
import {
  describeConsentPermission,
  resolveConsentPermissions,
  type ResolvedConsentPermissions,
} from '../../lib/oauth/consent-scopes';
import { isLexiconResolutionError } from '../../lib/oauth/lexicon-resolver';
import { isLoopbackClientId } from '../../lib/oauth/loopback-client';
import { getRuntimeString } from '../../lib/secrets';

export const prerender = false;

const CONSENT_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy':
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
  'Referrer-Policy': 'no-referrer',
};

function withConsentSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [headerName, headerValue] of Object.entries(CONSENT_SECURITY_HEADERS)) {
    headers.set(headerName, headerValue);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function parseRequestUri(value: string | null): string | null {
  const prefix = 'urn:ietf:params:oauth:request_uri:';
  if (!value || !value.startsWith(prefix)) return null;
  const identifier = value.slice(prefix.length);
  return /^[A-Za-z0-9]+$/.test(identifier) ? identifier : null;
}

export async function GET(context: APIContext): Promise<Response> {
  return withConsentSecurityHeaders(await handleConsentGet(context));
}

async function handleConsentGet({ locals, request }: APIContext): Promise<Response> {
  const { env } = locals;
  const url = new URL(request.url);
  const request_uri = url.searchParams.get('request_uri');
  const id = parseRequestUri(request_uri);
  if (!id) {
    return new Response('Invalid OAuth request', { status: 400 });
  }
  const par = await loadPar(env, id);
  if (!par) {
    return new Response('OAuth request expired', { status: 400 });
  }
  const issuer = publicPdsOrigin(env, request);
  if ((par.prompt || '').split(' ').filter(Boolean).includes('none')) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer);
  }
  if (!(await loginHintMatchesSingleUser(env, par.login_hint))) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer, 'login_hint does not match this PDS account');
  }

  const configuredDid = (await getRuntimeString(env, 'PDS_DID', '')) ?? '';
  let resolvedConsent: ResolvedConsentPermissions;
  try {
    resolvedConsent = await resolveConsentPermissions(env, par.scope, {
      acceptLanguage: request.headers.get('accept-language'),
      userDid: configuredDid || undefined,
      signal: request.signal,
    });
  } catch (error) {
    if (isLexiconResolutionError(error)) {
      await deletePar(env, id);
      return redirectWithOAuthError(par.redirect_uri, 'invalid_scope', par.state, issuer, error.message);
    }
    throw error;
  }

  // A loopback client_id is self-declared: any local program can present it,
  // so it gets a fixed name and nothing it supplies is used as one.
  const isLoopbackClient = isLoopbackClientId(par.client_id);
  let clientName = isLoopbackClient ? 'Local development client' : par.client_id;
  if (!isLoopbackClient) {
    try {
      const metadata = await resolveClientMetadata(env, par.client_id);
      if (metadata.client_name) clientName = metadata.client_name;
    } catch {
      // The PAR step already validated metadata; keep consent rendering available
      // if the client metadata endpoint is temporarily unavailable.
    }
  }

  const permissionItems = resolvedConsent.permissions
    .map((permission) => {
      const description = describeConsentPermission(permission);
      if (permission.tag !== 'space') {
        return renderConsentPermissionItemHtml(description);
      }
      return renderConsentPermissionItemHtml(description, {
        warnings: permission.warnings,
        authorityDid: permission.authorityDisplay.tag === 'did'
          ? permission.authorityDisplay.did
          : undefined,
        authorityHandle: permission.authorityDisplay.tag === 'did'
          ? permission.authorityDisplay.handle
          : undefined,
        permissionSetTitle: permission.fromPermissionSet?.title,
      });
    })
    .join('\n    ');
  const universalSpaceWarning = renderUniversalSpaceWarningHtml(
    resolvedConsent.hasUniversalSpaceWarning,
  );
  const unverifiedClientNotice = isLoopbackClient
    ? '<p class="warning">This is a local development client running on your own computer. Its identity cannot be verified, so only continue if you started this sign-in yourself.</p>'
    : '';

  const csrf = crypto.randomUUID().replace(/-/g, '');
  await saveConsent(env, id, csrf, Math.floor(Date.now() / 1000) + 300);

  const body = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize ${htmlEscape(clientName)}</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 38rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.5; }
    label, input, button { display: block; width: 100%; box-sizing: border-box; }
    input { margin: .4rem 0 1rem; padding: .7rem; }
    button { margin-top: .75rem; padding: .75rem; }
    code { overflow-wrap: anywhere; }
    .scope { color: #555; font-size: .85rem; }
    .warning { border-left: .25rem solid #b45309; padding: .5rem .75rem; background: #fef3c7; color: #1f2937; margin: .75rem 0; }
    .warning-danger { border-left-color: #b91c1c; background: #fee2e2; color: #7f1d1d; }
    .badge { display: inline-block; font-size: .75rem; font-weight: 600; padding: .1rem .4rem; border-radius: .25rem; margin-left: .35rem; }
    .badge-warning { background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; }
    .badge-danger { background: #fee2e2; color: #991b1b; border: 1px solid #ef4444; }
    .authority-meta, .permission-set-meta { display: block; font-size: .85rem; color: #4b5563; margin-top: .15rem; }
    .unverified-handle { font-weight: 600; color: #b45309; }
  </style>
</head>
<body>
  <h1>Authorize ${htmlEscape(clientName)}</h1>
  ${unverifiedClientNotice}
  ${universalSpaceWarning}
  <p>${htmlEscape(clientName)} (<code>${htmlEscape(par.client_id)}</code>) is asking for permission to:</p>
  <ul>
    ${permissionItems}
  </ul>
  <p class="scope">Requested scope: <code>${htmlEscape(par.scope)}</code></p>
  <form method="post" action="/oauth/consent">
    <input type="hidden" name="request_uri" value="${htmlEscape(request_uri ?? '')}" />
    <input type="hidden" name="client_id" value="${htmlEscape(par.client_id)}" />
    <input type="hidden" name="csrf" value="${csrf}" />
    <label>Password<input name="password" type="password" autocomplete="current-password" required /></label>
    <button name="decision" value="allow" type="submit">Allow</button>
    <button name="decision" value="deny" type="submit" formnovalidate>Deny</button>
  </form>
</body>
</html>`;

  return new Response(body, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

export async function POST(context: APIContext): Promise<Response> {
  return withConsentSecurityHeaders(await handleConsentPost(context));
}

async function handleConsentPost({ locals, request }: APIContext): Promise<Response> {
  const { env } = locals;
  if (!isSameOriginPost(request)) {
    return new Response(JSON.stringify({ error: 'invalid_request', error_description: 'same-origin POST required' }), {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const form = new URLSearchParams(await request.text());
  const request_uri = form.get('request_uri');
  const id = parseRequestUri(request_uri);
  const csrf = form.get('csrf') || '';
  if (!id || !(await consumeConsent(env, id, csrf))) {
    return new Response(JSON.stringify({ error: 'invalid_request', error_description: 'invalid csrf' }), {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const issuer = publicPdsOrigin(env, request);
  const par = await loadPar(env, id);
  if (!par) {
    return new Response(JSON.stringify({ error: 'invalid_request_uri' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  if ((form.get('client_id') || '') !== par.client_id) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'invalid_request', par.state, issuer, 'client_id mismatch');
  }

  if ((par.prompt || '').split(' ').filter(Boolean).includes('none')) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer);
  }

  if (!(await loginHintMatchesSingleUser(env, par.login_hint))) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer, 'login_hint does not match this PDS account');
  }

  const decision = form.get('decision') || '';
  if (decision !== 'allow') {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'access_denied', par.state, issuer);
  }

  const lockout = await checkConsentPasswordLockout(env, request);
  if (lockout) return lockout;
  const reservedAttempt = await reserveConsentPasswordAttempt(env, request);
  if (reservedAttempt) {
    await deletePar(env, id);
    return reservedAttempt;
  }

  const account = await authenticateSingleUserPassword(env, form.get('password') || '');
  if (!account) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'access_denied', par.state, issuer, 'invalid credentials');
  }
  await clearConsentPasswordFailures(env, request);

  const code = crypto.randomUUID().replace(/-/g, '');
  const now = Math.floor(Date.now() / 1000);
  await saveCode(env, code, {
    code,
    client_id: par.client_id,
    redirect_uri: par.redirect_uri,
    code_challenge: par.code_challenge,
    scope: par.scope,
    dpopJkt: par.dpopJkt,
    clientAuthMethod: par.clientAuthMethod,
    clientAuthKeyId: par.clientAuthKeyId ?? null,
    did: account.did,
    createdAt: now,
    expiresAt: now + 300,
  });
  await deletePar(env, id);
  return redirectWithCode(par.redirect_uri, code, par.state, issuer);
}
