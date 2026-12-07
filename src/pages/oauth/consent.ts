import type { APIContext } from 'astro';
import type { Env } from '../../env';
import { deletePar, loadPar, saveCode, saveConsent, consumeConsent, type ParRecord } from '../../lib/oauth/store';
import {
  authenticateSingleUserPassword,
  checkConsentPasswordLockout,
  clearConsentPasswordFailures,
  isSameOriginPost,
  loginHintMatchesSingleUser,
  publicPdsOrigin,
  renderConsentPermissionItemHtml,
  renderUniversalSpaceWarningHtml,
  reserveConsentPasswordAttempt,
  redirectWithCode,
  redirectWithOAuthError,
} from '../../lib/oauth/consent';
import { renderConsentPage, type ConsentSignIn } from '../../lib/oauth/consent-page';
import {
  endBrowserSession,
  readBrowserSession,
  startBrowserSession,
  type SignedInAccount,
} from '../../lib/oauth/browser-session';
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

function consentContentSecurityPolicy(formActionSources: string): string {
  return `default-src 'none'; style-src 'unsafe-inline'; form-action ${formActionSources}; frame-ancestors 'none'`;
}

// Browsers apply `form-action` to the redirects that follow a form
// submission, so the consent form must also allow the client's redirect_uri
// or approving (and denying) is blocked after the code has been issued.
function redirectUriSource(redirectUri: string): string | null {
  try {
    const url = new URL(redirectUri);
    if (url.protocol === 'https:' || url.protocol === 'http:') return url.origin;
    return /^[a-z][a-z0-9+.-]*:$/.test(url.protocol) ? url.protocol : null;
  } catch {
    // PAR validated the redirect_uri; an unparsable one only loses the source.
    return null;
  }
}

function consentPageContentSecurityPolicy(redirectUri: string): string {
  const source = redirectUriSource(redirectUri);
  return consentContentSecurityPolicy(source ? `'self' ${source}` : "'self'");
}

const CONSENT_SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'X-Frame-Options': 'DENY',
  'Content-Security-Policy': consentContentSecurityPolicy("'self'"),
  // Not `no-referrer`: under that policy browsers send `Origin: null` with the
  // consent form's POST, which fails every same-origin check (ours and
  // Astro's). `same-origin` still keeps the referrer from the client.
  'Referrer-Policy': 'same-origin',
};

function withHeaders(response: Response, extra: Readonly<Record<string, string>>, cookie?: string | null): Response {
  const headers = new Headers(response.headers);
  for (const [headerName, headerValue] of Object.entries(extra)) {
    // The consent page sets its own CSP naming the client's redirect origin.
    if (!headers.has(headerName)) headers.set(headerName, headerValue);
  }
  if (cookie) headers.append('Set-Cookie', cookie);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonError(status: number, body: Record<string, string>): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function parseRequestUri(value: string | null): string | null {
  const prefix = 'urn:ietf:params:oauth:request_uri:';
  if (!value || !value.startsWith(prefix)) return null;
  const identifier = value.slice(prefix.length);
  return /^[A-Za-z0-9]+$/.test(identifier) ? identifier : null;
}

function promptValues(par: ParRecord): readonly string[] {
  return (par.prompt || '').split(' ').filter(Boolean);
}

// `prompt=login` asks for the password even on a remembered browser.
async function signedInAccount(env: Env, request: Request, par: ParRecord): Promise<SignedInAccount | null> {
  if (promptValues(par).includes('login')) return null;
  return readBrowserSession(env, request);
}

type ConsentPageInput = {
  readonly env: Env;
  readonly request: Request;
  readonly id: string;
  readonly requestUri: string;
  readonly par: ParRecord;
  readonly passwordError?: string;
};

async function renderConsentResponse(input: ConsentPageInput): Promise<Response> {
  const { env, request, id, requestUri, par } = input;
  const issuer = publicPdsOrigin(env, request);
  const configuredDid = (await getRuntimeString(env, 'PDS_DID', '')) ?? '';
  const configuredHandle = (await getRuntimeString(env, 'PDS_HANDLE', '')) ?? '';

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
  let clientName = isLoopbackClient ? 'A local app' : par.client_id;
  if (!isLoopbackClient) {
    try {
      const metadata = await resolveClientMetadata(env, par.client_id);
      if (metadata.client_name) clientName = metadata.client_name;
    } catch {
      // The PAR step already validated metadata; keep consent rendering available
      // if the client metadata endpoint is temporarily unavailable.
    }
  }

  const permissionItemsHtml = resolvedConsent.permissions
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

  const account = await signedInAccount(env, request, par);
  const signIn: ConsentSignIn = account
    ? { tag: 'signedIn', handle: account.handle }
    : { tag: 'passwordRequired', handle: configuredHandle, error: input.passwordError };

  const csrf = crypto.randomUUID().replace(/-/g, '');
  await saveConsent(env, id, csrf, Math.floor(Date.now() / 1000) + 300);

  const body = renderConsentPage({
    clientName,
    clientId: par.client_id,
    isLoopbackClient,
    permissionItemsHtml,
    universalSpaceWarningHtml: renderUniversalSpaceWarningHtml(resolvedConsent.hasUniversalSpaceWarning),
    scope: par.scope,
    requestUri,
    csrf,
    signIn,
  });

  return new Response(body, {
    status: input.passwordError ? 401 : 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': consentPageContentSecurityPolicy(par.redirect_uri),
    },
  });
}

export async function GET(context: APIContext): Promise<Response> {
  return withHeaders(await handleConsentGet(context), CONSENT_SECURITY_HEADERS);
}

async function handleConsentGet({ locals, request }: APIContext): Promise<Response> {
  const { env } = locals;
  const url = new URL(request.url);
  const requestUri = url.searchParams.get('request_uri');
  const id = parseRequestUri(requestUri);
  if (!id || !requestUri) {
    return new Response('Invalid OAuth request', { status: 400 });
  }
  const par = await loadPar(env, id);
  if (!par) {
    return new Response('OAuth request expired', { status: 400 });
  }
  const issuer = publicPdsOrigin(env, request);
  if (promptValues(par).includes('none')) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer);
  }
  if (!(await loginHintMatchesSingleUser(env, par.login_hint))) {
    await deletePar(env, id);
    return redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer, 'login_hint does not match this PDS account');
  }

  return renderConsentResponse({ env, request, id, requestUri, par });
}

type PostOutcome = { readonly response: Response; readonly cookie?: string | null };

export async function POST(context: APIContext): Promise<Response> {
  const { response, cookie } = await handleConsentPost(context);
  return withHeaders(response, CONSENT_SECURITY_HEADERS, cookie);
}

async function handleConsentPost({ locals, request }: APIContext): Promise<PostOutcome> {
  const { env } = locals;
  if (!isSameOriginPost(request)) {
    return { response: jsonError(403, { error: 'invalid_request', error_description: 'same-origin POST required' }) };
  }

  const form = new URLSearchParams(await request.text());
  const requestUri = form.get('request_uri');
  const id = parseRequestUri(requestUri);
  const csrf = form.get('csrf') || '';
  if (!id || !requestUri || !(await consumeConsent(env, id, csrf))) {
    return { response: jsonError(403, { error: 'invalid_request', error_description: 'invalid csrf' }) };
  }

  const issuer = publicPdsOrigin(env, request);
  const par = await loadPar(env, id);
  if (!par) {
    return { response: jsonError(400, { error: 'invalid_request_uri' }) };
  }

  if ((form.get('client_id') || '') !== par.client_id) {
    await deletePar(env, id);
    return { response: redirectWithOAuthError(par.redirect_uri, 'invalid_request', par.state, issuer, 'client_id mismatch') };
  }

  if (promptValues(par).includes('none')) {
    await deletePar(env, id);
    return { response: redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer) };
  }

  if (!(await loginHintMatchesSingleUser(env, par.login_hint))) {
    await deletePar(env, id);
    return { response: redirectWithOAuthError(par.redirect_uri, 'login_required', par.state, issuer, 'login_hint does not match this PDS account') };
  }

  const decision = form.get('decision') || '';
  if (decision === 'sign_out') {
    const cookie = await endBrowserSession(env, request);
    const consentUrl = new URL('/oauth/consent', issuer);
    consentUrl.searchParams.set('request_uri', requestUri);
    consentUrl.searchParams.set('client_id', par.client_id);
    return { response: new Response(null, { status: 303, headers: { Location: consentUrl.toString() } }), cookie };
  }

  if (decision !== 'allow') {
    await deletePar(env, id);
    return { response: redirectWithOAuthError(par.redirect_uri, 'access_denied', par.state, issuer) };
  }

  let account = await signedInAccount(env, request, par);
  let cookie: string | null = null;
  if (!account) {
    const password = form.get('password') || '';
    if (!password) {
      // The page was shown signed in but the session has since ended (expired,
      // signed out elsewhere, password changed): ask for the password without
      // spending a lockout attempt on a guess nobody made.
      return { response: await renderConsentResponse({ env, request, id, requestUri, par, passwordError: 'Enter your password to continue.' }) };
    }
    const lockout = await checkConsentPasswordLockout(env, request);
    if (lockout) return { response: lockout };
    const reservedAttempt = await reserveConsentPasswordAttempt(env, request);
    if (reservedAttempt) {
      await deletePar(env, id);
      return { response: reservedAttempt };
    }

    account = await authenticateSingleUserPassword(env, password);
    if (!account) {
      // Keep the request alive so a mistyped password costs a retry, not the
      // whole sign-in; the attempt above still counts towards the lockout.
      return { response: await renderConsentResponse({ env, request, id, requestUri, par, passwordError: 'That password is incorrect.' }) };
    }
    await clearConsentPasswordFailures(env, request);
    if (form.get('remember') === 'on') cookie = await startBrowserSession(env);
  }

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
  return { response: redirectWithCode(par.redirect_uri, code, par.state, issuer), cookie };
}
