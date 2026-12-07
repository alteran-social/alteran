import { describe, it, expect } from "bun:test";
import { makeEnv } from './helpers/env';
import { mockClientMetadata } from './helpers/oauth';
import { loadPar, savePar } from '../src/lib/oauth/store';
import { updateAccountPassword } from '../src/db/account';
import { hashPassword } from '../src/lib/password';
import { GET as consentGet, POST as consentPost } from '../src/pages/oauth/consent';

const clientId = 'https://client.example/metadata';
const origin = 'https://pds.example';

async function seedPar(env: any, id: string, overrides: Record<string, unknown> = {}) {
  await savePar(env, id, {
    client_id: clientId,
    redirect_uri: 'https://client.example/callback',
    code_challenge: 'challenge',
    code_challenge_method: 'S256',
    scope: 'atproto',
    state: 'state123',
    dpopJkt: 'jkt123',
    clientAuthMethod: 'none',
    clientAuthKeyId: null,
    createdAt: Math.floor(Date.now() / 1000),
    expiresAt: Math.floor(Date.now() / 1000) + 300,
    ...overrides,
  });
}

function requestUriFor(id: string): string {
  return `urn:ietf:params:oauth:request_uri:${id}`;
}

async function openConsent(env: any, id: string, cookie?: string) {
  const response = await consentGet({
    locals: { env },
    request: new Request(`${origin}/oauth/consent?request_uri=${encodeURIComponent(requestUriFor(id))}`, {
      headers: cookie ? { cookie } : {},
    }),
  } as any);
  const html = await response.text();
  return { response, html, csrf: html.match(/name="csrf" value="([^"]+)"/)?.[1] ?? '' };
}

async function submitConsent(env: any, id: string, csrf: string, fields: Record<string, string>, cookie?: string) {
  return consentPost({
    locals: { env },
    request: new Request(`${origin}/oauth/consent`, {
      method: 'POST',
      headers: {
        origin,
        'content-type': 'application/x-www-form-urlencoded',
        ...(cookie ? { cookie } : {}),
      },
      body: new URLSearchParams({ request_uri: requestUriFor(id), client_id: clientId, csrf, ...fields }).toString(),
    }),
  } as any);
}

function sessionCookie(response: Response): string {
  const header = response.headers.get('set-cookie') ?? '';
  return header.split(';')[0] ?? '';
}

async function signIn(env: any): Promise<string> {
  await seedPar(env, 'first');
  const { csrf } = await openConsent(env, 'first');
  const response = await submitConsent(env, 'first', csrf, { decision: 'allow', password: 'pwd', remember: 'on' });
  expect(response.status).toBe(302);
  return sessionCookie(response);
}

function issuedCode(response: Response): string | null {
  return new URL(response.headers.get('location') ?? '').searchParams.get('code');
}

describe('OAuth consent browser session', () => {
  it('remembers a browser so the next approval needs no password', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      const cookie = await signIn(env);
      expect(cookie).toMatch(/^__Host-alteran-session=[A-Za-z0-9_-]{43}$/);

      await seedPar(env, 'second');
      const page = await openConsent(env, 'second', cookie);
      expect(page.html).toContain('Signed in as');
      expect(page.html).not.toContain('name="password"');

      const approved = await submitConsent(env, 'second', page.csrf, { decision: 'allow' }, cookie);
      expect(approved.status).toBe(302);
      expect(issuedCode(approved)?.length ?? 0).toBeGreaterThan(8);
    } finally {
      restore();
    }
  });

  it('sets a host-only, HttpOnly, Secure cookie and none when not asked to remember', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      await seedPar(env, 'remembered');
      const remembered = await openConsent(env, 'remembered');
      const withCookie = await submitConsent(env, 'remembered', remembered.csrf, { decision: 'allow', password: 'pwd', remember: 'on' });
      const header = withCookie.headers.get('set-cookie') ?? '';
      expect(header).toContain('Path=/');
      expect(header).toContain('HttpOnly');
      expect(header).toContain('Secure');
      expect(header).toContain('SameSite=Lax');

      await seedPar(env, 'forgotten');
      const forgotten = await openConsent(env, 'forgotten');
      const withoutCookie = await submitConsent(env, 'forgotten', forgotten.csrf, { decision: 'allow', password: 'pwd' });
      expect(withoutCookie.status).toBe(302);
      expect(withoutCookie.headers.get('set-cookie')).toBeNull();
    } finally {
      restore();
    }
  });

  it('asks for the password again when the client sends prompt=login', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      const cookie = await signIn(env);
      await seedPar(env, 'login', { prompt: 'login' });
      const page = await openConsent(env, 'login', cookie);
      expect(page.html).toContain('name="password"');

      const withoutPassword = await submitConsent(env, 'login', page.csrf, { decision: 'allow' }, cookie);
      expect(withoutPassword.status).toBe(401);
    } finally {
      restore();
    }
  });

  it('ends remembered sessions when the password changes', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      const cookie = await signIn(env);
      await updateAccountPassword(env, 'did:example:test', await hashPassword('new-password'));

      await seedPar(env, 'afterchange');
      const page = await openConsent(env, 'afterchange', cookie);
      expect(page.html).toContain('name="password"');
    } finally {
      restore();
    }
  });

  it('signs out without abandoning the authorization request', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      const cookie = await signIn(env);
      await seedPar(env, 'signout');
      const page = await openConsent(env, 'signout', cookie);

      const signedOut = await submitConsent(env, 'signout', page.csrf, { decision: 'sign_out' }, cookie);
      expect(signedOut.status).toBe(303);
      expect(signedOut.headers.get('set-cookie')).toContain('Max-Age=0');
      const location = new URL(signedOut.headers.get('location') ?? '');
      expect(location.pathname).toBe('/oauth/consent');
      expect(location.searchParams.get('request_uri')).toBe(requestUriFor('signout'));
      expect(await loadPar(env, 'signout')).not.toBeNull();

      const again = await openConsent(env, 'signout', cookie);
      expect(again.html).toContain('name="password"');
    } finally {
      restore();
    }
  });

  it('keeps the request alive after a mistyped password', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      await seedPar(env, 'typo');
      const first = await openConsent(env, 'typo');
      const wrong = await submitConsent(env, 'typo', first.csrf, { decision: 'allow', password: 'wrong' });
      expect(wrong.status).toBe(401);
      const retryCsrf = (await wrong.text()).match(/name="csrf" value="([^"]+)"/)?.[1] ?? '';
      expect(await loadPar(env, 'typo')).not.toBeNull();

      const right = await submitConsent(env, 'typo', retryCsrf, { decision: 'allow', password: 'pwd' });
      expect(right.status).toBe(302);
      expect(issuedCode(right)?.length ?? 0).toBeGreaterThan(8);
    } finally {
      restore();
    }
  });

  it('ignores a forged session cookie', async () => {
    const restore = mockClientMetadata(clientId);
    try {
      const env = await makeEnv();
      await seedPar(env, 'forged');
      const forged = `__Host-alteran-session=${'A'.repeat(43)}`;
      const page = await openConsent(env, 'forged', forged);
      expect(page.html).toContain('name="password"');
      const response = await submitConsent(env, 'forged', page.csrf, { decision: 'allow' }, forged);
      expect(response.status).toBe(401);
    } finally {
      restore();
    }
  });
});
