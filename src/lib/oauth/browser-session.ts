import type { Env } from '../../env';
import { getAccountByIdentifier, getSecret, setSecret } from '../../db/account';
import { getRuntimeString } from '../secrets';

// Remembers that the account holder signed in on this browser, so approving
// another OAuth client asks for a decision rather than the password again.
// The cookie carries a random token; only its SHA-256 is stored, so a leaked
// database row cannot be replayed as a cookie.

const COOKIE_NAME = '__Host-alteran-session';
const KEY_PREFIX = 'oauth:browser-session:';
const LIFETIME_SECONDS = 30 * 24 * 60 * 60;

export type SignedInAccount = {
  readonly did: string;
  readonly handle: string;
};

type BrowserSessionRecord = {
  readonly did: string;
  // A hash of the account's password hash at sign-in: changing the password
  // changes it, which ends every remembered session without a sweep.
  readonly passwordFingerprint: string;
  // Named `exp` so cleanupExpiredOAuthReplaySecrets sweeps expired records.
  readonly exp: number;
};

async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function sessionTokenFromRequest(request: Request): string | null {
  const header = request.headers.get('cookie');
  if (!header) return null;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1) continue;
    if (part.slice(0, separator).trim() !== COOKIE_NAME) continue;
    const value = part.slice(separator + 1).trim();
    return /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
  }
  return null;
}

function parseRecord(raw: string | null): BrowserSessionRecord | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null) return null;
    const { did, passwordFingerprint, exp } = parsed as Record<string, unknown>;
    if (typeof did !== 'string' || typeof passwordFingerprint !== 'string' || typeof exp !== 'number') {
      return null;
    }
    return { did, passwordFingerprint, exp };
  } catch {
    // An unreadable record is treated as no session: the user signs in again.
    return null;
  }
}

async function currentAccount(env: Env): Promise<{ readonly account: SignedInAccount; readonly passwordScrypt: string } | null> {
  const did = await getRuntimeString(env, 'PDS_DID', '');
  if (!did) return null;
  const row = await getAccountByIdentifier(env, did);
  if (!row || row.did !== did || !row.passwordScrypt) return null;
  return { account: { did: row.did, handle: row.handle }, passwordScrypt: row.passwordScrypt };
}

// Only a top-level page load may use the remembered session. Browsers set
// these headers themselves and scripts cannot, so a script running on the same
// origin cannot fetch the consent page for its CSRF token and approve a
// client without the password; the page also refuses to be framed.
function isDocumentNavigation(request: Request): boolean {
  return request.headers.get('sec-fetch-mode') === 'navigate'
    && request.headers.get('sec-fetch-dest') === 'document';
}

export async function readBrowserSession(env: Env, request: Request): Promise<SignedInAccount | null> {
  if (!isDocumentNavigation(request)) return null;
  const token = sessionTokenFromRequest(request);
  if (!token) return null;
  const record = parseRecord(await getSecret(env, KEY_PREFIX + (await sha256Hex(token))));
  if (!record || record.exp <= Math.floor(Date.now() / 1000)) return null;
  const current = await currentAccount(env);
  if (!current || current.account.did !== record.did) return null;
  if ((await sha256Hex(current.passwordScrypt)) !== record.passwordFingerprint) return null;
  return current.account;
}

/** Returns the Set-Cookie header value that remembers this browser. */
export async function startBrowserSession(env: Env): Promise<string | null> {
  const current = await currentAccount(env);
  if (!current) return null;
  const token = randomToken();
  const record: BrowserSessionRecord = {
    did: current.account.did,
    passwordFingerprint: await sha256Hex(current.passwordScrypt),
    exp: Math.floor(Date.now() / 1000) + LIFETIME_SECONDS,
  };
  await setSecret(env, KEY_PREFIX + (await sha256Hex(token)), JSON.stringify(record));
  return `${COOKIE_NAME}=${token}; Path=/; Max-Age=${LIFETIME_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}

/** Forgets this browser and returns the Set-Cookie header value that clears it. */
export async function endBrowserSession(env: Env, request: Request): Promise<string> {
  const token = sessionTokenFromRequest(request);
  if (token) {
    await env.ALTERAN_DB.prepare('DELETE FROM secret WHERE key = ?')
      .bind(KEY_PREFIX + (await sha256Hex(token)))
      .run();
  }
  return `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}
