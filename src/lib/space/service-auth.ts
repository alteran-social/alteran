import { randomStr, verifySignature } from '@atproto/crypto';
import { fromBase64, toBase64 } from '@atproto/lex-data';
import { type DidString, isValidDid } from '@atproto/syntax';
import type { Env } from '../../env';
import { ServerMisconfigured, XRPCError } from '../errors';
import { getRuntimeString, resolveSecret } from '../secrets';
import { resolveAtprotoSigningKey } from './did-resolution';
import { loadSigningKeypair } from './keys';
import { consumeReplayNonce } from './replay-nonce';

const SERVICE_AUTH_CLOCK_SKEW_SECONDS = 5;
const SERVICE_AUTH_MAX_LIFETIME_SECONDS = 300;
const DEFAULT_SERVICE_AUTH_TTL_SECONDS = 60;
const ALLOWED_SERVICE_AUTH_ALGS = new Set(['ES256K', 'ES256']);
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder();

export type VerifiedSpaceServiceAuth = {
  readonly iss: DidString;
  readonly aud: string;
  readonly lxm: string;
  readonly jti: string;
  readonly iat: number;
  readonly exp: number;
};

export type VerifySpaceServiceAuthOptions = {
  readonly expectedLxm: string;
  readonly acceptedAudiences: readonly string[] | ReadonlySet<string>;
  readonly signal?: AbortSignal;
  readonly fetchImplementation?: typeof fetch;
  readonly nowSeconds?: number;
  readonly resolveSigningKey?: (
    did: string,
    forceRefresh: boolean,
  ) => Promise<string | null>;
};

export type CreateSpaceServiceAuthOptions = {
  readonly audience: string;
  readonly lxm: string;
  readonly expiresInSeconds?: number;
  readonly issuerDid?: DidString;
};

export function spaceServiceAuthAudiences(
  did: DidString,
): readonly [DidString, `${DidString}#atproto_pds`] {
  return [did, `${did}#atproto_pds`];
}

function authError(code: string, message: string): XRPCError {
  return new XRPCError(code, message, 401);
}

function parseBearerJwt(request: Request): string {
  const authorization = request.headers.get('authorization');
  if (!authorization) {
    throw authError('MissingJwt', 'Missing authorization header');
  }
  const parts = authorization.trim().split(' ');
  if (parts.length !== 2 || parts[0]?.toLowerCase() !== 'bearer' || !parts[1]) {
    throw authError('BadJwt', 'Malformed bearer authorization header');
  }
  return parts[1];
}

function decodeBase64UrlJson(segment: string, label: string): Record<string, unknown> {
  try {
    const bytes = fromBase64(segment, 'base64url');
    const parsed: unknown = JSON.parse(UTF8_DECODER.decode(bytes));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('not an object');
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw authError('BadJwt', `Malformed JWT ${label}`);
  }
}

function isAcceptedAudience(
  audience: string,
  accepted: readonly string[] | ReadonlySet<string>,
): boolean {
  if (accepted instanceof Set) {
    return accepted.has(audience);
  }
  return Array.isArray(accepted) && accepted.includes(audience);
}

async function verifyKeySignature(
  didKey: string,
  alg: string,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    return await verifySignature(didKey, signingInput, signature, {
      jwtAlg: alg,
    });
  } catch {
    return false;
  }
}

export async function verifySpaceServiceAuth(
  environment: Env,
  request: Request,
  options: VerifySpaceServiceAuthOptions,
): Promise<VerifiedSpaceServiceAuth> {
  const token = parseBearerJwt(request);
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw authError('BadJwt', 'Malformed service auth JWT');
  }
  const [headerSegment, payloadSegment, signatureSegment] = parts;
  if (!headerSegment || !payloadSegment || !signatureSegment) {
    throw authError('BadJwt', 'Malformed service auth JWT');
  }

  const header = decodeBase64UrlJson(headerSegment, 'header');
  if (header.typ !== undefined && header.typ !== 'JWT') {
    throw authError('BadJwtType', `Invalid service auth typ: ${String(header.typ)}`);
  }
  if (typeof header.alg !== 'string' || !ALLOWED_SERVICE_AUTH_ALGS.has(header.alg)) {
    throw authError('BadJwtAlg', `Unsupported service auth alg: ${String(header.alg)}`);
  }

  const payload = decodeBase64UrlJson(payloadSegment, 'payload');
  const iss = payload.iss;
  if (typeof iss !== 'string' || !isValidDid(iss)) {
    throw authError('BadJwtIss', 'Service auth issuer must be a valid DID');
  }

  const aud = payload.aud;
  if (typeof aud !== 'string' || !isAcceptedAudience(aud, options.acceptedAudiences)) {
    throw authError('BadJwtAudience', 'Service auth audience mismatch');
  }

  const lxm = payload.lxm;
  if (typeof lxm !== 'string' || lxm !== options.expectedLxm) {
    throw authError('BadJwtLexiconMethod', 'Service auth lexicon method mismatch');
  }

  const jti = payload.jti;
  if (typeof jti !== 'string' || jti.trim().length === 0) {
    throw authError('BadJwt', 'Service auth token requires a non-empty jti');
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (
    typeof iat !== 'number' ||
    !Number.isFinite(iat) ||
    typeof exp !== 'number' ||
    !Number.isFinite(exp)
  ) {
    throw authError('BadJwt', 'Service auth token requires finite iat and exp');
  }
  if (exp <= iat || exp - iat > SERVICE_AUTH_MAX_LIFETIME_SECONDS) {
    throw authError('BadJwtLifetime', 'Service auth token lifetime is invalid');
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (iat > nowSeconds + SERVICE_AUTH_CLOCK_SKEW_SECONDS) {
    throw authError('BadJwtIat', 'Service auth token issued in the future');
  }
  if (nowSeconds - SERVICE_AUTH_CLOCK_SKEW_SECONDS >= exp) {
    throw authError('JwtExpired', 'Service auth token has expired');
  }

  let signatureBytes: Uint8Array;
  try {
    signatureBytes = fromBase64(signatureSegment, 'base64url');
  } catch {
    throw authError('BadJwtSignature', 'Malformed service auth signature');
  }
  const signingInputBytes = UTF8_ENCODER.encode(`${headerSegment}.${payloadSegment}`);

  const resolveKey = options.resolveSigningKey ??
    ((did: string, forceRefresh: boolean) =>
      resolveAtprotoSigningKey(did, {
        forceRefresh,
        signal: options.signal,
        environment,
        fetchImplementation: options.fetchImplementation,
      }));

  const cachedKey = await resolveKey(iss, false);
  let verified = cachedKey !== null &&
    (await verifyKeySignature(cachedKey, header.alg, signingInputBytes, signatureBytes));

  if (!verified) {
    const freshKey = await resolveKey(iss, true);
    if (freshKey !== null && freshKey !== cachedKey) {
      verified = await verifyKeySignature(
        freshKey,
        header.alg,
        signingInputBytes,
        signatureBytes,
      );
    }
  }

  if (!verified) {
    throw authError('BadJwtSignature', 'Invalid service auth signature');
  }

  // Consume replay nonce ONLY after cryptographic signature verification succeeds.
  // Keep the nonce well past exp + clock skew so pruning cannot reopen a replay window.
  const accepted = await consumeReplayNonce(
    environment,
    'space-service-auth',
    iss,
    jti,
    (exp + 2 * SERVICE_AUTH_CLOCK_SKEW_SECONDS) * 1000,
  );
  if (!accepted) {
    throw authError('JwtReplayed', 'Service auth token has already been used');
  }

  return {
    iss,
    aud,
    lxm,
    jti,
    iat,
    exp,
  };
}

function encodeBase64UrlJson(value: Readonly<Record<string, unknown>>): string {
  return toBase64(UTF8_ENCODER.encode(JSON.stringify(value)), 'base64url');
}

async function resolveConfiguredDid(environment: Env): Promise<DidString> {
  const rawDid =
    (await resolveSecret(environment.PDS_DID)) ??
    (await getRuntimeString(environment, 'PDS_DID', '')) ??
    '';
  const trimmed = rawDid.trim();
  if (!isValidDid(trimmed)) {
    throw new ServerMisconfigured('PDS_DID is not configured as a valid DID');
  }
  return trimmed;
}

export async function createSpaceServiceAuthHeader(
  environment: Env,
  options: CreateSpaceServiceAuthOptions,
): Promise<{ readonly authorization: string; readonly token: string }> {
  const expiresInSeconds = options.expiresInSeconds ?? DEFAULT_SERVICE_AUTH_TTL_SECONDS;
  if (
    !Number.isFinite(expiresInSeconds) ||
    expiresInSeconds <= 0 ||
    expiresInSeconds > SERVICE_AUTH_MAX_LIFETIME_SECONDS
  ) {
    throw new Error('Service auth expiresInSeconds must be between 1 and 300');
  }

  const keypair = await loadSigningKeypair(environment);
  if (keypair === null) {
    throw new ServerMisconfigured('REPO_SIGNING_KEY is required for service auth');
  }

  const iss = options.issuerDid ?? (await resolveConfiguredDid(environment));
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + Math.floor(expiresInSeconds);

  const header = {
    typ: 'JWT',
    alg: keypair.jwtAlg,
  };
  const payload = {
    iss,
    aud: options.audience,
    lxm: options.lxm,
    iat,
    exp,
    jti: randomStr(16, 'hex'),
  };

  const signingInput = `${encodeBase64UrlJson(header)}.${encodeBase64UrlJson(payload)}`;
  const signature = await keypair.sign(UTF8_ENCODER.encode(signingInput));
  const token = `${signingInput}.${toBase64(signature, 'base64url')}`;

  return {
    authorization: `Bearer ${token}`,
    token,
  };
}
