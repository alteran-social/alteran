import { Secp256k1Keypair, formatMultikey } from '@atproto/crypto';
import { toBase64 } from '@atproto/lex-data';
import {
  type DidString,
  SpaceRef,
  type SpaceRefString,
} from '@atproto/syntax';
import type { ExecutionContext } from '@cloudflare/workers-types';
import { setAccountState } from '../../src/db/dal';
import type { Env } from '../../src/env';
import { resetDidCacheForTests } from '../../src/lib/space/did-resolution';
import { resetSafeClientCachesForTests } from '../../src/lib/space/safe-client';
import { makeEnv } from './env';

export const AUTHORITY_KEY_HEX =
  '8b5e3d226b44c4c88fbd3d4529f6283fb2b20f6deee8a0b34e7f0a9b12d3e4f1';
export const WRITER_KEY_HEX =
  '3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b';
export const AUTHORITY_DID = 'did:plc:ewvi7nxzyoun6zhxrhs64oiz' as DidString;
export const WRITER_DID = 'did:plc:z72i7hdynmk6r22z27h6tvur' as DidString;
export const REMOTE_AUTHORITY_DID =
  'did:plc:uqzpqmrjnptsxezjx4xuh2mn' as DidString;
export const LOCAL_SPACE_URI =
  `at:space/${AUTHORITY_DID}/com.example.forum/general` as SpaceRefString;
export const REMOTE_SPACE_URI =
  `at:space/${REMOTE_AUTHORITY_DID}/com.example.forum/remote` as SpaceRefString;
export const SYNCER_ORIGIN = 'https://syncer.public-host.org';
export const REMOTE_HOST_ORIGIN = 'https://remote-pds.public-host.org';

export function makeDigest(fill: number): Uint8Array {
  return new Uint8Array(32).fill(fill);
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

export function createCapturingExecutionContext(): {
  readonly executionContext: ExecutionContext;
  readonly flush: () => Promise<void>;
} {
  const pending: Promise<unknown>[] = [];
  const executionContext = {
    waitUntil(promise: Promise<unknown>): void {
      pending.push(promise);
    },
    passThroughOnException(): void {},
  } as unknown as ExecutionContext;
  return {
    executionContext,
    async flush(): Promise<void> {
      while (pending.length > 0) {
        const batch = pending.splice(0, pending.length);
        await Promise.all(batch);
      }
    },
  };
}

export async function createNotificationTestEnv(): Promise<Env> {
  resetDidCacheForTests();
  resetSafeClientCachesForTests();
  const environment = await makeEnv({
    PDS_DID: AUTHORITY_DID,
    PDS_HANDLE: 'alice.myhost.org',
    PDS_HOSTNAME: 'pds.myhost.org',
    REPO_SIGNING_KEY: AUTHORITY_KEY_HEX,
  });
  await setAccountState(environment, AUTHORITY_DID, { tag: 'active' });
  return environment;
}

export async function seedActiveMemberspace(
  environment: Env,
  spaceUri: SpaceRefString,
  members: readonly { readonly did: DidString; readonly read: boolean; readonly write: boolean }[] = [],
  options?: { readonly publicWrite?: boolean },
): Promise<void> {
  const parsed = SpaceRef.parse(spaceUri);
  const policyJson = JSON.stringify({
    $type: 'com.atproto.memberspace.policy',
    publicWrite: options?.publicWrite ?? false,
  });
  await environment.ALTERAN_DB.batch([
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space (uri, type, space_rev, created_at, deleted_at)
       VALUES (?, ?, NULL, ?, NULL)
       ON CONFLICT(uri) DO UPDATE SET deleted_at = NULL`,
    ).bind(spaceUri, parsed.spaceType, new Date().toISOString()),
    environment.ALTERAN_DB.prepare(
      `INSERT INTO space_policy (uri, policy_json)
       VALUES (?, ?)
       ON CONFLICT(uri) DO UPDATE SET policy_json = excluded.policy_json`,
    ).bind(spaceUri, policyJson),
    ...members.map((member) =>
      environment.ALTERAN_DB.prepare(
        `INSERT INTO memberspace_member (space, did, read, write)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(space, did) DO UPDATE SET read = excluded.read, write = excluded.write`,
      ).bind(spaceUri, member.did, member.read ? 1 : 0, member.write ? 1 : 0),
    ),
  ]);
}

export async function signServiceAuthToken(options: {
  readonly keyHex: string;
  readonly iss: DidString;
  readonly aud: string;
  readonly lxm: string;
  readonly jti?: string;
}): Promise<string> {
  const keypair = await Secp256k1Keypair.import(options.keyHex);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const encoder = new TextEncoder();
  const header = toBase64(
    encoder.encode(JSON.stringify({ typ: 'JWT', alg: keypair.jwtAlg })),
    'base64url',
  );
  const payload = toBase64(
    encoder.encode(
      JSON.stringify({
        iss: options.iss,
        aud: options.aud,
        lxm: options.lxm,
        iat: nowSeconds,
        exp: nowSeconds + 60,
        jti: options.jti ?? crypto.randomUUID(),
      }),
    ),
    'base64url',
  );
  const signingInput = `${header}.${payload}`;
  const signature = await keypair.sign(encoder.encode(signingInput));
  return `${signingInput}.${toBase64(signature, 'base64url')}`;
}

export async function makeMockDidDocument(
  did: DidString,
  keyHex: string,
  pdsEndpoint?: string,
): Promise<Record<string, unknown>> {
  const keypair = await Secp256k1Keypair.import(keyHex);
  return {
    id: did,
    verificationMethod: [
      {
        id: `${did}#atproto`,
        type: 'Multikey',
        controller: did,
        publicKeyMultibase: formatMultikey('ES256K', keypair.publicKeyBytes()),
      },
    ],
    ...(pdsEndpoint
      ? {
          service: [
            {
              id: '#atproto_pds',
              type: 'AtprotoPersonalDataServer',
              serviceEndpoint: pdsEndpoint,
            },
          ],
        }
      : {}),
  };
}

export function createRoutedPublicFetch(
  handler: (url: URL, init?: RequestInit) => Response | Promise<Response>,
): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const rawUrl = input instanceof Request ? input.url : String(input);
    const parsedUrl = new URL(rawUrl);
    if (
      parsedUrl.hostname === 'cloudflare-dns.com' ||
      parsedUrl.hostname === 'dns.google'
    ) {
      const recordType = parsedUrl.searchParams.get('type') ?? 'A';
      if (recordType === 'A') {
        return jsonResponse({
          Status: 0,
          Answer: [{ type: 1, data: '93.184.216.34' }],
        });
      }
      return jsonResponse({ Status: 0, Answer: [] });
    }
    return handler(parsedUrl, init);
  }) as typeof fetch;
}

export async function withStubbedGlobalFetch<T>(
  mockFetch: typeof fetch,
  callback: () => Promise<T>,
): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = mockFetch;
  try {
    return await callback();
  } finally {
    globalThis.fetch = originalFetch;
  }
}
