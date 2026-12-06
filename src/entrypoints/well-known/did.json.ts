import type { APIContext } from 'astro';
import { CACHE_CONFIGS, withCache } from '../../lib/cache';
import { buildDidDocument } from '../../lib/did-document';
import { configuredDid, configuredHandle } from '../../lib/public-host';

export const prerender = false;

export async function GET({ locals, request }: APIContext) {
  const { env } = locals;

  return withCache(
    request,
    async () => {
      const did = await configuredDid(env);
      const handle = await configuredHandle(env);
      const didDocument = await buildDidDocument(env, did, handle);

      return new Response(JSON.stringify(didDocument, null, 2), {
        headers: {
          'Content-Type': 'application/json',
        },
      });
    },
    CACHE_CONFIGS.DID_DOCUMENT,
  );
}
