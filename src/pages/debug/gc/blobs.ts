import type { APIContext } from 'astro';
import { deleteUnreferencedBlobKeys, listOrphanBlobRefs } from '../../../db/dal';
import { isLocalDebugAllowed } from '../../../lib/local-debug';

export const prerender = false;

export async function POST({ locals, request }: APIContext) {
  const { env } = locals;
  if (!isLocalDebugAllowed(env, request)) return new Response('Not Found', { status: 404 });

  const deleted = await deleteUnreferencedBlobKeys(env, await listOrphanBlobRefs(env));
  return new Response(JSON.stringify({ deleted }), { headers: { 'Content-Type': 'application/json' } });
}
