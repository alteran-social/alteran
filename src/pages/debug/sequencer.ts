import type { APIContext } from 'astro';
import { isLocalDebugAllowed } from '../../lib/local-debug';

export const prerender = false;

export async function GET({ locals, request }: APIContext) {
  const { env } = locals;
  if (!isLocalDebugAllowed(env, request)) {
    return new Response('Not Found', { status: 404 });
  }

  if (!env.ALTERAN_SEQUENCER) {
    return new Response(JSON.stringify({ error: 'SequencerNotConfigured' }), {
      status: 503,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  try {
    const id = env.ALTERAN_SEQUENCER.idFromName('default');
    const stub = env.ALTERAN_SEQUENCER.get(id);
    const metricsRequest = new Request('http://internal/metrics');
    const response = await stub.fetch(
      metricsRequest as unknown as Parameters<typeof stub.fetch>[0],
    );
    const text = await response.text();
    return new Response(text, {
      status: response.status,
      headers: { 'Content-Type': 'application/json' },
    });
  } catch (error) {
    console.error('Failed to fetch sequencer metrics:', error);
    return new Response(
      JSON.stringify({
        error: 'InternalError',
        message: 'Failed to fetch sequencer metrics',
      }),
      {
        status: 500,
        headers: { 'Content-Type': 'application/json' },
      },
    );
  }
}
