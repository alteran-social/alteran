import { handle } from '@astrojs/cloudflare/handler';
import { seed } from '../db/seed';
import { validateConfigOrThrow } from '../lib/config';
import { createCorsPreflightResponse } from '../lib/cors';
import { isLocalDebugAllowed } from '../lib/local-debug';
import { resolveEnvSecrets } from '../lib/secrets';
import { notifyRelaysIfNeeded } from '../lib/relay';
import { normalizePdsRequestForAstro } from './normalize-request';
import { maybeDrainSpaceNotificationsOpportunistically } from './scheduled';
import type { Env } from '../env';
import type {
  ExecutionContext,
  Request as WorkersRequest,
  Response as WorkersResponse,
} from '@cloudflare/workers-types';

export type PdsFetchHandler = (
  request: WorkersRequest,
  env: Env,
  ctx: ExecutionContext
) => Promise<WorkersResponse>;

/**
 * Returns the Alteran PDS Worker fetch handler so downstream apps can
 * compose it inside their own Cloudflare Worker entrypoint.
 */
export function createPdsFetchHandler(): PdsFetchHandler {
  return async function fetch(request: WorkersRequest, env: Env, ctx: ExecutionContext) {
    // @astrojs/cloudflare drives build-time prerendering through these
    // endpoints. The build has no Secrets Store values or PDS state, so hand
    // them straight to the adapter instead of bootstrapping the PDS.
    if (isAstroPrerenderRequest(request.url)) {
      return (await handle(request as any, env as any, ctx as any)) as unknown as WorkersResponse;
    }

    // Resolve any Secret Store bindings to strings so downstream code can
    // treat secrets uniformly regardless of source (Secret or Secret Store).
    const resolvedEnv = await resolveEnvSecrets(env);

    // Cloudflare's Astro adapter expects an ASSETS binding for serving static
    // fallback content. Our worker doesn't ship static assets in production,
    // so provide a no-op stub to prevent adapter crashes (error code 1101).
    if (!resolvedEnv.ASSETS || typeof (resolvedEnv as any).ASSETS.fetch !== 'function') {
      (resolvedEnv as any).ASSETS = {
        async fetch() {
          return new Response('Not Found', {
            status: 404,
            headers: { 'Cache-Control': 'public, max-age=60' },
          });
        },
      };
    }

    try {
      validateConfigOrThrow(resolvedEnv);
    } catch (error) {
      return new Response(
        JSON.stringify({
          error: 'ConfigurationError',
          message: error instanceof Error ? error.message : 'Invalid configuration',
        }),
        {
          status: 500,
          headers: { 'Content-Type': 'application/json' },
        }
      ) as unknown as WorkersResponse;
    }

    // Short-circuit CORS preflight at the worker entrypoint to avoid
    // adapter/method routing mismatches causing 500s on OPTIONS.
    if (request.method === 'OPTIONS') {
      return createCorsPreflightResponse(
        request as unknown as Request,
      ) as unknown as WorkersResponse;
    }

    await seed(resolvedEnv.ALTERAN_DB, resolvedEnv.PDS_DID as string);

    // Fire-and-forget: let relays know this PDS exists and is reachable.
    // Throttled per isolate and safe to call frequently.
    // Best-effort: notify relays, but avoid doing so on relay-initiated endpoints
    // to prevent feedback loops (describeServer/subscribeRepos).
    try {
      const pathname = new URL(request.url).pathname;
      const isRelayPath =
        pathname === '/xrpc/com.atproto.server.describeServer' ||
        pathname === '/xrpc/com.atproto.sync.subscribeRepos';
      if (!isRelayPath) {
        ctx.waitUntil(notifyRelaysIfNeeded(resolvedEnv as any, request.url));
        maybeDrainSpaceNotificationsOpportunistically(resolvedEnv, ctx);
      }
    } catch (error) {
      // Never block on relay notification or opportunistic retry draining
    }

    const url = new URL(request.url);

    // Lightweight debug endpoint for Sequencer metrics (local dev only)
    if (url.pathname === '/debug/sequencer') {
      if (!isLocalDebugAllowed(resolvedEnv, request as unknown as Request)) {
        return new Response('Not Found', { status: 404 }) as unknown as WorkersResponse;
      }
      if (request.method === 'GET') {
        try {
          if (!resolvedEnv.ALTERAN_SEQUENCER) {
            return new Response('Sequencer not configured', { status: 503 }) as unknown as WorkersResponse;
          }
          const id = resolvedEnv.ALTERAN_SEQUENCER.idFromName('default');
          const stub = resolvedEnv.ALTERAN_SEQUENCER.get(id);
          const proxyRequest = new Request(new URL('/metrics', request.url).toString(), { method: 'GET' });
          const response = await stub.fetch(
            proxyRequest as unknown as Parameters<typeof stub.fetch>[0],
          );
          // Pass through JSON
          const headers = new Headers(response.headers as unknown as HeadersInit);
          headers.set('Content-Type', 'application/json');
          return new Response(await response.text(), { status: response.status, headers }) as unknown as WorkersResponse;
        } catch (error) {
          console.error('Failed to fetch sequencer metrics:', error);
          return new Response(
            JSON.stringify({ error: 'InternalError', message: 'Failed to fetch sequencer metrics' }),
            { status: 500, headers: { 'Content-Type': 'application/json' } },
          ) as unknown as WorkersResponse;
        }
      }
    }
    if (url.pathname === '/xrpc/com.atproto.sync.subscribeRepos') {
      const upgrade = request.headers.get('upgrade');
      if (upgrade !== 'websocket') {
        try {
          console.log(JSON.stringify({
            level: 'warn',
            type: 'ws_expected',
            path: url.pathname,
            method: request.method,
            message: 'subscribeRepos requires WebSocket upgrade',
            timestamp: new Date().toISOString(),
          }));
        } catch {
          // Logging-only path; never block the response on log serialization.
        }
        return new Response('This endpoint requires a WebSocket (wss://) upgrade', { status: 426 }) as unknown as WorkersResponse;
      }
      if (!resolvedEnv.ALTERAN_SEQUENCER) {
        return new Response('Sequencer not configured', { status: 503 }) as unknown as WorkersResponse;
      }

      const id = resolvedEnv.ALTERAN_SEQUENCER.idFromName('default');
      const stub = resolvedEnv.ALTERAN_SEQUENCER.get(id);
      return (await stub.fetch(request as any)) as unknown as WorkersResponse;
    }

    const response = await handle(
      normalizePdsRequestForAstro(request) as any,
      resolvedEnv as any,
      ctx as any,
    );
    return response as unknown as WorkersResponse;
  };
}

const ASTRO_PRERENDER_PATHS: ReadonlySet<string> = new Set([
  '/__astro_static_paths',
  '/__astro_prerender',
  '/__astro_static_images',
]);

function isAstroPrerenderRequest(requestUrl: string): boolean {
  return ASTRO_PRERENDER_PATHS.has(new URL(requestUrl).pathname);
}

export { onRequest } from '../middleware';
export { seed };
export { validateConfigOrThrow };
