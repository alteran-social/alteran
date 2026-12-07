import { defineMiddleware, sequence } from 'astro/middleware';
import { env as cloudflareEnv } from 'cloudflare:workers';
import type { Env } from './env';
import { ensureMutableResponse, handleCorsMiddleware } from './lib/cors';
import { resolveEnvSecrets } from './lib/secrets';

const cors = defineMiddleware(async ({ request, locals }, next) => {
  return handleCorsMiddleware(request, next, (error) => {
    const requestId = (locals as { requestId?: string }).requestId;
    if (requestId) {
      // Already logged by the downstream logger middleware before rethrowing.
      return;
    }
    const url = new URL(request.url);
    console.log(JSON.stringify({
      level: 'error',
      type: 'request',
      method: request.method,
      path: url.pathname,
      error: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
      timestamp: new Date().toISOString(),
    }));
  });
});

// Astro v6 removed `Astro.locals.runtime.env` (the @astrojs/cloudflare getter
// now throws). Resolve any Secret Store bindings up front and expose the
// materialized env on `locals.env` so handlers don't need to import
// `cloudflare:workers` (and re-resolve secrets) themselves.
// Prerendered pages render at build time, where Secrets Store bindings have no
// values, and they never serve PDS routes.
const resolveEnv = defineMiddleware(async ({ locals, isPrerendered }, next) => {
  if (isPrerendered) return next();
  const resolved = await resolveEnvSecrets(cloudflareEnv as unknown as Env);
  (locals as unknown as { env: Env }).env = resolved;
  return next();
});

const logger = defineMiddleware(async ({ request, locals }, next) => {
  const rid = crypto.randomUUID();
  (locals as any).requestId = rid;

  const start = Date.now();
  const url = new URL(request.url);

  try {
    const response = ensureMutableResponse(await next());
    const dur = Date.now() - start;

    // Structured logging
    console.log(JSON.stringify({
      level: 'info',
      type: 'request',
      requestId: rid,
      method: request.method,
      path: url.pathname,
      status: response.status,
      duration: dur,
      timestamp: new Date().toISOString(),
    }));

    // Track metrics (import dynamically to avoid circular deps)
    try {
      const { trackRequest } = await import('./lib/metrics');
      trackRequest(request.method, url.pathname, response.status, dur);
    } catch (e) {
      // Metrics are optional, don't fail request
    }

    // Add request ID to response headers
    response.headers.set('X-Request-ID', rid);

    return response;
  } catch (error) {
    const dur = Date.now() - start;

    // Log error
    console.log(JSON.stringify({
      level: 'error',
      type: 'request',
      requestId: rid,
      method: request.method,
      path: url.pathname,
      duration: dur,
      error: error instanceof Error ? error.message : String(error),
      stack: error instanceof Error ? error.stack : undefined,
      timestamp: new Date().toISOString(),
    }));

    // Track error metrics
    try {
      const { trackRequest } = await import('./lib/metrics');
      trackRequest(request.method, url.pathname, 500, dur);
    } catch (e) {
      // Metrics are optional
    }

    throw error;
  }
});

export const onRequest = sequence(cors, resolveEnv, logger);
