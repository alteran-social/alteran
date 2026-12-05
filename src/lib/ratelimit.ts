import type { Env } from '../env';
import { logger } from './logger';

// applyWrites charges one unit per write and the protocol allows 200 writes
// per call, so the writes budget has to admit several full batches a minute.
const DEFAULT_LIMIT_PER_MINUTE = {
  writes: 1000,
  blob: 30,
  space_writes: 600,
  space_notify: 60,
  space_authorize: 60,
  oauth_par: 30,
} as const;

export type RateLimitBucket = keyof typeof DEFAULT_LIMIT_PER_MINUTE;

const DEFAULT_FAIL_CLOSED_BUCKETS: ReadonlySet<RateLimitBucket> = new Set([
  'oauth_par',
  'space_authorize',
  'space_notify',
]);

const PRIVATE_NO_STORE_BUCKETS: ReadonlySet<RateLimitBucket> = new Set([
  'space_writes',
  'space_notify',
  'space_authorize',
  'oauth_par',
]);

export type RateLimitOptions = {
  readonly key?: string;
  readonly cost?: number;
  readonly failClosed?: boolean;
  readonly limit?: number;
};

const WINDOW_MILLISECONDS = 60_000;

function currentWindowStart(now: number): number {
  return Math.floor(now / WINDOW_MILLISECONDS) * WINDOW_MILLISECONDS;
}

function resolveLimit(
  environment: Env,
  bucket: RateLimitBucket,
  explicitLimit?: number,
): number {
  if (explicitLimit !== undefined && Number.isFinite(explicitLimit) && explicitLimit >= 0) {
    return Math.floor(explicitLimit);
  }
  // PDS_RATE_LIMIT_PER_MIN configures the public writes bucket (default '1000'
  // in astro.config.mjs); never let it inflate tighter per-bucket ceilings.
  if (bucket === 'writes') {
    const configured = environment.PDS_RATE_LIMIT_PER_MIN as string | undefined;
    if (configured !== undefined && configured.trim() !== '') {
      const parsed = Number(configured);
      if (Number.isFinite(parsed) && parsed >= 0) {
        return Math.floor(parsed);
      }
    }
  }
  return DEFAULT_LIMIT_PER_MINUTE[bucket];
}

// D1-backed sliding-minute rate limiter backed by the Drizzle-managed
// `rate_limit` table. High-cost unauthenticated buckets default to fail-closed.
export async function checkRate(
  environment: Env,
  request: Request,
  bucket: RateLimitBucket,
  options: RateLimitOptions = {},
): Promise<Response | null> {
  const shouldFailClosed = options.failClosed ?? DEFAULT_FAIL_CLOSED_BUCKETS.has(bucket);
  try {
    const limit = resolveLimit(environment, bucket, options.limit);
    const cost = Math.max(1, Math.floor(options.cost ?? 1));
    const windowStart = currentWindowStart(Date.now());
    const rateLimitKey = options.key
      ?? request.headers.get('cf-connecting-ip')
      ?? request.headers.get('x-forwarded-for')
      ?? '127.0.0.1';

    const results = await environment.ALTERAN_DB.batch([
      environment.ALTERAN_DB.prepare(
        'INSERT OR IGNORE INTO rate_limit (bucket, key, window_start, count) VALUES (?, ?, ?, 0)',
      ).bind(bucket, rateLimitKey, windowStart),
      environment.ALTERAN_DB.prepare(
        `UPDATE rate_limit
         SET count = count + ?
         WHERE bucket = ? AND key = ? AND window_start = ? AND count + ? <= ?`,
      ).bind(cost, bucket, rateLimitKey, windowStart, cost, limit),
    ]);
    if (changedRows(results[1]) !== 1) return rateLimited(bucket);

    return null;
  } catch (error) {
    logger.error('Rate limit check failed', error, {
      bucket,
      failClosed: shouldFailClosed,
    });
    if (shouldFailClosed) {
      return rateLimiterUnavailable(bucket);
    }
    return null;
  }
}

export async function pruneExpiredRateLimitWindows(
  environment: Env,
  now = Date.now(),
): Promise<number> {
  const cutoffWindowStart = currentWindowStart(now);
  const result = await environment.ALTERAN_DB.prepare(
    'DELETE FROM rate_limit WHERE window_start < ?',
  )
    .bind(cutoffWindowStart)
    .run();
  return changedRows(result);
}

function changedRows(result: unknown): number {
  const meta = (result as { meta?: Record<string, unknown> } | undefined)?.meta;
  const changes = meta?.changes ?? meta?.rows_written ?? meta?.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}

function rateLimitResponseHeaders(bucket: RateLimitBucket): Record<string, string> {
  if (!PRIVATE_NO_STORE_BUCKETS.has(bucket)) {
    return { 'Content-Type': 'application/json' };
  }
  return {
    'Content-Type': 'application/json',
    'Cache-Control': 'private, no-store',
    Vary: 'Authorization',
  };
}

function rateLimited(bucket: RateLimitBucket): Response {
  return new Response(JSON.stringify({ error: 'RateLimited' }), {
    status: 429,
    headers: rateLimitResponseHeaders(bucket),
  });
}

function rateLimiterUnavailable(bucket: RateLimitBucket): Response {
  return new Response(
    JSON.stringify({
      error: 'ServiceUnavailable',
      message: 'Rate limiter unavailable',
    }),
    {
      status: 503,
      headers: rateLimitResponseHeaders(bucket),
    },
  );
}
