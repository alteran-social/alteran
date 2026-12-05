import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { checkRate, pruneExpiredRateLimitWindows } from '../src/lib/ratelimit';
import { makeEnv } from './helpers/env';

describe('D1 rate limiter buckets, defaults, and pruning', () => {
  it('enforces per-bucket limits without letting PDS_RATE_LIMIT_PER_MIN inflate tighter buckets', async () => {
    const environment = await makeEnv({ PDS_RATE_LIMIT_PER_MIN: '1000' });
    const request = new Request('https://pds.example/oauth/par', {
      headers: { 'cf-connecting-ip': '203.0.113.7' },
    });

    // oauth_par defaults to 30/min even when PDS_RATE_LIMIT_PER_MIN is '1000'.
    const admitted = await checkRate(environment, request, 'oauth_par', { cost: 30 });
    expect(admitted).toBeNull();
    const blocked = await checkRate(environment, request, 'oauth_par');
    expect(blocked?.status).toBe(429);

    // Invalid PDS_RATE_LIMIT_PER_MIN falls back to default writes limit rather than NaN lockout.
    const invalidEnv = { ...environment, PDS_RATE_LIMIT_PER_MIN: 'not-a-number' };
    expect(await checkRate(invalidEnv, request, 'writes', { key: 'did:example:test' })).toBeNull();
  });

  it('defaults high-cost unauthenticated buckets to failClosed while preserving explicit overrides', async () => {
    const environment = await makeEnv();
    const request = new Request('https://pds.example/xrpc/com.atproto.space.notify', {
      headers: { 'cf-connecting-ip': '203.0.113.8' },
    });
    const brokenEnvironment = {
      ...environment,
      ALTERAN_DB: {
        ...environment.ALTERAN_DB,
        prepare: () => {
          throw new Error('simulated D1 outage');
        },
        batch: () => Promise.reject(new Error('simulated D1 outage')),
      },
    } as typeof environment;

    // oauth_par, space_authorize, and space_notify fail closed by default.
    expect((await checkRate(brokenEnvironment, request, 'oauth_par'))?.status).toBe(503);
    expect((await checkRate(brokenEnvironment, request, 'space_authorize'))?.status).toBe(503);
    expect((await checkRate(brokenEnvironment, request, 'space_notify'))?.status).toBe(503);

    // space_writes defaults to fail-open unless failClosed: true is explicitly requested.
    expect(await checkRate(brokenEnvironment, request, 'space_writes')).toBeNull();
    expect(
      (await checkRate(brokenEnvironment, request, 'space_writes', { failClosed: true }))?.status,
    ).toBe(503);
  });

  it('prunes expired rate_limit windows while preserving current-window rows', async () => {
    const environment = await makeEnv();
    const request = new Request('https://pds.example/xrpc/com.atproto.space.notify', {
      headers: { 'cf-connecting-ip': '203.0.113.9' },
    });

    expect(await checkRate(environment, request, 'space_notify', { limit: 2 })).toBeNull();
    expect(await checkRate(environment, request, 'oauth_par', { key: 'client-1', limit: 2 })).toBeNull();

    const expiredWindowStart = Math.floor((Date.now() - 5 * 60_000) / 60_000) * 60_000;
    await environment.ALTERAN_DB.prepare(
      'INSERT INTO rate_limit (bucket, key, window_start, count) VALUES (?, ?, ?, ?)',
    ).bind('space_authorize', 'old-key', expiredWindowStart, 4).run();

    expect(await pruneExpiredRateLimitWindows(environment)).toBe(1);
    const activeCount = await environment.ALTERAN_DB.prepare(
      'SELECT COUNT(*) AS count FROM rate_limit',
    ).first<{ count: number }>();
    expect(activeCount?.count).toBe(2);
  });

  it('sets Cache-Control: private, no-store and Vary: Authorization on space and oauth_par 429 and 503 responses', async () => {
    const environment = await makeEnv();
    const request = new Request('https://pds.example/xrpc/com.atproto.space.createRecord', {
      headers: { 'cf-connecting-ip': '203.0.113.10' },
    });
    const brokenEnvironment = {
      ...environment,
      ALTERAN_DB: {
        ...environment.ALTERAN_DB,
        prepare: () => {
          throw new Error('simulated D1 outage');
        },
        batch: () => Promise.reject(new Error('simulated D1 outage')),
      },
    } as typeof environment;

    for (const bucket of ['space_writes', 'space_notify', 'space_authorize', 'oauth_par'] as const) {
      const limited = await checkRate(environment, request, bucket, { limit: 0 });
      expect(limited?.status).toBe(429);
      expect(limited?.headers.get('cache-control')).toBe('private, no-store');
      expect(limited?.headers.get('vary')).toBe('Authorization');

      const unavailable = await checkRate(brokenEnvironment, request, bucket, { failClosed: true });
      expect(unavailable?.status).toBe(503);
      expect(unavailable?.headers.get('cache-control')).toBe('private, no-store');
      expect(unavailable?.headers.get('vary')).toBe('Authorization');
    }
  });
});
