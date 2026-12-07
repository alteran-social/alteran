import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { checkRate } from '../src/lib/ratelimit';
import { makeEnv } from './helpers/env';

function clientRequest(ip: string): Request {
  return new Request('https://pds.example/xrpc/com.atproto.repo.createRecord', {
    headers: { 'cf-connecting-ip': ip },
  });
}

function expectResetHeaders(response: Response | null, limit: number, remaining: number): void {
  expect(response?.status).toBe(429);
  const headers = response?.headers ?? new Headers();
  const nowSeconds = Math.floor(Date.now() / 1000);
  const reset = Number(headers.get('RateLimit-Reset'));
  const retryAfter = Number(headers.get('Retry-After'));

  expect(headers.get('RateLimit-Limit')).toBe(String(limit));
  expect(headers.get('RateLimit-Remaining')).toBe(String(remaining));
  expect(headers.get('RateLimit-Policy')).toBe(`${limit};w=60`);
  expect(reset % 60).toBe(0);
  expect(reset).toBeGreaterThanOrEqual(nowSeconds);
  expect(reset).toBeLessThanOrEqual(nowSeconds + 60);
  expect(retryAfter).toBeGreaterThanOrEqual(1);
  expect(retryAfter).toBeLessThanOrEqual(60);
}

describe('rate limiter 429 reset headers', () => {
  it('reports the reset time on a 429 from the writes bucket', async () => {
    const environment = await makeEnv({ PDS_RATE_LIMIT_PER_MIN: '3' });
    const request = clientRequest('203.0.113.20');

    expect(await checkRate(environment, request, 'writes', { key: 'did:example:writer', cost: 3 })).toBeNull();
    const blocked = await checkRate(environment, request, 'writes', { key: 'did:example:writer' });

    expectResetHeaders(blocked, 3, 0);
  });

  it('reports the reset time on a 429 from the blob bucket', async () => {
    const environment = await makeEnv();
    const request = clientRequest('203.0.113.21');

    expect(await checkRate(environment, request, 'blob', { cost: 30 })).toBeNull();
    const blocked = await checkRate(environment, request, 'blob');

    expectResetHeaders(blocked, 30, 0);
  });

  it('reports the points left when a costly request exceeds the remaining budget', async () => {
    const environment = await makeEnv();
    const request = clientRequest('203.0.113.22');

    expect(await checkRate(environment, request, 'blob', { cost: 25 })).toBeNull();
    const blocked = await checkRate(environment, request, 'blob', { cost: 10 });

    expectResetHeaders(blocked, 30, 5);
  });

  it('uses the reference RateLimitExceeded error name', async () => {
    const environment = await makeEnv();
    const request = clientRequest('203.0.113.23');

    expect(await checkRate(environment, request, 'blob', { cost: 30 })).toBeNull();
    const blocked = await checkRate(environment, request, 'blob');

    expect(await blocked?.json()).toEqual({ error: 'RateLimitExceeded', message: 'Rate limit exceeded' });
  });
});
