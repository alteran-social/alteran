import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { createCorsPreflightResponse } from '../src/lib/cors';
import { isLocalDebugAllowed } from '../src/lib/local-debug';
import { normalizePdsRequestForAstro } from '../src/worker/normalize-request';
import type { Env } from '../src/env';

describe('normalizePdsRequestForAstro', () => {
  it('leaves non-XRPC requests unchanged', () => {
    const request = new Request('https://rawkode.dev/health', { method: 'POST' });

    expect(normalizePdsRequestForAstro(request as any) as unknown).toBe(request);
  });

  it('adds a same-origin Origin header to bodyless XRPC POSTs', () => {
    const request = new Request('https://rawkode.dev/xrpc/com.atproto.server.refreshSession', {
      method: 'POST',
    });

    const normalized = normalizePdsRequestForAstro(request as any) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
    expect(normalized.method).toBe('POST');
  });

  it('overrides cross-origin Origin only for XRPC requests', () => {
    const request = new Request('https://rawkode.dev/xrpc/com.atproto.server.refreshSession', {
      method: 'POST',
      headers: { origin: 'https://bsky.app' },
    });

    const normalized = normalizePdsRequestForAstro(request as any) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
  });

  it('preserves XRPC request bodies while normalizing Origin', async () => {
    const request = new Request('https://rawkode.dev/xrpc/com.atproto.repo.createRecord', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{"collection":"app.bsky.feed.post"}',
    });

    const normalized = normalizePdsRequestForAstro(request as any) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
    expect(await normalized.text()).toBe('{"collection":"app.bsky.feed.post"}');
  });

  it('normalizes OAuth backchannel POST origins for Astro', async () => {
    const request = new Request('https://rawkode.dev/oauth/par', {
      method: 'POST',
      headers: {
        origin: 'https://client.example',
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: 'client_id=https%3A%2F%2Fclient.example%2Fmetadata',
    });

    const normalized = normalizePdsRequestForAstro(request as any) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
    expect(await normalized.text()).toBe('client_id=https%3A%2F%2Fclient.example%2Fmetadata');
  });

  it('does not normalize OAuth consent POST origins', () => {
    const request = new Request('https://rawkode.dev/oauth/consent', {
      method: 'POST',
      headers: { origin: 'https://client.example' },
    });

    expect(normalizePdsRequestForAstro(request as any) as unknown).toBe(request);
  });

  it('normalizes OAuth token POST origins for Astro', () => {
    const request = new Request('https://rawkode.dev/oauth/token', { method: 'POST' });

    const normalized = normalizePdsRequestForAstro(request as any) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
  });

  it('preserves streaming ReadableStream STAR POST bodies without duplex errors', async () => {
    const bodyStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('star-chunk-1-'));
        controller.enqueue(new TextEncoder().encode('star-chunk-2'));
        controller.close();
      },
    });
    const request = new Request('https://rawkode.dev/xrpc/com.atproto.space.sync.putRepo', {
      method: 'POST',
      headers: { 'content-type': 'application/vnd.dasl.star' },
      body: bodyStream,
      duplex: 'half',
    } as RequestInit & { duplex: 'half' });

    const normalized = normalizePdsRequestForAstro(
      request as unknown as Parameters<typeof normalizePdsRequestForAstro>[0],
    ) as unknown as Request;

    expect(normalized.headers.get('origin')).toBe('https://rawkode.dev');
    expect(normalized.headers.get('content-type')).toBe('application/vnd.dasl.star');
    expect(await normalized.text()).toBe('star-chunk-1-star-chunk-2');
  });
});

describe('worker runtime CORS preflight and debug gating', () => {
  it('lists explicit Space and auth headers on XRPC OPTIONS preflight', () => {
    const response = createCorsPreflightResponse(
      new Request('https://pds.example/xrpc/com.atproto.space.getRecord', { method: 'OPTIONS' }),
    );
    expect(response.status).toBe(204);
    expect(response.headers.get('Access-Control-Allow-Origin')).toBe('*');
    const allowHeaders = response.headers.get('Access-Control-Allow-Headers') ?? '';
    for (const requiredHeader of [
      'Authorization',
      'DPoP',
      'Accept-Signature',
      'Signature',
      'Signature-Input',
      'Atproto-Space-Audience',
      'Content-Type',
    ]) {
      expect(allowHeaders).toContain(requiredHeader);
    }
    expect(allowHeaders).not.toContain('*');
  });

  it('omits CORS wildcard headers on /oauth/authorize and /oauth/consent OPTIONS including encoded/slash variants', () => {
    for (const path of [
      '/oauth/authorize',
      '/oauth/consent',
      '/oauth/%63onsent',
      '/oauth/%61uthorize',
      '//oauth/consent',
      '/oauth//consent',
    ]) {
      const response = createCorsPreflightResponse(
        new Request(`https://pds.example${path}`, { method: 'OPTIONS' }),
      );
      expect(response.status).toBe(204);
      expect(response.headers.get('Access-Control-Allow-Origin')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Headers')).toBeNull();
      expect(response.headers.get('Access-Control-Allow-Methods')).toBeNull();
    }
  });

  it('restricts local debug routes to local/dev loopback hosts and fails closed without loopback host', () => {
    const localRequest = new Request('http://localhost:4321/debug/sequencer');
    const remoteRequest = new Request('https://pds.example/debug/sequencer');

    expect(isLocalDebugAllowed({ ENVIRONMENT: 'production', PDS_HOSTNAME: 'localhost' } as Env, localRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'staging', PDS_HOSTNAME: 'localhost' } as Env, localRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development' } as Env)).toBe(false);
    expect(isLocalDebugAllowed({} as Env, remoteRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: 'localhost' } as Env, remoteRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: 'pds.example' } as Env, localRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: 'evil-localhost.example' } as Env, localRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: '127.evil.com' } as Env, localRequest)).toBe(false);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: 'localhost:4321' } as Env, localRequest)).toBe(true);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: '127.0.0.1:8787' } as Env)).toBe(true);
    expect(isLocalDebugAllowed({ ENVIRONMENT: 'development', PDS_HOSTNAME: '::1' } as Env)).toBe(true);
  });
});
