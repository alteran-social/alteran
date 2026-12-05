import { describe, it } from "./helpers/bdd";
import { expect } from "@std/expect";
import { makeEnv } from './helpers/env';
import * as DebugRecord from '../src/pages/debug/record';
import * as DebugBlobGc from '../src/pages/debug/gc/blobs';
import * as DebugDbBootstrap from '../src/pages/debug/db/bootstrap';
import * as DebugDbCommits from '../src/pages/debug/db/commits';
import * as DebugSequencer from '../src/pages/debug/sequencer';

function ctx(env: Awaited<ReturnType<typeof makeEnv>>, request: Request) {
  return { locals: { env }, request } as any;
}

describe('debug routes', () => {
  it('blocks all debug endpoints in production, staging, and on non-loopback requests without PDS_HOSTNAME', async () => {
    const configs = [
      { ENVIRONMENT: 'production', PDS_HOSTNAME: 'localhost' },
      { ENVIRONMENT: 'staging' },
      { ENVIRONMENT: 'development', PDS_HOSTNAME: 'evil-localhost.example' },
      { ENVIRONMENT: 'development', PDS_HOSTNAME: '127.evil.com' },
      {},
    ] as const;

    for (const config of configs) {
      const env = await makeEnv(config);
      const urlBase = 'https://pds.example';

      expect((await DebugRecord.GET(ctx(env, new Request(`${urlBase}/debug/record?uri=at://x`)))).status).toBe(404);
      expect((await DebugRecord.POST(ctx(env, new Request(`${urlBase}/debug/record`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ uri: 'at://did:example:test/app.bsky.feed.post/debug', json: { text: 'blocked' } }),
      })))).status).toBe(404);
      expect((await DebugBlobGc.POST(ctx(env, new Request(`${urlBase}/debug/gc/blobs`, { method: 'POST' })))).status).toBe(404);
      expect((await DebugDbBootstrap.POST(ctx(env, new Request(`${urlBase}/debug/db/bootstrap`, { method: 'POST' })))).status).toBe(404);
      expect((await DebugDbCommits.GET(ctx(env, new Request(`${urlBase}/debug/db/commits`)))).status).toBe(404);
      expect((await DebugSequencer.GET(ctx(env, new Request(`${urlBase}/debug/sequencer`)))).status).toBe(404);
    }
  });
});
