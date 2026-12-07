import { describe, it } from './helpers/bdd';
import { expect } from '@std/expect';
import { CarReader } from '@ipld/car';
import { setAccountState } from '../src/db/dal';
import type { AccountState } from '../src/lib/account-state';
import * as GetRecord from '../src/pages/xrpc/com.atproto.sync.getRecord';
import { CreateRecord, callGetRoute, callRoute, makeEnv, postRecord } from './helpers/repo-write';

type TestEnv = Awaited<ReturnType<typeof makeEnv>>;

const RKEY = '3jzfcijpj2z2a';

function getRecordUrl(params: Record<string, string>): string {
  const url = new URL('https://pds.example/xrpc/com.atproto.sync.getRecord');
  for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);
  return url.toString();
}

async function getRecord(env: TestEnv, params: Record<string, string>): Promise<Response> {
  return callGetRoute(GetRecord, env, getRecordUrl(params));
}

type PostedRepo = { readonly env: TestEnv; readonly recordCid: string };

async function envWithPost(): Promise<TestEnv> {
  return (await repoWithPost()).env;
}

async function repoWithPost(): Promise<PostedRepo> {
  const env = await makeEnv();
  const created = await callRoute(CreateRecord, env, {
    repo: env.PDS_DID,
    collection: 'app.bsky.feed.post',
    rkey: RKEY,
    record: postRecord('hello'),
  });
  expect(created.status).toBe(200);
  return { env, recordCid: (await created.json()).cid };
}

async function headCommitCid(env: TestEnv): Promise<string> {
  const tip = await env.ALTERAN_DB.prepare('SELECT cid FROM commit_log ORDER BY seq DESC LIMIT 1')
    .first<{ cid: string }>();
  return String(tip?.cid);
}

function ownRecord(env: TestEnv, rkey = RKEY): Record<string, string> {
  return { did: String(env.PDS_DID), collection: 'app.bsky.feed.post', rkey };
}

async function expectXrpcError(response: Response, error: string): Promise<void> {
  expect(response.status).toBe(400);
  expect((await response.json()).error).toBe(error);
}

type ProofCar = { readonly roots: readonly string[]; readonly blockCids: readonly string[] };

async function readProofCar(response: Response): Promise<ProofCar> {
  const reader = await CarReader.fromBytes(new Uint8Array(await response.arrayBuffer()));
  const blockCids: string[] = [];
  for await (const block of reader.blocks()) blockCids.push(block.cid.toString());
  const roots = (await reader.getRoots()).map((root) => root.toString());
  return { roots, blockCids };
}

describe('com.atproto.sync.getRecord', () => {
  it('returns a CAR rooted at the head commit that contains an existing record', async () => {
    const { env, recordCid } = await repoWithPost();
    const response = await getRecord(env, ownRecord(env));
    expect(response.status).toBe(200);
    expect(response.headers.get('Content-Type')).toContain('application/vnd.ipld.car');
    const car = await readProofCar(response);
    expect(car.roots).toEqual([await headCommitCid(env)]);
    expect(car.blockCids).toContain(await headCommitCid(env));
    expect(car.blockCids).toContain(recordCid);
  });

  it('returns a CAR proving absence for a missing record', async () => {
    const { env, recordCid } = await repoWithPost();
    const response = await getRecord(env, ownRecord(env, '3jzfcijpj2z2z'));
    expect(response.status).toBe(200);
    const car = await readProofCar(response);
    expect(car.roots).toEqual([await headCommitCid(env)]);
    expect(car.blockCids.length).toBeGreaterThanOrEqual(2);
    expect(car.blockCids).not.toContain(recordCid);
  });

  it('returns a logged 500 instead of a partial proof when the record block is missing', async () => {
    const { env, recordCid } = await repoWithPost();
    await env.ALTERAN_DB.prepare('DELETE FROM blockstore WHERE cid = ?').bind(recordCid).run();
    const logged: string[] = [];
    const originalLog = console.log;
    console.log = (line: string) => logged.push(line);
    try {
      const response = await getRecord(env, ownRecord(env));
      expect(response.status).toBe(500);
      expect((await response.json()).error).toBe('InternalServerError');
    } finally {
      console.log = originalLog;
    }
    expect(logged.some((line) => line.includes('Record block missing'))).toBe(true);
  });

  it('rejects a did other than the PDS account with RepoNotFound', async () => {
    const env = await envWithPost();
    await expectXrpcError(
      await getRecord(env, { ...ownRecord(env), did: 'did:plc:someoneelse0000000000000' }),
      'RepoNotFound',
    );
  });

  const unavailableStates: readonly (readonly [AccountState, string])[] = [
    [{ tag: 'deactivated' }, 'RepoDeactivated'],
    [{ tag: 'takendown' }, 'RepoTakendown'],
    [{ tag: 'suspended' }, 'RepoSuspended'],
    [{ tag: 'deleted' }, 'RepoNotFound'],
  ];
  for (const [state, error] of unavailableStates) {
    it(`returns ${error} for a ${state.tag} account`, async () => {
      const env = await envWithPost();
      await setAccountState(env, String(env.PDS_DID), state);
      await expectXrpcError(await getRecord(env, ownRecord(env)), error);
    });
  }

  it('rejects a missing collection with InvalidRequest', async () => {
    const env = await envWithPost();
    await expectXrpcError(
      await getRecord(env, { did: String(env.PDS_DID), rkey: RKEY }),
      'InvalidRequest',
    );
  });

  it('rejects a missing rkey with InvalidRequest', async () => {
    const env = await envWithPost();
    await expectXrpcError(
      await getRecord(env, { did: String(env.PDS_DID), collection: 'app.bsky.feed.post' }),
      'InvalidRequest',
    );
  });

  it('rejects a missing did with InvalidRequest', async () => {
    const env = await envWithPost();
    await expectXrpcError(
      await getRecord(env, { collection: 'app.bsky.feed.post', rkey: RKEY }),
      'InvalidRequest',
    );
  });

  it('rejects an invalid did with InvalidRequest', async () => {
    const env = await envWithPost();
    await expectXrpcError(await getRecord(env, { ...ownRecord(env), did: 'not-a-did' }), 'InvalidRequest');
  });

  it('returns RepoNotFound when the repo has no head commit', async () => {
    const env = await makeEnv();
    await expectXrpcError(await getRecord(env, ownRecord(env)), 'RepoNotFound');
  });

  it('returns a logged 500 only for unexpected failures', async () => {
    const env = await envWithPost();
    const brokenEnv = {
      ...env,
      ALTERAN_DB: {
        ...env.ALTERAN_DB,
        prepare: () => {
          throw new Error('simulated D1 outage');
        },
      },
    } as TestEnv;
    const logged: string[] = [];
    const originalLog = console.log;
    console.log = (line: string) => logged.push(line);
    try {
      const response = await getRecord(brokenEnv, ownRecord(env));
      expect(response.status).toBe(500);
      expect((await response.json()).error).toBe('InternalServerError');
    } finally {
      console.log = originalLog;
    }
    expect(logged.some((line) => line.includes('sync.getRecord failed'))).toBe(true);
  });
});
