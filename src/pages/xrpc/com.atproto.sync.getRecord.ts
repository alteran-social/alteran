import type { APIContext } from 'astro';
import { isValidDid, isValidNsid, isValidRecordKey } from '@atproto/syntax';
import { getAccountState } from '../../db/dal';
import type { PdsLocals } from '../../env';
import type { AccountState } from '../../lib/account-state';
import { logger } from '../../lib/logger';
import { resolveSecret } from '../../lib/secrets';
import { buildRecordProofCar } from '../../services/car';

export const prerender = false;

type GetRecordParams = {
  readonly did: string;
  readonly collection: string;
  readonly rkey: string;
};

type RepoAvailabilityError = 'RepoNotFound' | 'RepoTakendown' | 'RepoSuspended' | 'RepoDeactivated';

/**
 * com.atproto.sync.getRecord
 * Get data blocks needed to prove the existence or non-existence of a record.
 */
export async function GET({ locals, url }: APIContext) {
  const { env, requestId } = locals as PdsLocals;

  const params = parseParams(url.searchParams);
  if (params === null) {
    return jsonError('InvalidRequest', 'did, collection and rkey must be valid');
  }

  try {
    const configuredDid = await resolveSecret(env.PDS_DID);
    if (!configuredDid || params.did !== configuredDid) {
      return jsonError('RepoNotFound', `Could not find repo for DID: ${params.did}`);
    }

    const unavailable = repoAvailabilityError(await getAccountState(env, params.did));
    if (unavailable !== null) {
      return jsonError(unavailable, `Repo is not available: ${params.did}`);
    }

    const proof = await buildRecordProofCar(env, params.collection, params.rkey);
    if (proof.tag === 'headNotFound') {
      return jsonError('RepoNotFound', `Could not find repo for DID: ${params.did}`);
    }

    return new Response(proof.bytes as BodyInit, {
      status: 200,
      headers: {
        'Content-Type': 'application/vnd.ipld.car; version=1',
        'Content-Disposition': 'inline; filename="record-proof.car"',
      },
    });
  } catch (error) {
    logger.error('sync.getRecord failed', error, { requestId, did: params.did });
    return jsonError('InternalServerError', 'Internal server error', 500);
  }
}

function parseParams(searchParams: URLSearchParams): GetRecordParams | null {
  const did = searchParams.get('did');
  const collection = searchParams.get('collection');
  const rkey = searchParams.get('rkey');
  if (did === null || !isValidDid(did)) return null;
  if (collection === null || !isValidNsid(collection)) return null;
  if (rkey === null || !isValidRecordKey(rkey)) return null;
  return { did, collection, rkey };
}

// A missing account_state row predates the account FSM and means active.
function repoAvailabilityError(state: AccountState | null): RepoAvailabilityError | null {
  if (state === null) return null;
  switch (state.tag) {
    case 'active':
      return null;
    case 'takendown':
      return 'RepoTakendown';
    case 'suspended':
      return 'RepoSuspended';
    case 'deactivated':
      return 'RepoDeactivated';
    case 'deleted':
      return 'RepoNotFound';
  }
}

function jsonError(error: string, message: string, status = 400): Response {
  return new Response(JSON.stringify({ error, message }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
