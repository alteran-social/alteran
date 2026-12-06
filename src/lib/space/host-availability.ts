import type { DidString, SpaceRef, SpaceRefString } from '@atproto/syntax';
import { getAccountState } from '../../db/dal';
import type { Env } from '../../env';
import { getRuntimeString, resolveSecret } from '../secrets';
import {
  RepoDeactivated,
  RepoNotFound,
  RepoSuspended,
  RepoTakendown,
  SpaceNotFound,
} from './errors';
import { parseSpaceRef } from './uri';

function normalizeSpaceRef(spaceRef: SpaceRef | SpaceRefString): SpaceRef {
  return typeof spaceRef === 'string' ? parseSpaceRef(spaceRef) : spaceRef;
}

async function resolveConfiguredPdsDid(environment: Env): Promise<string> {
  const resolved = await resolveSecret(environment.PDS_DID);
  if (resolved && resolved.trim().length > 0) {
    return resolved.trim();
  }
  return ((await getRuntimeString(environment, 'PDS_DID', '')) ?? '').trim();
}

export async function assertSpaceHost(
  environment: Env,
  spaceRef: SpaceRef | SpaceRefString,
): Promise<void> {
  const parsedSpace = normalizeSpaceRef(spaceRef);
  const configuredDid = await resolveConfiguredPdsDid(environment);
  if (!configuredDid || parsedSpace.spaceDid !== configuredDid) {
    throw new SpaceNotFound('Space not found');
  }
  const accountState = await getAccountState(environment, parsedSpace.spaceDid);
  if (accountState?.tag === 'deleted') {
    throw new SpaceNotFound('Space not found');
  }
}

export async function assertActiveSpaceHost(
  environment: Env,
  spaceRef: SpaceRef | SpaceRefString,
): Promise<void> {
  const parsedSpace = normalizeSpaceRef(spaceRef);
  await assertSpaceHost(environment, parsedSpace);

  const accountState = await getAccountState(environment, parsedSpace.spaceDid);
  if (accountState?.tag === 'takendown') {
    throw new RepoTakendown(`Repo has been takendown: ${parsedSpace.spaceDid}`);
  }
  if (accountState?.tag === 'deactivated') {
    throw new RepoDeactivated(`Repo has been deactivated: ${parsedSpace.spaceDid}`);
  }
  if (accountState?.tag === 'suspended') {
    throw new RepoSuspended(`Repo is suspended: ${parsedSpace.spaceDid}`);
  }
}

export async function assertSpaceRepoAvailability(
  environment: Env,
  repoDid: DidString,
  options: { readonly isOwner: boolean },
): Promise<void> {
  const configuredDid = await resolveConfiguredPdsDid(environment);
  if (!configuredDid || repoDid !== configuredDid) {
    throw new RepoNotFound(`Could not find repo for DID: ${repoDid}`);
  }

  const accountState = await getAccountState(environment, repoDid);
  if (accountState?.tag === 'deleted') {
    throw new RepoNotFound(`Could not find repo for DID: ${repoDid}`);
  }
  if (options.isOwner) {
    return;
  }

  if (accountState?.tag === 'takendown') {
    throw new RepoTakendown(`Repo has been takendown: ${repoDid}`);
  }
  if (accountState?.tag === 'deactivated') {
    throw new RepoDeactivated(`Repo has been deactivated: ${repoDid}`);
  }
  if (accountState?.tag === 'suspended') {
    throw new RepoSuspended(`Repo is suspended: ${repoDid}`);
  }
}
