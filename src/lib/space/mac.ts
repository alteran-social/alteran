import type { Cid } from '@atproto/lex-data';
import {
  COMMIT_MAC_PROFILE,
  type CreateMacParams,
  MAC_COVERED_HEADER,
  type MacProfile,
  RECORD_MAC_PROFILE,
  type SpaceCommit,
  SpaceKemError,
  SpaceMacError,
  createCommitMacHeaders,
  createRecordMacHeaders,
  decapsulate,
  parseMacRequest,
} from '@atproto/space';
import type { AtUriString, DidString } from '@atproto/syntax';
import type { Env } from '../../env';
import { ServerMisconfigured } from '../errors';
import { InvalidSpaceMac } from './errors';
import type { SpaceAuthPrincipal } from './http-auth';
import { loadKemKeypair } from './keys';

export { COMMIT_MAC_PROFILE, MAC_COVERED_HEADER, RECORD_MAC_PROFILE };
export type { CreateMacParams, MacProfile };

export type PreparedSpaceMac = CreateMacParams & {
  readonly profile: MacProfile;
};

const BASE_SPACE_MAC_RESPONSE_HEADERS: Readonly<Record<string, string>> = {
  Vary: 'Authorization, Accept-Signature',
  'Cache-Control': 'private, no-store',
};

export async function prepareSpaceMac(
  request: Request,
  environment: Env,
  auth: SpaceAuthPrincipal,
  repoDid: DidString,
  profile: MacProfile,
): Promise<PreparedSpaceMac | undefined> {
  const acceptSignature = request.headers.get('accept-signature') ?? undefined;

  try {
    const macRequest = parseMacRequest(acceptSignature, profile);
    if (!macRequest) {
      if (auth.tag === 'spaceCredential') {
        throw new InvalidSpaceMac(
          `A MAC must be requested with tag "${profile}"`,
        );
      }
      return undefined;
    }

    const kemKeypair = await loadKemKeypair(environment);
    if (kemKeypair === null) {
      throw new ServerMisconfigured(
        `Account has no KEM key configured: ${repoDid}`,
      );
    }

    const sharedSecret = decapsulate(kemKeypair, macRequest.keyShare);
    return {
      ...macRequest,
      sharedSecret,
      profile,
    };
  } catch (error) {
    if (error instanceof SpaceMacError || error instanceof SpaceKemError) {
      throw new InvalidSpaceMac(error.message);
    }
    throw error;
  }
}

export function buildCommitMacHeaders(
  commit: SpaceCommit,
  mac: CreateMacParams | PreparedSpaceMac | undefined,
): Readonly<Record<string, string>> {
  if (!mac) {
    return { ...BASE_SPACE_MAC_RESPONSE_HEADERS };
  }

  const macHeaders = createCommitMacHeaders(commit, mac).headers;
  return {
    ...BASE_SPACE_MAC_RESPONSE_HEADERS,
    ...macHeaders,
    'Access-Control-Expose-Headers':
      `${MAC_COVERED_HEADER[COMMIT_MAC_PROFILE]}, signature-input, signature`,
  };
}

export function buildRecordMacHeaders(
  uri: AtUriString,
  cid: Cid,
  mac: CreateMacParams | PreparedSpaceMac | undefined,
): Readonly<Record<string, string>> {
  if (!mac) {
    return { ...BASE_SPACE_MAC_RESPONSE_HEADERS };
  }

  const macHeaders = createRecordMacHeaders(uri, cid, mac).headers;
  return {
    ...BASE_SPACE_MAC_RESPONSE_HEADERS,
    ...macHeaders,
    'Access-Control-Expose-Headers':
      `${MAC_COVERED_HEADER[RECORD_MAC_PROFILE]}, signature-input, signature`,
  };
}
