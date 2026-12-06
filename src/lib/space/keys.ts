import {
  formatMultikey,
  P256Keypair,
  Secp256k1Keypair,
} from '@atproto/crypto';
import type { Env } from '../../env';
import { ServerMisconfigured } from '../errors';
import { getRuntimeString, resolveSecret } from '../secrets';

export type MultikeyKeypair = {
  readonly jwtAlg: string;
  publicKeyBytes(): Uint8Array;
};

type KeySecretName =
  | 'REPO_KEM_KEY'
  | 'REPO_SIGNING_KEY'
  | 'PDS_PLC_ROTATION_KEY';

const HEX_32_BYTES_PATTERN = /^[0-9a-fA-F]{64}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

async function resolveConfiguredKeyMaterial(
  environment: Env,
  secretName: KeySecretName,
): Promise<string | null> {
  const directValue = await resolveSecret(environment[secretName]);
  const rawValue = directValue !== undefined
    ? directValue
    : await getRuntimeString(environment, secretName, '');
  if (rawValue === undefined) {
    return null;
  }
  const trimmed = rawValue.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function decodePrivateScalarBytes(
  rawValue: string,
  secretName: KeySecretName,
): Uint8Array {
  if (HEX_32_BYTES_PATTERN.test(rawValue)) {
    const bytes = new Uint8Array(32);
    for (let index = 0; index < 32; index += 1) {
      bytes[index] = parseInt(rawValue.slice(index * 2, index * 2 + 2), 16);
    }
    return bytes;
  }

  const compactBase64 = rawValue.replace(/\s+/g, '');
  if (
    compactBase64.length === 0 ||
    compactBase64.length % 4 === 1 ||
    !BASE64_PATTERN.test(compactBase64)
  ) {
    throw new ServerMisconfigured(
      `Invalid ${secretName} format: expected 32-byte private key as 64-char hex or base64`,
    );
  }

  try {
    const binary = atob(compactBase64);
    if (binary.length !== 32) {
      throw new Error(`expected 32 bytes, got ${binary.length}`);
    }
    const bytes = new Uint8Array(32);
    for (let index = 0; index < 32; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
  } catch {
    throw new ServerMisconfigured(
      `Invalid ${secretName} format: expected 32-byte private key as 64-char hex or base64`,
    );
  }
}

export async function loadKemKeypair(
  environment: Env,
): Promise<P256Keypair | null> {
  const rawValue = await resolveConfiguredKeyMaterial(environment, 'REPO_KEM_KEY');
  if (rawValue === null) {
    return null;
  }

  const privateKeyBytes = decodePrivateScalarBytes(rawValue, 'REPO_KEM_KEY');
  try {
    return await P256Keypair.import(privateKeyBytes);
  } catch {
    throw new ServerMisconfigured(
      'Invalid REPO_KEM_KEY: unable to import P-256 private key',
    );
  }
}

export async function loadSigningKeypair(
  environment: Env,
): Promise<Secp256k1Keypair | null> {
  const rawValue = await resolveConfiguredKeyMaterial(environment, 'REPO_SIGNING_KEY');
  if (rawValue === null) {
    return null;
  }

  const privateKeyBytes = decodePrivateScalarBytes(rawValue, 'REPO_SIGNING_KEY');
  try {
    return await Secp256k1Keypair.import(privateKeyBytes);
  } catch {
    throw new ServerMisconfigured(
      'Invalid REPO_SIGNING_KEY: unable to import secp256k1 private key',
    );
  }
}

export async function loadPlcRotationKeypair(
  environment: Env,
): Promise<Secp256k1Keypair | null> {
  const rawValue = await resolveConfiguredKeyMaterial(
    environment,
    'PDS_PLC_ROTATION_KEY',
  );
  if (rawValue === null) {
    return null;
  }

  const privateKeyBytes = decodePrivateScalarBytes(
    rawValue,
    'PDS_PLC_ROTATION_KEY',
  );
  try {
    return await Secp256k1Keypair.import(privateKeyBytes);
  } catch {
    throw new ServerMisconfigured(
      'Invalid PDS_PLC_ROTATION_KEY: unable to import secp256k1 private key',
    );
  }
}

export function formatVerificationMethodMultikey(
  keypair: MultikeyKeypair,
): string {
  return formatMultikey(keypair.jwtAlg, keypair.publicKeyBytes());
}
