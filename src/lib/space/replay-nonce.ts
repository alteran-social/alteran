import type { Env } from '../../env';

export type ReplayNonceNamespace =
  | 'space-service-auth'
  | 'space-delegation'
  | 'space-attestation';

export async function consumeReplayNonce(
  environment: Env,
  namespace: ReplayNonceNamespace | string,
  issuer: string,
  jti: string,
  expiresAtMs: number,
): Promise<boolean> {
  if (!namespace || !issuer || !jti || !Number.isFinite(expiresAtMs)) {
    return false;
  }
  const result = await environment.ALTERAN_DB.prepare(
    'INSERT OR IGNORE INTO replay_nonce (namespace, issuer, jti, expires_at) VALUES (?, ?, ?, ?)',
  )
    .bind(namespace, issuer, jti, Math.floor(expiresAtMs))
    .run();

  return (result.meta.changes ?? 0) === 1;
}

export async function pruneExpiredReplayNonces(
  environment: Env,
  nowMs: number = Date.now(),
): Promise<number> {
  const result = await environment.ALTERAN_DB.prepare(
    'DELETE FROM replay_nonce WHERE expires_at <= ?',
  )
    .bind(Math.floor(nowMs))
    .run();

  return result.meta.changes ?? 0;
}
