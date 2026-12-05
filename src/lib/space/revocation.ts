import { CLOCK_SKEW_SEC, SPACE_CREDENTIAL_MAX_AGE_SEC } from '@atproto/space';
import type { SpaceRefString } from '@atproto/syntax';
import type { D1PreparedStatement } from '@cloudflare/workers-types';
import type { Env } from '../../env';

// Cover max space credential lifetime plus clock skew at both issuance and expiry (3610s).
export const SPACE_CREDENTIAL_REVOCATION_TTL_MS =
  (SPACE_CREDENTIAL_MAX_AGE_SEC + 2 * CLOCK_SKEW_SEC) * 1000;

// D1 caps bound parameters per SQL statement; 26 rows * 3 params = 78 <= 80.
const MAX_ROWS_PER_UPSERT = 26;

export async function recordRevokedSpaceCredentials(
  environment: Env,
  space: SpaceRefString,
  jtis: readonly string[],
  nowMs: number = Date.now(),
): Promise<void> {
  const uniqueJtis = [...new Set(jtis.filter((jti) => jti.length > 0))];
  if (uniqueJtis.length === 0) {
    return;
  }

  const expiresAtMs = Math.floor(nowMs + SPACE_CREDENTIAL_REVOCATION_TTL_MS);
  const statements: D1PreparedStatement[] = [];

  for (let offset = 0; offset < uniqueJtis.length; offset += MAX_ROWS_PER_UPSERT) {
    const chunk = uniqueJtis.slice(offset, offset + MAX_ROWS_PER_UPSERT);
    const placeholders = chunk.map(() => '(?, ?, ?)').join(', ');
    const bindings: (string | number)[] = [];
    for (const jti of chunk) {
      bindings.push(space, jti, expiresAtMs);
    }
    const statement = environment.ALTERAN_DB.prepare(
      `INSERT INTO revoked_space_credential (space, jti, expires_at) VALUES ${placeholders} ` +
        'ON CONFLICT(space, jti) DO UPDATE SET expires_at = excluded.expires_at',
    ).bind(...bindings);
    statements.push(statement);
  }

  if (statements.length === 1 && statements[0] !== undefined) {
    await statements[0].run();
    return;
  }
  await environment.ALTERAN_DB.batch(statements);
}

export async function isSpaceCredentialRevoked(
  environment: Env,
  space: SpaceRefString,
  jti: string,
  nowMs: number = Date.now(),
): Promise<boolean> {
  if (!space || !jti) {
    return false;
  }
  const row = await environment.ALTERAN_DB.prepare(
    'SELECT 1 AS revoked FROM revoked_space_credential WHERE space = ? AND jti = ? AND expires_at > ? LIMIT 1',
  )
    .bind(space, jti, Math.floor(nowMs))
    .first<{ readonly revoked: number }>();

  return row !== null;
}

export async function pruneExpiredRevokedSpaceCredentials(
  environment: Env,
  nowMs: number = Date.now(),
): Promise<number> {
  const result = await environment.ALTERAN_DB.prepare(
    'DELETE FROM revoked_space_credential WHERE expires_at <= ?',
  )
    .bind(Math.floor(nowMs))
    .run();

  return result.meta.changes ?? 0;
}
