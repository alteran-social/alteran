import type { APIContext } from 'astro';
import { eq, count } from 'drizzle-orm';
import { getDb } from '../../db/client';
import { getAccountState } from '../../db/dal';
import { blob_ref, commit_log, record, repo_root } from '../../db/schema';
import { toWireStatus } from '../../lib/account-state';
import { authErrorResponse, authenticateRequest, unauthorized } from '../../lib/auth';
import { canAccessFullAccount } from '../../lib/auth-scope';
import { isValidDidDocumentForService } from '../../lib/did-document';
import { errorMessage } from '../../lib/errors';
import { logger } from '../../lib/logger';
import { configuredDid } from '../../lib/public-host';

export const prerender = false;

/**
 * com.atproto.server.checkAccountStatus
 *
 * Returns account status including:
 * - Active / activated state
 * - DID document consistency (`validDid`: `#atproto`, `#atproto_pds`, `#atproto_kem`)
 * - Repository head CID and revision
 * - Record and blob counts
 */
export async function GET({ locals, request }: APIContext) {
  const { env } = locals;

  try {
    const auth = await authenticateRequest(request, env);
    if (!auth || !canAccessFullAccount(auth.access)) return unauthorized();
  } catch (error) {
    const handled = await authErrorResponse(env, error);
    if (handled) return handled;
    throw error;
  }

  try {
    const did = await configuredDid(env);
    const database = getDb(env);

    // Get account state. No row means an unmigrated account, treated as active.
    const accountState = await getAccountState(env, did);
    const wire = accountState ? toWireStatus(accountState) : { active: true };
    const { active, status } = wire;

    const [
      repoRoot,
      recordCountResult,
      blobCountResult,
      latestCommit,
      validDid,
    ] = await Promise.all([
      database
        .select()
        .from(repo_root)
        .where(eq(repo_root.did, did))
        .get(),
      database
        .select({ count: count() })
        .from(record)
        .where(eq(record.did, did))
        .get(),
      database
        .select({ count: count() })
        .from(blob_ref)
        .where(eq(blob_ref.did, did))
        .get(),
      database
        .select()
        .from(commit_log)
        .orderBy(commit_log.seq)
        .limit(1)
        .get(),
      isValidDidDocumentForService(env, did, request.signal),
    ]);

    const recordCount = recordCountResult?.count ?? 0;
    const blobCount = blobCountResult?.count ?? 0;

    return new Response(
      JSON.stringify({
        did,
        active,
        activated: active,
        validDid,
        ...(status ? { status } : {}),
        head: repoRoot?.commitCid ?? null,
        rev: repoRoot?.rev ?? 0,
        recordCount,
        blobCount,
        indexedRecords: recordCount,
        privateStateValues: 0,
        expectedBlobs: blobCount,
        importedBlobs: blobCount,
        repoBlocks: 0,
        repoRev: repoRoot?.rev?.toString() ?? '0',
        repoCommit: repoRoot?.commitCid ?? null,
        seq: latestCommit?.seq ?? 0,
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  } catch (error) {
    logger.error('check_account_status_failed', {
      error: errorMessage(error),
    });
    return new Response(
      JSON.stringify({
        error: 'InternalServerError',
        message: 'Failed to check account status',
      }),
      { status: 500, headers: { 'Content-Type': 'application/json' } },
    );
  }
}
