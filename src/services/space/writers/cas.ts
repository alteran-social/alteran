import { SpaceConflictError } from '../../../lib/space/errors';

const DEFAULT_MAX_CAS_ATTEMPTS = 5;
const MIN_BACKOFF_MILLISECONDS = 5;
const MAX_BACKOFF_MILLISECONDS = 50;

export type CasStepResult<T> =
  | { readonly tag: 'committed'; readonly value: T }
  | { readonly tag: 'conflict' };

export function d1ChangedRows(result: unknown): number {
  if (!result || typeof result !== 'object') return 0;
  const meta = (result as { readonly meta?: Record<string, unknown> }).meta;
  if (!meta) return 0;
  const changes = meta.changes ?? meta.rows_written ?? meta.rowsWritten;
  return typeof changes === 'number' ? changes : 0;
}

function jitteredBackoffMilliseconds(): number {
  const span = MAX_BACKOFF_MILLISECONDS - MIN_BACKOFF_MILLISECONDS;
  return MIN_BACKOFF_MILLISECONDS + Math.floor(Math.random() * (span + 1));
}

function sleepMilliseconds(milliseconds: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, milliseconds);
  });
}

export async function runWithCasRetries<T>(
  attemptOperation: () => Promise<CasStepResult<T>>,
  options?: {
    readonly maxAttempts?: number;
    readonly onExhausted?: () => Promise<CasStepResult<T>>;
  },
): Promise<T> {
  const maxAttempts = options?.maxAttempts ?? DEFAULT_MAX_CAS_ATTEMPTS;

  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const step = await attemptOperation();
    if (step.tag === 'committed') {
      return step.value;
    }
    if (attempt < maxAttempts) {
      await sleepMilliseconds(jitteredBackoffMilliseconds());
    }
  }

  if (options?.onExhausted) {
    const resolved = await options.onExhausted();
    if (resolved.tag === 'committed') {
      return resolved.value;
    }
  }

  throw new SpaceConflictError();
}
