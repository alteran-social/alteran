import type { Env } from '../env';

export type SequencerIdentityEvent = {
  readonly did: string;
  readonly handle?: string;
};

export async function notifySequencer(env: Env, obj: unknown) {
  if (!env.ALTERAN_SEQUENCER) {
    console.warn('notifySequencer: SEQUENCER binding missing');
    return;
  }
  try {
    const id = env.ALTERAN_SEQUENCER.idFromName('default');
    const stub = env.ALTERAN_SEQUENCER.get(id);
    await stub.fetch('https://sequencer/commit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(obj),
    });
  } catch (error) {
    console.warn('notifySequencer: failed to POST /commit to sequencer', error);
  }
}

export async function notifySequencerIdentity(
  environment: Env,
  payload: SequencerIdentityEvent,
): Promise<void> {
  if (!environment.ALTERAN_SEQUENCER) {
    console.warn('notifySequencerIdentity: SEQUENCER binding missing');
    return;
  }
  try {
    const id = environment.ALTERAN_SEQUENCER.idFromName('default');
    const stub = environment.ALTERAN_SEQUENCER.get(id);
    await stub.fetch('https://sequencer/identity', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
  } catch (error) {
    console.warn('notifySequencerIdentity: failed to POST /identity to sequencer', error);
  }
}
