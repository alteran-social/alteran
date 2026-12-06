import { isValidTid } from '@atproto/syntax';
import { InvalidRequest } from '../../../lib/errors';

const SORTABLE_BASE32_ALPHABET = '234567abcdefghijklmnopqrstuvwxyz';
const TID_TIMESTAMP_LENGTH = 11;
const TID_CLOCK_LENGTH = 2;
const DEFAULT_FUTURE_SKEW_MILLISECONDS = 5 * 60 * 1000;

let lastTimestampMilliseconds = 0;
let timestampCounter = 0;
let clockIdentifier: number | undefined;

function encodeSortableBase32(value: number): string {
  if (value === 0) return '2';
  let encoded = '';
  let remaining = value;
  while (remaining > 0) {
    encoded = `${SORTABLE_BASE32_ALPHABET[remaining % 32]}${encoded}`;
    remaining = Math.floor(remaining / 32);
  }
  return encoded;
}

function decodeSortableBase32(encoded: string): number {
  let result = 0;
  for (let index = 0; index < encoded.length; index += 1) {
    const character = encoded[index];
    const digit = character ? SORTABLE_BASE32_ALPHABET.indexOf(character) : -1;
    if (digit === -1) {
      throw new InvalidRequest(`Invalid base32 character in TID: ${encoded}`);
    }
    result = result * 32 + digit;
  }
  return result;
}

function getClockIdentifier(): number {
  if (clockIdentifier === undefined) {
    clockIdentifier = Math.floor(Math.random() * 1024);
  }
  return clockIdentifier;
}

export function resetSpaceTidStateForTests(): void {
  lastTimestampMilliseconds = 0;
  timestampCounter = 0;
  clockIdentifier = undefined;
}

export function decodeTidTimestampMicros(tid: string): number {
  if (!isValidTid(tid)) {
    throw new InvalidRequest(`Invalid TID: ${tid}`);
  }
  return decodeSortableBase32(tid.slice(0, TID_TIMESTAMP_LENGTH));
}

export function formatTidFromTimestampMicros(
  timestampMicros: number,
  clockId = getClockIdentifier(),
): string {
  const timestampPart = encodeSortableBase32(timestampMicros).padStart(
    TID_TIMESTAMP_LENGTH,
    '2',
  );
  const clockPart = encodeSortableBase32(clockId & 0x3ff).padStart(
    TID_CLOCK_LENGTH,
    '2',
  );
  return `${timestampPart}${clockPart}`;
}

export function nextSpaceTid(
  previousTid?: string,
  nowMilliseconds = Date.now(),
): string {
  const currentMilliseconds = Math.max(nowMilliseconds, lastTimestampMilliseconds);
  if (currentMilliseconds === lastTimestampMilliseconds) {
    timestampCounter += 1;
  } else {
    timestampCounter = 0;
  }
  lastTimestampMilliseconds = currentMilliseconds;

  const clockId = getClockIdentifier();
  const candidateTimestampMicros = currentMilliseconds * 1000 + timestampCounter;
  const candidate = formatTidFromTimestampMicros(candidateTimestampMicros, clockId);

  if (previousTid === undefined || candidate > previousTid) {
    return candidate;
  }

  const previousMicros = decodeTidTimestampMicros(previousTid);
  return formatTidFromTimestampMicros(previousMicros + 1, clockId);
}

export function isFutureTid(
  tid: string,
  nowMilliseconds = Date.now(),
  maxFutureSkewMilliseconds = DEFAULT_FUTURE_SKEW_MILLISECONDS,
): boolean {
  const timestampMicros = decodeTidTimestampMicros(tid);
  return timestampMicros > (nowMilliseconds + maxFutureSkewMilliseconds) * 1000;
}
