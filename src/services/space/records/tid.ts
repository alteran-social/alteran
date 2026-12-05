import { type TidString, isValidTid } from '@atproto/syntax';

const SORTABLE_BASE32_ALPHABET = '234567abcdefghijklmnopqrstuvwxyz';
const CLOCK_ID_MASK = 0x3ff;

let lastTimestampMicroseconds = 0;
let cachedClockIdentifier: number | undefined;

function encodeSortableBase32(value: number, width: number): string {
  let encoded = '';
  let remaining = value;
  while (remaining > 0) {
    encoded = SORTABLE_BASE32_ALPHABET[remaining % 32] + encoded;
    remaining = Math.floor(remaining / 32);
  }
  return encoded.padStart(width, '2');
}

function decodeSortableBase32(encoded: string): number {
  let value = 0;
  for (let index = 0; index < encoded.length; index += 1) {
    const digit = SORTABLE_BASE32_ALPHABET.indexOf(encoded[index]);
    if (digit < 0) {
      return 0;
    }
    value = value * 32 + digit;
  }
  return value;
}

function getClockIdentifier(): number {
  if (cachedClockIdentifier === undefined) {
    const randomBytes = new Uint16Array(1);
    crypto.getRandomValues(randomBytes);
    cachedClockIdentifier = (randomBytes[0] ?? 0) & CLOCK_ID_MASK;
  }
  return cachedClockIdentifier;
}

function formatTid(timestampMicroseconds: number, clockIdentifier: number): TidString {
  const timestampPart = encodeSortableBase32(timestampMicroseconds, 11);
  const clockPart = encodeSortableBase32(clockIdentifier & CLOCK_ID_MASK, 2);
  return `${timestampPart}${clockPart}` as TidString;
}

export function generateSpaceTid(): TidString {
  const nowMicroseconds = Date.now() * 1000;
  const timestamp = Math.max(nowMicroseconds, lastTimestampMicroseconds + 1);
  lastTimestampMicroseconds = timestamp;
  return formatTid(timestamp, getClockIdentifier());
}

export function nextTidAfter(previousRevision?: string | null): TidString {
  const candidate = generateSpaceTid();
  if (!previousRevision || candidate > previousRevision) {
    return candidate;
  }

  if (!isValidTid(previousRevision)) {
    return candidate;
  }

  const previousTimestamp = decodeSortableBase32(previousRevision.slice(0, 11));
  const previousClock = decodeSortableBase32(previousRevision.slice(11, 13));
  const nextTimestamp = Math.max(
    lastTimestampMicroseconds + 1,
    previousTimestamp + 1,
  );
  lastTimestampMicroseconds = nextTimestamp;

  const bumped = formatTid(nextTimestamp, getClockIdentifier());
  if (bumped > previousRevision) {
    return bumped;
  }
  return formatTid(nextTimestamp + 1, previousClock);
}
