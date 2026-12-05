const IPV4_MAX_UINT32 = 0xffffffff;
const IPV6_MAX_UINT128 = (1n << 128n) - 1n;

const STRICT_IPV4_OCTET_PATTERN = /^(?:0|[1-9]\d{0,2})$/;
const IPV6_HEXTET_PATTERN = /^[0-9a-f]{1,4}$/;
const DNS_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const NUMERIC_TLD_PATTERN = /^\d+$/;

const BLOCKED_IPV4_CIDRS: readonly (readonly [string, number])[] = [
  ['0.0.0.0', 8], // "This network" (RFC 1122)
  ['10.0.0.0', 8], // Private-Use (RFC 1918)
  ['100.64.0.0', 10], // Shared Address Space / CGNAT (RFC 6598)
  ['127.0.0.0', 8], // Loopback (RFC 1122)
  ['169.254.0.0', 16], // Link-Local (RFC 3927)
  ['172.16.0.0', 12], // Private-Use (RFC 1918)
  ['192.0.0.0', 24], // IETF Protocol Assignments (RFC 6890)
  ['192.0.2.0', 24], // Documentation TEST-NET-1 (RFC 5737)
  ['192.88.99.0', 24], // 6to4 Relay Anycast (RFC 7526)
  ['192.168.0.0', 16], // Private-Use (RFC 1918)
  ['198.18.0.0', 15], // Benchmarking (RFC 2544)
  ['198.51.100.0', 24], // Documentation TEST-NET-2 (RFC 5737)
  ['203.0.113.0', 24], // Documentation TEST-NET-3 (RFC 5737)
  ['224.0.0.0', 4], // Multicast (RFC 5771)
  ['240.0.0.0', 4], // Reserved & Broadcast 255.255.255.255/32 (RFC 1112)
];

const RESERVED_TLDS: readonly string[] = [
  'localhost',
  'local',
  'internal',
  'arpa',
  'onion',
  'alt',
  'invalid',
];

function stripBrackets(value: string): string {
  const trimmed = value.trim().toLowerCase();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseIpv4ToUint32(rawAddress: string): number | null {
  const parts = rawAddress.split('.');
  if (parts.length !== 4) {
    return null;
  }

  let address = 0;
  for (const part of parts) {
    if (!STRICT_IPV4_OCTET_PATTERN.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet < 0 || octet > 255) {
      return null;
    }
    address = ((address << 8) | octet) >>> 0;
  }

  return address;
}

function isIpv4InCidr(
  address: number,
  networkAddress: number,
  prefixBits: number,
): boolean {
  if (prefixBits === 0) {
    return true;
  }
  const mask = (IPV4_MAX_UINT32 << (32 - prefixBits)) >>> 0;
  return ((address & mask) >>> 0) === ((networkAddress & mask) >>> 0);
}

const PARSED_BLOCKED_IPV4_CIDRS: readonly (readonly [number, number])[] =
  BLOCKED_IPV4_CIDRS.map(([base, prefixBits]) => {
    const parsed = parseIpv4ToUint32(base);
    if (parsed === null) {
      throw new Error(`Invalid static IPv4 CIDR base: ${base}`);
    }
    return [parsed, prefixBits] as const;
  });

export function isBlockedIpv4Uint32(address: number): boolean {
  return PARSED_BLOCKED_IPV4_CIDRS.some(([networkAddress, prefixBits]) =>
    isIpv4InCidr(address, networkAddress, prefixBits)
  );
}

function parseHextetGroup(group: string): readonly number[] | null {
  if (group === '') {
    return [];
  }
  const rawSegments = group.split(':');
  const hextets: number[] = [];

  for (let index = 0; index < rawSegments.length; index += 1) {
    const segment = rawSegments[index];
    if (segment === undefined || segment.length === 0) {
      return null;
    }
    const isLastSegment = index === rawSegments.length - 1;
    if (isLastSegment && segment.includes('.')) {
      const embeddedIpv4 = parseIpv4ToUint32(segment);
      if (embeddedIpv4 === null) {
        return null;
      }
      hextets.push((embeddedIpv4 >>> 16) & 0xffff);
      hextets.push(embeddedIpv4 & 0xffff);
      continue;
    }
    if (!IPV6_HEXTET_PATTERN.test(segment)) {
      return null;
    }
    hextets.push(parseInt(segment, 16));
  }

  return hextets;
}

export function parseIpv6ToBigInt(rawAddress: string): bigint | null {
  const normalized = stripBrackets(rawAddress);
  if (
    normalized.length === 0 ||
    !normalized.includes(':') ||
    normalized.includes('%') ||
    normalized.includes(':::')
  ) {
    return null;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let allHextets: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseHextetGroup(doubleColonParts[0] ?? '');
    if (parsed === null || parsed.length !== 8) {
      return null;
    }
    allHextets = [...parsed];
  } else {
    const leftGroup = doubleColonParts[0] ?? '';
    const rightGroup = doubleColonParts[1] ?? '';
    // Embedded IPv4 may only appear in the trailing group when `::` is used.
    if (leftGroup.includes('.')) {
      return null;
    }
    const leftHextets = parseHextetGroup(leftGroup);
    const rightHextets = parseHextetGroup(rightGroup);
    if (leftHextets === null || rightHextets === null) {
      return null;
    }
    const missingZeroGroups = 8 - (leftHextets.length + rightHextets.length);
    if (missingZeroGroups < 1) {
      return null;
    }
    allHextets = [
      ...leftHextets,
      ...new Array<number>(missingZeroGroups).fill(0),
      ...rightHextets,
    ];
  }

  if (allHextets.length !== 8) {
    return null;
  }

  let address = 0n;
  for (const hextet of allHextets) {
    address = (address << 16n) | BigInt(hextet);
  }
  return address;
}

function isIpv6InCidr(
  address: bigint,
  networkAddress: bigint,
  prefixBits: number,
): boolean {
  if (prefixBits === 0) {
    return true;
  }
  const shift = BigInt(128 - prefixBits);
  const mask = (IPV6_MAX_UINT128 << shift) & IPV6_MAX_UINT128;
  return (address & mask) === (networkAddress & mask);
}

function mustParseIpv6(address: string): bigint {
  const parsed = parseIpv6ToBigInt(address);
  if (parsed === null) {
    throw new Error(`Invalid static IPv6 CIDR base: ${address}`);
  }
  return parsed;
}

const GLOBAL_UNICAST_V6_BASE = mustParseIpv6('2000::');

// Special-purpose non-globally-reachable or transition blocks inside 2000::/3.
// Everything outside 2000::/3 (loopback ::1, unspecified ::, IPv4-mapped ::ffff:0:0/96,
// IPv4-compatible ::/96, NAT64 64:ff9b::/96 & 64:ff9b:1::/48, discard 100::/64,
// ULA fc00::/7, link-local fe80::/10, site-local fec0::/10, multicast ff00::/8)
// is already blocked by requiring membership in 2000::/3.
const BLOCKED_GLOBAL_UNICAST_V6_CIDRS: readonly (readonly [bigint, number])[] = [
  [mustParseIpv6('2001::'), 23], // IETF Protocol Assignments incl. Teredo 2001::/32, Benchmarking, ORCHID
  [mustParseIpv6('2001:db8::'), 32], // Documentation (RFC 3849)
  [mustParseIpv6('2002::'), 16], // 6to4 (RFC 3056)
  [mustParseIpv6('3fff::'), 20], // Documentation (RFC 9637)
];

export function isBlockedIpv6BigInt(address: bigint): boolean {
  if (!isIpv6InCidr(address, GLOBAL_UNICAST_V6_BASE, 3)) {
    return true;
  }
  return BLOCKED_GLOBAL_UNICAST_V6_CIDRS.some(([networkAddress, prefixBits]) =>
    isIpv6InCidr(address, networkAddress, prefixBits)
  );
}

export function isIpLiteral(hostname: string): boolean {
  const normalized = stripBrackets(hostname);
  if (normalized.length === 0) {
    return false;
  }
  if (normalized.includes(':')) {
    return true;
  }
  if (parseIpv4ToUint32(normalized) !== null) {
    return true;
  }
  return /^[0-9.]+$/.test(normalized) || /^0x[0-9a-f]+$/.test(normalized);
}

export function isBlockedIpAddress(rawAddress: string): boolean {
  const normalized = stripBrackets(rawAddress);
  if (normalized.length === 0) {
    return true;
  }

  const ipv4 = parseIpv4ToUint32(normalized);
  if (ipv4 !== null) {
    return isBlockedIpv4Uint32(ipv4);
  }

  if (normalized.includes(':')) {
    const ipv6 = parseIpv6ToBigInt(normalized);
    if (ipv6 === null) {
      return true;
    }
    return isBlockedIpv6BigInt(ipv6);
  }

  return true;
}

export function normalizeHostname(rawHostname: string): string | null {
  const lowered = stripBrackets(rawHostname);
  if (lowered.length === 0 || lowered.includes('..')) {
    return null;
  }
  const withoutTrailingDot = lowered.endsWith('.')
    ? lowered.slice(0, -1)
    : lowered;
  if (withoutTrailingDot.length === 0 || withoutTrailingDot.length > 253) {
    return null;
  }
  return withoutTrailingDot;
}

export function isBlockedExternalHostname(
  rawHostname: string,
  options?: { readonly allowExampleTld?: boolean },
): boolean {
  if (isIpLiteral(rawHostname)) {
    return true;
  }

  const normalized = normalizeHostname(rawHostname);
  if (normalized === null) {
    return true;
  }

  const labels = normalized.split('.');
  if (labels.length < 2) {
    return true;
  }

  for (const label of labels) {
    if (!DNS_LABEL_PATTERN.test(label)) {
      return true;
    }
  }

  const topLevelDomain = labels[labels.length - 1] ?? '';
  if (NUMERIC_TLD_PATTERN.test(topLevelDomain)) {
    return true;
  }

  if (RESERVED_TLDS.includes(topLevelDomain)) {
    return true;
  }

  if (!options?.allowExampleTld && topLevelDomain === 'example') {
    return true;
  }

  return false;
}
