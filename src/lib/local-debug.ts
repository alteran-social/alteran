import type { Env } from '../env';

const ALLOWED_LOCAL_DEBUG_ENVIRONMENTS: ReadonlySet<string> = new Set([
  'development',
  'dev',
  'local',
  'test',
]);

function extractHostname(rawHost: string): string | null {
  const trimmed = rawHost.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed === '::1' || trimmed === '[::1]') return '::1';

  const candidateUrl = trimmed.includes('://') ? trimmed : `http://${trimmed}`;
  try {
    return new URL(candidateUrl).hostname.toLowerCase().replace(/\.+$/, '');
  } catch {
    return null;
  }
}

function isIpv4Loopback(hostname: string): boolean {
  const octets = hostname.split('.');
  if (octets.length !== 4 || octets[0] !== '127') return false;
  return octets.every((octet) => {
    if (!/^\d{1,3}$/.test(octet)) return false;
    const value = Number(octet);
    return value >= 0 && value <= 255;
  });
}

function isLoopbackHostname(hostname: string): boolean {
  return (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    isIpv4Loopback(hostname) ||
    hostname === '::1' ||
    hostname === '[::1]'
  );
}

function extractRequestHostname(request: Request): string | null {
  try {
    return new URL(request.url).hostname.toLowerCase().replace(/\.+$/, '') || null;
  } catch {
    return null;
  }
}

export function isLocalDebugAllowed(environment: Env, request?: Request): boolean {
  const environmentName = environment.ENVIRONMENT?.trim().toLowerCase();
  if (environmentName && !ALLOWED_LOCAL_DEBUG_ENVIRONMENTS.has(environmentName)) {
    return false;
  }

  const configuredHost = environment.PDS_HOSTNAME?.trim();
  let hasVerifiedLoopbackHost = false;

  if (configuredHost) {
    const hostname = extractHostname(configuredHost);
    if (hostname === null || !isLoopbackHostname(hostname)) {
      return false;
    }
    hasVerifiedLoopbackHost = true;
  }

  if (request !== undefined) {
    const requestHostname = extractRequestHostname(request);
    if (requestHostname === null || !isLoopbackHostname(requestHostname)) {
      return false;
    }
    hasVerifiedLoopbackHost = true;
  }

  // Fail closed when neither PDS_HOSTNAME nor a request URL proves a loopback host.
  return hasVerifiedLoopbackHost;
}
