const CORS_EXEMPT_PREFIXES: readonly string[] = [
  '/oauth/authorize',
  '/oauth/consent',
] as const;

export const CORS_ALLOW_METHODS = 'GET, POST, PUT, DELETE, HEAD, OPTIONS';

export const CORS_ALLOW_HEADERS = [
  'Authorization',
  'DPoP',
  'Accept-Signature',
  'Signature',
  'Signature-Input',
  'Atproto-Space-Audience',
  'Content-Type',
  'Atproto-Proxy',
  'Atproto-Accept-Labelers',
  'Atproto-Accept-Personalized-Feed',
].join(', ');

const AUTO_EXPOSED_RESPONSE_HEADERS: readonly (readonly [string, string])[] = [
  ['DPoP-Nonce', 'DPoP-Nonce'],
  ['Atproto-Space-Commit', 'atproto-space-commit'],
  ['Atproto-Space-Record', 'atproto-space-record'],
  ['Signature-Input', 'signature-input'],
  ['Signature', 'signature'],
  ['RateLimit-Limit', 'RateLimit-Limit'],
  ['RateLimit-Remaining', 'RateLimit-Remaining'],
  ['RateLimit-Reset', 'RateLimit-Reset'],
  ['RateLimit-Policy', 'RateLimit-Policy'],
  ['Retry-After', 'Retry-After'],
] as const;

// Response.redirect() (and a few other constructors) returns a Response whose
// headers are immutable. Re-wrap into a fresh Response so downstream middleware
// can attach CORS / X-Request-ID without throwing "Can't modify immutable
// headers" at the Workers runtime.
export function ensureMutableResponse(response: Response): Response {
  return new Response(response.body, response);
}

function decodePathSafely(pathname: string): string {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return pathname.replace(/%[0-9a-fA-F]{2}/g, (encodedByte) => {
      try {
        return decodeURIComponent(encodedByte);
      } catch {
        return encodedByte;
      }
    });
  }
}

function normalizeCorsPathname(pathname: string): string {
  const decoded = decodePathSafely(pathname).replace(/\\/g, '/');
  const collapsed = decoded.replace(/\/{2,}/g, '/');
  const resolvedSegments: string[] = [];

  for (const segment of collapsed.split('/')) {
    if (!segment || segment === '.') continue;
    if (segment === '..') {
      resolvedSegments.pop();
      continue;
    }
    resolvedSegments.push(segment.toLowerCase());
  }

  return `/${resolvedSegments.join('/')}`;
}

export function isCorsExemptPath(pathname: string): boolean {
  const normalized = normalizeCorsPathname(pathname);
  return CORS_EXEMPT_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

export function createCorsPreflightResponse(request: Request): Response {
  const pathname = new URL(request.url).pathname;
  if (isCorsExemptPath(pathname)) {
    return new Response(null, { status: 204 });
  }

  const headers = new Headers({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': CORS_ALLOW_METHODS,
    'Access-Control-Allow-Headers': CORS_ALLOW_HEADERS,
    'Access-Control-Max-Age': '86400',
  });
  return new Response(null, { status: 204, headers });
}

export function mergeHeaderTokens(
  headers: Headers,
  headerName: string,
  additionalTokens: readonly string[],
): void {
  const existingValue = headers.get(headerName);
  const existingTokens = existingValue
    ? existingValue.split(',').map((token) => token.trim()).filter(Boolean)
    : [];

  const seenLowercase = new Set<string>();
  const mergedTokens: string[] = [];

  for (const token of [...existingTokens, ...additionalTokens]) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    const normalized = trimmed.toLowerCase();
    if (seenLowercase.has(normalized)) continue;
    seenLowercase.add(normalized);
    mergedTokens.push(trimmed);
  }

  if (mergedTokens.length > 0) {
    headers.set(headerName, mergedTokens.join(', '));
  }
}

export function appendVaryHeader(headers: Headers, tokens: readonly string[]): void {
  mergeHeaderTokens(headers, 'Vary', tokens);
}

export function applyCorsResponseHeaders(pathname: string, headers: Headers): void {
  if (headers.has('Vary')) {
    mergeHeaderTokens(headers, 'Vary', []);
  }

  if (isCorsExemptPath(pathname)) {
    headers.delete('Access-Control-Allow-Origin');
    headers.delete('Access-Control-Allow-Headers');
    headers.delete('Access-Control-Allow-Methods');
    headers.delete('Access-Control-Expose-Headers');
    return;
  }

  headers.set('Access-Control-Allow-Origin', '*');

  const exposedHeaders: string[] = [];
  for (const [responseHeader, exposedToken] of AUTO_EXPOSED_RESPONSE_HEADERS) {
    if (headers.has(responseHeader)) {
      exposedHeaders.push(exposedToken);
    }
  }

  if (exposedHeaders.length > 0 || headers.has('Access-Control-Expose-Headers')) {
    mergeHeaderTokens(headers, 'Access-Control-Expose-Headers', exposedHeaders);
  }
}

export async function handleCorsMiddleware(
  request: Request,
  next: () => Promise<Response>,
  onUnhandledError?: (error: unknown) => void,
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return createCorsPreflightResponse(request);
  }

  let response: Response;
  try {
    response = ensureMutableResponse(await next());
  } catch (error) {
    onUnhandledError?.(error);
    response = new Response(
      JSON.stringify({
        error: 'InternalError',
        message: 'Internal server error',
      }),
      { status: 500, headers: { 'Content-Type': 'application/json' } },
    );
  }

  const pathname = new URL(request.url).pathname;
  applyCorsResponseHeaders(pathname, response.headers);
  return response;
}
