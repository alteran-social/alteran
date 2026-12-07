#!/usr/bin/env bun
/**
 * Publish this PDS's configured `#atproto_kem` key to `plc.directory`.
 *
 * Flow:
 *   1. Authenticate via `com.atproto.server.createSession`
 *   2. Fetch recommended DID credentials via `com.atproto.identity.getRecommendedDidCredentials`
 *   3. Sign the PLC update operation via `com.atproto.identity.signPlcOperation`
 *   4. Submit the signed operation via `com.atproto.identity.submitPlcOperation`
 *
 * Usage:
 *   bun scripts/publish-kem-key.ts \
 *     --pds https://your-pds.example.com \
 *     --identifier user.example.com \
 *     [--password "$USER_PASSWORD"] \
 *     [--token "$PLC_TOKEN"] \
 *     [--dry-run]
 */

type ParsedArguments = Readonly<Record<string, string | boolean>>;

type SessionResponse = {
  readonly did: string;
  readonly handle: string;
  readonly accessJwt: string;
};

type RecommendedCredentialsResponse = {
  readonly rotationKeys?: readonly string[];
  readonly alsoKnownAs?: readonly string[];
  readonly verificationMethods?: Readonly<Record<string, string>>;
  readonly services?: Readonly<Record<string, { readonly type: string; readonly endpoint: string }>>;
};

type SignOperationResponse = {
  readonly operation: Record<string, unknown>;
};

export function parseCommandArguments(
  rawArguments: readonly string[],
): ParsedArguments {
  const parsed: Record<string, string | boolean> = {};
  for (let index = 0; index < rawArguments.length; index += 1) {
    const token = rawArguments[index];
    if (!token.startsWith("--")) continue;
    const equalsIndex = token.indexOf("=");
    if (equalsIndex > 2) {
      parsed[token.slice(2, equalsIndex)] = token.slice(equalsIndex + 1);
      continue;
    }
    const key = token.slice(2);
    const nextToken = rawArguments[index + 1];
    if (nextToken !== undefined && !nextToken.startsWith("--")) {
      parsed[key] = nextToken;
      index += 1;
    } else {
      parsed[key] = true;
    }
  }
  return parsed;
}

function getStringArgument(
  parsed: ParsedArguments,
  name: string,
  environmentFallback?: string,
): string {
  const flagValue = parsed[name];
  if (typeof flagValue === "string" && flagValue.trim().length > 0) {
    return flagValue.trim();
  }
  return (environmentFallback ?? "").trim();
}

// One iterator serves every read: ending a `for await` over stdin destroys
// the stream, so any later prompt would fail.
let standardInput: AsyncIterator<Uint8Array> | undefined;
let pendingInput: number[] = [];

async function readInputByte(): Promise<number | null> {
  standardInput ??= (process.stdin as AsyncIterable<Uint8Array>)[Symbol.asyncIterator]();
  while (pendingInput.length === 0) {
    const next = await standardInput.next();
    if (next.done) return null;
    pendingInput = Array.from(next.value);
  }
  return pendingInput.shift() ?? null;
}

async function readLine(hidden: boolean): Promise<string> {
  const bytes: number[] = [];
  while (true) {
    const value = await readInputByte();
    if (value === null) break;
    if (hidden && value === 0x03) {
      process.stdout.write("\n");
      process.exit(130);
    }
    if (value === 0x0d || value === 0x0a) break;
    if (hidden && (value === 0x7f || value === 0x08)) {
      bytes.pop();
      continue;
    }
    bytes.push(value);
  }
  return new TextDecoder().decode(new Uint8Array(bytes)).trim();
}

async function promptPassword(label: string): Promise<string> {
  process.stdout.write(`${label}: `);
  const raw = process.stdin.isTTY;
  if (raw) process.stdin.setRawMode(true);
  try {
    return await readLine(raw);
  } finally {
    if (raw) {
      process.stdin.setRawMode(false);
      process.stdout.write("\n");
    }
    // Released after the prompt so stdin does not keep the process alive;
    // a later read resumes it.
    process.stdin.pause();
    if (raw) process.stdin.unref();
  }
}

async function requestJson<T>(
  method: "GET" | "POST",
  url: string,
  options: {
    readonly bearerToken?: string;
    readonly body?: unknown;
  } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    accept: "application/json",
  };
  if (options.bearerToken) {
    headers.authorization = `Bearer ${options.bearerToken}`;
  }
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
  }

  const response = await fetch(url, {
    method,
    headers,
    ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });

  const text = await response.text();
  let payload: unknown = null;
  if (text.length > 0) {
    try {
      payload = JSON.parse(text);
    } catch {
      // Keep raw response text for error reporting below.
    }
  }

  if (!response.ok) {
    const detail = payload !== null ? JSON.stringify(payload) : text;
    throw new Error(`${method} ${url} failed (${response.status}): ${detail}`);
  }

  return payload as T;
}

async function main(): Promise<void> {
  const parsed = parseCommandArguments(process.argv.slice(2));
  const rawPdsUrl = getStringArgument(parsed, "pds", process.env["PDS_URL"]);
  const identifier = getStringArgument(
    parsed,
    "identifier",
    process.env["PDS_IDENTIFIER"] ?? process.env["PDS_HANDLE"],
  );
  let password = getStringArgument(
    parsed,
    "password",
    process.env["PDS_PASSWORD"] ?? process.env["USER_PASSWORD"],
  );
  const plcToken = getStringArgument(parsed, "token", process.env["PLC_TOKEN"]);
  const dryRun = parsed["dry-run"] === true;

  if (!rawPdsUrl || !identifier) {
    console.error(
      "Usage: bun scripts/publish-kem-key.ts --pds https://your-pds.example.com --identifier user.example.com [--password <pwd>] [--token <plc-token>] [--dry-run]",
    );
    process.exit(2);
  }

  const pdsUrl = rawPdsUrl.replace(/\/+$/, "");
  if (!password) {
    password = await promptPassword(`Password for ${identifier} on ${pdsUrl}`);
  }
  if (!password) {
    console.error("ERROR: password is required");
    process.exit(2);
  }

  const session = await requestJson<SessionResponse>(
    "POST",
    `${pdsUrl}/xrpc/com.atproto.server.createSession`,
    { body: { identifier, password } },
  );

  const credentials = await requestJson<RecommendedCredentialsResponse>(
    "GET",
    `${pdsUrl}/xrpc/com.atproto.identity.getRecommendedDidCredentials`,
    { bearerToken: session.accessJwt },
  );

  const kemKey = credentials.verificationMethods?.atproto_kem;
  if (!kemKey) {
    throw new Error(
      "PDS did not return verificationMethods.atproto_kem. Configure REPO_KEM_KEY via `wrangler secret put REPO_KEM_KEY` first.",
    );
  }

  console.log(`DID:             ${session.did}`);
  console.log(`Signing key:     ${credentials.verificationMethods?.atproto ?? "<missing>"}`);
  console.log(`KEM key:         ${kemKey}`);

  const signed = await requestJson<SignOperationResponse>(
    "POST",
    `${pdsUrl}/xrpc/com.atproto.identity.signPlcOperation`,
    {
      bearerToken: session.accessJwt,
      body: {
        ...(plcToken ? { token: plcToken } : {}),
        rotationKeys: credentials.rotationKeys,
        alsoKnownAs: credentials.alsoKnownAs,
        verificationMethods: credentials.verificationMethods,
        services: credentials.services,
      },
    },
  );

  if (dryRun) {
    console.log("\n--dry-run enabled; signed PLC operation not submitted:");
    console.log(JSON.stringify(signed.operation, null, 2));
    return;
  }

  await requestJson<unknown>(
    "POST",
    `${pdsUrl}/xrpc/com.atproto.identity.submitPlcOperation`,
    {
      bearerToken: session.accessJwt,
      body: { operation: signed.operation },
    },
  );

  console.log(`\nSuccessfully published #atproto_kem (${kemKey}) to plc.directory for ${session.did}.`);
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    const detail = error instanceof Error ? error.message : String(error);
    console.error(`ERROR: ${detail}`);
    process.exit(1);
  });
}
