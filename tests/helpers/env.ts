import { Miniflare } from "miniflare";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { D1Database, R2Bucket } from "@cloudflare/workers-types";
import type { Env } from "../../src/env";
import { withLocalBodies } from "./local-r2";

const MIGRATIONS_DIR = join(import.meta.dirname, "..", "..", "migrations");

// Cloudflare D1's exec() splits input on newlines, so multiline statements
// must be flattened to a single line. Strip SQL comments outside quoted
// literals first so `--` comments do not swallow subsequent SQL clauses.
export function normalizeMigrationStatement(sql: string): string {
  let normalized = "";
  let index = 0;
  let activeQuote: string | null = null;

  while (index < sql.length) {
    const character = sql[index];
    const nextCharacter = sql[index + 1];

    if (activeQuote !== null) {
      normalized += character;
      if (character === activeQuote) {
        if (nextCharacter === activeQuote) {
          normalized += nextCharacter;
          index += 2;
          continue;
        }
        activeQuote = null;
      }
      index += 1;
      continue;
    }

    if (character === "'" || character === '"' || character === "`") {
      activeQuote = character;
      normalized += character;
      index += 1;
      continue;
    }

    if (character === "-" && nextCharacter === "-") {
      index += 2;
      while (index < sql.length && sql[index] !== "\n") {
        index += 1;
      }
      continue;
    }

    if (character === "/" && nextCharacter === "*") {
      index += 2;
      while (
        index < sql.length &&
        !(sql[index] === "*" && sql[index + 1] === "/")
      ) {
        index += 1;
      }
      if (index < sql.length) {
        index += 2;
      }
      normalized += " ";
      continue;
    }

    if (character === "\r" || character === "\n") {
      normalized += " ";
      index += 1;
      continue;
    }

    normalized += character;
    index += 1;
  }

  return normalized.trim();
}

// Drizzle separates statements with a literal "--> statement-breakpoint"
// sentinel. D1's exec() accepts a multi-statement string, but the in-memory
// runtime is happier when we feed statements one at a time.
function loadMigrationStatements(): string[] {
  const files = readdirSync(MIGRATIONS_DIR)
    .filter((name) => name.endsWith(".sql"))
    .sort();
  const statements: string[] = [];
  for (const file of files) {
    const sql = readFileSync(join(MIGRATIONS_DIR, file), "utf8");
    for (const chunk of sql.split("--> statement-breakpoint")) {
      const normalized = normalizeMigrationStatement(chunk);
      if (normalized) statements.push(normalized);
    }
  }
  return statements;
}

async function applyMigrations(database: D1Database): Promise<void> {
  for (const statement of loadMigrationStatements()) {
    await database.exec(statement);
  }
}

// Miniflare spawns a workerd subprocess; the bindings returned by
// getD1Database/getR2Bucket are HTTP-backed proxies. If the Miniflare instance
// is garbage collected, the subprocess is killed and the bindings start
// throwing ConnectionRefused mid-test. Retain every instance until the test
// file finishes; tests/setup.ts disposes them so workerd processes do not
// accumulate across files (each holds ~50 MB).
const retainedMiniflare: Miniflare[] = [];

export async function disposeTestEnvironments(): Promise<void> {
  const instances = retainedMiniflare.splice(0);
  await Promise.all(instances.map((instance) => instance.dispose()));
}

export async function makeEnv(overrides: Partial<Env> = {}): Promise<Env> {
  const mf = new Miniflare({
    d1Databases: { DB: ":memory:" },
    r2Buckets: ["BLOBS"],
    compatibilityDate: "2025-10-02",
    script: "export default { fetch: () => new Response('ok') }",
    modules: true,
    bindings: {
      PDS_DID: "did:example:test",
      PDS_HANDLE: "test.example",
      USER_PASSWORD: "pwd",
      REFRESH_TOKEN: "access-secret",
      REFRESH_TOKEN_SECRET: "refresh-secret",
      PDS_MAX_BLOB_SIZE: "5242880",
      PDS_ALLOWED_MIME: "image/png,image/jpeg",
      PDS_OAUTH_CLIENT_HOSTS: "client.example",
    },
  });
  retainedMiniflare.push(mf);
  await mf.ready;
  const ALTERAN_DB = (await mf.getD1Database("DB")) as unknown as D1Database;
  const ALTERAN_BLOBS = withLocalBodies(
    (await mf.getR2Bucket("BLOBS")) as unknown as R2Bucket,
  );
  await applyMigrations(ALTERAN_DB);
  return {
    ALTERAN_DB,
    ALTERAN_BLOBS,
    PDS_DID: "did:example:test",
    PDS_HANDLE: "test.example",
    USER_PASSWORD: "pwd",
    PDS_OAUTH_CLIENT_HOSTS: "client.example",
    ...overrides,
  } as Env;
}

export const ctx = {
  waitUntil: (_p: Promise<any>) => {},
  passThroughOnException: () => {},
} as unknown as ExecutionContext;
