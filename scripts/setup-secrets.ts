#!/usr/bin/env -S deno run -A
/**
 * Bootstrap secrets for Alteran PDS (Cloudflare Workers)
 *
 * Generates strong values for all required secrets (including secp256k1
 * `REPO_SIGNING_KEY` and P-256 `REPO_KEM_KEY` for ATProto Spaces) and prints
 * `wrangler secret put ...` commands. Optionally writes a `.dev.vars` file for
 * local development.
 *
 * Usage examples:
 *   deno task secrets:setup -- --env production --did did:web:example.com --handle user.example.com
 *   deno run -A scripts/setup-secrets.ts --write-dev-vars --did did:web:example.com --handle user.example.com
 *   deno run -A scripts/setup-secrets.ts --env staging
 */

import { P256Keypair, Secp256k1Keypair } from "@atproto/crypto";

function getArgument(name: string, fallback?: string): string | undefined {
  const index = Deno.args.findIndex(
    (entry) => entry === name || entry.startsWith(`${name}=`),
  );
  if (index === -1) return fallback;
  const value = Deno.args[index];
  if (value.includes("=")) return value.split("=").slice(1).join("=");
  return Deno.args[index + 1] ?? fallback;
}

function hasFlag(name: string): boolean {
  return Deno.args.includes(name);
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function randomBase64(byteLength = 32): string {
  const buffer = new Uint8Array(byteLength);
  crypto.getRandomValues(buffer);
  return encodeBase64(buffer);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

type GeneratedKey = {
  readonly privateKeyHex: string;
  readonly didKey: string;
};

async function generateRepoSigningKey(): Promise<GeneratedKey> {
  const keypair = await Secp256k1Keypair.create({ exportable: true });
  const privateKeyBytes = await keypair.export();
  return { privateKeyHex: toHex(privateKeyBytes), didKey: keypair.did() };
}

async function generateRepoKemKey(): Promise<GeneratedKey> {
  const keypair = await P256Keypair.create({ exportable: true });
  const privateKeyBytes = await keypair.export();
  return { privateKeyHex: toHex(privateKeyBytes), didKey: keypair.did() };
}

function printHeader(title: string): void {
  const line = "=".repeat(Math.max(60, title.length + 10));
  console.log(line);
  console.log(title);
  console.log(line);
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await Deno.stat(path);
    return true;
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) {
      return false;
    }
    throw error;
  }
}

async function main(): Promise<void> {
  const environment = (getArgument("--env") ?? "production").trim();
  const did = (getArgument("--did") ?? "did:web:example.com").trim();
  const handle = (getArgument("--handle") ?? "user.example.com").trim();
  const password = getArgument("--password") ?? randomBase64(24);
  const writeDevVars = hasFlag("--write-dev-vars");
  const force = hasFlag("--force");

  const sessionJwtSecret = randomBase64(32);
  const refreshSecret = randomBase64(32);
  const signingKey = await generateRepoSigningKey();
  const kemKey = await generateRepoKemKey();

  printHeader("Generated Secrets");
  console.log(`PDS_DID            = ${did}`);
  console.log(`PDS_HANDLE         = ${handle}`);
  console.log(`USER_PASSWORD      = ${password}`);
  console.log(`SESSION_JWT_SECRET = ${sessionJwtSecret}`);
  console.log(`REFRESH_TOKEN      = ${refreshSecret}`);
  console.log(`REPO_SIGNING_KEY   = <secp256k1 hex, hidden>`);
  console.log(`REPO_SIGNING_DID   = ${signingKey.didKey}`);
  console.log(`REPO_KEM_KEY       = <p256 hex, hidden>`);
  console.log(`REPO_KEM_DID       = ${kemKey.didKey}`);
  console.log();

  printHeader(`Wrangler Commands (${environment})`);
  const environmentFlag = environment ? ` --env ${environment}` : "";
  const commands = [
    `wrangler secret put PDS_DID${environmentFlag}`,
    `wrangler secret put PDS_HANDLE${environmentFlag}`,
    `wrangler secret put USER_PASSWORD${environmentFlag}`,
    `wrangler secret put SESSION_JWT_SECRET${environmentFlag}`,
    `wrangler secret put REFRESH_TOKEN${environmentFlag}`,
    `wrangler secret put REPO_SIGNING_KEY${environmentFlag}`,
    `wrangler secret put REPO_KEM_KEY${environmentFlag}`,
  ];
  console.log(commands.join("\n"));
  console.log();
  console.log("Paste the following when prompted:");
  console.log(`  PDS_DID:            ${did}`);
  console.log(`  PDS_HANDLE:         ${handle}`);
  console.log(`  USER_PASSWORD:      ${password}`);
  console.log(`  SESSION_JWT_SECRET: ${sessionJwtSecret}`);
  console.log(`  REFRESH_TOKEN:      ${refreshSecret}`);
  console.log(`  REPO_SIGNING_KEY:   ${signingKey.privateKeyHex}`);
  console.log(`  REPO_KEM_KEY:       ${kemKey.privateKeyHex}`);

  if (writeDevVars) {
    const targetPath = ".dev.vars";
    if ((await fileExists(targetPath)) && !force) {
      console.error("\n.dev.vars already exists. Use --force to overwrite.");
    } else {
      const content = [
        `# Generated by setup-secrets.ts on ${new Date().toISOString()}`,
        `PDS_DID=${did}`,
        `PDS_HANDLE=${handle}`,
        `USER_PASSWORD=${password}`,
        `SESSION_JWT_SECRET=${sessionJwtSecret}`,
        `REFRESH_TOKEN=${refreshSecret}`,
        `REPO_SIGNING_KEY=${signingKey.privateKeyHex}`,
        `REPO_KEM_KEY=${kemKey.privateKeyHex}`,
        `PDS_CORS_ORIGIN=*`,
      ].join("\n") + "\n";
      await Deno.writeTextFile(targetPath, content);
      console.log(`\nWrote ${targetPath}`);
    }
  }

  console.log("\nDone. Next steps:");
  console.log("- Apply D1 migrations: deno task db:apply");
  console.log("- Publish #atproto_kem to PLC (if did:plc): deno run -A scripts/publish-kem-key.ts --pds https://<your-host> --identifier <your-handle>");
  console.log(`- Deploy: deno task deploy${environmentFlag}`);
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    const detail = error instanceof Error ? (error.stack ?? error.message) : String(error);
    console.error(detail);
    Deno.exit(1);
  });
}
