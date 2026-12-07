// Task runner for Quint typechecking, simulation tests, shared-server
// Apalache verification, and negative mutation counterexample proofs.

import { readdir } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  APALACHE_VERSION,
  runQuintCommand,
  withApalacheServer,
} from "./quint-apalache.ts";

export { APALACHE_VERSION };
export const DEFAULT_MAX_STEPS = 10;

export const DEFAULT_MAX_STEPS_BY_SPECIFICATION: Readonly<Record<string, number>> = {
  space_blob_isolation: 9,
  space_lifecycle_cas: 8,
  space_import_maintenance_cas: 8,
  space_notifications_outbox: 9,
  space_auth_credentials: 8,
  space_scopes_policies: 2,
};

export type QuintSubcommand = "check" | "test" | "verify" | "mutate";

export type QuintMutationTarget = {
  readonly step: string;
  readonly invariant: string;
  readonly maxSteps: number;
};

export type QuintSpecificationMetadata = {
  readonly maxSteps: number;
  readonly mutations: readonly QuintMutationTarget[];
};

export type DiscoveredSpecification = {
  readonly name: string;
  readonly fileName: string;
  readonly absolutePath: string;
  readonly metadata: QuintSpecificationMetadata;
};

export type MutationValidationInput = {
  readonly exitCode: number;
  readonly outputJson: unknown;
  readonly counterexampleItf: unknown;
};

export type MutationValidationOutcome =
  | { readonly tag: "valid"; readonly stateCount: number }
  | { readonly tag: "invalid"; readonly reason: string };

type RawMutationPragma = {
  readonly step: string;
  readonly invariant: string;
  readonly explicitMaxSteps: number | null;
};

const IDENTIFIER_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const POSITIVE_INTEGER_PATTERN = /^[1-9][0-9]*$/;
const MAX_STEPS_PRAGMA_PATTERN = /^\s*\/\/\s*@quint-max-steps\s+(.+?)\s*$/;
const MUTATION_PRAGMA_PATTERN = /^\s*\/\/\s*@quint-mutation\s+(.+?)\s*$/;

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePositiveInteger(rawToken: string, context: string): number {
  if (!POSITIVE_INTEGER_PATTERN.test(rawToken)) {
    throw new Error(`Invalid positive integer "${rawToken}" in ${context}`);
  }
  const parsed = Number(rawToken);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`Out-of-range positive integer "${rawToken}" in ${context}`);
  }
  return parsed;
}

function parseIdentifier(rawToken: string, context: string): string {
  if (!IDENTIFIER_PATTERN.test(rawToken)) {
    throw new Error(`Invalid Quint identifier "${rawToken}" in ${context}`);
  }
  return rawToken;
}

export function parseQuintPragmas(
  sourceText: string,
  specificationName: string,
): QuintSpecificationMetadata {
  let explicitSpecificationMaxSteps: number | null = null;
  const rawMutations: RawMutationPragma[] = [];
  const lines = sourceText.split(/\r?\n/);

  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex];
    const location = `${specificationName}:${lineIndex + 1}`;
    const maxStepsMatch = MAX_STEPS_PRAGMA_PATTERN.exec(line);
    if (maxStepsMatch !== null) {
      const tokens = maxStepsMatch[1].trim().split(/\s+/);
      if (tokens.length !== 1) {
        throw new Error(`${location}: @quint-max-steps expects exactly 1 positive integer`);
      }
      explicitSpecificationMaxSteps = parsePositiveInteger(tokens[0], `${location} @quint-max-steps`);
      continue;
    }

    const mutationMatch = MUTATION_PRAGMA_PATTERN.exec(line);
    if (mutationMatch !== null) {
      const tokens = mutationMatch[1].trim().split(/\s+/);
      if (tokens.length !== 2 && tokens.length !== 3) {
        throw new Error(`${location}: @quint-mutation expects "<step> <invariant> [maxSteps]"`);
      }
      rawMutations.push({
        step: parseIdentifier(tokens[0], `${location} @quint-mutation step`),
        invariant: parseIdentifier(tokens[1], `${location} @quint-mutation invariant`),
        explicitMaxSteps: tokens.length === 3
          ? parsePositiveInteger(tokens[2], `${location} @quint-mutation maxSteps`)
          : null,
      });
    }
  }

  const maxSteps = explicitSpecificationMaxSteps ??
    DEFAULT_MAX_STEPS_BY_SPECIFICATION[specificationName] ??
    DEFAULT_MAX_STEPS;

  return {
    maxSteps,
    mutations: rawMutations.map((entry) => ({
      step: entry.step,
      invariant: entry.invariant,
      maxSteps: entry.explicitMaxSteps ?? maxSteps,
    })),
  };
}

export function validateMutationResult(
  input: MutationValidationInput,
): MutationValidationOutcome {
  const invalid = (reason: string): MutationValidationOutcome => ({ tag: "invalid", reason });
  if (input.exitCode !== 1) return invalid(`expected Quint exit code 1, received ${input.exitCode}`);
  if (!isPlainRecord(input.outputJson)) return invalid("Quint --out JSON is missing or not an object");
  if (input.outputJson.stage !== "verifying") {
    return invalid(`expected stage "verifying", received ${String(input.outputJson.stage)}`);
  }
  if (input.outputJson.status !== "violation") {
    return invalid(`expected status "violation", received ${String(input.outputJson.status)}`);
  }
  if (input.outputJson.message !== "found a counterexample") {
    return invalid(`expected message "found a counterexample", received ${String(input.outputJson.message)}`);
  }
  if (!Array.isArray(input.outputJson.errors) || input.outputJson.errors.length !== 0) {
    return invalid("expected empty errors array in Quint verification result");
  }
  if (!isPlainRecord(input.counterexampleItf)) return invalid("counterexample ITF file is missing or not an object");
  const states = input.counterexampleItf.states;
  if (!Array.isArray(states) || states.length === 0) return invalid("counterexample ITF trace has no states");
  return { tag: "valid", stateCount: states.length };
}

function resolveSpecificationsDirectory(): string {
  const override = process.env.QUINT_SPECS_DIR;
  return override && override.trim().length > 0
    ? override.trim()
    : resolve(import.meta.dirname, "..", "specs", "quint");
}

async function discoverSpecifications(
  directoryPath: string,
  filter?: string,
): Promise<readonly DiscoveredSpecification[]> {
  const discovered: DiscoveredSpecification[] = [];
  let entries;
  try {
    entries = await readdir(directoryPath, { withFileTypes: true });
  } catch (error) {
    if (isNotFound(error)) return [];
    throw error;
  }
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".qnt")) continue;
    const name = entry.name.slice(0, -".qnt".length);
    const absolutePath = join(directoryPath, entry.name);
    discovered.push({
      name,
      fileName: entry.name,
      absolutePath,
      metadata: parseQuintPragmas(await Bun.file(absolutePath).text(), name),
    });
  }

  discovered.sort((left, right) => left.fileName.localeCompare(right.fileName));
  if (filter === undefined) return discovered;

  const normalizedFilter = filter.endsWith(".qnt") ? filter.slice(0, -".qnt".length) : filter;
  const matched = discovered.filter((specification) =>
    specification.name === normalizedFilter ||
    specification.fileName === filter ||
    specification.name.includes(normalizedFilter)
  );
  if (matched.length === 0 && discovered.length > 0) {
    const available = discovered.map((specification) => specification.name).join(", ");
    throw new Error(`No Quint specification matched filter "${filter}". Available: ${available}`);
  }
  return matched;
}

function resolveTestBackendArguments(): readonly string[] {
  const configuredBackend = process.env.QUINT_BACKEND;
  if (!configuredBackend) return ["--backend=typescript"];
  if (configuredBackend !== "rust" && configuredBackend !== "typescript") {
    throw new Error(`Invalid QUINT_BACKEND="${configuredBackend}". Expected "rust" or "typescript".`);
  }
  return [`--backend=${configuredBackend}`];
}

async function readJsonFileOrNull(path: string): Promise<unknown> {
  const file = Bun.file(path);
  if (!(await file.exists())) return null;
  return JSON.parse(await file.text()) as unknown;
}

function isNotFound(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}

async function runCheck(specifications: readonly DiscoveredSpecification[]): Promise<number> {
  for (const specification of specifications) {
    console.log(`[quint:check] ${specification.fileName}`);
    const result = await runQuintCommand(["typecheck", specification.absolutePath]);
    if (result.exitCode !== 0) return result.exitCode;
  }
  return 0;
}

async function runTest(specifications: readonly DiscoveredSpecification[]): Promise<number> {
  const backendArguments = resolveTestBackendArguments();
  for (const specification of specifications) {
    console.log(`[quint:test] ${specification.fileName}`);
    const result = await runQuintCommand(["test", ...backendArguments, specification.absolutePath]);
    if (result.exitCode !== 0) return result.exitCode;
  }
  return 0;
}

async function runVerify(specifications: readonly DiscoveredSpecification[]): Promise<number> {
  return await withApalacheServer(async ({ endpoint, temporaryDirectory }) => {
    for (const specification of specifications) {
      console.log(`[quint:verify] ${specification.fileName} (maxSteps=${specification.metadata.maxSteps})`);
      const result = await runQuintCommand(
        [
          "verify",
          `--server-endpoint=${endpoint}`,
          `--apalache-version=${APALACHE_VERSION}`,
          `--max-steps=${specification.metadata.maxSteps}`,
          specification.absolutePath,
        ],
        {
          workingDirectory: temporaryDirectory,
          environmentOverrides: { TMPDIR: temporaryDirectory },
        },
      );
      if (result.exitCode !== 0) return result.exitCode;
    }
    return 0;
  });
}

async function runMutate(specifications: readonly DiscoveredSpecification[]): Promise<number> {
  const entries = specifications.flatMap((specification) =>
    specification.metadata.mutations.map((mutation) => ({ specification, mutation }))
  );
  if (entries.length === 0) {
    console.log("[quint:mutate] No @quint-mutation pragmas found — nothing to check.");
    return 0;
  }

  return await withApalacheServer(async ({ endpoint, temporaryDirectory }) => {
    let failures = 0;
    for (let index = 0; index < entries.length; index += 1) {
      const { specification, mutation } = entries[index];
      const outputJsonPath = `${temporaryDirectory}/mutation_${index}_result.json`;
      const counterexamplePath = `${temporaryDirectory}/mutation_${index}_counterexample.itf.json`;
      const label = `${specification.name} --step=${mutation.step} --invariant=${mutation.invariant} (maxSteps=${mutation.maxSteps})`;
      console.log(`[quint:mutate] ${label}`);

      const commandResult = await runQuintCommand(
        [
          "verify",
          `--server-endpoint=${endpoint}`,
          `--apalache-version=${APALACHE_VERSION}`,
          `--step=${mutation.step}`,
          `--invariant=${mutation.invariant}`,
          `--max-steps=${mutation.maxSteps}`,
          `--out=${outputJsonPath}`,
          `--out-itf=${counterexamplePath}`,
          specification.absolutePath,
        ],
        {
          workingDirectory: temporaryDirectory,
          captureOutput: true,
          environmentOverrides: { TMPDIR: temporaryDirectory },
        },
      );

      const outcome = validateMutationResult({
        exitCode: commandResult.exitCode,
        outputJson: await readJsonFileOrNull(outputJsonPath),
        counterexampleItf: await readJsonFileOrNull(counterexamplePath),
      });
      if (outcome.tag === "valid") {
        console.log(`[quint:mutate] PASS ${label} (${outcome.stateCount} states)`);
      } else {
        failures += 1;
        console.error(`[quint:mutate] FAIL ${label}: ${outcome.reason}`);
        if (commandResult.stderr.trim().length > 0) console.error(commandResult.stderr.trim());
      }
    }
    return failures === 0 ? 0 : 1;
  });
}

function isQuintSubcommand(value: string): value is QuintSubcommand {
  return value === "check" || value === "test" || value === "verify" || value === "mutate";
}

async function main(argumentsList: readonly string[]): Promise<number> {
  const [rawSubcommand, filter] = argumentsList;
  if (!rawSubcommand || !isQuintSubcommand(rawSubcommand)) {
    console.error("Usage: bun scripts/quint.ts <check|test|verify|mutate> [spec-filter]");
    return 2;
  }
  const specifications = await discoverSpecifications(resolveSpecificationsDirectory(), filter);
  if (specifications.length === 0) {
    console.log(`[quint:${rawSubcommand}] No Quint specifications found in specs/quint.`);
    return 0;
  }
  switch (rawSubcommand) {
    case "check": return await runCheck(specifications);
    case "test": return await runTest(specifications);
    case "verify": return await runVerify(specifications);
    case "mutate": return await runMutate(specifications);
  }
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)));
