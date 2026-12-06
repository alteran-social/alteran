// Strictly typed Informal Trace Format (ITF) decoder and two-tier Quint
// trace generators for deterministic Deno Model-Based Testing (MBT).

const QUINT_PACKAGE_SPECIFIER = "npm:@informalsystems/quint@0.35.0";
const WITNESS_FILENAME_PATTERN = /^w_(.+)_(\d+)\.itf\.json$/;
const RANDOM_FILENAME_PATTERN = /^r_(\d+)\.itf\.json$/;
const POSITIVE_INTEGER_PATTERN = /^[1-9][0-9]*$/;

export type ItfMapEntry = readonly [ItfValue, ItfValue];

export type ItfValue =
  | boolean
  | string
  | bigint
  | { readonly tag: "set"; readonly elements: readonly ItfValue[] }
  | { readonly tag: "map"; readonly entries: readonly ItfMapEntry[] }
  | { readonly tag: "tuple"; readonly elements: readonly ItfValue[] }
  | { readonly tag: "list"; readonly elements: readonly ItfValue[] }
  | { readonly tag: "variant"; readonly variantTag: string; readonly value: ItfValue | null }
  | { readonly tag: "record"; readonly fields: Readonly<Record<string, ItfValue>> };

export type ItfState = {
  readonly index: number;
  readonly actionTaken: string | null;
  readonly nondetPicks: Readonly<Record<string, ItfValue | null>>;
  readonly variables: Readonly<Record<string, ItfValue>>;
};

export type ItfTrace = {
  readonly source: string | null;
  readonly status: string | null;
  readonly variables: readonly string[];
  readonly states: readonly ItfState[];
};

export type NamedItfTrace = {
  readonly name: string;
  readonly sequence: number;
  readonly trace: ItfTrace;
};

// Quint reserves `action` as a keyword, so specs record `operation` in `lastStep`.
export type StepLog = {
  readonly operation: string;
  readonly actor: string;
  readonly target: string;
  readonly arg1: string;
  readonly arg2: string;
  readonly num1: number;
  readonly flag1: boolean;
  readonly outcome: string;
};

export type QuintExecutionBackend = "rust" | "typescript";

export type WitnessTraceOptions = {
  readonly match?: string;
  readonly seed?: string;
  readonly main?: string;
  readonly backend?: QuintExecutionBackend;
};

export type RandomMbtTraceOptions = {
  readonly seed?: string;
  readonly traces?: number;
  readonly maxSamples?: number;
  readonly maxSteps?: number;
  readonly main?: string;
  readonly init?: string;
  readonly step?: string;
  readonly observation?: string;
  readonly backend?: QuintExecutionBackend;
};

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isItfUnitPayload(rawValue: unknown): boolean {
  if (!isPlainRecord(rawValue)) return false;
  const keys = Object.keys(rawValue);
  // Quint simulator encodes unit variants with {"#tup":[]}; Apalache emits {"tag":"UNIT"}.
  if (keys.length === 1 && keys[0] === "#tup") {
    return Array.isArray(rawValue["#tup"]) && rawValue["#tup"].length === 0;
  }
  return keys.length === 1 && keys[0] === "tag" && rawValue.tag === "UNIT";
}

function decodeArrayElements(raw: unknown, path: string): readonly ItfValue[] {
  if (!Array.isArray(raw)) {
    throw new Error(`Expected array at ${path}`);
  }
  return raw.map((element, index) => decodeItfValue(element, `${path}[${index}]`));
}

export function decodeItfValue(rawValue: unknown, path = "$"): ItfValue {
  if (typeof rawValue === "boolean" || typeof rawValue === "string") return rawValue;
  if (typeof rawValue === "number") {
    if (!Number.isInteger(rawValue)) throw new Error(`Expected integer at ${path}, received ${rawValue}`);
    return BigInt(rawValue);
  }
  if (Array.isArray(rawValue)) {
    return { tag: "list", elements: decodeArrayElements(rawValue, path) };
  }
  if (!isPlainRecord(rawValue)) {
    throw new Error(`Unsupported ITF value at ${path}: ${String(rawValue)}`);
  }

  const keys = Object.keys(rawValue);
  if (keys.length === 1) {
    const soleKey = keys[0];
    if (soleKey === "#bigint") {
      if (typeof rawValue["#bigint"] !== "string") throw new Error(`Expected string for #bigint at ${path}`);
      return BigInt(rawValue["#bigint"]);
    }
    if (soleKey === "#set") return { tag: "set", elements: decodeArrayElements(rawValue["#set"], `${path}.#set`) };
    if (soleKey === "#tup") return { tag: "tuple", elements: decodeArrayElements(rawValue["#tup"], `${path}.#tup`) };
    if (soleKey === "#map") {
      const rawEntries = rawValue["#map"];
      if (!Array.isArray(rawEntries)) throw new Error(`Expected array for #map at ${path}`);
      const entries: ItfMapEntry[] = rawEntries.map((entry, index) => {
        if (!Array.isArray(entry) || entry.length !== 2) {
          throw new Error(`Expected [key, value] pair at ${path}.#map[${index}]`);
        }
        return [
          decodeItfValue(entry[0], `${path}.#map[${index}][0]`),
          decodeItfValue(entry[1], `${path}.#map[${index}][1]`),
        ] as const;
      });
      return { tag: "map", entries };
    }
    if (soleKey === "tag" && rawValue.tag === "UNIT") {
      return { tag: "variant", variantTag: "UNIT", value: null };
    }
  }

  if (
    keys.length === 2 &&
    Object.prototype.hasOwnProperty.call(rawValue, "tag") &&
    Object.prototype.hasOwnProperty.call(rawValue, "value") &&
    typeof rawValue.tag === "string"
  ) {
    return {
      tag: "variant",
      variantTag: rawValue.tag,
      value: isItfUnitPayload(rawValue.value) ? null : decodeItfValue(rawValue.value, `${path}.value`),
    };
  }

  const fields: Record<string, ItfValue> = {};
  for (const key of keys) {
    fields[key] = decodeItfValue(rawValue[key], `${path}.${key}`);
  }
  return { tag: "record", fields };
}

function decodeNondetPicks(
  rawPicks: unknown,
  stateIndex: number,
): Readonly<Record<string, ItfValue | null>> {
  if (rawPicks === undefined) return {};
  if (!isPlainRecord(rawPicks)) {
    throw new Error(`Expected object for mbt::nondetPicks at state ${stateIndex}`);
  }
  const decoded: Record<string, ItfValue | null> = {};
  for (const [variableName, rawOption] of Object.entries(rawPicks)) {
    const optionValue = decodeItfValue(rawOption, `states[${stateIndex}].mbt::nondetPicks.${variableName}`);
    if (typeof optionValue === "object" && optionValue.tag === "variant" && optionValue.variantTag === "None") {
      decoded[variableName] = null;
    } else if (typeof optionValue === "object" && optionValue.tag === "variant" && optionValue.variantTag === "Some") {
      decoded[variableName] = optionValue.value;
    } else {
      decoded[variableName] = optionValue;
    }
  }
  return decoded;
}

export function decodeItfTrace(rawTrace: unknown): ItfTrace {
  if (!isPlainRecord(rawTrace)) throw new Error("ITF trace root must be a JSON object");
  const meta = isPlainRecord(rawTrace["#meta"]) ? rawTrace["#meta"] : {};
  const rawVariables = rawTrace.vars;
  if (!Array.isArray(rawVariables)) throw new Error("ITF trace is missing vars array");

  // Quint 0.35.0 can emit duplicate mbt::* names in top-level vars[].
  const variables: string[] = [];
  const seenVariables = new Set<string>();
  for (const rawName of rawVariables) {
    if (typeof rawName !== "string") throw new Error("ITF vars array entries must be strings");
    if (!seenVariables.has(rawName)) {
      seenVariables.add(rawName);
      variables.push(rawName);
    }
  }

  const rawStates = rawTrace.states;
  if (!Array.isArray(rawStates)) throw new Error("ITF trace is missing states array");

  const states: ItfState[] = rawStates.map((rawState, arrayIndex) => {
    if (!isPlainRecord(rawState)) throw new Error(`ITF state at index ${arrayIndex} must be an object`);
    const stateMeta = isPlainRecord(rawState["#meta"]) ? rawState["#meta"] : {};
    const index = typeof stateMeta.index === "number" ? stateMeta.index : arrayIndex;
    const actionTaken = typeof rawState["mbt::actionTaken"] === "string"
      ? rawState["mbt::actionTaken"]
      : null;
    const nondetPicks = decodeNondetPicks(rawState["mbt::nondetPicks"], index);

    const stateVariables: Record<string, ItfValue> = {};
    for (const [key, value] of Object.entries(rawState)) {
      if (key === "#meta" || key === "mbt::actionTaken" || key === "mbt::nondetPicks") continue;
      stateVariables[key] = decodeItfValue(value, `states[${index}].${key}`);
    }
    return { index, actionTaken, nondetPicks, variables: stateVariables };
  });

  return {
    source: typeof meta.source === "string" ? meta.source : null,
    status: typeof meta.status === "string" ? meta.status : null,
    variables,
    states,
  };
}

export function itfAsBoolean(value: ItfValue, label: string): boolean {
  if (typeof value !== "boolean") throw new Error(`Expected boolean for ${label}`);
  return value;
}

export function itfAsString(value: ItfValue, label: string): string {
  if (typeof value !== "string") throw new Error(`Expected string for ${label}`);
  return value;
}

export function itfAsBigInt(value: ItfValue, label: string): bigint {
  if (typeof value !== "bigint") throw new Error(`Expected bigint for ${label}`);
  return value;
}

export function itfAsNumber(value: ItfValue, label: string): number {
  const integer = itfAsBigInt(value, label);
  const converted = Number(integer);
  if (!Number.isSafeInteger(converted)) {
    throw new Error(`Integer out of safe JS number range for ${label}: ${integer.toString()}`);
  }
  return converted;
}

export function itfAsSet(value: ItfValue, label: string): readonly ItfValue[] {
  if (typeof value !== "object" || value.tag !== "set") throw new Error(`Expected #set for ${label}`);
  return value.elements;
}

export function itfAsMap(value: ItfValue, label: string): readonly ItfMapEntry[] {
  if (typeof value !== "object" || value.tag !== "map") throw new Error(`Expected #map for ${label}`);
  return value.entries;
}

export function itfAsTuple(value: ItfValue, label: string): readonly ItfValue[] {
  if (typeof value !== "object" || value.tag !== "tuple") throw new Error(`Expected #tup for ${label}`);
  return value.elements;
}

export function itfAsList(value: ItfValue, label: string): readonly ItfValue[] {
  if (typeof value !== "object" || value.tag !== "list") throw new Error(`Expected list for ${label}`);
  return value.elements;
}

export function itfAsRecord(value: ItfValue, label: string): Readonly<Record<string, ItfValue>> {
  if (typeof value !== "object" || value.tag !== "record") throw new Error(`Expected record for ${label}`);
  return value.fields;
}

export function itfAsVariant(
  value: ItfValue,
  label: string,
): { readonly variantTag: string; readonly value: ItfValue | null } {
  if (typeof value !== "object" || value.tag !== "variant") throw new Error(`Expected sum variant for ${label}`);
  return { variantTag: value.variantTag, value: value.value };
}

export function itfRecordField(
  fields: Readonly<Record<string, ItfValue>>,
  fieldName: string,
  label: string,
): ItfValue {
  if (!Object.prototype.hasOwnProperty.call(fields, fieldName)) {
    throw new Error(`Missing field "${fieldName}" in ${label}`);
  }
  return fields[fieldName];
}

function isItfState(candidate: ItfState | ItfValue): candidate is ItfState {
  return typeof candidate === "object" && candidate !== null && "variables" in candidate && "index" in candidate;
}

export function decodeStepLog(stateOrValue: ItfState | ItfValue): StepLog {
  const rawStepValue = isItfState(stateOrValue) ? stateOrValue.variables.lastStep : stateOrValue;
  if (rawStepValue === undefined) throw new Error("Missing lastStep variable in ITF state");
  const fields = itfAsRecord(rawStepValue, "lastStep");
  return {
    operation: itfAsString(itfRecordField(fields, "operation", "lastStep"), "lastStep.operation"),
    actor: itfAsString(itfRecordField(fields, "actor", "lastStep"), "lastStep.actor"),
    target: itfAsString(itfRecordField(fields, "target", "lastStep"), "lastStep.target"),
    arg1: itfAsString(itfRecordField(fields, "arg1", "lastStep"), "lastStep.arg1"),
    arg2: itfAsString(itfRecordField(fields, "arg2", "lastStep"), "lastStep.arg2"),
    num1: itfAsNumber(itfRecordField(fields, "num1", "lastStep"), "lastStep.num1"),
    flag1: itfAsBoolean(itfRecordField(fields, "flag1", "lastStep"), "lastStep.flag1"),
    outcome: itfAsString(itfRecordField(fields, "outcome", "lastStep"), "lastStep.outcome"),
  };
}

function resolveExecutionBackend(explicitBackend?: QuintExecutionBackend): QuintExecutionBackend | undefined {
  if (explicitBackend !== undefined) return explicitBackend;
  const configured = Deno.env.get("QUINT_BACKEND");
  if (!configured) return undefined;
  if (configured !== "rust" && configured !== "typescript") {
    throw new Error(`Invalid QUINT_BACKEND="${configured}". Expected "rust" or "typescript".`);
  }
  return configured;
}

function resolveTraceCount(explicitCount?: number): number {
  const configured = Deno.env.get("QUINT_MBT_TRACES");
  if (configured) {
    if (!POSITIVE_INTEGER_PATTERN.test(configured)) {
      throw new Error(`Invalid QUINT_MBT_TRACES="${configured}". Expected a positive integer.`);
    }
    return Number(configured);
  }
  return explicitCount ?? 5;
}

async function runQuintTraceCommand(argumentsList: readonly string[]): Promise<void> {
  const output = await new Deno.Command(Deno.execPath(), {
    args: ["run", "-A", "-q", "--no-config", "--no-lock", QUINT_PACKAGE_SPECIFIER, ...argumentsList],
    stdin: "null",
    stdout: "piped",
    stderr: "piped",
  }).output();
  if (output.code !== 0) {
    const decoder = new TextDecoder();
    throw new Error(
      `Quint exited with code ${output.code} for [${argumentsList.join(" ")}]:\n${
        decoder.decode(output.stderr).trim() || decoder.decode(output.stdout).trim()
      }`,
    );
  }
}

export async function generateWitnessItfTraces(
  specificationPath: string,
  options: WitnessTraceOptions = {},
): Promise<readonly NamedItfTrace[]> {
  const match = options.match ?? "^witness_";
  const seed = options.seed ?? "0x1";
  const backend = resolveExecutionBackend(options.backend);
  const temporaryDirectory = await Deno.makeTempDir({ prefix: "alteran-quint-witness-" });

  try {
    const argumentsList: string[] = [
      "test",
      `--match=${match}`,
      `--seed=${seed}`,
      `--out-itf=${temporaryDirectory}/w_{test}_{seq}.itf.json`,
    ];
    if (options.main !== undefined) argumentsList.push(`--main=${options.main}`);
    if (backend !== undefined) argumentsList.push(`--backend=${backend}`);
    argumentsList.push(specificationPath);

    await runQuintTraceCommand(argumentsList);

    const parsedTraces: NamedItfTrace[] = [];
    for await (const entry of Deno.readDir(temporaryDirectory)) {
      if (!entry.isFile) continue;
      const matchResult = WITNESS_FILENAME_PATTERN.exec(entry.name);
      if (matchResult === null) continue;
      const text = await Deno.readTextFile(`${temporaryDirectory}/${entry.name}`);
      parsedTraces.push({
        name: matchResult[1],
        sequence: Number(matchResult[2]),
        trace: decodeItfTrace(JSON.parse(text) as unknown),
      });
    }

    parsedTraces.sort((left, right) => {
      const nameOrder = left.name.localeCompare(right.name);
      return nameOrder !== 0 ? nameOrder : left.sequence - right.sequence;
    });
    if (parsedTraces.length === 0) {
      throw new Error(`No witness ITF traces were emitted by ${specificationPath} for --match=${match}`);
    }
    return parsedTraces;
  } finally {
    await Deno.remove(temporaryDirectory, { recursive: true }).catch(() => {
      // Ignore cleanup errors on already-removed temporary directory.
    });
  }
}

export async function generateRandomMbtTraces(
  specificationPath: string,
  options: RandomMbtTraceOptions = {},
): Promise<readonly NamedItfTrace[]> {
  const seed = options.seed ?? "0x1";
  const traceCount = resolveTraceCount(options.traces);
  // Passing --seed in Quint 0.35.0 defaults --max-samples to 1 unless specified,
  // so always bound maxSamples >= traceCount to avoid silent single-trace truncation.
  const maxSamples = Math.max(options.maxSamples ?? 25, traceCount);
  const maxSteps = options.maxSteps ?? 15;
  const backend = resolveExecutionBackend(options.backend);
  const temporaryDirectory = await Deno.makeTempDir({ prefix: "alteran-quint-mbt-" });

  try {
    const argumentsList: string[] = [
      "run",
      "--mbt",
      "--n-threads=1",
      `--seed=${seed}`,
      `--max-samples=${maxSamples}`,
      `--n-traces=${traceCount}`,
      `--max-steps=${maxSteps}`,
      `--out-itf=${temporaryDirectory}/r_{seq}.itf.json`,
    ];
    if (options.main !== undefined) argumentsList.push(`--main=${options.main}`);
    if (options.init !== undefined) argumentsList.push(`--init=${options.init}`);
    if (options.step !== undefined) argumentsList.push(`--step=${options.step}`);
    if (options.observation !== undefined) argumentsList.push(`--observation=${options.observation}`);
    if (backend !== undefined) argumentsList.push(`--backend=${backend}`);
    argumentsList.push(specificationPath);

    await runQuintTraceCommand(argumentsList);

    const parsedTraces: NamedItfTrace[] = [];
    for await (const entry of Deno.readDir(temporaryDirectory)) {
      if (!entry.isFile) continue;
      const matchResult = RANDOM_FILENAME_PATTERN.exec(entry.name);
      if (matchResult === null) continue;
      const sequence = Number(matchResult[1]);
      const text = await Deno.readTextFile(`${temporaryDirectory}/${entry.name}`);
      parsedTraces.push({
        name: `random_${sequence}`,
        sequence,
        trace: decodeItfTrace(JSON.parse(text) as unknown),
      });
    }

    parsedTraces.sort((left, right) => left.sequence - right.sequence);
    if (parsedTraces.length === 0) {
      throw new Error(`No random MBT traces were emitted by ${specificationPath}`);
    }
    return parsedTraces;
  } finally {
    await Deno.remove(temporaryDirectory, { recursive: true }).catch(() => {
      // Ignore cleanup errors on already-removed temporary directory.
    });
  }
}
