// Signal-safe Apalache server lifecycle and tracked Quint subprocess execution.

import type { Subprocess } from "bun";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

// Quint is a pinned devDependency; its CLI runs under Node via its shebang.
export const QUINT_BINARY = resolve(import.meta.dirname, "..", "node_modules", ".bin", "quint");
export const APALACHE_VERSION = "0.62.4";

export type CommandResult = {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
};

export type RunQuintOptions = {
  readonly workingDirectory?: string;
  readonly captureOutput?: boolean;
  readonly environmentOverrides?: Readonly<Record<string, string>>;
};

export type ApalacheServerContext = {
  readonly endpoint: string;
  readonly temporaryDirectory: string;
};

const HANDLED_SIGNALS = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
type HandledSignal = (typeof HANDLED_SIGNALS)[number];

const SIGNAL_EXIT_CODES: Readonly<Record<HandledSignal, number>> = {
  SIGHUP: 129,
  SIGINT: 130,
  SIGTERM: 143,
};

const SERVER_STARTUP_TIMEOUT_MILLISECONDS = 60_000;
const SERVER_POLL_INTERVAL_MILLISECONDS = 200;
const SERVER_SHUTDOWN_GRACE_MILLISECONDS = 3_000;
const SIGNAL_SHUTDOWN_GRACE_MILLISECONDS = 500;
const MAX_CAPTURED_SERVER_LOG_LINES = 80;

const activeProcesses = new Set<Subprocess>();
const activeTemporaryDirectories = new Set<string>();

function buildChildEnvironment(
  overrides?: Readonly<Record<string, string>>,
): Record<string, string | undefined> | undefined {
  if (overrides === undefined) return undefined;
  return { ...process.env, ...overrides };
}

export async function terminateProcess(
  child: Subprocess,
  graceMilliseconds = SERVER_SHUTDOWN_GRACE_MILLISECONDS,
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  let timerIdentifier: ReturnType<typeof setTimeout> | undefined;
  const timedOut = await Promise.race([
    child.exited.then(() => false),
    new Promise<boolean>((resolve) => {
      timerIdentifier = setTimeout(() => resolve(true), graceMilliseconds);
    }),
  ]);
  if (timerIdentifier !== undefined) clearTimeout(timerIdentifier);
  if (timedOut) {
    child.kill("SIGKILL");
    await child.exited;
  }
}

async function removeDirectoryQuietly(directoryPath: string): Promise<void> {
  await rm(directoryPath, { recursive: true, force: true }).catch((error: unknown) => {
    console.error(`Warning: failed to remove ${directoryPath}:`, error);
  });
}

export async function runQuintCommand(
  quintSubcommandArguments: readonly string[],
  options?: RunQuintOptions,
): Promise<CommandResult> {
  const captureOutput = options?.captureOutput ?? false;
  const child = Bun.spawn([QUINT_BINARY, ...quintSubcommandArguments], {
    cwd: options?.workingDirectory,
    env: buildChildEnvironment(options?.environmentOverrides),
    stdin: "ignore",
    stdout: captureOutput ? "pipe" : "inherit",
    stderr: captureOutput ? "pipe" : "inherit",
  });
  activeProcesses.add(child);

  try {
    const stdoutPromise = child.stdout instanceof ReadableStream ? new Response(child.stdout).text() : Promise.resolve("");
    const stderrPromise = child.stderr instanceof ReadableStream ? new Response(child.stderr).text() : Promise.resolve("");
    const [exitCode, stdout, stderr] = await Promise.all([child.exited, stdoutPromise, stderrPromise]);
    return { exitCode, stdout, stderr };
  } finally {
    activeProcesses.delete(child);
  }
}

export function allocateEphemeralPort(): number {
  const listener = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  const port = listener.port;
  listener.stop(true);
  return port;
}

async function fileExists(path: string): Promise<boolean> {
  return await Bun.file(path).exists();
}

async function ensureApalacheBinary(temporaryDirectory: string): Promise<string> {
  const homeDirectory = process.env.HOME;
  if (!homeDirectory) {
    throw new Error("HOME environment variable is required to locate ~/.quint Apalache cache");
  }
  const binaryPath = `${homeDirectory}/.quint/apalache-dist-${APALACHE_VERSION}/apalache/bin/apalache-mc`;
  if (await fileExists(binaryPath)) return binaryPath;

  // Allocate a dedicated bootstrap port so TIME_WAIT never collides with the shared server bind.
  const bootstrapPort = allocateEphemeralPort();
  const bootstrapSpecificationPath = `${temporaryDirectory}/apalache_bootstrap.qnt`;
  await Bun.write(
    bootstrapSpecificationPath,
    "module apalache_bootstrap {\n  var state: int\n  action init = { state' = 0 }\n  action step = { state' = state }\n  invariant invReady = state == 0\n}\n",
  );
  const result = await runQuintCommand(
    [
      "verify",
      `--server-endpoint=localhost:${bootstrapPort}`,
      `--apalache-version=${APALACHE_VERSION}`,
      "--max-steps=1",
      bootstrapSpecificationPath,
    ],
    {
      workingDirectory: temporaryDirectory,
      captureOutput: true,
      environmentOverrides: { TMPDIR: temporaryDirectory },
    },
  );
  if (result.exitCode !== 0 || !(await fileExists(binaryPath))) {
    throw new Error(`Failed to bootstrap Apalache ${APALACHE_VERSION}: ${result.stderr || result.stdout}`);
  }
  return binaryPath;
}

async function drainStreamToRingBuffer(
  stream: ReadableStream<Uint8Array>,
  targetLines: string[],
): Promise<void> {
  // TextDecoderStream is typed against BufferSource; the child pipe yields Uint8Array.
  const decoder = new TextDecoderStream() as unknown as ReadableWritablePair<string, Uint8Array>;
  const reader = stream.pipeThrough(decoder).getReader();
  let remainder = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      remainder += chunk.value;
      const parts = remainder.split(/\r?\n/);
      remainder = parts.pop() ?? "";
      for (const line of parts) {
        if (line.length === 0) continue;
        targetLines.push(line);
        if (targetLines.length > MAX_CAPTURED_SERVER_LOG_LINES) targetLines.shift();
      }
    }
    if (remainder.length > 0) targetLines.push(remainder);
  } finally {
    reader.releaseLock();
  }
}

async function waitForServerPort(
  port: number,
  child: Subprocess,
  logLines: readonly string[],
): Promise<void> {
  const deadline = Date.now() + SERVER_STARTUP_TIMEOUT_MILLISECONDS;
  while (Date.now() < deadline) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `Apalache server exited before becoming ready (code=${child.exitCode ?? child.signalCode}):\n${logLines.join("\n")}`,
      );
    }
    try {
      const connection = await Bun.connect({ hostname: "127.0.0.1", port, socket: { data() {} } });
      connection.end();
      return;
    } catch {
      // Server socket is not listening yet; poll until ready or deadline expires.
      await new Promise((resolve) => setTimeout(resolve, SERVER_POLL_INTERVAL_MILLISECONDS));
    }
  }
  throw new Error(`Timed out waiting for Apalache server on 127.0.0.1:${port}:\n${logLines.join("\n")}`);
}

function registerSignalCleanup(): () => void {
  let shuttingDown = false;
  const listeners: Array<{ readonly signal: HandledSignal; readonly handler: () => void }> = [];

  const uninstall = (): void => {
    for (const entry of listeners) {
      process.off(entry.signal, entry.handler);
    }
    listeners.length = 0;
  };

  for (const signal of HANDLED_SIGNALS) {
    const handler = (): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      uninstall();
      const snapshotProcesses = Array.from(activeProcesses);
      const snapshotDirectories = Array.from(activeTemporaryDirectories);
      void (async () => {
        await Promise.allSettled(
          snapshotProcesses.map((child) => terminateProcess(child, SIGNAL_SHUTDOWN_GRACE_MILLISECONDS)),
        );
        await Promise.allSettled(
          snapshotDirectories.map((directoryPath) => removeDirectoryQuietly(directoryPath)),
        );
        process.exit(SIGNAL_EXIT_CODES[signal]);
      })();
    };
    process.on(signal, handler);
    listeners.push({ signal, handler });
  }

  return uninstall;
}

export async function withApalacheServer<T>(
  callback: (context: ApalacheServerContext) => Promise<T>,
): Promise<T> {
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "alteran-apalache-"));
  activeTemporaryDirectories.add(temporaryDirectory);
  const uninstallSignalCleanup = registerSignalCleanup();
  let server: Subprocess<"ignore", "pipe", "pipe"> | null = null;
  let drainPromises: Promise<void>[] = [];

  try {
    const binaryPath = await ensureApalacheBinary(temporaryDirectory);
    const port = allocateEphemeralPort();
    // Override TMPDIR so apalache-mc's `mktemp -d -t SANY*` stays inside temporaryDirectory.
    server = Bun.spawn([binaryPath, "server", `--port=${port}`], {
      cwd: temporaryDirectory,
      env: buildChildEnvironment({ TMPDIR: temporaryDirectory }),
      stdin: "ignore",
      stdout: "pipe",
      stderr: "pipe",
    });
    activeProcesses.add(server);

    const logLines: string[] = [];
    drainPromises = [
      drainStreamToRingBuffer(server.stdout, logLines),
      drainStreamToRingBuffer(server.stderr, logLines),
    ];
    await waitForServerPort(port, server, logLines);
    return await callback({ endpoint: `localhost:${port}`, temporaryDirectory });
  } finally {
    if (server !== null) {
      await terminateProcess(server);
      activeProcesses.delete(server);
    }
    await Promise.allSettled(drainPromises);
    await removeDirectoryQuietly(temporaryDirectory);
    activeTemporaryDirectories.delete(temporaryDirectory);
    uninstallSignalCleanup();
  }
}
