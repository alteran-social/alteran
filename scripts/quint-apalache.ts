// Signal-safe Apalache server lifecycle and tracked Quint subprocess execution.

export const QUINT_PACKAGE_SPECIFIER = "npm:@informalsystems/quint@0.35.0";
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

type TrackedProcess = {
  readonly child: Deno.ChildProcess;
  readonly statusPromise: Promise<Deno.CommandStatus>;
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

const activeProcesses = new Set<TrackedProcess>();
const activeTemporaryDirectories = new Set<string>();

function buildChildEnvironment(
  overrides?: Readonly<Record<string, string>>,
): Record<string, string> | undefined {
  if (overrides === undefined) return undefined;
  return { ...Deno.env.toObject(), ...overrides };
}

async function readStreamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  return await new Response(stream).text();
}

export async function terminateProcess(
  child: Deno.ChildProcess,
  statusPromise: Promise<Deno.CommandStatus>,
  graceMilliseconds = SERVER_SHUTDOWN_GRACE_MILLISECONDS,
): Promise<void> {
  try {
    child.kill("SIGTERM");
  } catch {
    // Process already exited before SIGTERM.
    return;
  }
  let timerIdentifier: ReturnType<typeof setTimeout> | undefined;
  const timedOut = await Promise.race([
    statusPromise.then(() => false),
    new Promise<boolean>((resolve) => {
      timerIdentifier = setTimeout(() => resolve(true), graceMilliseconds);
    }),
  ]);
  if (timerIdentifier !== undefined) clearTimeout(timerIdentifier);
  if (timedOut) {
    try {
      child.kill("SIGKILL");
    } catch {
      // Process exited before SIGKILL.
    }
    await statusPromise.catch(() => undefined);
  }
}

async function removeDirectoryQuietly(directoryPath: string): Promise<void> {
  await Deno.remove(directoryPath, { recursive: true }).catch((error) => {
    if (!(error instanceof Deno.errors.NotFound)) {
      console.error(`Warning: failed to remove ${directoryPath}:`, error);
    }
  });
}

export async function runQuintCommand(
  quintSubcommandArguments: readonly string[],
  options?: RunQuintOptions,
): Promise<CommandResult> {
  const captureOutput = options?.captureOutput ?? false;
  // --no-config --no-lock keeps Quint out of Alteran's deno.lock, node_modules, and Worker bundle.
  const child = new Deno.Command(Deno.execPath(), {
    args: ["run", "-A", "-q", "--no-config", "--no-lock", QUINT_PACKAGE_SPECIFIER, ...quintSubcommandArguments],
    cwd: options?.workingDirectory,
    env: buildChildEnvironment(options?.environmentOverrides),
    stdin: "null",
    stdout: captureOutput ? "piped" : "inherit",
    stderr: captureOutput ? "piped" : "inherit",
  }).spawn();
  const statusPromise = child.status;
  const tracked: TrackedProcess = { child, statusPromise };
  activeProcesses.add(tracked);

  try {
    const stdoutPromise = captureOutput ? readStreamText(child.stdout) : Promise.resolve("");
    const stderrPromise = captureOutput ? readStreamText(child.stderr) : Promise.resolve("");
    const [status, stdout, stderr] = await Promise.all([statusPromise, stdoutPromise, stderrPromise]);
    return { exitCode: status.code, stdout, stderr };
  } finally {
    activeProcesses.delete(tracked);
  }
}

export function allocateEphemeralPort(): number {
  const listener = Deno.listen({ hostname: "127.0.0.1", port: 0 });
  const address = listener.addr;
  listener.close();
  if (address.transport !== "tcp") {
    throw new Error("Expected TCP listener for ephemeral Apalache port");
  }
  return address.port;
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await Deno.stat(path);
    return true;
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return false;
    throw error;
  }
}

async function ensureApalacheBinary(temporaryDirectory: string): Promise<string> {
  const homeDirectory = Deno.env.get("HOME");
  if (!homeDirectory) {
    throw new Error("HOME environment variable is required to locate ~/.quint Apalache cache");
  }
  const binaryPath = `${homeDirectory}/.quint/apalache-dist-${APALACHE_VERSION}/apalache/bin/apalache-mc`;
  if (await fileExists(binaryPath)) return binaryPath;

  // Allocate a dedicated bootstrap port so TIME_WAIT never collides with the shared server bind.
  const bootstrapPort = allocateEphemeralPort();
  const bootstrapSpecificationPath = `${temporaryDirectory}/apalache_bootstrap.qnt`;
  await Deno.writeTextFile(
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
  const reader = stream.pipeThrough(new TextDecoderStream()).getReader();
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
  childStatusPromise: Promise<Deno.CommandStatus>,
  logLines: readonly string[],
): Promise<void> {
  const exitTracker: { status: Deno.CommandStatus | null } = { status: null };
  void childStatusPromise.then((status) => { exitTracker.status = status; });

  const deadline = Date.now() + SERVER_STARTUP_TIMEOUT_MILLISECONDS;
  while (Date.now() < deadline) {
    if (exitTracker.status !== null) {
      throw new Error(
        `Apalache server exited before becoming ready (code=${exitTracker.status.code}):\n${logLines.join("\n")}`,
      );
    }
    try {
      const connection = await Deno.connect({ hostname: "127.0.0.1", port });
      connection.close();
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
      Deno.removeSignalListener(entry.signal, entry.handler);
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
          snapshotProcesses.map((entry) =>
            terminateProcess(entry.child, entry.statusPromise, SIGNAL_SHUTDOWN_GRACE_MILLISECONDS)
          ),
        );
        await Promise.allSettled(
          snapshotDirectories.map((directoryPath) => removeDirectoryQuietly(directoryPath)),
        );
        Deno.exit(SIGNAL_EXIT_CODES[signal]);
      })();
    };
    Deno.addSignalListener(signal, handler);
    listeners.push({ signal, handler });
  }

  return uninstall;
}

export async function withApalacheServer<T>(
  callback: (context: ApalacheServerContext) => Promise<T>,
): Promise<T> {
  const temporaryDirectory = await Deno.makeTempDir({ prefix: "alteran-apalache-" });
  activeTemporaryDirectories.add(temporaryDirectory);
  const uninstallSignalCleanup = registerSignalCleanup();
  let trackedServer: TrackedProcess | null = null;
  let drainPromises: Promise<void>[] = [];

  try {
    const binaryPath = await ensureApalacheBinary(temporaryDirectory);
    const port = allocateEphemeralPort();
    // Override TMPDIR so apalache-mc's `mktemp -d -t SANY*` stays inside temporaryDirectory.
    const serverChild = new Deno.Command(binaryPath, {
      args: ["server", `--port=${port}`],
      cwd: temporaryDirectory,
      env: buildChildEnvironment({ TMPDIR: temporaryDirectory }),
      stdin: "null",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const statusPromise = serverChild.status;
    trackedServer = { child: serverChild, statusPromise };
    activeProcesses.add(trackedServer);

    const logLines: string[] = [];
    drainPromises = [
      drainStreamToRingBuffer(serverChild.stdout, logLines),
      drainStreamToRingBuffer(serverChild.stderr, logLines),
    ];
    await waitForServerPort(port, statusPromise, logLines);
    return await callback({ endpoint: `localhost:${port}`, temporaryDirectory });
  } finally {
    if (trackedServer !== null) {
      await terminateProcess(trackedServer.child, trackedServer.statusPromise);
      activeProcesses.delete(trackedServer);
    }
    await Promise.allSettled(drainPromises);
    await removeDirectoryQuietly(temporaryDirectory);
    activeTemporaryDirectories.delete(temporaryDirectory);
    uninstallSignalCleanup();
  }
}
