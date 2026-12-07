import { type ChildProcess, spawn } from 'node:child_process';
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import getPort from 'get-port';

const ASTRO_CLI_ENTRYPOINT = './node_modules/astro/bin/astro.mjs';
const DEV_VARS_PATH = resolve(process.cwd(), '.dev.vars');
const DEFAULT_READY_TIMEOUT_MS = 60_000;
const HEALTH_POLL_INTERVAL_MS = 250;

type DevVarsBackup = {
  readonly existed: boolean;
  readonly previousContent: string;
};

export type StartAstroDevOptions = {
  readonly devVars?: Readonly<Record<string, string>>;
  readonly readyTimeoutMs?: number;
  readonly applyLocalMigrations?: boolean;
};

export type AstroTestServer = {
  readonly port: number;
  readonly url: string;
  readonly proc: ChildProcess;
  readonly stdout: string[];
  readonly stderr: string[];
  readonly restoreDevVars?: () => void;
};

function serializeDevVars(values: Readonly<Record<string, string>>): string {
  return Object.entries(values)
    .map(([key, value]) => `${key}=${value}`)
    .join('\n')
    .concat('\n');
}

function installTemporaryDevVars(
  values: Readonly<Record<string, string>>,
): () => void {
  const backup: DevVarsBackup = existsSync(DEV_VARS_PATH)
    ? { existed: true, previousContent: readFileSync(DEV_VARS_PATH, 'utf8') }
    : { existed: false, previousContent: '' };
  writeFileSync(DEV_VARS_PATH, serializeDevVars(values), 'utf8');

  let restored = false;
  return () => {
    if (restored) return;
    restored = true;
    if (backup.existed) {
      writeFileSync(DEV_VARS_PATH, backup.previousContent, 'utf8');
    } else if (existsSync(DEV_VARS_PATH)) {
      unlinkSync(DEV_VARS_PATH);
    }
  };
}

async function applyLocalD1Migrations(): Promise<void> {
  const migration = Bun.spawn([process.execPath, 'run', 'db:apply:local'], {
    cwd: process.cwd(),
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [exitCode, stdout, stderr] = await Promise.all([
    migration.exited,
    new Response(migration.stdout).text(),
    new Response(migration.stderr).text(),
  ]);
  if (exitCode !== 0) {
    throw new Error(`Local D1 migration failed (code=${exitCode}): ${stdout} ${stderr}`);
  }
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, milliseconds));
}

export async function startAstroDev(
  options: StartAstroDevOptions = {},
): Promise<AstroTestServer> {
  if (options.applyLocalMigrations) {
    await applyLocalD1Migrations();
  }

  let port: number;
  try {
    port = await getPort();
  } catch {
    port = Number(process.env.TEST_PDS_PORT ?? 9900);
  }

  const restoreDevVars = options.devVars
    ? installTemporaryDevVars(options.devVars)
    : undefined;

  const childEnvironment: Record<string, string | undefined> = {
    ...process.env,
    ...(options.devVars ?? {}),
  };

  // Astro runs under Node, as `bun run dev` does via its shebang: under Bun,
  // @cloudflare/vite-plugin's port probe throws on hosts without IPv6.
  const childProcess = spawn(
    'node',
    [ASTRO_CLI_ENTRYPOINT, 'dev', '--port', String(port)],
    {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: childEnvironment,
    },
  );

  const stdout: string[] = [];
  const stderr: string[] = [];
  const url = `http://localhost:${port}`;
  const readyTimeoutMs = options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS;
  let sawReadyBanner = false;

  childProcess.stdout?.on('data', (data: Buffer) => {
    const text = data.toString();
    stdout.push(text);
    if (text.includes(`:${port}`) || text.includes('Server running')) {
      sawReadyBanner = true;
    }
  });
  childProcess.stderr?.on('data', (data: Buffer) => {
    stderr.push(data.toString());
  });

  let spawnError: Error | null = null;
  childProcess.once('error', (error) => {
    spawnError = error;
  });

  let exited = false;
  let exitCode: number | null = null;
  let exitSignal: NodeJS.Signals | null = null;
  childProcess.once('exit', (code, signal) => {
    exited = true;
    exitCode = code;
    exitSignal = signal;
  });

  const fail = (reason: string): Error => {
    if (!childProcess.killed && !exited) {
      childProcess.kill('SIGTERM');
    }
    restoreDevVars?.();
    const details = [`reason=${reason}`];
    if (stdout.length > 0) {
      details.push(`stdout=${stdout.join('')}`);
    }
    if (stderr.length > 0) {
      details.push(`stderr=${stderr.join('')}`);
    }
    return new Error(`Astro dev server failed to start: ${details.join(' ')}`);
  };

  const startedAt = Date.now();
  const deadline = startedAt + readyTimeoutMs;
  while (Date.now() < deadline) {
    if (spawnError !== null) {
      throw fail(`spawn:${(spawnError as Error).message}`);
    }
    if (exited) {
      throw fail(`exit:${exitCode ?? exitSignal ?? 'unknown'}`);
    }
    if (!sawReadyBanner && Date.now() - startedAt < 10_000) {
      await delay(HEALTH_POLL_INTERVAL_MS);
      continue;
    }
    try {
      const response = await fetch(`${url}/health`, {
        signal: AbortSignal.timeout(5_000),
      });
      await response.arrayBuffer();
      if (response.ok) {
        return {
          port,
          url,
          proc: childProcess,
          stdout,
          stderr,
          restoreDevVars,
        };
      }
    } catch {
      // Server is still booting or restarting; retry until deadline.
    }
    await delay(HEALTH_POLL_INTERVAL_MS);
  }

  throw fail('timeout');
}

export async function stopAstroDev(server: AstroTestServer): Promise<void> {
  if (!server) return;
  try {
    if (!server.proc.killed && server.proc.exitCode === null) {
      await new Promise<void>((resolvePromise) => {
        const forceKillTimer = setTimeout(() => {
          if (server.proc.exitCode === null) {
            server.proc.kill('SIGKILL');
          }
          resolvePromise();
        }, 4_000);
        server.proc.once('exit', () => {
          clearTimeout(forceKillTimer);
          resolvePromise();
        });
        server.proc.kill('SIGTERM');
      });
    }
  } finally {
    server.restoreDevVars?.();
  }
}
