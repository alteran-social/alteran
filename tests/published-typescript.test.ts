import { describe, it, expect } from "bun:test";
import { readdir, stat } from "node:fs/promises";

const publishedTypeScriptRoots = [
  "index.d.ts",
  "src",
  "types",
] as const;

const portableTypeScriptExtensions = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".d.ts",
] as const;

const packagedWellKnownRoutes = [
  "src/entrypoints/well-known/atproto-did.ts",
  "src/entrypoints/well-known/did.json.ts",
  "src/entrypoints/well-known/oauth-authorization-server.ts",
  "src/entrypoints/well-known/oauth-protected-resource.ts",
  "src/pages/well-known/atproto-did.ts",
  "src/pages/well-known/did.json.ts",
  "src/pages/well-known/oauth-authorization-server.ts",
  "src/pages/well-known/oauth-protected-resource.ts",
] as const;

type NpmPackageConfig = {
  readonly files: readonly string[];
  readonly exports: Readonly<Record<string, Readonly<Record<string, string>>>>;
};

// Runtime-specific specifiers (Deno's npm:/jsr:) break consumers that
// resolve the published sources with Node, Bun, Vite or workerd.
const runtimeSpecificSpecifier = /["'](?:npm|jsr):/;

function isPortableTypeScriptPath(path: string): boolean {
  return portableTypeScriptExtensions.some((extension) =>
    path.endsWith(extension)
  );
}

async function collectPublishedTypeScriptFiles(
  path: string,
): Promise<readonly string[]> {
  if (!(await stat(path)).isDirectory()) {
    return isPortableTypeScriptPath(path) ? [path] : [];
  }

  const files: string[] = [];
  for (const entry of await readdir(path)) {
    files.push(...await collectPublishedTypeScriptFiles(`${path}/${entry}`));
  }
  return files;
}

async function readPackageConfig(): Promise<NpmPackageConfig> {
  return (await Bun.file("package.json").json()) as NpmPackageConfig;
}

function isCoveredByFiles(path: string, files: readonly string[]): boolean {
  const normalized = path.replace(/^\.\//, "");
  return files.some((entry) => normalized === entry || normalized.startsWith(`${entry}/`));
}

describe("published TypeScript package surface", () => {
  it("uses portable module specifiers", async () => {
    const files = (
      await Promise.all(
        publishedTypeScriptRoots.map((path) =>
          collectPublishedTypeScriptFiles(path)
        ),
      )
    ).flat().sort();

    const filesWithRuntimeSpecificSpecifiers: string[] = [];
    for (const file of files) {
      if (runtimeSpecificSpecifier.test(await Bun.file(file).text())) {
        filesWithRuntimeSpecificSpecifiers.push(file);
      }
    }

    expect(filesWithRuntimeSpecificSpecifiers).toEqual([]);
  });

  it("ships every package export target", async () => {
    const packageConfig = await readPackageConfig();
    const targets = Object.values(packageConfig.exports).flatMap((conditions) =>
      Object.values(conditions)
    );

    expect(targets.length).toBeGreaterThan(0);
    for (const target of targets) {
      expect(isCoveredByFiles(target, packageConfig.files)).toBe(true);
      expect(await Bun.file(target).exists()).toBe(true);
    }
  });

  it("includes packaged well-known route files", async () => {
    const packageConfig = await readPackageConfig();

    expect(packageConfig.files).toContain("src");
    for (const route of packagedWellKnownRoutes) {
      expect(await Bun.file(route).exists()).toBe(true);
    }
  });
});
