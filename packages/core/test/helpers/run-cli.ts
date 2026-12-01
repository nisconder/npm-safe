import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const packageDir = fileURLToPath(new URL("../../", import.meta.url));
const registryFixture = new URL("./registry-fixture.mjs", import.meta.url).href;

export function registryMetadata(
  name: string,
  versions = ["1.0.0"],
  { manifest, ...metadata }: { manifest?: Record<string, unknown>; [key: string]: unknown } = {},
) {
  return {
    name, modified: "2025-01-01T00:00:00.000Z", readme: "",
    "dist-tags": { latest: versions.at(-1) },
    versions: Object.fromEntries(versions.map((version) => [version, {
      name, version,
      dist: { tarball: `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz` },
      ...manifest,
    }])),
    ...metadata,
  };
}

const defaultPackages = {
  lodash: registryMetadata("lodash", ["4.17.21"]),
  express: registryMetadata("express", ["4.21.2"]),
};

/** Run the real CLI with fixed registry responses and a test-owned profile. */
export function runOfflineCli(
  args: string[],
  profileDir: string,
  packages: Record<string, unknown> = defaultPackages,
  requestLog?: string,
) {
  const result = spawnSync(process.execPath, [
    "--import", registryFixture, "--import", "tsx", "src/cli/cli.ts", ...args,
  ], {
    cwd: packageDir, encoding: "utf8", timeout: 30_000,
    env: {
      ...process.env, HOME: profileDir, USERPROFILE: profileDir,
      NPM_SAFE_COMMAND_LOG: path.join(profileDir, ".npm-safe", "commands.jsonl"),
      NPM_SAFE_TEST_REGISTRY: JSON.stringify(packages),
      NPM_SAFE_TEST_REQUEST_LOG: requestLog ?? "",
      OPENAI_API_KEY: "", ANTHROPIC_API_KEY: "", GEMINI_API_KEY: "", GOOGLE_API_KEY: "",
    },
  });
  if (result.error) throw result.error;
  return result;
}
