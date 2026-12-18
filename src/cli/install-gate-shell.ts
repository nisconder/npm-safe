import { errorMessage } from '../json.js';
import { spawnSync, type StdioOptions } from "node:child_process";
import fs from "node:fs";
import { dataPath } from "../local-config.js";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { NPM_INSTALL_ALIASES, isBooleanValue, packageManagerOptionKind, type PackageManager } from "./install-arguments.js";

export type { PackageManager };
export const SHELL_BLOCK_START = "# >>> npm-safe gate >>>";
export const SHELL_BLOCK_END = "# <<< npm-safe gate <<<";

export const managers = ["npm", "pnpm", "yarn"] as const;
const win = process.platform === "win32", source = import.meta.url.endsWith(".ts");
const realKey = (pm: PackageManager) => `NPMSAFE_REAL_${pm.toUpperCase()}`;
function sourceLoaderArgs() {
  return source ? ["--import", pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href] : [];
}

function wrapper(ps: boolean) {
  const spec = Buffer.from(import.meta.url).toString("base64");
  // Windows PowerShell drops empty native arguments and changes quotes. Pass its argv as one encoded JSON array.
  const args = ps ? "JSON.parse(Buffer.from(process.argv[2],'base64').toString())" : "process.argv.slice(2)";
  const invoke = `import(Buffer.from('${spec}','base64').toString()).then(m=>{process.exitCode=m.runGateShim(process.argv[1],${args})})`;
  const node = win && !ps ? process.execPath.replace(/\\/g, "/").replace(/^([A-Za-z]):/, "/$1") : process.execPath;
  const quote = (s: string) => `'${s.replace(/'/g, ps ? "''" : `'"'"'`)}'`;
  const launcher = [node, ...sourceLoaderArgs(), "-e", invoke].map(quote).join(" ");
  const blocks = managers.map(pm => ps ? `function ${pm} {
  $npmSafePayload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject ([string[]]$args) -Compress)))
  & ${launcher} '${pm}' $npmSafePayload
}` : `${pm}() {
  command ${launcher} '${pm}' "$@"
}`);
  return [SHELL_BLOCK_START, ...blocks, SHELL_BLOCK_END].join("\n");
}
export const bashWrapperBlock = () => wrapper(false), powershellWrapperBlock = () => wrapper(true);
export const shimDirectory = () => dataPath("bin");
function canonical(value: string) {
  let resolved = path.resolve(value);
  try { resolved = fs.realpathSync(resolved); } catch { /* Missing paths cannot be executed. */ }
  return win ? resolved.toLowerCase() : resolved;
}
function isGateShim(file: string): boolean {
  if (canonical(path.dirname(file)) === canonical(shimDirectory())) return true;
  if (!/\.(?:cmd|bat)$/i.test(file)) return false;
  try { return fs.readFileSync(file, "utf8").includes("rem npm-safe gate shim for "); }
  catch { return false; }
}
/** Resolve beyond our PATH shims so children never launch the gate recursively. */
export function resolvePackageManager(pm: PackageManager): string {
  const override = process.env[realKey(pm)];
  if (override && fs.existsSync(override) && !isGateShim(override)) return override;
  const extensions = win ? (process.env.PATHEXT ?? ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean) : [""];
  for (const entry of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!entry) continue;
    const directory = entry.replace(/^"(.*)"$/, "$1");
    for (const extension of extensions) {
      const candidate = path.resolve(directory, `${pm}${extension}`);
      try {
        if (!fs.statSync(candidate).isFile() || isGateShim(candidate)) continue;
        if (!win) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* Try the next PATH entry. */ }
    }
  }
  throw new Error(`${pm} not found in PATH (excluding npm-safe gate shims)`);
}

/** Escape one argument for a cmd script that subsequently forwards it with %*. */
function quoteCmdArgument(value: string): string {
  if (/[\r\n\0]/.test(value)) throw new Error("Windows batch arguments cannot contain line breaks or null bytes");
  // First quote for the Windows argv parser, then protect shell metacharacters.
  const quoted = `"${value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, "$1$1")}"`;
  return escapeCmd(escapeCmd(quoted)); // cmd parses the arguments again when the script forwards %*.
}
const escapeCmd = (arg: string) => arg.replace(/([()%!^"<>&|;, *?])/g, "^$1");
function launch(pm: PackageManager, run: (env: NodeJS.ProcessEnv) => Pick<ReturnType<typeof spawnSync>, "error" | "status">) {
  try {
    const result = run({ ...process.env, [realKey(pm)]: resolvePackageManager(pm) });
    if (result.error) throw result.error;
    return result.status ?? 1;
  } catch (error) {
    console.error(`[npm-safe] ${errorMessage(error)}`);
    return 1;
  }
}
export function runPackageManagerProcess(pm: PackageManager, argv: string[], cwd: string, stdoutToStderr = false): number {
  return launch(pm, env => {
    const binary = env[realKey(pm)]!;
    const prefix = env.NPMSAFE_GATE_COMMAND_PREFIX;
    delete env.NPMSAFE_GATE_COMMAND_PREFIX;
    if (prefix) {
      const { pm: name, verb, count } = JSON.parse(prefix);
      if (pm === name && verb === argv[0] && Number.isInteger(count) && count > 0 && count < argv.length)
        argv = [...argv.slice(1, count + 1), argv[0], ...argv.slice(count + 1)];
    }
    const stdio: StdioOptions = stdoutToStderr ? ["inherit", process.stderr, process.stderr] : "inherit";
    if (!win || !/\.(?:cmd|bat)$/i.test(binary)) return spawnSync(binary, argv, { cwd, env, stdio });
    const cmd = [escapeCmd(binary), ...argv.map(quoteCmdArgument)].join(" ");
    return spawnSync(process.env.ComSpec ?? "cmd.exe", ["/d", "/s", "/c", `"${cmd}"`],
      { cwd, env, stdio, windowsVerbatimArguments: true });
  });
}
/** Invoked by the generated Node shim, where argv already has native tokenization. */
export function runGateShim(pm: PackageManager, argv: string[]): number {
  if (!managers.includes(pm)) return 1;
  const passthrough = () => runPackageManagerProcess(pm, argv, process.cwd());
  let commandIndex = 0;
  while (commandIndex < argv.length && argv[commandIndex].startsWith("-")) {
    const option = argv[commandIndex];
    if (option === "--") { commandIndex++; break; }
    const [name] = option.split("=", 1), kind = packageManagerOptionKind(name, pm), next = argv[commandIndex + 1];
    const separate = !option.includes("=");
    const bool = pm === "npm" && separate && kind === "boolean" && isBooleanValue(name, next, pm);
    if (["--help", "-h", "--version", "-v"].includes(option) && !(bool && next === "false")) return passthrough();
    const attachedShortValue = /^-[A-Za-z].+/.test(name) && packageManagerOptionKind(name.slice(0, 2), pm) === "value";
    if (kind === "unknown" && !attachedShortValue) {
      console.error(`[npm-safe] Cannot safely identify the ${pm} command after unknown option ${name}`);
      return 1;
    }
    commandIndex += (separate && kind === "value") || bool ? 2 : 1;
  }
  const explicit = argv[commandIndex], verb = explicit ?? (pm === "yarn" ? "install" : "");
  const npmOnly = ["ci", ...NPM_INSTALL_ALIASES].includes(verb);
  if (!["install", "add", "i"].includes(verb) && !(pm === "npm" && npmOnly)) return passthrough();
  return launch(pm, env => {
    const cli = fileURLToPath(new URL(source ? "./cli.ts" : "./cli.js", import.meta.url));
    const args = explicit === undefined ? argv : [...argv.slice(0, commandIndex), ...argv.slice(commandIndex + 1)];
    env.NPMSAFE_GATE_COMMAND_PREFIX = JSON.stringify({ pm, verb, count: explicit === undefined ? 0 : commandIndex });
    return spawnSync(process.execPath, [...sourceLoaderArgs(), cli, "install", "--pm", pm, "--verb", verb, "--", ...args],
      { stdio: "inherit", env });
  });
}
export function windowsShimContent(pm: PackageManager): string {
  const launcher = [process.execPath, ...sourceLoaderArgs()].map(s => `"${s.replace(/%/g, "%%")}"`).join(" ");
  return `@echo off\r\nrem npm-safe gate shim for ${pm} - do not edit\r\nsetlocal DisableDelayedExpansion\r\n${launcher} "%~dp0gate-shim.mjs" ${pm} %*\r\nexit /b %errorlevel%\r\n`;
}

export function shimHelperContent(): string {
  return `import { runGateShim } from ${JSON.stringify(import.meta.url)};\nprocess.exitCode = runGateShim(process.argv[2], process.argv.slice(3));\n`;
}
