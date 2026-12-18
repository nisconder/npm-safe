import type { Command } from "commander";
import fs from "node:fs";
import path from "node:path";
import { confirmInput } from "./confirmation.js";
import { errMsg, failCommand, withEngine, type GlobalCliOptions } from "./shared.js";
import { t } from "./i18n.js";
import { parseInstallArguments, parseRegistryTarget, type PackageManager } from "./install-arguments.js";
import {
  managers, runPackageManagerProcess, shimDirectory as getShimDir, windowsShimContent, shimHelperContent,
  bashWrapperBlock, powershellWrapperBlock, SHELL_BLOCK_START,
} from "./install-gate-shell.js";
import { assertPublicInstallRegistry } from "./install-registry.js";
import { updateWindowsPath } from "./windows-path.js";

export { getShimDir };
const enabledKey = "installGate.enabled", thresholdKey = "installGate.threshold";
type GateConfig = Readonly<{ enabled: boolean; threshold: number }>;
const validScore = (s: string | null) => s !== null && /^\d+$/.test(s) && +s <= 100;

export const readGateConfig = (db?: string, proxy?: string): Promise<GateConfig> =>
  withEngine({ db, proxy }, async engine => {
    const enabled = await engine.getSetting(enabledKey) === "true", value = await engine.getSetting(thresholdKey);
    return { enabled, threshold: validScore(value) ? Number(value) : 85 };
  });

type ShellOptions = { file?: string; remove?: boolean; user?: boolean; machine?: boolean };
function configureShell({ file, remove, user, machine }: ShellOptions, enabling = false) {
  const log = (id: string, path: string) => console.log(t("gate.shell." + id, { path }));
  const fail = (err: unknown, id = "installFailed") => failCommand(t("gate.shell." + id, { message: errMsg(err) }));
  if (user || machine) {
    if ((user && machine) || file !== undefined) return failCommand(t("gate.shell.pathOptionConflict"));
    if (process.platform !== "win32") return failCommand(t("gate.shell.pathWinOnly"));
    const label = machine ? "machine" : "user";
    try {
      if (!remove) installShims();
      const dir = getShimDir();
      const result = updateWindowsPath(dir, { scope: machine ? "Machine" : "User", remove });
      if (remove) removeShims();
      log(remove ? "shimsRemoved" : label + (result === "already" ? "Already" : "Installed"), dir);
    } catch (error) { fail(error, label + "Failed"); }
    return;
  }

  const target = file ?? detectShellConfig();
  if (remove) {
    const removed = target && removeShellBlock(target);
    if (target) log(removed ? "removed" : "notInstalled", target);
    if (file === undefined && removeShims()) log("shimsRemoved", getShimDir());
    else if (!removed) process.exitCode = 1;
    return;
  }
  let installed = false;
  if (enabling || file === undefined) {
    try {
      installShims();
      if (process.platform === "win32") {
        log("shimsInstalled", getShimDir());
        installed = !enabling;
      }
    } catch (error) { fail(error); }
  }
  if (!target) console.log(t("gate.shell.noConfig"));
  else try {
    log({ created: "installed", updated: "updated", existing: "already" }[installShellBlock(target)], target);
    installed = true;
  } catch (error) { fail(error); }
  if (installed) console.log(t("gate.enableHint"));
}

export function registerInstallGateCommands(program: Command): void {
  const gate = program.command("gate").description("Manage the opt-in install-time security gate");
  const write = (key: string, value: string) => withEngine(program, engine => engine.setSetting(key, value));
  gate.command("status").description("Show whether the install gate is enabled and its threshold")
    .option("-j, --json", "Output raw JSON")
    .action(async ({ json }: { json?: boolean }) => {
      const opts = program.opts<GlobalCliOptions>(), config = await readGateConfig(opts.db, opts.proxy);
      if (json ?? opts.json) return console.log(JSON.stringify(config, null, 2));
      console.log(`${t("gate.status.enabled")}: ${t(config.enabled ? "llm.yes" : "llm.no")}`);
      console.log(`${t("gate.status.threshold")}: ${config.threshold}`);
    });
  gate.command("enable").description("Enable the install gate (checks before every install)")
    .option("--shell-file <path>", "Install shell wrappers into a specific config file")
    .option("--no-shell", "Skip the automatic shell wrapper installation")
    .action(async ({ shellFile, shell }: { shellFile?: string; shell?: boolean }) => {
      await write(enabledKey, "true");
      console.log(t("gate.enabled"));
      if (shell !== false) configureShell({ file: shellFile }, true);
    });
  gate.command("disable").description("Disable the install gate").action(async () => {
    await write(enabledKey, "false");
    console.log(t("gate.disabled"));
  });
  gate.command("set-threshold <n>").description("Set the minimum score required to install without confirmation (0-100)")
    .action(async (value: string) => {
      if (!validScore(value)) return failCommand(t("gate.invalidThreshold", { value }));
      const threshold = String(Number(value));
      await write(thresholdKey, threshold);
      console.log(t("gate.thresholdSet", { threshold }));
    });
  gate.command("shell").description("Install shell wrappers + PATH shims so npm/pnpm/yarn go through the gate automatically")
    .option("--file <path>", "Target a specific shell config file (default: auto-detected)")
    .option("--remove", "Remove the previously installed wrappers and shims")
    .option("--user", "Windows: prepend the shim dir to the current user's PATH without setx")
    .option("--machine", "Windows: prepend the shim dir to the system PATH (run as administrator)")
    .action((options: ShellOptions) => configureShell(options));
  const install = program.command("install [args...]")
    .description("Install npm packages with an opt-in security gate (wraps npm/pnpm/yarn add)")
    .helpOption(false).passThroughOptions().allowUnknownOption(true);
  install.action(async (args: string[]) => {
    if (args.length === 1 && ["--help", "-h"].includes(args[0])) return install.outputHelp();
    try { await runInstall(program, args); }
    catch (error) { failCommand(`[npm-safe] ${errMsg(error)}`); }
  });
}

async function runInstall(program: Command, args: string[]) {
  // Resolve --dir before manager-specific flags such as pnpm's -w.
  let directory = process.cwd();
  for (let i = 0; i < args.length && args[i] !== "--"; i++) {
    if (args[i] === "--dir") directory = args[++i] ?? directory;
    else if (args[i].startsWith("--dir=")) directory = args[i].slice(6);
  }
  const opts = program.opts<GlobalCliOptions>(), parsed = parseInstallArguments(args, detectPackageManager(directory));
  const { yes, dryRun, deep, passthrough, packageNames, packageIndexes, unsupportedTargets } = parsed;
  const config = await readGateConfig(opts.db, opts.proxy), threshold = parsed.threshold ?? config.threshold;
  const cwd = path.resolve(parsed.dir ?? process.cwd()), pm = parsed.pm ?? detectPackageManager(cwd);
  const verb = parsed.verb ?? (pm === "npm" ? "install" : "add"), json = parsed.json || opts.json === true;
  const report = (packages: unknown[], unresolvedInstall?: boolean) =>
    console.log(JSON.stringify({ threshold, packages, unresolvedInstall }, null, 2));
  if (!config.enabled) {
    if (dryRun && json) return report([]);
  } else {
    if (unsupportedTargets.length) {
      for (const { spec, reason } of unsupportedTargets) failCommand(`[npm-safe] Cannot check "${spec}": ${reason}`);
      return;
    }
    assertPublicInstallRegistry(cwd);
    // Without a resolved manager plan a bare install always requires confirmation.
    const bare = !packageNames.length, targets = bare ? readProjectTargets(cwd) : packageNames;
    const checked = await withEngine(program, async engine => {
      const packages = [];
      for (const [i, name] of targets.entries()) {
        try {
          const target = parseRegistryTarget(name);
          const result = await engine.checkPackage(target.name, { deep, version: target.version ?? parsed.tag });
          if (!result.exists) return failCommand(t("install.notFound", { name }));
          const { latestVersion: version, security } = result;
          const { overallScore: score, overallLevel: level, staticScan } = security;
          const deepScanStatus = staticScan?.contentScan?.status, findings = staticScan?.findings.length ?? 0;
          const belowThreshold = score < threshold;
          packages.push({ name, version, level, score, findings, deepScanStatus, belowThreshold,
            requiresConfirmation: belowThreshold || (deep && deepScanStatus !== "complete") });
          if (!json) console.log(t("install.summary", {
            name: target.name, version, level, score: String(score), findings: String(findings),
          }));
          if (!bare) passthrough[packageIndexes[i]] = `${target.name}@${version}`;
        } catch (error) { return failCommand(t("install.checkFailed", { name, message: errMsg(error) })); }
      }
      return packages;
    });
    if (!checked) return;
    if (json) report(checked, bare);
    const below = checked.filter(p => p.belowThreshold), incomplete = checked.filter(p => deep && p.deepScanStatus !== "complete");
    if (below.length) console.error(t("install.belowThreshold", { threshold: String(threshold) }));
    for (const p of below) console.error(`  [${p.level}] ${p.name} — ${p.score}/100`);
    if (incomplete.length) console.error(t("install.deepIncomplete"));
    for (const p of incomplete) console.error(`  [${p.deepScanStatus ?? "missing"}] ${p.name}`);
    if (bare) console.error(t("install.unresolvedPlan"));
    if (!yes && (bare || below.length || incomplete.length)) {
      process.exitCode = 3; // EOF must not count as approval.
      if (!await confirmInput(`${t("install.confirm")} [y/n] `, process.stderr)) return failCommand(t("install.aborted"), 3);
      process.exitCode = 0;
    }
  }
  const argv = [verb, ...passthrough];
  if (!dryRun) process.exitCode = runPackageManagerProcess(pm, argv, cwd, json);
  else if (!json) console.log(t("install.dryRun", { command: [pm, ...argv].join(" ").trim() }));
}

function detectPackageManager(cwd: string): PackageManager {
  for (let dir = path.resolve(cwd); ; dir = path.dirname(dir)) {
    try {
      const manifest = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
      const name = manifest.packageManager?.split("@")[0];
      if (managers.includes(name)) return name;
    } catch { /* Walk up if this manifest has no usable manager. */ }
    if (fs.existsSync(path.join(dir, "pnpm-lock.yaml"))) return "pnpm";
    if (fs.existsSync(path.join(dir, "yarn.lock"))) return "yarn";
    if (fs.existsSync(path.join(dir, "package-lock.json")) || path.dirname(dir) === dir) return "npm";
  }
}

function readProjectTargets(directory: string): string[] {
  const manifestPath = path.join(directory, "package.json");
  const manifest: Record<string, unknown> = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const targets = new Map<string, string>();
  for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const dependencies = manifest[section];
    if (dependencies === undefined) continue;
    if (!dependencies || typeof dependencies !== "object" || Array.isArray(dependencies)) {
      throw new Error(`Invalid ${section} in ${manifestPath}.`);
    }
    for (const [name, requested] of Object.entries(dependencies)) {
      if (typeof requested !== "string") throw new Error(`Invalid dependency version for "${name}".`);
      const spec = `${name}@${requested}`;
      parseRegistryTarget(spec);
      targets.set(name, spec);
    }
  }
  return [...targets.values()];
}

export function powerShellProfiles(home: string) {
  return ["PowerShell", "WindowsPowerShell"].map(dir => path.join(home, "Documents", dir, "Microsoft.PowerShell_profile.ps1"));
}
export function detectShellConfig(): string | null {
  const shell = process.env.SHELL ?? "", win = process.platform === "win32";
  const home = win ? process.env.USERPROFILE ?? process.env.HOME : process.env.HOME;
  if (!home) return null;
  const name = shell.split(/[\\/]/).at(-1)!.replace(/\.exe$/i, "").toLowerCase();
  if (name === "zsh") return path.join(home, ".zshrc");
  if (!win || name === "bash") return path.join(home, ".bashrc");
  const profiles = powerShellProfiles(home);
  if (/WindowsPowerShell[\\/]/i.test(shell) || name === "powershell") return profiles[1];
  return name === "pwsh" ? profiles[0] : profiles.find(p => fs.existsSync(p)) ?? profiles[0];
}

// Refuse orphan or nested markers before changing any part of a user's profile.
function shellBlockRanges(content: string) {
  const markers = [...content.matchAll(/^# (?:>>> npm-safe gate >>>|<<< npm-safe gate <<<)\r?$/gm)];
  if (markers.length % 2 || markers.some((m, i) => m[0].startsWith(SHELL_BLOCK_START) !== (i % 2 === 0)))
    throw new Error("Incomplete npm-safe gate block in shell configuration");
  return markers.flatMap(([text], i) => i % 2 ? [{ start: markers[i-1].index, end: markers[i].index + text.trimEnd().length }] : []);
}
export function hasShellBlock(file: string): boolean {
  try { return shellBlockRanges(fs.readFileSync(file, "utf8")).length > 0; }
  catch { return false; }
}
function updateBlocks(file: string, remove: boolean) {
  const text = fs.existsSync(file) ? fs.readFileSync(file, "utf8") : "", ranges = shellBlockRanges(text);
  if (remove && !ranges.length) return "existing";
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const block = remove ? "" : (/\.ps1$/i.test(file) ? powershellWrapperBlock() : bashWrapperBlock()).replace(/\r?\n/g, eol);
  const parts: string[] = [];
  let offset = 0;
  for (const { start, end } of ranges) {
    parts.push(text.slice(offset, start), offset ? "" : block);
    offset = end + (remove ? /^\r?\n/.exec(text.slice(end, end + 2))?.[0].length ?? 0 : 0);
  }
  parts.push(text.slice(offset));
  if (!ranges.length) parts.push(!text ? "" : text.endsWith("\n") ? eol : eol + eol, block, eol);
  const next = parts.join("");
  if (next === text) return "existing";
  if (!remove) fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, next);
  return ranges.length ? "updated" : "created";
}
export function installShellBlock(file: string): "created" | "updated" | "existing" {
  return updateBlocks(file, false);
}
export function removeShellBlock(file: string): boolean {
  try { return updateBlocks(file, true) === "updated"; }
  catch { return false; }
}

function installShims(): void {
  if (process.platform !== "win32") return;
  const dir = getShimDir();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "gate-shim.mjs"), shimHelperContent());
  for (const pm of managers) fs.writeFileSync(path.join(dir, pm + ".cmd"), windowsShimContent(pm));
}
function removeShims() {
  const dir = getShimDir(), names = [...managers.map(pm => pm + ".cmd"), "gate-shim.mjs"];
  let removed = false;
  for (const name of names) {
    try { fs.unlinkSync(path.join(dir, name)); removed = true; }
    catch { /* Absent or in use. */ }
  }
  return removed;
}


