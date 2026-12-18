import { Command } from "commander";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { DatabaseManager } from "../index.js";
import { errMsg, getDefaultDbPath, type GlobalCliOptions } from "./shared.js";
import { getShimDir, detectShellConfig, powerShellProfiles, hasShellBlock, readGateConfig } from "./install-gate.js";

function normalizePath(value: string): string {
  let resolved = path.resolve(value.replace(/^"(.*)"$/, "$1"));
  try { resolved = fs.realpathSync.native(resolved); } catch {}
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}
function configuredPowerShellProfiles(): string[] {
  const home = process.env.USERPROFILE ?? process.env.HOME;
  if (!home) return [];
  const detected = detectShellConfig();
  const psDirs = powerShellProfiles(home);
  const files = new Set(detected?.toLowerCase().endsWith(".ps1") ? [...psDirs, detected] : psDirs);
  return [...files].filter((file) => {
    if (!hasShellBlock(file)) return false;
    try {
      const text = fs.readFileSync(file, "utf8").replace(/\r\n/g, "\n");
      return [...text.matchAll(/^# >>> npm-safe gate >>>\n([\s\S]*?)^# <<< npm-safe gate <<</gm)].some(([, block]) =>
        ["npm", "pnpm", "yarn"].every((pm) => {
          const body = new RegExp(`^function ${pm} \\{\\n([\\s\\S]*?)\\n\\}`, "m").exec(block)?.[1] ?? "";
          return /^  \$npmSafePayload = \[Convert\]::ToBase64String\(/m.test(body)
            && new RegExp(`^  & .+runGateShim\\(.+ '${pm}' \\$npmSafePayload$`, "m").test(body);
        }));
    } catch { return false; }
  });
}
function getNpmGlobalBin(): string | null {
  if (process.platform === "win32") return process.env.APPDATA ? path.join(process.env.APPDATA, "npm") : null;
  try {
    const out = execFileSync("npm", ["prefix", "-g"], { encoding: "utf8" }).trim();
    return out ? path.join(out, "bin") : null;
  } catch { return null; }
}
export function registerDoctorCommand(program: Command): void {
  program.command("doctor").description("Diagnose the npm-safe installation and install-gate setup").action(async () => {
    const opts = program.opts<GlobalCliOptions>();
    const problems: string[] = [];
    const pathParts = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean).map(normalizePath);
    const report = (ok: boolean, label: string, fix?: string): void => {
      console.log(`  ${ok ? "\u2713" : "\u2717"} ${label}`);
      if (ok) return;
      if (fix) console.log(`      ${fix}`);
      problems.push(label);
    };
    console.log(`npm-safe doctor\n  CLI: npm-safe (Node ${process.version})`);
    const globalBin = getNpmGlobalBin();
    report(
      globalBin !== null && pathParts.includes(normalizePath(globalBin)),
      `npm global bin in PATH: ${globalBin ?? "(not detected)"}`,
      globalBin ? `Add ${globalBin} to PATH, then reopen the terminal` : "Cannot locate the npm global bin directory",
    );
    let dbPath = opts.db;
    try {
      const config = await readGateConfig(dbPath ??= getDefaultDbPath(), opts.proxy);
      const fix = opts.db ? "Run: npm-safe gate enable (use the same --db option)" : "Run: npm-safe gate enable";
      report(config.enabled, `Install gate: ${config.enabled ? "enabled" : "disabled"} (threshold ${config.threshold})`, fix);
    } catch (err) { report(false, `Install gate configuration could not be read: ${dbPath ?? "(default database)"}`, errMsg(err)); }
    if (process.platform === "win32") {
      const profiles = configuredPowerShellProfiles();
      const psConfigured = profiles.length > 0;
      if (psConfigured) {
        console.log(`  \u2713 PowerShell profile wrappers configured: ${profiles.join(", ")}`);
        console.log("      Reopen the corresponding PowerShell, then verify: (Get-Command npm).CommandType should be Function.");
        console.log("      Profile configuration does not verify functions in the current terminal;"
          + " persistent PATH changes are not required for these wrappers.");
      }
      const checkCmd = (ok: boolean, label: string, limitation: string, fix: string): void => {
        if (!ok && psConfigured) {
          console.log(`  i CMD only: ${limitation}`);
          console.log("      For CMD interception, optionally run: npm-safe gate shell --user, then reopen CMD.");
        } else report(ok, label, fix);
      };
      const cmdFix = (tail: string) =>
        `Run: npm-safe gate shell for PowerShell wrappers, or npm-safe gate shell --user ${tail}; then reopen the terminal`;
      const shimDir = getShimDir();
      const shimsExist = ["npm", "pnpm", "yarn"].every((pm) => fs.existsSync(path.join(shimDir, `${pm}.cmd`)));
      const shimLabel = `Command shims installed: ${shimDir}`;
      checkCmd(shimsExist, shimLabel, `Command shims are not installed: ${shimDir}`, "Run: npm-safe gate shell");
      if (shimsExist) {
        const shimInPath = pathParts.includes(normalizePath(shimDir));
        const noPath = "The shim directory is not in PATH; CMD commands are not intercepted.";
        checkCmd(shimInPath, "Shim directory present in PATH", noPath, cmdFix("for CMD PATH interception"));
        if (shimInPath) {
          let first = "";
          try { first = execFileSync("where", ["npm.cmd"], { encoding: "utf8" }).trim().split(/\r?\n/)[0]?.trim() ?? ""; } catch {}
          const intercepted = first.length > 0 && normalizePath(first) === normalizePath(path.join(shimDir, "npm.cmd"));
          const notFirst = "npm.cmd resolves ahead of the gate shim or could not be resolved; CMD interception is not verified.";
          checkCmd(intercepted, "npm resolves to the gate shim first (gate intercepts)", notFirst, cmdFix("to place the CMD shims first"));
        }
      }
    } else {
      const rc = detectShellConfig();
      const label = `Shell wrappers installed: ${rc ?? "(no shell config detected)"}`;
      report(rc !== null && hasShellBlock(rc), label, "Run: npm-safe gate shell");
    }
    try {
      const dbm = new DatabaseManager(dbPath ??= getDefaultDbPath());
      try {
        const db = dbm.getDb();
        db.exec("SAVEPOINT npm_safe_doctor");
        try { db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").run("__npm_safe_doctor__", "write-test"); }
        finally { db.exec("ROLLBACK TO npm_safe_doctor; RELEASE npm_safe_doctor"); }
      } finally { dbm.close(); }
      report(true, `Database writable: ${dbPath}`);
    } catch (err) { report(false, `Database not writable: ${dbPath ?? "(default database)"}`, `Check permissions: ${errMsg(err)}`); }
    if (problems.length === 0) return console.log("\nEverything looks good.");
    console.log(`\n${problems.length} problem(s) found:`);
    for (const p of problems) console.log(`  - ${p}`);
    process.exitCode = 1;
  });
}
