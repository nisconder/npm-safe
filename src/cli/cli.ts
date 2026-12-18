#!/usr/bin/env node
import { program } from "commander";
import { readFileSync } from "node:fs";

import { registerCheckCommand, runCheck } from "./check.js";
import { registerDiffCommand } from "./diff.js";
import { registerEngineCommands } from "./commands.js";
import { registerLlmCommand } from "./llm.js";
import { registerCiCommand } from "./ci.js";
import { registerTelemetryCommand } from "./telemetry.js";
import { registerReportCommand } from "./report.js";
import { registerInstallGateCommands } from "./install-gate.js";
import { registerDoctorCommand } from "./doctor.js";
import { registerSkillCommand } from "./skill.js";
import { logCommand } from "./command-log.js";

const packageJson = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));

program
  .name("npm-safe")
  .description("CLI for the @npm-safe/core local npm security engine")
  .version(packageJson.version, "-v, --version")
  .enablePositionalOptions()
  .option("-d, --db <path>", "Path to the SQLite cache database")
  .option("-p, --proxy <url>", "HTTP proxy URL for registry requests")
  .option("-j, --json", "Output raw JSON")
  .argument("[package-name]", "Check a package (shorthand for `check`)")
  .action(async (packageName: string | undefined) => {
    if (!packageName) return;
    await runCheck([packageName], program.opts());
    process.exit(process.exitCode ?? 0);
  });

for (const register of [
  registerCheckCommand, registerDiffCommand, registerEngineCommands, registerLlmCommand, registerCiCommand,
  registerTelemetryCommand, registerReportCommand, registerInstallGateCommands, registerDoctorCommand, registerSkillCommand,
]) register(program);

const startedAt = Date.now();
process.on("exit", exitCode => logCommand({
  timestamp: new Date().toISOString(), command: program.args[0] ?? "(help)",
  argv: process.argv.slice(2), exitCode, durationMs: Date.now() - startedAt,
}));
program.parse();

if (process.argv.length === 2) program.help();
