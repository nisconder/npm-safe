import { Command } from "commander";
import { TelemetryManager } from "../telemetry/telemetry.js";
import { t } from "./i18n.js";
import { exportFile, type GlobalCliOptions } from "./shared.js";

export function registerTelemetryCommand(program: Command): void {
  const telemetry = program.command("telemetry").description("Manage optional local usage telemetry");
  telemetry.command("status").description("Show whether telemetry is enabled and its aggregated stats")
    .option("-j, --json", "Output raw JSON")
    .action((options: { json?: boolean }) => {
      const state = new TelemetryManager().getState();
      if (options.json ?? program.opts<GlobalCliOptions>().json) return console.log(JSON.stringify(state, null, 2));
      console.log(`${t("telemetry.status.enabled")}: ${state.enabled ? t("llm.yes") : t("llm.no")}`);
      if (state.since) console.log(`${t("telemetry.status.since")}: ${state.since}`);
      console.log(`${t("telemetry.status.events")}: ${Object.values(state.counts).reduce((a, b) => a + b, 0)}`);
      console.log(`${t("telemetry.status.packages")}: ${state.totalPackagesScanned}`);
      console.log(`${t("telemetry.status.errors")}: ${state.totalErrors}`);
    });
  const simple = (name: string, desc: string, run: (m: TelemetryManager) => void, key: string) =>
    telemetry.command(name).description(desc).action(() => {
      run(new TelemetryManager());
      console.log(t(key));
    });
  simple("enable", "Enable telemetry collection (local only)", (m) => m.enable(), "telemetry.enabled");
  simple("disable", "Disable telemetry collection (keeps existing data)", (m) => m.disable(), "telemetry.disabled");
  telemetry.command("export").description("Export the collected telemetry as JSON")
    .option("-o, --output <path>", "Write to a file instead of stdout")
    .action((options: { output?: string }) => {
      const json = JSON.stringify(new TelemetryManager().getState(), null, 2);
      if (!options.output) return console.log(json);
      exportFile("telemetry", options.output, json);
    });
  simple("reset", "Clear all collected telemetry data", (m) => m.reset(), "telemetry.reset");
}
