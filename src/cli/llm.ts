import { Command } from "commander";
import type { NpmSafeEngine } from "../index.js";
import { isLlmReasoningEffort, LLM_REASONING_EFFORTS, LlmProviderType } from "../llm/provider.js";
import { t } from "./i18n.js";
import { errMsg, failCommand, withEngine } from "./shared.js";

type LlmPatch = Parameters<NpmSafeEngine["setLlmConfig"]>[0];
const PROVIDERS: readonly string[] = Object.values(LlmProviderType);

export function registerLlmCommand(program: Command): void {
  const llm = program.command("llm").description("Manage optional LLM-based semantic scanning");
  const command = (name: string, desc: string) => llm.command(name).description(desc);
  const apply = (patch: LlmPatch, key: string, params?: () => Record<string, string>) => withEngine(program, engine => {
    engine.setLlmConfig(patch);
    console.log(t(key, params?.()));
  });
  const simple = (name: string, desc: string, patch: LlmPatch, message: string) =>
    command(name, desc).action(() => apply(patch, message));
  const setStr = (name: string, desc: string, key: "apiKey" | "model" | "baseUrl", message: string) =>
    command(name, desc).action((v: string) => apply({ [key]: v }, message, () => ({ [key]: v })));
  const setInt = (name: string, desc: string, key: "maxTokens" | "maxInputChars", message: string) =>
    command(name, desc).action((n: string) => {
      const value = Math.floor(Number(n));
      if (!Number.isFinite(value) || value < 1) return failCommand(t("llm.invalidNumber", { n }));
      return apply({ [key]: value }, message, () => ({ n: String(value) }));
    });

  command("status", "Show LLM provider status").option("-j, --json", "Output raw JSON")
    .action(({ json }) => withEngine(program, (engine, opts) => {
      const s = engine.getLlmStatus(), limits = s.sourceReviewLimits;
      if (json ?? opts.json) return console.log(JSON.stringify(s, null, 2));
      const lines: string[] = [], effort = s.reasoningEffort ?? t("llm.reasoningEffortDefault");
      for (const key of ["enabled", "sourceReview", "provider", "configured", "model", "baseUrl", "maxTokens",
        "reasoningEffort", "maxInputChars", "apiKey"] as const) {
        const v = key === "reasoningEffort" ? effort : s[key];
        const label = typeof v === "boolean" ? t(v ? "llm.yes" : "llm.no") : v;
        if (label) lines.push(`${t("llm.status." + key)}: ${label}`);
        if (key === "maxTokens" && limits) lines.push(t("llm.status.sourceLimits",
          { tokens: String(limits.maxTokens), seconds: String(limits.timeoutMs / 1000) }));
      }
      console.log(lines.join("\n"));
    }));

  simple("enable", "Enable LLM scanning", { enabled: true }, "llm.enabled");
  simple("disable", "Disable LLM scanning", { enabled: false }, "llm.disabled");
  simple("enable-source", "Opt into source review for deep checks (sends selected source to the configured LLM)",
    { sourceReview: true }, "llm.sourceEnabled");
  simple("disable-source", "Disable source review", { sourceReview: false }, "llm.sourceDisabled");

  const supported = PROVIDERS.join(" / ");
  command("set-provider <provider>", `Set LLM provider (${supported})`).action((provider: LlmProviderType) =>
    PROVIDERS.includes(provider) ? apply({ provider }, "llm.providerSet", () => ({ provider }))
      : failCommand(t("llm.providerUnknown", { provider, supported })));
  setStr("set-key <api-key>", "Set the LLM API key", "apiKey", "llm.keySet");
  setStr("set-model <model>", "Set the LLM model identifier", "model", "llm.modelSet");
  setStr("set-base-url <url>", "Set the LLM API base URL", "baseUrl", "llm.baseUrlSet");

  const efforts = ["default", ...LLM_REASONING_EFFORTS].join(" / ");
  command("set-reasoning-effort <effort>", `Set OpenAI-compatible reasoning effort (${efforts})`).action((effort: string) => {
    if (effort !== "default" && !isLlmReasoningEffort(effort))
      return failCommand(t("llm.reasoningEffortUnknown", { effort, supported: efforts }));
    return apply({ reasoningEffort: effort === "default" ? null : effort }, "llm.reasoningEffortSet",
      () => ({ effort: effort === "default" ? t("llm.reasoningEffortDefault") : effort }));
  });
  simple("reset-limits", "Use model defaults for output tokens and request timeout", { maxTokens: null, timeoutMs: null }, "llm.limitsReset");
  setInt("set-max-tokens <n>", "Override maximum response tokens for metadata checks and source reviews", "maxTokens", "llm.maxTokensSet");
  setInt("set-max-input-chars <n>", "Set the maximum README/manifest characters sent to the model (default 12000)",
    "maxInputChars", "llm.maxInputCharsSet");

  command("test-connection", "Test the LLM connection").alias("test").action(() => withEngine(program, async engine => {
    const fail = (reason: string) => failCommand(t("llm.test.fail", { reason }));
    try {
      const { enabled, configured } = engine.getLlmStatus();
      if (!enabled || !configured) {
        process.exitCode = 1;
        return console.log(t("llm.notConfigured"));
      }
      if (await engine.testLlmConnection()) console.log(t("llm.test.ok"));
      else fail("");
    } catch (err) { fail(errMsg(err)); }
  }));
}
