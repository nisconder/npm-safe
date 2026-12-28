import { spawnSync } from "node:child_process";
import * as p from "@clack/prompts";
import { t } from "./i18n.js";
import { AGENTS, type AgentConfig, agentTargetPath, displayPath, getAgentById, isAgentInstalled } from "./agent-registry.js";
import { installToAgent, uninstallFromAgent } from "./agent-installer.js";
import { getSkillPaths } from "./skill-install.js";
import { errMsg } from "./shared.js";

function ensureUtf8Console(): void {
  if (process.platform === "win32" && process.stdout.isTTY) {
    try { spawnSync("chcp.com", ["65001"], { stdio: "ignore" }); } catch {}
  }
}
const statusLines = (): string => AGENTS
  .map((a) => `${isAgentInstalled(a) ? "\u2713" : "\u2717"} ${a.name.padEnd(12)} → ${displayPath(agentTargetPath(a))}`)
  .join("\n");
export function guard<T>(value: T | typeof p.CANCEL_SYMBOL): T {
  if (!p.isCancel(value)) return value;
  p.cancel(t("skill.tui.cancelled"));
  p.outro(t("skill.tui.bye"));
  process.exit(0);
}
async function runOperation(installing: boolean, selected: AgentConfig[]): Promise<void> {
  const s = p.spinner();
  s.start(t(installing ? "skill.tui.installing" : "skill.tui.uninstalling"));
  for (const agent of selected) {
    try {
      s.message(installing
        ? t("skill.tui.installed", { name: agent.name, path: displayPath(installToAgent(agent)) })
        : t(uninstallFromAgent(agent) ? "skill.tui.uninstalled" : "skill.tui.notInstalled", { name: agent.name }));
    } catch (err) { s.message(t("skill.tui.failed", { name: agent.name, message: errMsg(err) })); }
  }
  s.stop(t("skill.tui.done"));
}
export async function runSkillTui(): Promise<void> {
  ensureUtf8Console();
  p.intro(t("skill.tui.title"));
  p.note(statusLines(), t("skill.tui.statusTitle"));
  p.note(displayPath(getSkillPaths().source), t("skill.tui.sourceTitle"));
  for (;;) {
    const action = guard(await p.select({
      message: t("skill.tui.selectAction"),
      options: (["install", "uninstall", "exit"] as const).map((value) => ({ value, label: t(`skill.tui.${value}`) })),
    }));
    if (action === "exit") break;
    const installing = action === "install";
    const picked = guard(await p.multiselect({
      message: t("skill.tui.selectAgents"),
      options: AGENTS.map((a) => ({
        value: a.id, label: a.name, hint: t(isAgentInstalled(a) ? "skill.tui.installedShort" : "skill.tui.notInstalledShort"),
      })),
      required: true,
    }));
    const selected = picked.map(getAgentById).filter((a): a is AgentConfig => a !== undefined);
    const key = installing ? "skill.tui.confirmInstall" : "skill.tui.confirmUninstall";
    if (!guard(await p.confirm({ message: t(key, { count: String(selected.length) }) }))) continue;
    await runOperation(installing, selected);
    p.note(statusLines(), t("skill.tui.statusTitle"));
  }
  p.outro(t("skill.tui.bye"));
}
