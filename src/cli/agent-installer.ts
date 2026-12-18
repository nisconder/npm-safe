import fs from "node:fs";
import path from "node:path";
import { type AgentConfig, agentTargetPath, BLOCK_START, BLOCK_END } from "./agent-registry.js";
import { getSkillPaths, copySkill, removeSkillFile } from "./skill-install.js";
export interface AgentInstallOptions { readonly source?: string }

function removeBlock(content: string): string {
  const start = content.indexOf(BLOCK_START), end = content.indexOf(BLOCK_END, start);
  if (start < 0 || end < 0) return content;
  const before = content.slice(0, start).trimEnd();
  const after = content.slice(end + BLOCK_END.length).trimStart();
  if (!before) return after;
  return after ? `${before}\n\n${after}` : `${before}\n`;
}
export function installToAgent(agent: AgentConfig, options?: AgentInstallOptions): string {
  const source = options?.source ?? getSkillPaths().source;
  const target = agentTargetPath(agent);
  if (agent.type === "skill") return copySkill(source, target);
  if (!fs.existsSync(source)) throw new Error("skill source not found");
  const body = fs.readFileSync(source, "utf8").replace(/^---[\s\S]*?\n---/, "").trim();
  const block = `${BLOCK_START}\n${body}\n${BLOCK_END}`;
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const existing = fs.existsSync(target) ? removeBlock(fs.readFileSync(target, "utf8")).trimEnd() : "";
  fs.writeFileSync(target, existing ? `${existing}\n\n${block}\n` : `${block}\n`, "utf8");
  return target;
}
export function uninstallFromAgent(agent: AgentConfig): boolean {
  const target = agentTargetPath(agent);
  if (agent.type === "skill") return removeSkillFile(target);
  if (!fs.existsSync(target)) return false;
  const content = fs.readFileSync(target, "utf8");
  const stripped = removeBlock(content);
  if (stripped === content) return false;
  if (stripped.trim()) fs.writeFileSync(target, stripped, "utf8");
  else fs.rmSync(target, { force: true });
  return true;
}
