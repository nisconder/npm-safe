import fs from "node:fs";
import os from "node:os";
import path from "node:path";
export type AgentType = "skill" | "instructions";
export interface AgentConfig { readonly id: string; readonly name: string; readonly type: AgentType }
export const SKILL_NAME = "npm-safe-scan";
export const BLOCK_START = `<!-- >>> ${SKILL_NAME} skill >>> -->`;
export const BLOCK_END = `<!-- <<< ${SKILL_NAME} skill <<< -->`;
const specs = [
  ["codex", "Codex", ".codex/AGENTS.md"], ["claude-code", "Claude Code", ".claude"],
  ["opencode", "OpenCode", ".config/opencode/AGENTS.md"], ["trae", "Trae", ".trae"],
  ["qoder", "Qoder", ".qoder"], ["zcode", "Zcode", ".zcode"], ["gemini-cli", "Gemini CLI", ".gemini/GEMINI.md"],
];
export const AGENTS: readonly AgentConfig[] = specs.map(([id, name, dest]) =>
  Object.freeze({ id, name, type: dest.endsWith(".md") ? "instructions" : "skill" }));
export const getAgentById = (id: string): AgentConfig | undefined => AGENTS.find((a) => a.id === id);
export function parseAgentIds(raw: string): AgentConfig[] {
  return raw.split(",").map((s) => s.trim()).filter(Boolean).map((id) => {
    const agent = getAgentById(id);
    if (!agent) throw new Error(`unknown agent id "${id}"`);
    return agent;
  });
}
export function agentTargetPath(agent: AgentConfig): string {
  const index = AGENTS.findIndex(a => a.id === agent.id && a.type === agent.type);
  if (index < 0) throw new Error(`unknown agent id "${agent.id}"`);
  const base = path.join(os.homedir(), specs[index][2]);
  return agent.type === "skill" ? path.join(base, "skills", SKILL_NAME, "SKILL.md") : base;
}
export function isAgentInstalled(agent: AgentConfig): boolean {
  const target = agentTargetPath(agent);
  if (!fs.existsSync(target)) return false;
  if (agent.type !== "instructions") return true;
  try { return fs.readFileSync(target, "utf8").includes(BLOCK_START); } catch { return false; }
}
export function displayPath(p: string): string {
  const home = os.homedir();
  if (p === home) return "~";
  return p.startsWith(home + path.sep) ? `~${p.slice(home.length)}` : p;
}
