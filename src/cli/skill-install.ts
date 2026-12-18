import { confirmInput } from "./confirmation.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
export interface SkillPaths { readonly source: string; readonly targetDir: string; readonly target: string }
export function getSkillPaths(): SkillPaths {
  const source = fileURLToPath(new URL("../../skill/npm-safe-scan/SKILL.md", import.meta.url));
  const targetDir = path.join(os.homedir(), ".agents", "skills", "npm-safe-scan");
  return { source, targetDir, target: path.join(targetDir, "SKILL.md") };
}
export const isSkillInstalled = (): boolean => fs.existsSync(getSkillPaths().target);
export function removeSkillFile(file: string) {
  if (!fs.existsSync(file)) return false;
  fs.unlinkSync(file);
  // Only remove an empty directory. User notes and other files can coexist with SKILL.md.
  try { fs.rmdirSync(path.dirname(file)); } catch { /* nonempty or not owned */ }
  return true;
}
export const uninstallSkill = () => void removeSkillFile(getSkillPaths().target);
export const isInteractive = () => Boolean(process.stdin.isTTY) && !process.env.CI;
export function copySkill(source: string, target: string) {
  if (!fs.existsSync(source)) throw new Error("skill source not found");
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.copyFileSync(source, target);
  return target;
}
export function installSkill(): { installed: boolean; path: string } {
  const { source, target } = getSkillPaths();
  return { installed: true, path: copySkill(source, target) };
}
export async function confirmInstall(prompt: string): Promise<boolean> {
  if (!isInteractive()) return false;
  return confirmInput(prompt + " [y/N] ", process.stdout);
}
