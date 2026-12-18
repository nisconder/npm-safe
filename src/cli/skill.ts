import { Command } from "commander";
import { installSkill, uninstallSkill, isSkillInstalled } from "./skill-install.js";
import { errMsg, failCommand as fail } from "./shared.js";

export function registerSkillCommand(program: Command): void {
  const skill = program.command("skill").description("Manage the npm-safe-scan agent skill");
  skill.command("install").description("Install the agent skill to ~/.agents/skills/").action(() => {
    try { console.log(`[npm-safe] skill installed to ${installSkill().path}`); }
    catch (err) { fail(`[npm-safe] skill install failed: ${errMsg(err)}`); }
  });
  skill.command("status").description("Show whether the agent skill is installed").action(() => {
    console.log(isSkillInstalled() ? "[npm-safe] skill installed" : "[npm-safe] skill not installed");
  });
  skill.command("uninstall").description("Remove the agent skill").action(() => {
    uninstallSkill();
    console.log("[npm-safe] skill removed");
  });
}
