import fs from "node:fs";
import { dataPath } from "../local-config.js";
import path from "node:path";
export interface CommandLogEntry {
  readonly timestamp: string; readonly command: string; readonly argv: readonly string[];
  readonly exitCode: number; readonly durationMs: number;
}
const REDACTED = "[REDACTED]";
const secret = /(?:api[-_]?key|auth(?:[-_]?token)?|token|password|passwd|secret|credential|registry|proxy|[-_]otp)$/i;
export function sanitizeCommandArgv(argv: readonly string[]): string[] {
  const out = [...argv];
  // Inspect the original array even when an earlier value has been masked.
  const next = (n: number) => n + Number(argv[n] === "--");
  const hide = (i: number) => { if (i < out.length) out[i] = REDACTED; };
  for (const [i, arg] of argv.entries()) {
    if (arg === "llm" && argv[i + 1] === "set-key") hide(next(i + 2));
    if (arg === "settings" && argv[i + 1] === "set") hide(next(next(i + 2) + 1));
    const eq = arg.indexOf("="), opt = eq > 0 ? arg.slice(0, eq) : arg;
    if (opt === "-p" || (eq > 0 || opt.startsWith("--")) && secret.test(opt)) {
      if (eq < 0) hide(i + 1);
      else if (out[i] === arg) out[i] = opt + "=" + REDACTED;
    }
    if (/^-p[^=]|:\/\/[^/\s]+@/.test(out[i])) hide(i);
  }
  return out;
}
export const getCommandLogPath = (): string => dataPath("commands.jsonl");
export function logCommand(entry: CommandLogEntry, filePath?: string): void {
  try {
    const file = filePath ?? process.env.NPM_SAFE_COMMAND_LOG ?? getCommandLogPath();
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const [command] = sanitizeCommandArgv([entry.command]);
    const line = JSON.stringify({ ...entry, command, argv: sanitizeCommandArgv(entry.argv) }) + "\n";
    fs.appendFileSync(file, line, { encoding: "utf8", mode: 0o600 });
    try { fs.chmodSync(file, 0o600); } catch {}
  } catch {}
}
