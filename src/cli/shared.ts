import { dataPath } from "../local-config.js";
import path from "node:path";
import fs from "node:fs";
import type { Command } from "commander";
import { CacheManager, DatabaseManager, NpmSafeEngine, type MalwareAdvisoryResult } from "../index.js";
import { setLocale, t } from "./i18n.js";

export type GlobalCliOptions = Readonly<{ db?: string; proxy?: string; json?: boolean }>;
export interface CreateEngineOptions { readonly rateLimit?: number; readonly rateLimitBurst?: number }
import { errorMessage as errMsg } from "../json.js";
export { errMsg };
export function failCommand(message: string, code = 1): undefined {
  console.error(message);
  process.exitCode = code;
}
export function exportFile(kind: "telemetry" | "report", path: string, data: string) {
  try {
    fs.writeFileSync(path, data);
    console.log(t(kind + ".exported", { path }));
  } catch (err) { failCommand(t(kind + ".exportFailed", { message: errMsg(err) })); }
}
export function formatMalwareAdvisories({ advisories, datadog, reason, status }: MalwareAdvisoryResult): string {
  const matches = [...advisories];
  if (datadog) matches.push(t(datadog.scope === 'all-versions' ? 'check.datadogAllVersions' : 'check.datadogExactVersion'));
  return t('check.malwareAdvisories', { result: matches.join(', ') || reason || status });
}
export const malwareAdvisoryCount = (r?: MalwareAdvisoryResult) => (r?.advisories.length ?? 0) + Number(!!r?.datadog);
export function getDefaultDbPath(): string {
  const dir = dataPath("");
  fs.mkdirSync(dir, { recursive: true });
  return path.join(dir, "npm-safe.db");
}

async function savedProxy(file: string) {
  let db: DatabaseManager | undefined;
  try {
    db = new DatabaseManager(file);
    return await new CacheManager(db).getSetting("proxy") ?? undefined;
  } catch { return undefined; }
  finally { db?.close(); }
}

export async function createEngine(dbPath = getDefaultDbPath(), proxyUrl?: string, options?: CreateEngineOptions) {
  const engine = new NpmSafeEngine({ dbPath, proxy: proxyUrl ?? await savedProxy(dbPath), ...options });
  try {
    const lang = await engine.getSetting("lang");
    if (lang === "en" || lang === "zh") setLocale(lang);
  } catch { /* Keep the active locale if storage is unavailable. */ }
  return engine;
}

type Origin = Command | GlobalCliOptions;
type Factory<E> = (db?: string, proxy?: string, opts?: CreateEngineOptions) => Promise<E>;
type Run<T, E> = (engine: E, opts: GlobalCliOptions) => Promise<T> | T;
export function withEngine<T>(program: Origin, fn: Run<T, NpmSafeEngine>, options?: CreateEngineOptions): Promise<T>;
export function withEngine<T, E extends { close(): void }>(
  program: Origin, fn: Run<T, E>, options: CreateEngineOptions | undefined, factory: Factory<E>,
): Promise<T>;
export async function withEngine<T, E extends { close(): void }>(
  program: Origin, fn: Run<T, E>, options?: CreateEngineOptions, factory?: Factory<E>,
): Promise<T> {
  const opts = 'opts' in program ? program.opts<GlobalCliOptions>() : program;
  const engine = await (factory ?? createEngine)(opts.db, opts.proxy, options);
  try { return await fn(engine as E, opts); }
  finally { engine.close(); }
}
