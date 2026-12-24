import fs from "node:fs";
import { dataPath, readSettings, saveSettings } from "../local-config.js";
import { failCommand, errMsg } from "./shared.js";
import { t } from "./i18n.js";
import type { BatchPackageResult } from "../index.js";

export const getLastBatchPath = () => dataPath("last-batch.json");
export function saveLastBatch(packages: readonly BatchPackageResult[], filePath = getLastBatchPath()): void {
  saveSettings(filePath, { savedAt: new Date().toISOString(), packages });
}
export function loadLastBatch(filePath = getLastBatchPath()): readonly BatchPackageResult[] | null {
  const { packages } = readSettings(filePath);
  return Array.isArray(packages) ? packages : null;
}

// Check prepends a file. Report uses a file or the last batch only if the user named no packages.
export function batchInput(names: string[], opts: { file?: string; concurrency?: string; batch?: boolean }, report = false) {
  const { file, concurrency: raw } = opts;
  try {
    if (file && (!report || !names.length)) {
      const fromFile = fs.readFileSync(file, "utf8").split(/\r?\n/).map(v => v.trim()).filter(v => v && !v.startsWith("#"));
      names = [...fromFile, ...names];
    } else if (report && !names.length && opts.batch) names = (loadLastBatch() ?? []).map(e => e.name);
  } catch (error) {
    return failCommand(t(report ? "report.exportFailed" : "check.fileError", { path: file ?? "", message: errMsg(error) }));
  }
  if (!names.length) return failCommand(t(report ? "report.noPackages" : "check.noPackages"));
  if (raw === undefined) return { names, concurrency: undefined };
  const concurrency = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(concurrency) || concurrency < 1) {
    return failCommand(t("check.invalidConcurrency", { value: raw }));
  }
  return { names, concurrency };
}
