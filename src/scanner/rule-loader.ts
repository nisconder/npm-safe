import { readdirSync } from 'node:fs';
import { dataPath } from '../local-config.js';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { ScanRule } from './types.js';

export function getDefaultRulesDir() { return dataPath('rules'); }
export type RuleModuleExport = ScanRule | ScanRule[] | (() => ScanRule | ScanRule[]);
export interface LoadedRuleFile { readonly filePath: string; readonly rules: ScanRule[] }

/** Import trusted rule plugins in lexical order. One broken file cannot disable the others. */
export async function loadRulesFromDirectory(dir?: string): Promise<LoadedRuleFile[]> {
  const target = dir ?? getDefaultRulesDir(), results: LoadedRuleFile[] = [];
  let entries: string[];
  try { entries = readdirSync(target).filter(f => f.endsWith('.mjs') || f.endsWith('.js')).sort(); }
  catch { return []; }
  for (const entry of entries) {
    const filePath = join(target, entry);
    try {
      const mod = await import(/* webpackIgnore: true */ pathToFileURL(filePath).href);
      const exported = mod.rule ?? mod.rules ?? mod.default;
      const value = typeof exported === 'function' ? exported() : exported;
      const rules = (Array.isArray(value) ? value : [value]).filter(r => r && typeof r === 'object' && 'id' in r);
      if (rules.length) results.push({ filePath, rules });
    } catch { /* Invalid plugin. */ }
  }
  return results;
}
