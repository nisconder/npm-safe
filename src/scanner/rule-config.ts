import { dataPath, readSettings, saveSettings } from '../local-config.js';
import { asRecord } from '../json.js';
import type { Severity } from './types.js';

export type RuleOptions = Readonly<Record<string, unknown>>;
/** Absent overrides preserve the rule's defaults. */
export interface RuleConfig { readonly enabled?: boolean; readonly severity?: Severity; readonly options?: RuleOptions }
export interface RuleConfigFile { readonly rules: Readonly<Record<string, RuleConfig>> }
export function getDefaultRulesConfigPath() { return dataPath('rules.json'); }

export class RuleConfigManager {
  private readonly rules: Record<string, RuleConfig> = Object.create(null);
  constructor(private readonly filePath = getDefaultRulesConfigPath()) {
    Object.assign(this.rules, asRecord(readSettings(filePath).rules));
  }

  getRule(id: string): RuleConfig | undefined { return this.rules[id]; }
  getConfiguredRuleIds(): string[] { return Object.keys(this.rules); }
  isEnabled(id: string, fallback: boolean): boolean { return this.getRule(id)?.enabled ?? fallback; }
  getSeverityOverride(id: string): Severity | undefined { return this.getRule(id)?.severity; }
  getOptions(id: string): RuleOptions { return this.getRule(id)?.options ?? {}; }
  setEnabled(id: string, enabled: boolean) { this.update(id, { enabled }); }
  setOptions(id: string, options: RuleOptions) { this.update(id, { options }); }
  /** Pass undefined to clear only the severity override. */
  setSeverity(id: string, severity: Severity | undefined) { this.update(id, { severity }); }

  private update(id: string, change: RuleConfig) {
    const next = { ...this.rules[id], ...change };
    if (next.severity === undefined) delete next.severity;
    this.rules[id] = next;
    saveSettings(this.filePath, { rules: this.rules });
  }
}
