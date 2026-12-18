/** Optional local-only usage telemetry for @npm-safe/core. */
import { dataPath, readSettings, saveSettings } from "../local-config.js";
import { asRecord, isRecord } from "../json.js";

type Counts = Readonly<Record<string, number>>;
export interface TelemetryEvent {
  readonly event: string; readonly timestamp: string; readonly error?: string;
  readonly packageCount?: number; readonly durationMs?: number; readonly levels?: Counts;
}
export interface TelemetryState {
  readonly enabled: boolean; readonly since?: string; readonly counts: Counts; readonly levelTotals: Counts;
  readonly totalPackagesScanned: number; readonly totalErrors: number; readonly recentEvents: readonly TelemetryEvent[];
}

const MAX_RECENT_EVENTS = 200;
export const getDefaultTelemetryPath = () => dataPath("telemetry.json");
const count = (n: unknown) => typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : 0;
function totals(before: unknown, more: Counts = {}): Counts {
  const entries = Object.entries(asRecord(before)).map(([k, v]) => [k, count(v)] as const);
  const next = new Map(entries);
  for (const [key, value] of Object.entries(more)) next.set(key, (next.get(key) ?? 0) + count(value));
  return Object.fromEntries(next);
}
function state(p: Record<string, unknown>): TelemetryState {
  const recent = Array.isArray(p.recentEvents) ? p.recentEvents.slice(-MAX_RECENT_EVENTS) : [];
  return {
    enabled: p.enabled === true, since: typeof p.since === "string" ? p.since : undefined,
    counts: totals(p.counts), totalPackagesScanned: count(p.totalPackagesScanned),
    levelTotals: totals(p.levelTotals), totalErrors: count(p.totalErrors),
    recentEvents: recent.filter(e => isRecord(e) && typeof e.event === "string" && typeof e.timestamp === "string"),
  };
}

export class TelemetryManager {
  private state: TelemetryState;
  constructor(private readonly filePath = getDefaultTelemetryPath()) { this.state = state(readSettings(filePath)); }
  private update(patch: Partial<TelemetryState>): void {
    this.state = { ...this.state, ...patch };
    saveSettings(this.filePath, this.state);
  }
  getState(): TelemetryState { return this.state; }
  isEnabled(): boolean { return this.state.enabled; }
  enable(): void { if (!this.isEnabled()) this.update({ enabled: true, since: new Date().toISOString() }); }
  disable(): void { if (this.isEnabled()) this.update({ enabled: false }); }
  reset(): void { this.update(state(this.isEnabled() ? { enabled: true, since: new Date().toISOString() } : {})); }
  record(event: TelemetryEvent): void {
    const s = this.state;
    if (!s.enabled) return;
    this.update({
      counts: totals(s.counts, { [event.event]: 1 }), levelTotals: totals(s.levelTotals, event.levels),
      totalPackagesScanned: s.totalPackagesScanned + count(event.packageCount), totalErrors: s.totalErrors + Number(!!event.error),
      recentEvents: [...s.recentEvents, event].slice(-MAX_RECENT_EVENTS),
    });
  }
}
