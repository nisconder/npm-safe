import type { StartupEvidence } from './policy.js';
import type { Location, Origin } from './types.js';
import { bool, empty, integer, type Value } from './values.js';

/** Select by read order across runs but by object identity within a run.
 * Each response gets a fresh Origin, even on repeated calls at one site. */
export class ResponseChecks {
  private readonly seen = new Map<Origin, Location>();
  private selected?: Origin;
  constructor(private readonly target?: number) {}

  get count(): number { return this.seen.size; }
  read({ origin, location, ok }: NonNullable<Value['statusRead']>): Value {
    if (!this.seen.has(origin) && this.count < 2) {
      if (this.target === this.count) this.selected = origin;
      this.seen.set(origin, location);
    }
    if (this.selected !== origin) return empty;
    return ok ? bool(true) : integer(200);
  }

  // The hypothetical success of A cannot justify a flow from B, a host
  // identifier, unrelated activities, or a review from this isolated run.
  collect(from: StartupEvidence, into: StartupEvidence): void {
    if (!this.selected) return;
    for (const {ruleId, startupFlow: flow} of from.findings.values()) {
      if (into.findings.has(ruleId) || flow?.destination !== 'runtime' ||
          !flow.inputs.includes(this.selected) || flow.guard) continue;
      const kind = flow.sink.kind;
      if (kind !== 'script-file' && kind !== 'command' && kind !== 'dynamic-code') continue;
      into.record({ ...flow, responseStatus:{ ...this.seen.get(this.selected)!, code:200 } });
      into.observe(flow.phase, 'external-request', kind === 'dynamic-code' ? kind : 'process-launch');
      if (flow.write) into.observe(flow.phase, 'file-write');
    }
  }
}
