import { AnalysisLimit } from './program.js';
import { empty, keyOfValue, literal, mark, type Value } from './values.js';
import type { Location } from './types.js';

/** Shadow only writes in the current analysis. A new entry or isolated
 * scenario gets a fresh table. Never consult the scanner's environment. */
export class EnvironmentBindings {
  private readonly slots = new Map<string,{key:string; value:Value}>();
  private uncertain = false;

  invalidate(): void { this.uncertain = true; this.slots.clear(); }

  set(key: string | undefined, value: Value): void {
    if (!key || key.length > 128 || /[=\0]/.test(key)) return this.invalidate();
    const folded = key.toUpperCase();
    if (this.slots.size >= 128 && !this.slots.has(folded)) throw new AnalysisLimit();
    // An assigned value becomes text. Never expose a function, object
    // identity, mutable receiver or getter through the environment.
    const text = keyOfValue(value);
    const stored = text !== undefined ? literal(text)
      : !value.properties && !value.symbol && !value.closure && !value.promise &&
        (value.inputs || value.truncated || value.fragment) ? {
          inputs:value.inputs, truncated:value.truncated, fragment:value.fragment, stringData:true as const,
        } : empty;
    this.slots.set(folded,{key,value:stored});
  }

  get(key:string): Value | undefined {
    if (key.length > 128) return empty;
    const slot = this.slots.get(key.toUpperCase());
    // Case-only differences can have different meanings on Windows.
    if (slot) return slot.key === key ? slot.value : empty;
    return this.uncertain ? empty : undefined;
  }
}

export function environmentField(value:Value, key:string, loc:Location): Value {
  const stored = value.environment?.get(key);
  if (stored) return stored;
  if (/^(?:USER|USERNAME|LOGNAME)$/i.test(key)) return mark('account', loc);
  if (/^(?:HOME|USERPROFILE|INIT_CWD)$/i.test(key)) return mark('directory', loc);
  if (/^(?:HOSTNAME|COMPUTERNAME)$/i.test(key)) return mark('hostname', loc);
  return /(?:^|_)(?:TOKEN|PASSWORD|SECRET|PRIVATE_KEY|ACCESS_KEY|API_KEY|AUTH_TOKEN|CREDENTIALS)(?:_|$)/i.test(key)
    ? mark('credential', loc) : /^[a-z_]\w{0,127}$/i.test(key) ? { setting:true } : empty;
}
