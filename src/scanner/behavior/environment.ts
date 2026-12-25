import { AnalysisLimit } from './program.js';
import { empty, keyOfValue, literal, mark, type Value } from './values.js';
import type { Location, Origin } from './types.js';

/** Shadow only writes in the current analysis. A new entry or isolated
 * scenario gets a fresh table. Never consult the scanner's environment. */
export class EnvironmentBindings {
  private readonly slots = new Map<string,{key:string; value:Value}>();
  private uncertain = false;

  invalidate(): void { this.uncertain = true; this.slots.clear(); }

  copy(): EnvironmentBindings {
    const result = new EnvironmentBindings();
    result.uncertain = this.uncertain;
    for (const [key,slot] of this.slots) result.slots.set(key,slot);
    return result;
  }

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

export function environmentField(value:Pick<Value,'environment'>, key:string, loc:Location): Value {
  const stored = value.environment?.get(key);
  if (stored) return stored;
  if (/^(?:USER|USERNAME|LOGNAME)$/i.test(key)) return mark('account', loc);
  if (/^(?:HOME|USERPROFILE|INIT_CWD)$/i.test(key)) return mark('directory', loc);
  if (/^(?:HOSTNAME|COMPUTERNAME)$/i.test(key)) return mark('hostname', loc);
  return /(?:^|_)(?:TOKEN|PASSWORD|SECRET|PRIVATE_KEY|ACCESS_KEY|API_KEY|AUTH_TOKEN|CREDENTIALS)(?:_|$)/i.test(key)
    ? mark('credential', loc) : /^[a-z_]\w{0,127}$/i.test(key) ? { setting:true } : empty;
}

export interface EnvironmentCopy { source: Origin; environment?: EnvironmentBindings }

export function captureEnvironment(value: Value): EnvironmentCopy | undefined {
  const copy = value.shape?.env;
  if (copy) return {source:copy.source, environment:copy.environment?.copy()};
  if (value.symbol !== 'env') return;
  const source = value.inputs?.find(x=>x.kind === 'environment');
  if (source) return {source,environment:value.environment?.copy()};
}

/** Preserve explicit fields after each environment copy. Earlier keys may
 * have been shadowed. Leave accessors and unknown spreads to invalidation. */
export function assignEnvironment([target,...sources]: Value[]): Value | undefined {
  if (!target || target.symbol !== 'env' && !target.shape?.env &&
      !sources.some(x=>x.symbol === 'env' || x.shape?.env)) return;
  const plain = (v:Value) => v.properties && (v.shape?.complete || v.shape?.env) &&
    !v.properties.has('__proto__') && ![...v.properties.values()].some(x=>x.accessor);
  if (target.symbol === 'env') {
    if (!sources.every(x=>x.shape?.complete && plain(x))) return;
    for (const source of sources) for (const [key,value] of source.properties!)
      target.environment?.set(key,value);
    return target;
  }
  if (!plain(target) || !sources.every(x=>x.symbol === 'env' || plain(x))) return;
  const fields = target.properties!;
  for (const source of sources) {
    if (target === source) continue;
    const copy = captureEnvironment(source);
    if (copy) {
      fields.clear();
      target.shape!.env = copy;
      target.shape!.complete = false;
    }
    for (const [key,value] of source.properties ?? []) {
      fields.set(key,value);
      if (fields.size > 128) throw new AnalysisLimit();
    }
  }
  return target;
}

/** No inferred length, order, field names or sample values. Only a full
 * unmodified snapshot can carry the whole-environment category. */
export interface EnvironmentList {
  valid: boolean; source: Origin; pairs: boolean; snapshot?: EnvironmentBindings;
  fields?: Map<string,Value>;
}

export function enumerateEnvironment(input:Value, pairs:boolean): Value {
  const copy = captureEnvironment(input);
  if (!copy || input.properties && [...input.properties.values()].some(x=>x.accessor)) return empty;
  return { truth:true, envList:{ valid:true, source:copy.source, pairs,
    snapshot:pairs ? copy.environment : undefined,
    fields:pairs && input.properties ? new Map(input.properties) : undefined } };
}

export function restoreEnvironment(list:EnvironmentList): Value {
  if (!list.valid || !list.pairs) return empty;
  return { truth:true, properties:new Map(list.fields),
    shape:{complete:false,env:{source:list.source,environment:list.snapshot?.copy()}} };
}
