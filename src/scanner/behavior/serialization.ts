import { AnalysisLimit } from './program.js';
import { combine, empty, fields, items, keyOfValue, literal, type Value } from './values.js';

/** Capture a string at conversion time. Later mutations of an object or
 * repeated keys in a different request cannot change its provenance. */
export function stringResult(v: Value): Value {
  return v.inputs?.length ? { inputs: v.inputs, stringData: true } : empty;
}

/** Default string coercion of an object does not expose its properties.
 * A normal array joins the string values of its elements. */
export function stringSources(values: readonly Value[]): Value {
  const pending = [...values].reverse(), seen = new Set<Value>(), parts: Value[] = [];
  let steps = 0;
  while (pending.length) {
    if (++steps > 2048) throw new AnalysisLimit();
    const v = pending.pop()!;
    if (seen.has(v)) continue;
    seen.add(v);
    if (v.properties) {
      const list = items(v);
      if (list && !v.properties.has('toString') && !v.properties.has('join')) pending.push(...list.reverse());
      continue;
    }
    if (v.symbol === 'env' || v.symbol?.startsWith('os.user') || v.promise || v.closure) continue;
    if (v.stringData || !v.inputs?.some(x => x.kind === 'interfaces')) parts.push(v);
  }
  return combine(parts);
}

export function joinText(value: Value, args: Value[]): Value {
  const list = items(value), [separator] = args;
  if (!list || args.length > 1) return empty;
  const sep = !separator || separator.nil === 'undefined' ? ',' : keyOfValue(separator);
  const parts = list.map(v => v.nil ? '' : keyOfValue(v));
  if (sep !== undefined && parts.every(x => x !== undefined)) return literal(parts.join(sep));
  const sources = list.length > 1 && separator ? [...list,separator] : list;
  return stringResult(stringSources(sources));
}

function allowList(replacer: Value | undefined): Set<string> | null | undefined {
  if (!replacer || replacer.nil || keyOfValue(replacer) !== undefined) return null;
  const entries = items(replacer);
  if (!entries) return;
  const result = new Set<string>();
  for (const v of entries) {
    if (v.boolean !== undefined || v.nil) continue;
    const key = keyOfValue(v);
    if (key === undefined) return;
    result.add(key);
  }
  return result;
}

/** Only traverse JSON-visible fields. A replacer array filters object keys
 * at every level, not array positions. Cycles on the current path would
 * throw. A repeated reference in a different branch is perfectly legal. */
export function jsonString(value: Value, replacer?: Value): Value {
  const keys = allowList(replacer);
  if (keys === undefined) return empty;
  const active = new Set<Value>(), done = new Set<Value>(), sources: Value[] = [];
  let steps = 0;
  const visit = (v: Value, depth: number): boolean => {
    if (++steps > 2048 || depth > 72) throw new AnalysisLimit();
    if (active.has(v) || v.accessor) return false;
    if (done.has(v) || v.closure || v.klass || v.searchParams || v.headers || v.table || v.promise) return true;
    if (v.urlObject) { sources.push(combine([v])); return true; }
    const props = v.properties;
    if (props?.has('toJSON') || v.overrides?.has('toJSON')) return false;
    const environment = v.inputs?.some(x => x.kind === 'environment');
    if (v.inputs && (!keys || !environment || v.stringData || v.symbol === 'buffer')) sources.push({ inputs: v.inputs });
    if (props) {
      active.add(v);
      if (v.sequence || v.oversizedArray) {
        if (v.sequence && (!v.sequence.valid || v.sequence.partial)) return false;
        for (const [k, item] of props) {
          if (/^(?:0|[1-9]\d*)$/.test(k) && !visit(item, depth + 1)) return false;
        }
      } else {
        if (v.shape && !v.shape.complete && !environment) return false;
        for (const [k, item] of props) if ((!keys || keys.has(k)) && !visit(item, depth + 1)) return false;
      }
      active.delete(v);
    }
    done.add(v);
    return true;
  };
  return visit(value, 0) ? stringResult(combine(sources)) : empty;
}

/** node:querystring encodes primitive fields and one array level. Nested
 * objects are empty values, even if they contain other tracked fields. */
export function queryString(args: Value[]): Value {
  const [record, sep, eq, options] = args;
  if (!record || args.length > 4 || [sep,eq].some(v => v && !v.nil && v.text === undefined) ||
      options && !options.nil && (!fields(options) || options.properties!.has('encodeURIComponent'))) return empty;
  if (record.symbol === 'env') return stringResult(record);
  const props = fields(record);
  if (!props) return empty;
  const result: Value[] = [];
  for (const field of props.values()) {
    for (const part of items(field) ?? [field]) {
      if (part.inputs && !part.properties && (!part.symbol || part.symbol === 'local-path') && !part.urlObject &&
          (part.stringData || !part.inputs.some(x => x.kind === 'interfaces'))) result.push(part);
    }
  }
  return stringResult(combine(result));
}
