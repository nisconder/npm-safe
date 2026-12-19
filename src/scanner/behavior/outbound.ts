import type { Location, Origin } from './types.js';
import { singleIdentity } from './query-values.js';
import { empty, literal, type Value } from './values.js';

/** Shared threshold for proven transmission and the original pre-cut value.
 * Never use a partial piece to complete an unrelated pair of inputs. */
export function outbound(inputs: readonly Origin[]) {
  const kinds = new Set(inputs.map(x=>x.kind));
  const identities = Number(kinds.has('hostname')) + Number(kinds.has('account')) + Number(kinds.has('interfaces'));
  if (kinds.has('credential') || kinds.has('environment') || identities >= 2 ||
      identities && kinds.has('directory')) return 'sensitive';
  return identities ? 'single' : 'other';
}

export function prefix(value: Value, args: Value[], cut: Location): Value {
  const [start,end] = args;
  if (args.length > 2 || start && start.integer !== 0 && start.nil !== 'undefined') return empty;
  if (!end || end.nil === 'undefined') return value;
  if (end.integer === undefined || end.integer < 0) return empty;
  if (end.integer === 0) return literal('');
  if (end.integer <= (value.leading ?? 0)) return empty;
  const field = value.identityText ?? singleIdentity(value)?.origin;
  if (field && (field.kind === 'hostname' || field.kind === 'account'))
    return {stringData:true, fragment:{source:field,cut}};
  if (value.fragment) return {stringData:true, fragment:value.fragment, leading:value.leading};
  const sources = value.inputs;
  const truncated = sources && outbound(sources) === 'sensitive' ? {cut,sources} : value.truncated;
  return truncated ? { stringData:true, truncated, leading:value.leading } : empty;
}
