import { AnalysisLimit } from './program.js';
import type { Calls } from './calls.js';
import type { Value } from './values.js';

type EventName = 'finish' | 'response';
type Listeners = Record<EventName, Value[] | undefined>;
const events = ['finish','response'] as const;
const callable = (v?: Value) => !!(v?.closure || v?.settle);
export const listeners = (callback: Value): Listeners =>
  ({finish:[],response:callable(callback) ? [callback] : []});

const add = /^(?:on|once|addListener|prependListener|prependOnceListener)$/;
const remove = /^(?:off|removeListener|removeAllListeners)$/;

/** Both request events occur once. Registrations remain mutable through
 * the end of the current turn. A removal cancels the last matching copy. */
export function registration(list: Listeners, name: string, args: Value[]): boolean {
  if (!add.test(name) && !remove.test(name)) return false;
  const [event,fn] = args, key = event?.text;
  if (key === undefined && remove.test(name)) {
    for (const k of events) list[k]?.splice(0);
    return true;
  }
  if (key !== 'finish' && key !== 'response') return true;
  const group = list[key];
  if (!group) return true;
  if (remove.test(name)) {
    if (name === 'removeAllListeners' || !callable(fn)) group.length = 0;
    else {
      const index = group.lastIndexOf(fn);
      if (index >= 0) group.splice(index,1);
    }
  } else if (callable(fn)) {
    if ((list.finish?.length ?? 0)+(list.response?.length ?? 0) >= 16) throw new AnalysisLimit();
    if (name.startsWith('prepend')) group.unshift(fn);
    else group.push(fn);
  }
  return true;
}

export function completeRequest(request: Value, calls: Calls): void {
  const p = request.pending!;
  for (const key of events) calls.event?.(invoke=>{
    const fns = p.listeners[key];
    p.listeners[key] = undefined;
    if (!fns || p.cancelled) return;
    // Node emits synchronously to one snapshot. Microtasks scheduled by
    // the first listener cannot run in between two listeners.
    for (const fn of fns) invoke(fn,key === 'response' ? [p.response] : [],request);
  });
}
