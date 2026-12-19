import { AnalysisLimit } from './program.js';
import type { Calls } from './calls.js';
import { combine, empty, type Value } from './values.js';

type Listeners = Map<string,Value[]>;
const events = ['finish','response'] as const;
const callable = (v?: Value) => !!(v?.closure || v?.settle);
export const listeners = (callback: Value): Listeners =>
  new Map([['finish',[]],['response',callable(callback) ? [callback] : []]]);

const add = /^(?:on|once|addListener|prependListener|prependOnceListener)$/;
const remove = /^(?:off|removeListener|removeAllListeners)$/;

/** Both request events occur once. Registrations remain mutable through
 * the end of the current turn. A removal cancels the last matching copy. */
export function registration(list: Listeners, name: string, args: Value[]): boolean {
  if (!add.test(name) && !remove.test(name)) return false;
  const [event,fn] = args, key = event?.text;
  if (key === undefined && remove.test(name)) {
    for (const group of list.values()) group.length = 0;
    return true;
  }
  const group = key && list.get(key);
  if (!group) return true;
  if (remove.test(name)) {
    if (name === 'removeAllListeners' || !callable(fn)) group.length = 0;
    else {
      const index = group.lastIndexOf(fn);
      if (index >= 0) group.splice(index,1);
    }
  } else if (callable(fn)) {
    if ([...list.values()].reduce((count,fns)=>count+fns.length,0) >= 16) throw new AnalysisLimit();
    if (name.startsWith('prepend')) group.unshift(fn);
    else group.push(fn);
  }
  return true;
}

export function completeRequest(request: Value, calls: Calls): void {
  const p = request.pending!;
  for (const key of events) calls.event?.(invoke=>{
    const fns = p.listeners.get(key);
    p.listeners.delete(key);
    if (!fns || p.cancelled) return;
    // Node emits synchronously to one snapshot. Microtasks scheduled by
    // the first listener cannot run in between two listeners.
    for (const fn of fns) invoke(fn,key === 'response' ? [p.response] : [],request);
  });
}

export interface Incoming {
  valid: boolean;
  listeners?: Listeners;
  started?: boolean;
  done?: boolean;
  text?: boolean;
}

function incoming(s: Incoming): Listeners {
  return s.listeners ??= new Map([['data',[]],['end',[]]]);
}

/** One representative data event, then completion. An end handler alone
 * does not put a readable stream into flowing mode. */
export function startResponse(response: Value, calls: Calls): void {
  const input = response.nodeResponse!;
  if (input.started || !input.valid) return;
  input.started = true;
  const list = incoming(input);
  for (const key of ['data','end']) calls.event?.(invoke=>{
    if (!input.valid) return;
    const fns = list.get(key) ?? [];
    list.delete(key);
    if (key === 'end') input.done = true;
    const data: Value = { ...combine([response]), ...(input.text ? {stringData:true} : {symbol:'buffer'}) };
    for (const fn of fns) invoke(fn, key === 'data' ? [data] : [],response);
  });
}

export function responseMethod(response: Value, name: string, args: Value[], calls: Calls): Value | undefined {
  const input = response.nodeResponse!;
  if (!input.valid) return empty;
  if (name === 'pipe') return;
  if (name === 'resume') {
    startResponse(response,calls);
    return response;
  }
  if (name === 'setEncoding' && args.length === 1 && /^utf-?8$/i.test(args[0].text ?? '')) {
    input.text = true;
    return response;
  }
  if (registration(incoming(input),name,args)) {
    if (add.test(name) && args[0]?.text === 'data' && callable(args[1])) startResponse(response,calls);
    if (add.test(name) && args[0]?.text === 'readable') input.valid = false;
    return response;
  }
  if (name === 'setTimeout') return response;
  input.valid = false;
  return empty;
}
