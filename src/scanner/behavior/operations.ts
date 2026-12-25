import { AnalysisLimit } from './program.js';
import { array, bool, empty, integer, items, keyOfValue, literal, missing, mutableReceiver, mutatesArray, numeric, type Value } from './values.js';
import { joinText } from './serialization.js';
import { parameterEntries } from './parameters.js';
import type { Calls } from './calls.js';

// Keep an unknown value distinct from the primitive undefined, including as a Map key.
const unknown = Symbol();
const primitive = (v: Value) => v.nil ? v.nil === 'null' ? null : undefined
  : v.integer ?? v.decimal ?? v.boolean ?? v.text ?? unknown;
const key = (v: Value) => v.closure || v.properties || v.table || v.iterator || v.promise || v.timer || v.settle || mutableReceiver(v)
  ? v : primitive(v);

export function equal(a: Value, b: Value, loose = false): boolean | undefined {
  const left = key(a), right = key(b);
  if (left === unknown || right === unknown) {
    const pathAndFlag = (v: Value, arg: Value) => (v.symbol === 'node-executable' || v.symbol === 'main-path') &&
      arg.text?.startsWith('-');
    if (pathAndFlag(a,b) || pathAndFlag(b,a)) return false;
    if (a.nil && b.truth || b.nil && a.truth) return false;
    return;
  }
  if (!loose || typeof left === typeof right) return left === right;
  if (left == null || right == null) return left == right;
  if (typeof left !== 'object' && typeof right !== 'object') return Number(left) === Number(right);
}

const checks = new Map([Number.isNaN, Number.isFinite, Number.isInteger, Number.isSafeInteger].map(f => ['Number.' + f.name, f]));
const maths = new Map<string, (...x: number[]) => number>([Math.min, Math.max, Math.abs, Math.floor, Math.round,
  Math.trunc, Math.ceil, Math.sign].map(f => ['Math.' + f.name, f]));

export function intrinsic(name: string, args: Value[], call: boolean): Value | undefined {
  const [a = missing, b = missing] = args;
  if (name === 'Object.is' && call) return key(a) === unknown || key(b) === unknown ? empty : bool(Object.is(key(a), key(b)));
  const test = checks.get(name), math = maths.get(name);
  if (call && test) return key(a) === unknown ? empty : bool(test(primitive(a)));
  if (call && (name === 'Number' || math)) {
    const parts = args.map(primitive);
    if (parts.includes(unknown)) return empty;
    return numeric(math ? math(...parts.map(Number)) : args.length ? Number(parts[0]) : 0);
  }
  if (call && name === 'Object.fromEntries') {
    const pairs = iterable(a), properties = new Map<string, Value>();
    if (!pairs) return empty;
    for (const item of pairs) {
      const pair = items(item), k = pair && keyOfValue(pair[0] ?? missing);
      if (k === undefined) return empty;
      properties.set(k, pair![1] ?? missing);
      if (properties.size > 128) throw new AnalysisLimit();
    }
    return { properties, shape: { complete: true }, truth: true };
  }
  if (/^(?:Type|Range)?Error$/.test(name)) {
    const message = primitive(a);
    return { truth: true, properties: new Map([['name', literal(name)], ['message',
      message === unknown ? empty : literal(message === undefined ? '' : String(message))]]) };
  }
  if (!call && (name === 'Map' || name === 'Set')) {
    const data = new Map<unknown, [Value, Value]>(), list = a.nil ? [] : iterable(a);
    if (!list) return empty;
    for (const entry of list) {
      const pair = name === 'Set' ? [entry, entry] : items(entry);
      if (!pair) return empty;
      const [k = missing, v = missing] = pair;
      if (key(k) === unknown) return empty;
      data.set(key(k), [k, v]);
      if (data.size > 16) throw new AnalysisLimit();
    }
    return { truth: true, overrides: new Map(), table: { kind: name, data, valid: true } };
  }
}

type Steps = Generator<Value, Value | undefined, Value | undefined>;
export const iterator = (steps: Steps): Value => ({ truth: true, overrides: new Map(), iterator: { steps, valid: true } });
export function advance(it: NonNullable<Value['iterator']>, method: 'next' | 'return', input = missing) {
  if (!it.valid || it.busy) throw new AnalysisLimit();
  it.busy = true;
  try { return it.steps[method](input); } finally { it.busy = false; }
}

// Keep the cursor live across callbacks and reads through aliases. A partial
// destructure must close a generator without evaluating the suspended tail.
function* iterate(v: Value, kind?: string): Steps {
  const { iterator: it, table, sequence } = v;
  const project = (k: Value, x: Value) => kind === 'keys' ? k : kind === 'entries' ? array([k, x]) : x;
  if (it) {
    let result = advance(it, 'next');
    try {
      while (!result.done) result = advance(it, 'next', yield result.value);
      return result.value ?? missing;
    } finally { if (!result.done && it.valid) advance(it, 'return'); }
  }
  if (table) {
    for (const [k, x] of table.data.values()) {
      if (!table.valid) throw new AnalysisLimit();
      yield !kind && table.kind === 'Map' ? array([k, x]) : project(k, x);
    }
  } else if (v.searchParams || v.headers || v.formData) {
    // Appending and deleting through aliases changes a live cursor.
    for (let i=0; ; i++) {
      const row = parameterEntries(v)?.[i];
      if (!row) return missing;
      if (i >= 128) throw new AnalysisLimit();
      const [key, value] = row;
      yield kind ? project(literal(key),value) : array([literal(key),value]);
    }
  } else if (sequence) {
    for (let i = 0; i < sequence.length; i++) {
      if (!sequence.valid) throw new AnalysisLimit();
      yield project(integer(i), v.properties!.get(String(i)) ?? missing);
    }
  } else for (const c of v.text!) yield literal(c);
  return missing;
}
export const iterable = (v: Value) =>
  v.iterator?.valid || v.table?.valid || v.sequence?.valid && !v.sequence.partial ||
    parameterEntries(v) || v.text !== undefined && v.text.length <= 128
    ? iterate(v) : undefined;

export function queryIteration(name: string, owner: Value, args: Value[], invoke: Calls['invoke']): Value {
  if (!parameterEntries(owner)) return empty;
  if (name !== 'forEach') return iterator(iterate(owner,name));
  const [fn,thisArg] = args;
  if (!fn?.closure) return empty;
  for (const entry of iterate(owner)) {
    const [key,value] = items(entry)!;
    invoke(fn,[value,key,owner],thisArg);
  }
  return missing;
}

export function keyed(name: string, owner: Value, args: Value[], invoke: Calls['invoke']): Value {
  const t = owner.table!, [k = missing, v = missing] = args, id = key(k);
  if (!t.valid) return empty;
  if (['entries','keys','values'].includes(name)) return iterator(iterate(owner, name));
  if (name === 'forEach') {
    for (const [x, y] of t.data.values()) {
      if (!t.valid) return empty;
      invoke(k, [y, x, owner], v);
    }
    return missing;
  }
  if (name === 'clear') { t.data.clear(); return missing; }
  if (id !== unknown) {
    if (name === 'has') return bool(t.data.has(id));
    if (name === 'get' && t.kind === 'Map') return t.data.get(id)?.[1] ?? missing;
    if (name === 'delete') return bool(t.data.delete(id));
    if (name === (t.kind === 'Map' ? 'set' : 'add')) {
      t.data.set(id, [k, t.kind === 'Map' ? v : k]);
      if (t.data.size > 16) throw new AnalysisLimit();
      return owner;
    }
  }
  if (name !== 'has' && name !== 'get') t.valid = false;
  return empty;
}

const arithmetic: Record<string, (x: number, y: number) => number> = {
  '+': (x, y) => x + y, '-': (x, y) => x - y, '*': (x, y) => x * y, '/': (x, y) => x / y,
  '%': (x, y) => x % y, '**': (x, y) => x ** y, '&': (x, y) => x & y, '|': (x, y) => x | y,
  '^': (x, y) => x ^ y, '<<': (x, y) => x << y, '>>': (x, y) => x >> y, '>>>': (x, y) => x >>> y,
};
export function operator(op: string, a: Value, b: Value): Value | undefined {
  if (['==', '===', '!=', '!=='].includes(op)) {
    const same = equal(a, b, op.length === 2);
    return same === undefined ? empty : bool(op.startsWith('!') !== same);
  }
  if (op === 'instanceof' && b.klass) {
    for (let p = a.parent; p; p = p.parent) if (p === b.klass.proto) return bool(true);
    if (a.parent) return bool(false);
  }
  if (op === 'instanceof' && a.table && (b.symbol === 'Map' || b.symbol === 'Set')) return bool(a.table.kind === b.symbol);
  const p = primitive(a), q = primitive(b);
  if (p === unknown || q === unknown) return;
  if (op === '+' && (typeof p === 'string' || typeof q === 'string')) return literal(String(p) + String(q));
  if (['<', '>', '<=', '>='].includes(op)) {
    const text = typeof p === 'string' && typeof q === 'string';
    const x = text ? p : Number(p), y = text ? q : Number(q);
    return bool(op === '<' ? x < y : op === '>' ? x > y : op === '<=' ? x <= y : x >= y);
  }
  if (Object.hasOwn(arithmetic, op)) return numeric(arithmetic[op](Number(p), Number(q)));
}

export function entries(value: Value): [string, Value][] | undefined {
  if (!value.shape?.complete && !items(value)) return;
  // Object.keys puts numeric indices first. Use a fresh dictionary and never touch prototypes.
  return Object.entries(Object.fromEntries(value.properties!));
}

// Apply only fixed built-in operations to the bounded abstract array, never
// invoke a user comparator or run conversion hooks from the analyzed program.
function change(name: string, v: Value, args: Value[], list?: Value[]): Value {
  const seq = v.sequence!, props = v.properties!, [a, b] = args;
  if (name === 'push' && seq.length + args.length <= 16) {
    for (const arg of args) props.set(String(seq.length++), arg);
    return seq.partial ? empty : integer(seq.length);
  }
  let result: Value | undefined;
  if (list) {
    if (name === 'pop' || name === 'shift') result = list[name]() ?? missing;
    if (name === 'unshift') result = integer(list.unshift(...args));
    if (name === 'reverse') { list.reverse(); result = v; }
    if (name === 'splice' && args.slice(0,2).every(x => x.integer !== undefined))
      result = array(!a ? [] : !b ? list.splice(a.integer!) : list.splice(a.integer!, b.integer!, ...args.slice(2)));
    if (result && list.length <= 16) {
      for (let i = 0; i < seq.length; i++) props.delete(String(i));
      list.forEach((item,i)=>props.set(String(i), item));
      seq.length = list.length;
      return result;
    }
  }
  seq.valid = false;
  props.clear();
  return empty;
}

export function collection(name: string, value: Value, args: Value[], invoke: Calls['invoke']): Value {
  const [fn = missing, start] = args, list = items(value, true), seq = value.sequence!;
  if (mutatesArray.test(name)) return change(name, value, args, list);
  if (!list) return empty;
  if (['keys','entries','values'].includes(name)) return iterator(iterate(value, name));
  if (name === 'join') return joinText(value,args);
  if (name === 'at') return fn.integer === undefined ? empty : list.at(fn.integer) ?? missing;
  if (name === 'slice') return args.every(v => v.integer !== undefined || v.nil === 'undefined')
    ? array(list.slice(fn.integer, start?.integer)) : empty;
  const spread = (v: Value) => items(v, true) ?? [v];
  if (name === 'concat') return array(list.concat(...args.map(spread)));
  if (name === 'flat') return !args.length || fn.integer === 1 ? array(list.flatMap(spread)) : empty;
  if (name === 'includes' || name === 'indexOf') {
    if (args.length > 1) return empty;
    for (let i = 0; i < list.length; i++) {
      if (name === 'indexOf' && !(i in list)) continue;
      const v = list[i] ?? missing, match = equal(v, fn);
      if (match === undefined) return empty;
      if (match || name === 'includes' && Number.isNaN(v.decimal) && Number.isNaN(fn.decimal))
        return name === 'includes' ? bool(true) : integer(i);
    }
    return name === 'includes' ? bool(false) : integer(-1);
  }
  if (!fn.closure && fn.symbol !== 'Boolean') return empty;
  const reduce = name.startsWith('reduce'), find = name.startsWith('find'), fromEnd = /Right|Last/.test(name);
  const output: Value[] = name === 'map' ? new Array(list.length) : [];
  let result = start;
  // Only the initial length is fixed. Earlier callbacks can replace or delete later elements.
  for (let pos = 0; pos < list.length; pos++) {
    if (!seq.valid) return empty;
    const i = fromEnd ? list.length - pos - 1 : pos, current = value.properties!.get(String(i));
    if (!current && !find) continue;
    const item = current ?? missing, params = [item, integer(i), value];
    if (reduce) {
      result = result ? invoke(fn, [result, ...params]) : item;
      continue;
    }
    const mapped = fn.symbol === 'Boolean' ? bool(item.truth) : invoke(fn, params, start);
    if (name === 'forEach') continue;
    if (name === 'map') output[i] = mapped;
    else if (name === 'flatMap') output.push(...spread(mapped).flat());
    else if (mapped.truth === undefined) return empty;
    else if (name === 'every' && !mapped.truth) return bool(false);
    else if (mapped.truth) {
      if (name === 'filter') output.push(item);
      if (name === 'some') return bool(true);
      if (find) return name.endsWith('Index') ? integer(i) : item;
    }
    if (output.length > 128) throw new AnalysisLimit();
  }
  if (!seq.valid) return empty;
  if (reduce) return result ?? empty;
  if (name === 'some' || name === 'every') return bool(name === 'every');
  if (find) return name.endsWith('Index') ? integer(-1) : missing;
  return name === 'forEach' ? missing : array(output);
}
