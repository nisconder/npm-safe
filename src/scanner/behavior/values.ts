import type { Function as FunctionNode } from 'acorn';
import type { WriteStream } from './async-files.js';
import type { Outgoing } from './request.js';
import type { Incoming } from './request-events.js';
import { requestProperty, type FetchRequest } from './fetch-request.js';
import type { InputKind, Location, Origin, TruncatedPayload } from './types.js';
import type { FilePayload, FileText } from './file-transfer.js';
import { AnalysisLimit } from './program.js';
import { environmentField, type EnvironmentBindings, type EnvironmentCopy, type EnvironmentList } from './environment.js';
import type { ConfigValue } from './config-flow.js';
import type { CookieText } from './browser-cookie.js';
import type { Embedded } from './embedded-data.js';
import type { EmbeddedStream } from './embedded.js';
import type { Timer } from './jobs.js';
import { parameterProperty, urlRead, type ParameterList, type URLState } from './parameters.js';
import type { Pending } from './promises.js';
import { identity, singleIdentity, type QueryPart, type ResolverList } from './query-values.js';

/** Internal abstract values are never serialized. Only a bounded set of source locations leaves this layer. */
export type Value = Readonly<{
  config?: ConfigValue; cookieText?: CookieText; embedded?: Embedded; stream?: EmbeddedStream;
  localDirectory?: boolean; executablePath?: boolean; sensitiveFile?: boolean;
  queryParts?: readonly QueryPart[]; resolvers?: ResolverList;
  symbol?: string; integer?: number; decimal?: number; text?: string; boolean?: boolean; truth?: boolean; nil?: 'null' | 'undefined';
  chunks?: { valid: boolean; split: Location; inputs: readonly Origin[] };
  stringData?: true; urlPrefix?: string; beforeFragment?: Value;
  leading?: number; truncated?: TruncatedPayload;
  identityText?: Origin; fragment?: { cut: Location; source: Origin };
  setting?: true; fallback?: Location;
  environment?: EnvironmentBindings; envList?: EnvironmentList;
  envRead?: { owner:EnvironmentBindings; key:string };
  searchParams?: ParameterList; headers?: ParameterList; formData?: ParameterList; urlObject?: URLState;
  // Body identity survives only text-preserving transformations.
  responseText?: symbol; fetchBody?: { consumed: boolean }; fileText?: FileText; filePayload?: FilePayload;
  statusRead?: { origin: Origin; location: Location; ok: boolean };
  lengthOf?: symbol | FileText; nonemptyTest?: { text: symbol | FileText; positive: boolean };
  inputs?: readonly Origin[]; properties?: Map<string, Value>; overrides?: Map<string | symbol, Value>;
  // Shared mutable descriptors ensure that a write through any alias invalidates the shape.
  shape?: { complete: boolean; env?: EnvironmentCopy };
  sequence?: { length: number; valid: boolean; partial?: boolean }; oversizedArray?: true;
  table?: { kind: 'Map' | 'Set'; data: Map<unknown, [Value, Value]>; valid: boolean };
  iterator?: { steps: Generator<Value, Value | undefined, Value | undefined>; valid: boolean; busy?: boolean };
  accessor?: { get?: Value; set?: Value }; parent?: Value;
  klass?: { proto: Value; init?: Value; base?: Value; fields: ((self: Value, depth: number) => void)[] };
  privateField?: WeakMap<Value, Value>;
  closure?: { node: FunctionNode; scope: Scope; path: readonly string[]; prefix?: Value[]; receiver?: Value };
  destination?: Destination; result?: Value; bound?: Value;
  owner?: readonly string[]; builtin?: Value; namespace?: true;
  exportBindings?: { namespace: symbol; names: ReadonlyMap<string, symbol | null>; incomplete: boolean };
  pending?: Outgoing; fetchRequest?: FetchRequest; fetchStream?: FetchRequest;
  output?: WriteStream; nodeResponse?: Incoming;
  promise?: Pending; settle?: { run(v: Value): void; invalidate(): void }; timer?: Timer;
}>;

export type Destination = 'external' | 'local' | 'unresolved';
export const empty: Value = Object.freeze({});
export const missing: Value = Object.freeze({ nil: 'undefined', truth: false });
export const bool = (truth?: boolean): Value => truth === undefined ? empty : { truth, boolean: truth };
export const keyOfValue = (v: Value) => v.text ?? (v.integer ?? v.decimal)?.toString() ?? v.boolean?.toString() ?? v.nil;
export const symbol = (symbol: string): Value => ({ symbol, overrides: new Map() });
const unknownMember = Symbol('unresolved property write');
export const memberOverride = (value: Value, key: string): Value | undefined =>
  value.overrides?.has(unknownMember) ? empty : value.overrides?.get(key);

export function discardEmbedded(value: Value): void {
  if (value.embedded && 'valid' in value.embedded) value.embedded.valid = false;
  if (value.stream) value.stream.valid = false;
}

/** An unknown write must not restore the original built-in through an alias. */
export function forgetMembers(v: Value): void {
  if (v.symbol === 'env') v.environment?.invalidate();
  v.settle?.invalidate();
  if (v.timer) v.timer.active = false;
  discardEmbedded(v);
  v.properties?.clear();
  for (const item of [v.sequence, v.table, v.iterator, v.envList, v.searchParams, v.headers, v.formData, v.urlObject,
    v.urlObject?.params.searchParams, v.resolvers, v.chunks, v.output, v.nodeResponse, v.fetchRequest,
    v.fetchRequest?.headers.headers, v.fetchStream]) if (item) item.valid = false;
  if (v.shape) { v.shape.complete = false; delete v.shape.env; }
  if (v.pending) {
    v.pending.cancelled = true;
    if (v.pending.response.nodeResponse) v.pending.response.nodeResponse.valid = false;
  }
  v.overrides?.clear();
  v.overrides?.set(unknownMember, empty);
}
export const mark = (kind: InputKind, location: Location): Value => ({ inputs: [{ kind, ...location }] });
export const literal = (text: string): Value => text.length <= 2048 ? { text, truth: !!text } : { truth: true };
export const object = (parent?: Value): Value => ({ properties: new Map(), truth: true, parent,
  overrides: parent ? new Map() : undefined });
export const integer = (n: number): Value => Number.isSafeInteger(n) ? { integer: n, truth: n !== 0 } : empty;

export const numeric = (n: number): Value => Number.isSafeInteger(n) ? integer(n) : { decimal: n, truth: !!n };

// Implicit serialization and transport options must be plain data. Getters may change other fields.
export const fields = (v?: Value) => v?.shape?.complete && v.properties &&
  ![...v.properties.values()].some(x => x.accessor) ? v.properties : undefined;

export function array(values: Value[]): Value {
  if (values.length > 128) throw new AnalysisLimit();
  const properties = new Map<string, Value>();
  values.forEach((v, i) => properties.set(String(i), v)); // elisions have no own property
  if (values.length > 16) return { truth: true, properties, oversizedArray: true };
  return { truth: true, properties, sequence: { length: values.length, valid: true } };
}
export function items(v?: Value, sparse = false): Value[] | undefined {
  if (!v?.sequence?.valid || v.sequence.partial) return;
  const list = new Array<Value>(v.sequence.length);
  for (let i = 0; i < list.length; i++) {
    const item = v.properties!.get(String(i));
    if (item || !sparse) list[i] = item ?? missing;
  }
  return list;
}

export function combine(values: readonly Value[], include?: (value: Value) => boolean): Value {
  const origins = new Map<InputKind, Origin>();
  let truncated: TruncatedPayload | undefined, fragment: Value['fragment'];
  // Read at the sink so writes through aliases supersede earlier inputs.
  const seen = new Set<Value>(), pending = [...values].reverse();
  let visits = 0;
  while (pending.length) {
    const value = pending.pop()!;
    if (++visits > 2048) throw new AnalysisLimit();
    if (seen.has(value)) continue;
    seen.add(value);
    if (include && !include(value)) continue;
    if (value.envList?.valid && !origins.has('environment')) origins.set('environment',value.envList.source);
    if (value.shape?.env && !origins.has('environment')) origins.set('environment',value.shape.env.source);
    truncated ??= value.truncated;
    // A lone prefix is inert. Only two independently shortened fields
    // of different kinds can complete a review on the same payload.
    const next = value.fragment;
    if (next && !truncated) {
      if (fragment && next.source.kind !== fragment.source.kind)
        truncated = { cut:fragment.cut, secondCut:next.cut, sources:[fragment.source,next.source] };
      else fragment ??= next;
    }
    for (const origin of value.inputs ?? []) if (!origins.has(origin.kind)) origins.set(origin.kind, origin);
    if (value.urlObject?.valid) pending.push(value.urlObject.params);
    if (value.searchParams?.valid) {
      const { rest, entries } = value.searchParams;
      for (let i=entries.length-1; i>=0; i--) pending.push(entries[i][1]);
      if (rest) pending.push(rest);
    }
    if (value.properties) pending.push(...[...value.properties.values()].reverse());
  }
  const result = origins.size ? { inputs: [...origins.values()] } : empty;
  return truncated ? { ...result, truncated } : fragment ? { ...result, fragment } : result;
}

export const mutatesArray = /^(?:pop|push|shift|unshift|splice|reverse|sort|fill|copyWithin)$/;
export function writeProperty(v: Value, key: string | undefined, result: Value): void {
  if (v.symbol === 'env') return v.environment?.set(key,result);
  const props = v.properties ?? v.overrides, seq = v.sequence;
  if (v.namespace) return forgetMembers(v);
  if (key === undefined) return forgetMembers(v);
  if (!props) return;
  if (seq?.valid && key === 'length') {
    const n = result.integer;
    if (seq.partial || n === undefined || n < 0 || n > 16) return forgetMembers(v);
    for (let i = n; i < seq.length; i++) props.delete(String(i));
    seq.length = n;
    return;
  }
  if (seq?.valid && /^(?:0|[1-9]\d*)$/.test(key)) {
    if (seq.partial || +key >= 16) return forgetMembers(v);
    seq.length = Math.max(seq.length, +key + 1);
  }
  if (key === '__proto__' && v.shape) v.shape.complete = false;
  if (props.size >= 128 && !props.has(key)) throw new AnalysisLimit();
  props.set(key, result);
}
const methods = new Set([
  'forEach', 'map', 'filter', 'flatMap', 'flat', 'some', 'every', 'find', 'findIndex', 'findLast', 'findLastIndex',
  'reduce', 'reduceRight', 'at', 'includes', 'indexOf', 'slice', 'concat', 'join', 'entries', 'keys', 'values',
]);
export const mutableReceiver = (v: Value) => !!(v.envList || v.searchParams || v.headers || v.formData || v.urlObject || v.pending ||
  v.output || v.nodeResponse || v.fetchRequest || v.fetchStream);
// Copied body/byte methods lose their original receiver.
export const needsReceiver = (v?: Value) => v && (v.promise || v.config || v.fetchBody || v.responseText || v.queryParts ||
  v.fileText || v.chunks || v.stringData || mutableReceiver(v) || v.embedded || v.stream);
export const paramWrite = /^(?:set|delete|append)$/;
export function property(v: Value, key: string, loc: Location): Value {
  const { properties, symbol: name, sequence: seq, table, config, text } = v;
  const method = (symbol: string): Value => ({ symbol, bound: v });
  if (v.urlObject?.valid === false) return empty;
  const override = memberOverride(v, key);
  if (override) return override;
  if (name === 'browser-document' && key === 'cookie') return { cookieText: { read: loc, encoding: 'plain' } };
  if (v.resolvers?.valid && key === '0') return { queryParts: [{ list: v.resolvers }] };
  if (config?.kind === 'parsed' && config.valid && key.length <= 128)
    return { config: { kind: 'field', record: config, key } };
  if (table?.valid && key === 'size') return integer(table.data.size);
  if (table?.valid && /^(?:get|set|has|delete|clear|add|forEach|entries|keys|values)$/.test(key)) return method(key);
  if (v.iterator?.valid && /^(?:next|return|throw)$/.test(key)) return method(key);
  if (name === 'Number' && key === 'NaN') return numeric(NaN);
  if (v.closure && /^(?:call|apply|bind)$/.test(key)) return method('fn.' + key);
  if (text !== undefined && key === 'length') return integer(text.length);
  if (text !== undefined && /^(0|[1-9]\d*)$/.test(key)) return text[+key] ? literal(text[+key]) : missing;
  if (seq?.valid && key === 'length') return !seq.partial ? integer(seq.length) : seq.length ? { truth: true } : empty;
  if (seq?.partial && /^\d+$/.test(key)) return empty;
  if (properties) {
    const member = properties.get(key);
    if (member) return needsReceiver(member.bound) ? empty : member;
    if (v.shape?.env) return environmentField(v.shape.env,key,loc);
    if (v.builtin) return property(v.builtin, key, loc);
    if (seq?.valid && (methods.has(key) || mutatesArray.test(key))) return method('array.' + key);
    if (v.parent) return property(v.parent, key, loc);
    return seq?.valid && /^\d+$/.test(key) || v.shape?.complete && !(key in Object.prototype) ? missing : empty;
  }
  if (name === 'global') return globals(key);
  if (v.fetchRequest) return requestProperty(v,key);
  if (v.chunks) return method('chunks.use');
  if (v.stringData && key === 'match') return method('string.match');
  if (!name && (v.stringData || singleIdentity(v)) && /^(?:slice|substring|substr)$/.test(key))
    return method('string.prefix');
  if (v.searchParams || v.headers || v.formData) return parameterProperty(v,key);
  if (v.urlObject) {
    if (key === 'href' || key === 'search') return urlRead(v.urlObject,key);
    if (key === 'toJSON' || key === 'toString') return method('url.href');
  }
  if (name === 'process' && key === 'execPath') return symbol('node-executable');
  if (name === 'process' && key === 'env')
    return { ...mark('environment',loc), symbol:'env', truth:true, environment:v.environment };
  if (name === 'env') {
    const field = environmentField(v,key,loc);
    return v.environment && field.inputs ? { ...field, envRead:{owner:v.environment,key} } : field;
  }
  if (v.envList) {
    // A pair can escape and be edited through an indexed alias.
    if (v.envList.pairs && /^\d+$/.test(key)) v.envList.valid = false;
    return v.envList.valid && (key === 'join' || key === 'toString') ? method('env-list.'+key) : empty;
  }
  if (name === 'os.user' || name === 'os.user-options') {
    if (key === 'username') return name === 'os.user' ? identity('account', loc) : mark('account', loc);
    return key === 'homedir' ? mark('directory', loc) : empty;
  }
  if (name === 'incoming' && ['query', 'body', 'params', 'url', 'headers', 'rawHeaders'].includes(key))
    return mark('request-input', loc);
  if (name === 'response' && ['body', 'data'].includes(key)) return v.nodeResponse ? empty : combine([v]);
  if (name === 'response' && (key === 'statusCode' && v.nodeResponse?.valid ||
      v.fetchBody && (key === 'status' || key === 'ok'))) {
    const origin = v.inputs?.find(input => input.kind === 'remote-response');
    return origin ? { statusRead: { origin, location:loc, ok:key === 'ok' } } : empty;
  }
  const body = v.responseText ?? v.fileText;
  if (body && key === 'length') return { lengthOf: body };
  if (!name && (v.queryParts || v.identityText) && key === 'replace') return method('label.replace');
  if (!name && /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase)$/.test(key)) {
    if (v.queryParts) return method(key === 'trim' || key === 'trimEnd' ? 'label.trim' : 'label.normalize');
    if (v.inputs?.length || v.fileText || v.identityText || v.fragment) return method('string.normalized');
  }
  if (name && name.length < 80 && key.length <= 48 && /^[a-zA-Z_$][\w$]*$/.test(key)) return method(name + '.' + key);
  return v.inputs?.some(x => x.kind === 'request-input' || x.kind === 'remote-response')
    ? { ...combine([v]), bound: v } : empty;
}

export function globals(name: string): Value {
  if (name === 'undefined') return missing;
  if (name === 'NaN' || name === 'Infinity') return numeric(Number(name));
  if (name === 'globalThis' || name === 'global') return symbol('global');
  return ['process', 'fetch', 'JSON', 'Object', 'Reflect', 'Array', 'String', 'Boolean', 'Buffer', 'URL', 'URLSearchParams',
    'Headers', 'FormData', 'Request', 'eval',
    'Function', 'Promise', 'setTimeout', 'setInterval', 'queueMicrotask', 'setImmediate', 'encodeURIComponent',
    'clearTimeout', 'clearInterval', 'clearImmediate',
    'Error', 'TypeError', 'RangeError', 'Math', 'Number', 'Map', 'Set', 'encodeURI', 'atob', 'btoa'].includes(name) ? symbol(name) : empty;
}

export class Scope extends Map<string, Value> {
  constructor(private readonly parent?: Scope, private readonly boundary = false, init?: Scope,
    private readonly root?: Value) { super(init); }
  vars(): Scope { return this.boundary || !this.parent ? this : this.parent.vars(); }
  iteration(): Scope { return new Scope(this.parent, false, this); }
  lookup(name: string): Value {
    const local = this.get(name) ?? this.parent?.lookup(name);
    if (local) return local;
    const shared = this.root?.overrides;
    return shared?.has(unknownMember) ? empty : shared?.get(name) ?? globals(name);
  }
  assign(name: string, value: Value): void {
    if (this.has(name)) this.set(name,value);
    else if (this.parent) this.parent.assign(name,value);
    else if (this.root && (this.root.overrides?.has(name) || globals(name) !== empty)) writeProperty(this.root,name,value);
    else this.set(name,value);
  }
}
