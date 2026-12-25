import { AnalysisLimit } from './program.js';
import { stringResult, stringSources } from './serialization.js';
import { array, bool, combine, empty, fields, integer, items, keyOfValue, literal, missing, type Value } from './values.js';

type Entry = readonly [string, Value];
export interface ParameterList {
  valid: boolean; dirty: boolean; entries: Entry[]; rest?: Value; sorted?: Entry[];
  uncertain?: Set<string>;
}
export interface URLState {
  valid: boolean; params: Value; href: string; search: string; prefix: string; fallback?: Value['fallback'];
}
// These own properties are copied by Node's URL-to-HTTP conversion. None
// can change the authority or mutate the URL's underlying query.
export const urlOption = (v: Value, key?: string) => v.urlObject?.valid && !!key && /^(?:method|headers|timeout)$/.test(key);
export const headerName = /^[!#$%&'*+.^_\x60|~a-zA-Z0-9-]+$/;
const cleanKey = (text: string, headers: boolean) => !headers ? text.toWellFormed() :
  headerName.test(text) ? text.toLowerCase() : undefined;

function scalar(v: Value, headers: boolean): Value {
  const text = keyOfValue(v);
  if (text === undefined) return stringResult(stringSources([v]));
  return literal(headers ? text.replace(/^[\t ]+|[\t ]+$/g,'') : text.toWellFormed());
}

const validHeader = (value: Value) => value.text === undefined || !/[\0\r\n]|[^\x00-\xff]/.test(value.text);

function add(state: ParameterList, key: string, value: Value): void {
  if (state.entries.length >= 128) throw new AnalysisLimit();
  state.entries.push([key,value]);
}

export function formData(): Value {
  return {truth:true,overrides:new Map(),formData:{valid:true,dirty:false,entries:[]}};
}

function joined(values: Value[]): Value {
  if (values.length === 1) return values[0];
  return values.every(v=>v.text !== undefined) ? literal(values.map(v=>v.text).join(', ')) : stringResult(combine(values));
}

/** Headers iterate over the current sorted, folded name/value pairs.
 * Set-Cookie retains each value. FormData and queries preserve entry order. */
export function parameterEntries(v: Value): Entry[] | undefined {
  const list = v.headers ?? v.formData ?? v.searchParams;
  if (!list?.valid || list.rest || list.uncertain?.size) return;
  if (!v.headers) return list.entries;
  if (list.sorted) return list.sorted;
  const groups = new Map<string,Value[]>(), result: Entry[] = [];
  for (const [name,value] of list.entries) {
    if (!groups.has(name)) groups.set(name,[]);
    groups.get(name)!.push(value);
  }
  for (const name of [...groups.keys()].sort()) {
    const values = groups.get(name)!;
    if (name === 'set-cookie') for (const item of values) result.push([name,item]);
    else result.push([name,joined(values)]);
  }
  return list.sorted = result;
}

/** Store immutable string snapshots in order. Copies get their own list,
 * aliases share the same list, and duplicates survive append(). */
export function parameters(source?: Value, headers = false): Value {
  const list: ParameterList = { valid:true, dirty:false, entries:[] };
  const result: Value = { truth:true, overrides:new Map(), ...(headers ? { headers:list } : { searchParams:list }) };
  if (!source || source.nil === 'undefined' || !headers && source.nil) return result;
  const copy = headers ? source.headers : source.searchParams;
  if (copy) {
    if (!copy.valid) return empty;
    list.entries = copy.entries.slice();
    list.rest = copy.rest;
    if (copy.uncertain) list.uncertain = new Set(copy.uncertain);
    return result;
  }
  if (source.formData || source.headers || source.searchParams) {
    const entries = parameterEntries(source);
    if (!entries) return empty;
    for (const [k,v] of entries) {
      const key = cleanKey(k,headers), value = scalar(v,headers);
      if (key === undefined || headers && !validHeader(value)) return empty;
      add(list,key,value);
    }
    return result;
  }
  if (!headers && source.text !== undefined) {
    for (const [k,v] of new URLSearchParams(source.text)) add(list,k,literal(v));
    return result;
  }
  if (source.symbol === 'env') {
    list.rest = { inputs:source.inputs };
    return result;
  }
  const record = fields(source), pairs = items(source);
  if (pairs) {
    for (const pair of pairs) {
      const values = items(pair);
      if (values?.length !== 2) return empty;
      const k = keyOfValue(values[0]), key = k === undefined ? undefined : cleanKey(k,headers);
      const value = scalar(values[1],headers);
      if (key === undefined || headers && !validHeader(value)) return empty;
      add(list,key,value);
    }
  } else if (record) {
    for (const [name,field] of record) {
      const key = cleanKey(name,headers), value = scalar(field,headers);
      if (key === undefined || headers && !validHeader(value)) return empty;
      add(list,key,value);
    }
  } else if (!headers && source.stringData) list.rest = stringResult(source);
  else return empty;
  return result;
}

export function parameterData(list?: ParameterList): Value {
  if (!list?.valid) return empty;
  return combine([list.rest ?? empty, ...list.entries.map(([,v])=>v)]);
}

function serialize(list: ParameterList): Value {
  const raw = new URLSearchParams();
  let length = 0;
  if (list.rest || list.uncertain?.size) return stringResult(parameterData(list));
  for (const [k,v] of list.entries) {
    if (v.text === undefined || (length += k.length + v.text.length) > 2048) return stringResult(parameterData(list));
    raw.append(k,v.text);
  }
  return literal(raw.toString());
}

export function parameterCall(name: string, receiver: Value, args: Value[]): Value {
  const headers = !!receiver.headers, list = receiver.headers ?? receiver.searchParams ?? receiver.formData;
  if (!list?.valid) return empty;
  if (name === 'toString' && !headers && !args.length) return serialize(list);
  if (name === 'sort' && !headers && !args.length) {
    list.entries.sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0);
    list.dirty = true;
    return missing;
  }
  const [a,b] = args, raw = a && keyOfValue(a), key = raw === undefined ? undefined : cleanKey(raw,headers);
  const write = name === 'set' || name === 'append' || name === 'delete';
  if (key === undefined || args.length > 2 || name !== 'delete' && write && !b) {
    if (write) list.valid = false;
    return empty;
  }
  const selected = list.entries.filter(([k])=>k===key).map(([,v])=>v);
  const value = b && scalar(b,headers);
  if (!write) {
    if (list.rest || list.uncertain?.has(key)) return empty;
    if (name === 'has') {
      if (!b || b.nil === 'undefined' || !receiver.searchParams) return bool(!!selected.length);
      if (selected.some(v=>v.text !== undefined && v.text === value.text)) return bool(true);
      return selected.length && (value.text === undefined || selected.some(v=>v.text === undefined)) ? empty : bool(false);
    }
    if (name === 'getAll' && !headers) return array(selected);
    if (name !== 'get') return empty;
    if (!selected.length) return { nil:'null', truth:false };
    if (!headers || selected.length === 1) return selected[0];
    return joined(selected);
  }
  if (headers && value && !validHeader(value)) { list.valid = false; return empty; }
  list.dirty = true;
  list.sorted = undefined;
  if (name === 'append') add(list,key,value);
  else {
    list.rest = undefined;
    const first = list.entries.findIndex(([k]) => k === key);
    const filter = name === 'delete' && receiver.searchParams && b && b.nil !== 'undefined';
    if (filter && selected.some(v=>value.text === undefined || v.text === undefined))
      (list.uncertain ??= new Set()).add(key);
    if (!filter) list.uncertain?.delete(key);
    list.entries = list.entries.filter(([k,v]) => k !== key ||
      !!filter && value.text !== undefined && v.text !== undefined && v.text !== value.text);
    if (name === 'set') {
      if (first < 0) add(list,key,value);
      else list.entries.splice(first,0,[key,value]);
    }
  }
  return missing;
}

export function urlValue(args: Value[]): Value {
  const [first,base] = args;
  if (!first || first.embedded || args.length > 2 || base && base.text === undefined && base.nil !== 'undefined') return empty;
  const text = first.text ?? first.urlPrefix;
  if (text === undefined) return empty;
  try {
    const u = new URL(text,base?.text);
    const prefix = u.href.split(/[?#]/,1)[0];
    const params = parameters(literal(u.search));
    if (!params.searchParams || u.href.length > 2048) return empty;
    if (first.text === undefined) params.searchParams.rest = first.beforeFragment ?? stringResult(first);
    const keys = ['hostname','host','port','protocol','pathname','origin','hash'] as const;
    const overrides = new Map<string | symbol,Value>(keys.map(k=>[k,literal(u[k])]));
    if (first.fallback) for (const k of ['host','hostname'] as const)
      overrides.set(k,{...literal(u[k]),fallback:first.fallback});
    overrides.set('searchParams',params);
    return { truth:true, urlPrefix:prefix, overrides, fallback:first.fallback,
      urlObject:{ valid:true, params, href:u.href, search:u.search, prefix, fallback:first.fallback } };
  } catch (e) { if (e instanceof AnalysisLimit) throw e; return empty; }
}

export function urlRead(state: URLState, key: 'href' | 'search'): Value {
  const list = state.params.searchParams;
  if (!state.valid || !list?.valid) return empty;
  const address = (text: string) => state.fallback ? {...literal(text),fallback:state.fallback} : literal(text);
  if (!list.dirty && !list.rest) return key === 'href' ? address(state.href) : literal(state.search);
  const query = serialize(list);
  if (query.text === undefined) return key === 'search' ? query : {
    ...query, urlPrefix:state.prefix+'?', fallback:state.fallback,
  };
  if (key === 'search') return literal(query.text && '?'+query.text);
  const u = new URL(state.href);
  u.search = query.text;
  return address(u.href);
}

export function httpOptions(url: Value): Value {
  if (!url.urlObject?.valid || !url.overrides) return empty;
  const props = new Map<string,Value>();
  for (const key of ['hostname','protocol','pathname','hash','method','headers','timeout']) {
    const v = url.overrides.get(key);
    if (v) props.set(key,v);
  }
  const port = url.overrides.get('port')?.text;
  if (port) props.set('port',integer(Number(port)));
  const path = props.get('pathname')?.text, search = urlRead(url.urlObject,'search');
  props.set('search',search).set('href',urlRead(url.urlObject,'href'));
  props.set('path',path && search.text !== undefined ? literal(path+search.text) : search);
  return { truth:true, properties:props, shape:{ complete:true } };
}

export function parameterProperty(v: Value, key: string): Value {
  const list = v.searchParams ?? v.headers ?? v.formData;
  if (!list?.valid) return empty;
  if (v.searchParams && key === 'size') return list.rest || list.uncertain?.size ? empty : integer(list.entries.length);
  if (/^(?:append|set|delete|get|has|entries|keys|values|forEach)$/.test(key) || !v.headers && key === 'getAll' ||
      v.searchParams && /^(?:sort|toString)$/.test(key))
    return {symbol:'params.'+key,bound:v};
  return empty;
}
