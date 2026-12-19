import type { Calls } from './calls.js';
import { filePayload } from './file-transfer.js';
import { headerName } from './parameters.js';
import { AnalysisLimit } from './program.js';
import { stringSources } from './serialization.js';
import type { Transfer } from './transport.js';
import { array, bool, combine, empty, fields, items, missing, symbol, type Value } from './values.js';

export interface RequestHeaders { readonly values: Map<string,Value>; extra?: Value }
export interface Outgoing {
  readonly token: symbol;
  readonly client?: Transfer['client'];
  readonly fallback?: Transfer['fallback'];
  readonly headers: RequestHeaders;
  readonly response: Value;
  readonly listeners: [Value,boolean][];
  payload: Value;
  sent: boolean;
  flushed: boolean;
  cancelled: boolean;
}

function put(headers: RequestHeaders, name: string, value: Value, append = false): void {
  const key = name.toLowerCase(), { values } = headers;
  if (values.size >= 128 && !values.has(key)) throw new AnalysisLimit();
  const previous = values.get(key);
  if (append && previous) {
    const valuesOf = (v: Value) => items(v) ?? [v];
    value = array([...valuesOf(previous),...valuesOf(value)]);
  }
  values.set(key,value);
}

/** Node selects the last case-insensitive assignment in a header record.
 * A flat raw header list instead uses alternating names and values. */
export function requestHeaders(raw: Value): RequestHeaders {
  const list: RequestHeaders = { values:new Map() };
  if (raw.symbol === 'env') list.extra = raw;
  const entries = fields(raw), flat = items(raw);
  if (entries) for (const [key,value] of entries) {
    if (!headerName.test(key)) return { values:new Map() };
    put(list,key,value);
  }
  if (flat && flat.length % 2 === 0) for (let i=0; i<flat.length; i+=2) {
    const key = flat[i].text;
    if (!key || !headerName.test(key)) return { values:new Map() };
    put(list,key,flat[i+1],true);
  }
  return list;
}

export function headerData(headers: RequestHeaders): Value {
  const parts: Value[] = [];
  for (const v of headers.values.values()) parts.push(...(items(v) ?? [v]));
  return combine([headers.extra ?? empty,stringSources(parts)]);
}

export function openRequest(channel: Transfer, callback: Value, response: Value, install: boolean): Value {
  return { ...symbol('outgoing'), destination:channel.destination, truth:true,
    pending:{ token:Symbol(), client:install ? channel.client : undefined, response, fallback:channel.fallback,
      headers:channel.headers ?? { values:new Map() }, payload:channel.payload, flushed:false, sent:false,
      cancelled:false, listeners:callback.closure || callback.settle ? [[callback,true]] : [] } };
}

const headerMethods = /^(?:setHeader|appendHeader|removeHeader|getHeader|hasHeader|setHeaders)$/;
function header(request: Value, name: string, args: Value[]): Value {
  const p = request.pending!, h = p.headers, [first,second] = args;
  const read = name === 'getHeader' || name === 'hasHeader';
  if (!read && p.flushed) {
    // A write to already transmitted headers can throw. Do not extend this path.
    p.cancelled = true;
    return empty;
  }
  if (name === 'setHeaders' && args.length === 1 && first.headers?.valid && !first.headers.rest) {
    const seen = new Set<string>();
    for (const [k,v] of first.headers.entries) {
      put(h,k,v,seen.has(k));
      seen.add(k);
    }
    return request;
  }
  const key = first?.text?.toLowerCase();
  if (!key || !headerName.test(key) || args.length !== (read || name === 'removeHeader' ? 1 : 2)) {
    if (!read) { h.values.clear(); h.extra = undefined; }
    return empty;
  }
  if (read) {
    if (!h.values.has(key) && (h.extra || /^(?:host|connection|content-length|transfer-encoding)$/.test(key))) return empty;
    return name === 'getHeader' ? h.values.get(key) ?? missing : bool(h.values.has(key));
  }
  h.extra = undefined;
  if (name === 'removeHeader') { h.values.delete(key); return missing; }
  if (name !== 'setHeader' && name !== 'appendHeader') return empty;
  put(h,key,second,name === 'appendHeader');
  return request;
}

function listen(p: Outgoing, fn: Value, response: boolean, calls: Calls): void {
  calls.schedule?.(fn, response ? [p.response] : [], visit => { if (!p.cancelled) visit(); });
}

export function outgoing(request: Value, name: string, args: Value[], calls: Calls): Value {
  const p = request.pending!, [first = empty,second = empty] = args;
  if (name === 'destroy' || name === 'abort') p.cancelled = true;
  if (p.cancelled) return empty;
  if (name === 'on' || name === 'once' || name === 'addListener') {
    if ((first.text === 'response' || first.text === 'finish') && (second.closure || second.settle)) {
      if (p.listeners.length >= 16) throw new AnalysisLimit();
      if (p.sent) listen(p,second,first.text === 'response',calls);
      else p.listeners.push([second,first.text === 'response']);
    }
    return request;
  }
  if (p.sent) return empty;
  if (headerMethods.test(name)) return header(request,name,args);
  if (name !== 'write' && name !== 'end' && name !== 'flushHeaders') {
    p.cancelled = true;
    return empty;
  }
  const flush = name === 'flushHeaders', last = args.at(-1);
  const callback = last?.closure || last?.settle ? last : undefined;
  const count = args.length - Number(!!callback);
  if (flush && (args.length || p.flushed) || name === 'write' && !count || count > 2) return empty;
  const body = count ? first : empty, to = request.destination ?? 'unresolved';
  const previous = p.flushed ? p.payload.inputs?.length ?? 0 : 0;
  const truncated = p.flushed ? p.payload.truncated : undefined;
  if (!p.flushed) {
    p.payload = combine([headerData(p.headers),p.payload]);
    p.flushed = true;
  }
  p.payload = combine([p.payload,body]);
  if (to === 'external') calls.observe?.('external-request');
  const file = p.client && (count === 1 || count === 2 && /^utf-?8$/i.test(second.text ?? '')) && filePayload(body);
  const covered = p.client && file && calls.sendFile?.(file,p.client,p.token,p.fallback) &&
    p.payload.inputs?.every(x => x.kind === 'hostname' || x.kind === 'account');
  if (!covered && to !== 'local' && ((p.payload.inputs?.length ?? 0) > previous || p.payload.truncated !== truncated))
    calls.emit(p.payload,'http',to,undefined,p.token,p.fallback);
  if (callback) listen(p,callback,false,calls);
  if (name === 'end') {
    p.sent = true;
    for (const [fn,response] of p.listeners) if (!response) listen(p,fn,false,calls);
    for (const [fn,response] of p.listeners) if (response) listen(p,fn,true,calls);
    p.listeners.length = 0;
    return request;
  }
  return flush ? missing : empty;
}
