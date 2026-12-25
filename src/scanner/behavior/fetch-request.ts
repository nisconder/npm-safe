import { headerName, parameterCall, parameterData, parameters, urlRead } from './parameters.js';
import { stringResult, stringSources } from './serialization.js';
import { bool, combine, empty, fields, literal, type Value } from './values.js';

export interface FetchRequest {
  valid: boolean;
  used: boolean;
  readonly url: Value;
  readonly method: string;
  readonly headers: Value;
  readonly body?: Value;
}

const allowed = new Set(['method','headers','body','credentials','redirect','mode','cache','keepalive',
  'referrerPolicy','referrer','integrity','duplex','priority','signal']);

function urlSnapshot(v: Value): Value | undefined {
  const raw = v.urlObject ? urlRead(v.urlObject,'href') : v;
  const text = raw.text ?? raw.urlPrefix;
  if (!text || raw.embedded) return;
  try {
    const u = new URL(text);
    if (!/^https?:$/.test(u.protocol) || u.username || u.password) return;
    if (raw.text !== undefined) return {...literal(u.href),fallback:raw.fallback};
    return { ...combine([raw]), stringData:true, urlPrefix:u.href, beforeFragment:raw.beforeFragment, fallback:raw.fallback };
  } catch { return; }
}

/** Extract the current body. An ordinary object stringifies without its
 * fields. A form, query list or byte buffer contributes a frozen snapshot. */
function bodySnapshot(body: Value, headers: Value): Value | undefined {
  if (body.formData && !body.formData.valid || body.searchParams && !body.searchParams.valid) return;
  const type = body.formData ? empty : body.symbol === 'buffer' ? undefined : body.searchParams
    ? literal('application/x-www-form-urlencoded;charset=UTF-8') : literal('text/plain;charset=UTF-8');
  const key = literal('content-type');
  if (type && parameterCall('has',headers,[key]).boolean === false)
    parameterCall('append',headers,[key,type]);
  if (body.formData) return parameterData(body.formData);
  if (body.text !== undefined) return body;
  return stringResult(stringSources([body]));
}

/** Fetch constructs a new Request when supplied with a Request. Headers are
 * copied, whereas the original body can only be transferred once. */
export function requestValue(args: Value[], clone = false): Value {
  const [input, init] = args;
  if (!input || args.length > 2) return empty;
  const parent = input.fetchRequest;
  if (parent && (!parent.valid || !parent.headers.headers?.valid)) return empty;
  const url = parent?.url ?? urlSnapshot(input);
  if (!url) return empty;
  const options = init && !init.nil ? fields(init) : new Map<string,Value>();
  if (!options || [...options.keys()].some(k=>!allowed.has(k))) return empty;
  const get = (name: string) => {
    const v = options.get(name);
    return v?.nil === 'undefined' ? undefined : v;
  };
  const mode = get('mode'), signal = get('signal');
  if (mode && !/^(?:cors|same-origin)$/.test(mode.text ?? '') || signal && !signal.nil) return empty;
  const m = get('method'), name = m ? m.text : parent?.method ?? 'GET';
  if (!name || !headerName.test(name) || /^(?:CONNECT|TRACE|TRACK)$/i.test(name)) return empty;
  const method = /^(?:DELETE|GET|HEAD|OPTIONS|POST|PUT)$/i.test(name) ? name.toUpperCase() : name;
  const headers = parameters(get('headers') ?? parent?.headers,true);
  if (!headers.headers) return empty;
  const raw = get('body');
  let body: Value | undefined;
  if (raw && !raw.nil) {
    body = bodySnapshot(raw,headers);
    if (!body) return empty;
  } else if (parent?.body) {
    if (parent.used) return empty;
    body = parent.body;
  }
  if (body && (method === 'GET' || method === 'HEAD')) return empty;
  if (!clone && parent?.body && (!raw || raw.nil)) parent.used = true;
  const fetchRequest = { valid:true, used:false, url, method, headers, body };
  const stream: Value = body ? {truth:true,fetchStream:fetchRequest} : {truth:false,nil:'null'};
  return { truth:true, overrides:new Map([['headers',headers],['body',stream]]), fetchRequest };
}

export function requestProperty(value: Value, key: string): Value {
  const r = value.fetchRequest!;
  if (!r.valid) return empty;
  if (key === 'url') return r.url;
  if (key === 'method') return literal(r.method);
  if (key === 'bodyUsed') return bool(r.used);
  if (/^(?:clone|text|arrayBuffer|json|formData|blob|bytes)$/.test(key))
    return {symbol:'web-request.'+key,bound:value};
  return empty;
}

export function requestBody(input: Value, method: string, args: Value[], promise: (v:Value)=>Value): Value {
  const r = input.fetchRequest!;
  if (!r.valid || r.used) return empty;
  if (method === 'web-request.clone') return args.length ? empty : requestValue([input],true);
  if (r.body) r.used = true;
  if (args.length) return empty;
  if (method === 'web-request.text')
    return promise(!r.body ? literal('') : r.body.text !== undefined ? r.body : stringResult(r.body));
  if (method === 'web-request.arrayBuffer') return promise(r.body ?? empty);
  return empty;
}
