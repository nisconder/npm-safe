import { isIP } from 'node:net';
import { requestHeaders, headerData, type RequestHeaders } from './request.js';
import { parameterData } from './parameters.js';
import { requestValue } from './fetch-request.js';
import { axiosRequest } from './axios.js';
import { combine, empty, property, type Destination, type Value } from './values.js';
import type { FileBody, Location } from './types.js';
import { bodyClient, filePayload, type FilePayload } from './file-transfer.js';

export const domainLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
export const posixShell = (text?: string) => /^(?:\/(?:usr\/)?bin\/)?(?:sh|bash|dash)$/.test(text ?? '');
function classifyHost(host: string): Destination {
  const name = host.toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
  if (!name || /^(?:localhost|::1|::|0\.0\.0\.0|127(?:\.\d+){3})$/.test(name)
      || /\.(?:localhost|local)$/.test(name) || /^(?:10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(name)
      || /^(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/.test(name)) return 'local';
  if (/^::ffff:/.test(name)) return 'unresolved';
  return isIP(name) || (name.includes('.') && /^[a-z0-9.-]+$/.test(name)) ? 'external' : 'unresolved';
}

export function destination(text: string | undefined, bare: boolean): Destination {
  if (text === undefined || !text.trim()) return 'unresolved';
  try {
    const url = new URL(bare ? 'https://' + text : text);
    return /^https?:$/.test(url.protocol) ? classifyHost(url.hostname) : 'unresolved';
  } catch { return 'unresolved'; }
}

export type Transfer = Readonly<{
  destination: Destination; payload: Value; kind: 'http' | 'dns'; headers?: RequestHeaders;
  fallback?: Location;
  response: 'request' | 'promise' | 'callback' | 'none'; fetch?: boolean; client?: FileBody['client']; file?: FilePayload;
}>;

/** Only recognize modeled, resolved clients. A method named post/send alone proves nothing. */
export function transfer(callee: Value, args: Value[], location: Location): Transfer | undefined {
  const name = callee.symbol;
  if (!name) return;
  const [first = empty, second = empty] = args;
  const field = (value: Value, key: string) => property(value, key, location);
  if (/^dns\.(?:lookup|resolve|resolve4|resolve6|resolveTxt|resolveAny)$/.test(name)) {
    return { kind: 'dns', destination: destination(first.text, true), payload: first, response: 'none' };
  }
  const node = /^(?:http|https)\.(?:get|request)$/.test(name);
  const request = /^request(?:\.(?:post|get|put|patch))?$/.test(name);
  if (name.startsWith('axios')) {
    const call = axiosRequest(callee, args);
    if (!call) return;
    return { kind: 'http', destination: destination(call.url, false), payload: call.payload, response: 'promise' };
  }
  const fetch = name === 'fetch' || name === 'node-fetch' || name === 'undici.fetch';
  if (!node && !request && !fetch) return;
  if (fetch && first.fetchRequest) {
    const r = requestValue(args).fetchRequest;
    if (!r) return;
    const payload = combine([r.url.beforeFragment ?? r.url, parameterData(r.headers.headers), r.body ?? empty]);
    return {kind:'http', destination:destination(r.url.text ?? r.url.urlPrefix,false), payload, response:'promise',
      fetch:true, fallback:r.url.fallback};
  }
  const options = first.properties ? first : second;
  if (fetch) {
    const method = field(options,'method').text, body = options.properties?.get('body');
    if (method && /^(?:GET|HEAD)$/i.test(method) && body && !body.nil) return;
  }
  const hostname = field(options,'hostname');
  const hostField = hostname.text !== undefined ? hostname : field(options,'host');
  const host = hostField.text;
  const url = first.properties ? field(first, 'url').text ?? field(first, 'uri').text :
    first.urlObject?.valid === false ? undefined : first.text ?? first.urlPrefix;
  const endpoint = node && host !== undefined ? destination(host, true) : destination(url, false);
  const headers = node && first.urlObject?.valid && !options.properties?.has('headers')
    ? field(first,'headers') : field(options, 'headers');
  const pending = node && name.endsWith('.request'), initial = node ? requestHeaders(headers) : undefined;
  const data: Value[] = pending ? [] : [initial ? headerData(initial) :
    fetch && headers.headers ? parameterData(headers.headers) : headers];
  if (node || request) data.push(field(options, 'path'));
  if (!first.properties) data.push(first.beforeFragment ?? first);
  if (!node) {
    const body = field(options,'body');
    data.push(fetch && body.formData ? parameterData(body.formData) : body);
    if (request) data.push(field(options, 'form'), field(options, 'json'));
  }
  const client = endpoint === 'external' ? bodyClient(name, args) : undefined;
  const file = client === 'fetch' ? filePayload(options.properties?.get('body')) : undefined;
  const fallback = node && host !== undefined ? hostField.fallback : !first.properties ? first.fallback : undefined;
  return { kind: 'http', destination: endpoint, payload: combine(data), client, file, headers: initial, fallback,
    response: node ? 'request' : request ? 'callback' : 'promise', ...(fetch && !first.properties ? { fetch } : {}) };
}
