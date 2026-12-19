import { isIP } from 'node:net';
import { parameterData } from './parameters.js';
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
  destination: Destination; payload: Value; kind: 'http' | 'dns';
  response: 'request' | 'promise' | 'callback' | 'none'; fetch?: boolean; client?: FileBody['client']; file?: FilePayload;
}>;

/** Only recognize modeled, resolved clients. A method named post/send alone proves nothing. */
export function transfer(callee: Value, args: Value[], location: Location): Transfer | undefined {
  const name = callee.symbol;
  if (!name) return;
  const [first = empty, second = empty] = args;
  const field = (value: Value, key: string) => property(value, key, location);
  if (name === 'outgoing.write' || name === 'outgoing.end') {
    const client = callee.bound?.pending?.client;
    const file = client && (args.length === 1 || args.length === 2 && /^utf-?8$/i.test(second.text ?? ''))
      ? filePayload(first) : undefined;
    return { kind: 'http', destination: callee.bound?.destination ?? 'unresolved', client, file,
      payload: combine([callee.bound?.pending?.payload ?? empty, first]), response: 'none' };
  }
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
  const options = first.properties ? first : second;
  const host = field(options, 'hostname').text ?? field(options, 'host').text;
  const url = first.properties ? field(first, 'url').text ?? field(first, 'uri').text :
    first.urlObject?.valid === false ? undefined : first.text ?? first.urlPrefix;
  const endpoint = node && host !== undefined ? destination(host, true) : destination(url, false);
  const headers = field(options, 'headers');
  const data = [fetch && headers.headers ? parameterData(headers.headers) : headers];
  if (node || request) data.push(field(options, 'path'));
  if (!first.properties) data.push(first.beforeFragment ?? first);
  if (!node) {
    data.push(field(options, 'body'));
    if (request) data.push(field(options, 'form'), field(options, 'json'));
  }
  const client = endpoint === 'external' ? bodyClient(name, args) : undefined;
  const file = client === 'fetch' ? filePayload(options.properties?.get('body')) : undefined;
  return { kind: 'http', destination: endpoint, payload: combine(data), client, file,
    response: node ? 'request' : request ? 'callback' : 'promise', ...(fetch && !first.properties ? { fetch } : {}) };
}
