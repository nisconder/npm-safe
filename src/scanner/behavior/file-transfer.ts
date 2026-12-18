import type { FileBody, Location, Origin } from './types.js';
import { fields, type Value } from './values.js';
import { singleIdentity } from './query-values.js';

/** Independent identity per read, even at the same source position. */
export type FileText = { readonly origin: Origin };
export type FilePayload = Readonly<{ text: FileText; identity?: Origin; json?: Location }>;

function absoluteFile(path: string): boolean {
  if (path.length > 512) return false;
  const windows = /^[a-z]:[\\/]/i.test(path);
  if (!windows && !path.startsWith('/')) return false;
  const parts = (windows ? path.slice(3).replaceAll('\\', '/') : path.slice(1)).split('/');
  return parts.length >= 2 && parts.every(part => /^[\w.-][\w. -]*$/.test(part) &&
    !/[. ]$/.test(part) && !(windows && /^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i.test(part)));
}

/** Inspect the argument only. Do not resolve, open or disclose a host path. */
export function fileRead(path: Value, encoding: Value, protectedFile: boolean, at: Location): FileText | undefined {
  if (!path.text || !/^utf-?8$/i.test(encoding.text ?? '')) return;
  if (!protectedFile && !absoluteFile(path.text)) return;
  return { origin: { ...at, kind: protectedFile ? 'credential' : 'host-file' } };
}

/** Only accept direct values of a complete, plain record at serialization
 * time. Do not collect unrelated headers, path components or nested fields. */
export function jsonPayload(record: Value, at: Location): FilePayload | undefined {
  const props = fields(record);
  if (!props || props.has('toJSON')) return;
  let text: FileText | undefined, identity: Origin | undefined;
  for (const field of props.values()) {
    if (text && field.fileText && text !== field.fileText) return;
    text ??= field.fileText;
    const part = singleIdentity(field);
    if (part && !part.line) identity ??= part.origin;
    // Nested objects can be cyclic or contribute a custom serializer.
    if (field.properties || field.symbol || field.closure) return;
  }
  if (text && (identity || text.origin.kind === 'credential')) return { text, identity, json: at };
}

export const filePayload = (v?: Value): FilePayload | undefined =>
  v?.fileText?.origin.kind === 'credential' ? { text: v.fileText } : v?.filePayload;

const fetchKeys = new Set(['method', 'body', 'headers']);
const nodeKeys = new Set(['hostname', 'host', 'path', 'method', 'headers', 'port', 'protocol', 'timeout']);

/** Called only after resolving an external destination. Node starts the
 * request separately from the write. Retain only the client between them. */
export function bodyClient(name: string, args: Value[]): FileBody['client'] | undefined {
  const [first, second] = args, fetch = name === 'fetch';
  if (!fetch && name !== 'http.request' && name !== 'https.request') return;
  const url = !!first?.text;
  // A mutable URL instance may no longer point at its original authority.
  if (url && first.overrides) return;
  const props = fields(url ? second : first);
  if (!props || !/^(?:POST|PUT|PATCH)$/i.test(props.get('method')?.text ?? '')) return;
  const allowed = fetch ? fetchKeys : nodeKeys;
  for (const key of props.keys()) if (!allowed.has(key)) return;
  if (fetch) return url && args.length === 2 && props.has('body') ? 'fetch' : undefined;
  const required = url ? 2 : 1;
  if (args.length !== required && !(args.length === required + 1 && args[required].closure)) return;
  const hostKeys = Number(props.has('hostname')) + Number(props.has('host'));
  if (hostKeys !== Number(!url)) return;
  if (!url) {
    const host = (props.get('hostname') ?? props.get('host'))?.text;
    if (!host || !/^[a-z0-9.-]+$/i.test(host)) return;
  }
  const client = name === 'http.request' ? 'node:http' : 'node:https', protocol = client.slice(5) + ':';
  if (url && !first.text!.toLowerCase().startsWith(protocol + '//')) return;
  if (props.has('protocol') && props.get('protocol')?.text !== protocol) return;
  if (props.has('port')) {
    const value = props.get('port')!, port = value.integer ?? Number(value.text);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return;
  }
  return client;
}
