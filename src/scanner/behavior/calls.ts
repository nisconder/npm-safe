import { posix } from 'node:path';
import type { ConfigFlow } from './config-flow.js';
import { identity, normalizedIdentity } from './query-values.js';
import { transfer } from './transport.js';
import { jsonString, queryString, stringResult, stringSources } from './serialization.js';
import { parameterCall, parameters, urlRead, urlValue } from './parameters.js';
import { processCall } from './subprocess.js';
import { axiosClient } from './axios.js';
import { executablePath, type EmbeddedActivation, type ImageWrite } from './embedded.js';
import { collection, entries, intrinsic, keyed, iterable, queryIteration } from './operations.js';
import { array, bool, fields, combine, discardEmbedded, empty, forgetMembers, integer, keyOfValue, literal,
  mark, property, symbol, type Value } from './values.js';
import { fileRead, jsonPayload, type FilePayload } from './file-transfer.js';
import type { FileBody, StartupFlow, StartupOperation, Location } from './types.js';
import type { StartupPromises } from './promises.js';

export interface Calls {
  readonly files: StartupFiles; readonly configs?: ConfigFlow;
  readonly promises?: StartupPromises;
  readonly embedded?: EmbeddedActivation; readonly direct?: boolean;
  launch?(image: ImageWrite): void;
  observe?(operation: StartupOperation): void;
  schedule?(fn: Value, values: Value[], ready?: (visit: () => void) => void): void;
  invoke(fn: Value, values: Value[], receiver?: Value): Value;
  load(specifier: string): Value;
  command?(text: string): void;
  sendFile?(payload: FilePayload, client: FileBody['client']): boolean;
  emit(value: Value, sink: StartupFlow['sink']['kind'], target: StartupFlow['destination'], write?: Location): void;
}

// Track a literal or one abstract path identity. Never resolve paths on the host.
const fileKey = (file: Value) => file.symbol === 'local-path' ? file :
  file.text && file.text.length <= 512 ? file.text : undefined;
export class StartupFiles {
  private readonly writes = new Map<string | Value, { data: Value; at: Location }>();
  invalidate(): void { this.writes.clear(); }
  update(file: Value, data: Value, at: Location): void {
    const key = fileKey(file);
    if (!key) return this.invalidate();
    this.writes.delete(key);
    if (this.writes.size < 64 && data.inputs?.some(x => x.kind === 'remote-response')) this.writes.set(key, { data, at });
  }
  lookup(file: Value) {
    const key = fileKey(file);
    if (key) return this.writes.get(key);
  }
}

const sensitive = (file: Value) => file.sensitiveFile === true ||
  /(?:^|[\\/])(?:\.npmrc|\.netrc|\.env|id_(?:rsa|ed25519)|credentials)$/i.test(file.text ?? '');
const executable = (v: Value) => !!v.inputs?.length || v.config?.kind === 'text';
export const objectWrite = /^Object\.(?:assign|definePropert(?:y|ies)|setPrototypeOf)$/;

// A function argument is called only under a recognized callback contract.
export function builtin(callee: Value, args: Value[], loc: Location, calls: Calls): Value {
  const { symbol: name, bound } = callee;
  if (!name) return empty;
  const [first = empty, second = empty, third = empty] = args, callback = args.at(-1) ?? empty;
  const { configs, embedded, direct, sendFile, invoke, observe, schedule } = calls;
  const promise = (result: Value) => calls.promises?.later(() => result) ?? empty;
  const { cookieText, text } = first, count = args.length;
  configs?.observeCall(name, bound, args);
  if (direct && name === 'encodeURIComponent' && count === 1 && cookieText?.encoding === 'plain' && !cookieText.query)
    return { cookieText: { ...cookieText, encoding: 'uri-component' } };
  if (embedded) {
    if (bound?.embedded && name !== 'buffer.toString') discardEmbedded(bound);
    if (name === 'buffer.copy' && args[0]) discardEmbedded(first);
    if (objectWrite.test(name)) embedded.mutate(first);
    const data = embedded.decode(callee, args, loc, !!direct) ?? (direct && embedded.call(callee, args, loc, calls));
    if (data) return data;
  }
  if (objectWrite.test(name)) forgetMembers(first);
  if (name === 'axios.create') return bound ? axiosClient(bound, args[0]) : empty;
  if (name === 'axios.interceptors.request.use' && bound?.bound?.bound) {
    forgetMembers(bound.bound.bound);
    return empty;
  }
  const channel = transfer(callee, args, loc);
  if (channel) {
    const { destination, payload, client, file, response: mode } = channel, pending = bound?.pending;
    const bytes = destination === 'external' ? mark('remote-response', loc) : empty;
    const response = { ...bytes, ...symbol('response'),
      ...(channel.fetch && bytes.inputs ? { fetchBody: { consumed: false } } : {}) };
    if (mode === 'request' && name.endsWith('.request')) return { ...symbol('outgoing'), destination,
      pending: { sent: false, callback, response, payload, client: sendFile && client } };
    if (pending?.sent) return empty;
    if (destination === 'external') observe?.('external-request');
    // A linked file body accounts for its host identifier. Keep independent evidence such as credentials.
    const covered = client && file && sendFile?.(file, client) &&
      payload.inputs?.every(x => x.kind === 'hostname' || x.kind === 'account');
    if (!covered && destination !== 'local' && payload.inputs?.length) calls.emit(payload, channel.kind, destination);
    if (pending && name === 'outgoing.end') {
      pending.sent = true;
      schedule?.(pending.callback, [pending.response]);
    }
    if (mode === 'promise') return promise(response);
    if (mode === 'callback' || mode === 'request') schedule?.(callback, mode === 'request' ? [response] : [empty,response,bytes]);
    return empty;
  }
  if (bound?.searchParams && /^params\.(?:forEach|entries|keys|values)$/.test(name))
    return queryIteration(name.slice(7),bound,args,invoke);
  if (bound && name.startsWith('params.')) return parameterCall(name.slice(7), bound, args);
  if (bound?.table) return keyed(name, bound, args, invoke);
  const value = intrinsic(name, args, !!direct);
  if (value) return value;
  if (name.startsWith('array.') && bound?.sequence?.valid) return collection(name.slice(6), bound, args, invoke);
  if (name === 'Array.isArray') {
    if (first.sequence) return bool(true);
    return first.table || first.klass || first.shape || first.closure || keyOfValue(first) !== undefined ? bool(false) : empty;
  }
  if (name === 'Array.of') return array(args);
  if (name === 'Array.from') {
    const list = iterable(first);
    if (!list || args[1] && !second.closure) return empty;
    return array(Array.from(list, (v, i) => second.closure ? invoke(second, [v, integer(i)], third) : v));
  }
  if (/^Object\.(?:entries|values|keys|hasOwn)$/.test(name)) {
    const pairs = entries(first);
    if (!pairs) return empty;
    if (name === 'Object.hasOwn') {
      const k = keyOfValue(second);
      return k === undefined ? empty : bool(!!first.sequence && k === 'length' || first.properties!.has(k));
    }
    return array(pairs.map(([key,v]) => name === 'Object.keys' ? literal(key)
      : name === 'Object.values' ? v : array([literal(key), v])));
  }
  if (/^os\.(?:hostname|userInfo|networkInterfaces)$/.test(name)) observe?.('host-identity');
  if (name === 'util.promisify' && direct && count === 1) {
    if (first.symbol === 'fs.readFile') return symbol('fs.promises.readFile');
    if (/^child_process\.(?:exec|execFile)$/.test(first.symbol ?? '')) return symbol('promisified.' + first.symbol!.split('.')[1]);
    return empty;
  }
  if (direct && (name === 'promisified.exec' || name === 'promisified.execFile')) {
    observe?.('process-launch');
    return processCall(name.slice('promisified.'.length), args, loc, calls, true);
  }
  if (/^child_process\.(?:(?:exec|spawn|execFile)(?:Sync)?|fork)$/.test(name)) {
    observe?.('process-launch');
    return name.endsWith('.fork') ? empty : processCall(name.slice('child_process.'.length), args, loc, calls);
  }
  if (/^fs\.(?:writeFile|appendFile)(?:Sync)?$/.test(name)) observe?.('file-write');
  switch (name) {
    case 'module.require': case 'require': return direct && text ? calls.load(text) : empty;
    case 'os.hostname': return count ? mark('hostname', loc) : identity('hostname', loc);
    case 'dns.getServers': case 'dns.promises.getServers': case 'dns/promises.getServers':
      return count ? empty : { ...symbol('resolvers'), resolvers: { valid: true } };
    case 'os.homedir': case 'process.cwd': return { ...mark('directory', loc), localDirectory: true };
    case 'os.userInfo': return { ...mark('account', loc), ...symbol(count ? 'os.user-options' : 'os.user') };
    case 'os.networkInterfaces': return mark('interfaces', loc);
    case 'path.basename': return text && !/[\\:]/.test(text) && count === 1 ? literal(posix.basename(text)) : empty;
    case 'path.join': case 'path.resolve': return { symbol: 'local-path', ...combine(args),
      sensitiveFile: sensitive(callback), executablePath: executablePath(args) };
    case 'fs.writeFileSync': case 'fs.unlinkSync': case 'fs.rmSync':
      calls.files.update(first, name === 'fs.writeFileSync' ? second : empty, loc);
      return empty;
    case 'fs.promises.readFile': case 'fs/promises.readFile': case 'fs.readFile': case 'fs.readFileSync': {
      const protectedFile = sensitive(first), exact = count === (name === 'fs.readFile' ? 3 : 2);
      if (protectedFile) observe?.('sensitive-file-read');
      const fileText = exact && configs?.unchanged && sendFile && fileRead(first, second, protectedFile, loc);
      const original = protectedFile ? mark('credential', loc) : exact ? configs?.read(first, second, loc) ?? empty : empty;
      const data = fileText ? { ...original, fileText } : original;
      if (name === 'fs.readFileSync') return data;
      if (name !== 'fs.readFile') return promise(data);
      if (count >= 2 && count <= 3 && callback.closure) schedule?.(callback, [{ truth: false }, data]);
      return empty;
    }
    case 'Boolean': return bool(count ? first.truth : false);
    case 'JSON.parse': return first.config && count === 1 ? configs?.parse(first) ?? empty : combine([first]);
    case 'JSON.stringify': {
      const filePayload = count === 1 && sendFile && jsonPayload(first, loc);
      const value = jsonString(first, args[1]);
      return filePayload ? { ...value, filePayload } : value;
    }
    case 'querystring.stringify': case 'querystring.encode': return direct ? queryString(args) : empty;
    case 'String': {
      const key = keyOfValue(first);
      return direct && (!count || key !== undefined) ? literal(key ?? '') : stringResult(stringSources([first]));
    }
    case 'encodeURI': case 'encodeURIComponent': case 'atob': case 'btoa': return stringResult(stringSources([first]));
    case 'URLSearchParams': case 'Headers':
      return !direct && count <= 1 ? parameters(args[0], name === 'Headers') : empty;
    case 'url.href': return bound?.urlObject && !count ? urlRead(bound.urlObject,'href') : empty;
    case 'Buffer.from': return first.config && count === 2 ? configs?.decode(first, second, loc) ?? empty
      : { ...combine([first]), symbol: 'buffer' };
    case 'label.normalize': case 'label.trim':
      return count ? empty : normalizedIdentity(bound, name === 'label.trim') ?? combine([bound ?? empty]);
    case 'string.normalized': return bound?.fileText && count ? combine([bound]) :
      { ...combine([bound ?? empty]), responseText: bound?.responseText, fileText: bound?.fileText };
    case 'buffer.toString':
      if (bound?.config) return configs?.asText(bound, args) ?? empty;
      if (bound?.queryParts && (!count || count === 1 && /^utf-?8$/i.test(text ?? '')))
        return normalizedIdentity(bound, false) ?? combine([bound]);
      return combine([bound ?? empty]);
    case 'URL': return direct ? empty : urlValue(args);
    case 'response.text': case 'response.json': case 'response.arrayBuffer': {
      const body = bound?.fetchBody, data = combine([bound ?? empty]);
      if (body?.consumed) return empty;
      if (body) body.consumed = true;
      return promise(body && name === 'response.text' ? { ...data, responseText: Symbol() } : data);
    }
    case 'outgoing.destroy': case 'outgoing.abort':
      if (bound?.pending) bound.pending.sent = true;
      return empty;
    case 'response.on': case 'response.once':
      if (text === 'data' || text === 'end') schedule?.(second, text === 'data' ? [combine([bound ?? empty])] : []);
      return bound ?? empty;
    case 'express': return { symbol: 'server', result: { properties: new Map() } };
    case 'server.get': case 'server.post': case 'server.put': case 'server.patch': {
      const handlers = bound?.result?.properties;
      if (text && second.closure && handlers && handlers.size < 16) handlers.set(name + ':' + text, second);
      return bound ?? empty;
    }
    case 'http.createServer': case 'https.createServer':
      return { symbol: 'server', result: { properties: new Map([['request', callback]]) } };
    case 'server.listen':
      for (const handler of bound?.result?.properties?.values() ?? []) schedule?.(handler, [symbol('incoming'), empty]);
      return empty;
    case 'eval': case 'Function': case 'vm.runInThisContext': case 'vm.runInNewContext': {
      const program = name === 'Function' ? callback : first;
      observe?.('dynamic-code');
      if (executable(program)) calls.emit(program, 'dynamic-code', 'runtime');
    }
  }
  return empty;
}
