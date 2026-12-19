import { posix } from 'node:path';
import type { ConfigFlow } from './config-flow.js';
import { createOutput, outputMethod, pipe, writeFile } from './async-files.js';
import type { StartupFiles } from './file-history.js';
export { StartupFiles } from './file-history.js';
import { identity, normalizedIdentity, singleIdentity } from './query-values.js';
import { enumerateEnvironment, restoreEnvironment } from './environment.js';
import { openRequest, outgoing } from './request.js';
import { responseMethod } from './request-events.js';
import type { Invoke } from './jobs.js';
import { requestBody, requestValue } from './fetch-request.js';
import { transfer } from './transport.js';
import { jsonString, queryString, stringResult, stringSources } from './serialization.js';
import { formData, httpOptions, parameterCall, parameters, urlRead, urlValue } from './parameters.js';
import { processCall } from './subprocess.js';
import { prefix } from './outbound.js';
import { axiosClient } from './axios.js';
import { executablePath, type EmbeddedActivation, type ImageWrite } from './embedded.js';
import { collection, entries, intrinsic, keyed, iterable, queryIteration } from './operations.js';
import { array, bool, fields, combine, discardEmbedded, empty, forgetMembers, integer, keyOfValue, literal, missing,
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
  defer?(fn: () => void): void;
  event?(emit: (notify: Invoke)=>void): void;
  schedule?(fn: Value, values: Value[], ready?: (visit: () => void) => void): void;
  invoke(fn: Value, values: Value[], receiver?: Value): Value;
  load(specifier: string): Value;
  command?(text: string): void;
  sendFile?(payload: FilePayload, client: FileBody['client'], request?: symbol, fallback?: Location): boolean;
  emit(value: Value, sink: StartupFlow['sink']['kind'], target: StartupFlow['destination'],
    write?: Location, request?: symbol, fallback?: Location): void;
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
  if (bound?.output) {
    const result = outputMethod(bound,name.split('.').at(-1)!,args,calls);
    if (result) return result;
  }
  if (bound?.nodeResponse && name.startsWith('response.')) {
    const result = responseMethod(bound,name.slice(9),args,calls);
    if (result) return result;
  }
  if (name === 'response.pipe' || /^(?:stream|stream[./]promises)\.pipeline$/.test(name))
    return pipe(callee,args,loc,calls);
  if (embedded) {
    if (bound?.embedded && name !== 'buffer.toString') discardEmbedded(bound);
    if (name === 'buffer.copy' && args[0]) discardEmbedded(first);
    if (objectWrite.test(name)) embedded.mutate(first);
    const data = embedded.decode(callee, args, loc, !!direct) ?? (direct && embedded.call(callee, args, loc, calls));
    if (name === 'fs.createWriteStream') return createOutput(args,loc,calls,data || undefined);
    if (data) return data;
  }
  if (name === 'fs.createWriteStream') return createOutput(args,loc,calls);
  if (objectWrite.test(name)) forgetMembers(first);
  if (name === 'axios.create') return bound ? axiosClient(bound, args[0]) : empty;
  if (name === 'axios.interceptors.request.use' && bound?.bound?.bound) {
    forgetMembers(bound.bound.bound);
    return empty;
  }
  if (bound?.pending && name.startsWith('outgoing.'))
    return direct ? outgoing(bound,name.slice(9),args,calls) : empty;
  if (bound?.fetchRequest && name.startsWith('web-request.'))
    return direct ? requestBody(bound,name,args,promise) : empty;
  const channel = transfer(callee, args, loc);
  if (channel) {
    const { destination, payload, client, file, response: mode } = channel;
    const bytes = destination === 'external' ? mark('remote-response', loc) : empty;
    const response = { ...bytes, ...symbol('response'),
      ...(mode === 'request' ? { nodeResponse:{ valid:true } } : {}),
      ...(channel.fetch && bytes.inputs ? { fetchBody: { consumed: false } } : {}) };
    if (mode === 'request') {
      const request = openRequest(channel,callback,response,!!sendFile);
      if (name.endsWith('.get')) outgoing(request,'end',[],calls);
      return request;
    }
    if (destination === 'external') observe?.('external-request');
    // A linked file body accounts for its host identifier. Keep independent evidence such as credentials.
    const covered = client && file && sendFile?.(file,client,undefined,channel.fallback) &&
      payload.inputs?.every(x => x.kind === 'hostname' || x.kind === 'account');
    if (!covered && destination !== 'local' && (payload.inputs?.length || payload.truncated))
      calls.emit(payload, channel.kind, destination,undefined,undefined,channel.fallback);
    if (mode === 'promise') return promise(response);
    if (mode === 'callback') schedule?.(callback,[empty,response,bytes]);
    return empty;
  }
  if (bound && /^params\.(?:forEach|entries|keys|values)$/.test(name))
    return queryIteration(name.slice(7),bound,args,invoke);
  if (bound && name.startsWith('params.')) return parameterCall(name.slice(7), bound, args);
  if (bound?.table) return keyed(name, bound, args, invoke);
  if (bound?.envList && name.startsWith('env-list.'))
    return direct && bound.envList.valid && (!count || name === 'env-list.join' && count === 1 &&
      keyOfValue(first) !== undefined) ? stringResult(combine([bound])) : empty;
  if (direct && count === 1) {
    if (first.envList && name === 'Object.fromEntries') return restoreEnvironment(first.envList);
    if ((first.symbol === 'env' || first.shape?.env) && (name === 'Object.values' || name === 'Object.entries'))
      return enumerateEnvironment(first,name === 'Object.entries');
  }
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
    if (first.symbol === 'fs.readFile' || first.symbol === 'fs.writeFile')
      return symbol('fs.promises.' + first.symbol.slice(3));
    if (first.symbol === 'stream.pipeline') return symbol('stream/promises.pipeline');
    if (/^child_process\.(?:exec|execFile)$/.test(first.symbol ?? '')) return symbol('promisified.' + first.symbol!.split('.')[1]);
    return empty;
  }
  if (direct && (name === 'promisified.exec' || name === 'promisified.execFile')) {
    observe?.('process-launch');
    return processCall(name.slice('promisified.'.length), args, loc, calls, true);
  }
  if (/^child_process\.(?:(?:exec|spawn|execFile)(?:Sync)?|fork)$/.test(name)) {
    observe?.('process-launch');
    return processCall(name.slice('child_process.'.length), args, loc, calls);
  }
  if (/^fs(?:[./]promises)?\.writeFile(?:Sync)?$/.test(name)) return writeFile(name,args,loc,calls);
  if (name === 'fs.renameSync' && direct && count === 2) { calls.files.rename(first,second,loc); return missing; }
  if (/^fs(?:[./]promises)?\.(?:appendFile|unlink|rm|truncate)(?:Sync)?$/.test(name)) {
    if (name.includes('appendFile')) observe?.('file-write');
    calls.files.update(first,empty,loc);
    return empty;
  }
  if (/^(?:process\.chdir|fs(?:[./]promises)?\.(?:rename|copyFile|cp|link|symlink|open|write|rmdir)(?:Sync)?)$/.test(name))
    calls.files.invalidate();
  switch (name) {
    case 'module.require': case 'require': return direct && text ? calls.load(text) : empty;
    case 'os.hostname': return count ? mark('hostname', loc) : identity('hostname', loc);
    case 'dns.getServers': case 'dns.promises.getServers': case 'dns/promises.getServers':
      return count ? empty : { ...symbol('resolvers'), resolvers: { valid: true } };
    case 'os.homedir': case 'process.cwd': return { ...mark('directory', loc), localDirectory: true };
    case 'os.userInfo': return { ...mark('account', loc), ...symbol(count ? 'os.user-options' : 'os.user'), truth:true };
    case 'os.networkInterfaces': return { ...mark('interfaces', loc), truth:true };
    case 'path.basename': return text && !/[\\:]/.test(text) && count === 1 ? literal(posix.basename(text)) : empty;
    case 'path.join': case 'path.resolve': return { symbol: 'local-path', ...combine(args),
      sensitiveFile: sensitive(callback), executablePath: executablePath(args) };
    case 'fs.promises.readFile': case 'fs/promises.readFile': case 'fs.readFile': case 'fs.readFileSync': {
      const protectedFile = sensitive(first), exact = count === (name === 'fs.readFile' ? 3 : 2);
      if (protectedFile) observe?.('sensitive-file-read');
      const fileText = exact && configs?.unchanged && sendFile && fileRead(first, second, protectedFile, loc);
      const original = protectedFile ? mark('credential', loc) : exact ? configs?.read(first, second, loc) ?? empty : empty;
      const prior = calls.files.lookup(first);
      const data = prior && (!second.text || /^utf-?8$/i.test(second.text)) ? combine([prior.data])
        : fileText ? { ...original, fileText } : original;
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
    case 'string.prefix': return bound && direct ? prefix(bound,args,loc) : empty;
    case 'String': {
      const key = keyOfValue(first);
      const source = first.identityText ?? singleIdentity(first)?.origin;
      if (direct && source && count === 1) return { ...stringResult(first), stringData:true, identityText:source };
      return direct && (!count || key !== undefined) ? literal(key ?? '') : stringResult(stringSources([first]));
    }
    case 'encodeURI': case 'encodeURIComponent': case 'atob': case 'btoa': return stringResult(stringSources([first]));
    case 'URLSearchParams': case 'Headers':
      return !direct && count <= 1 ? parameters(args[0], name === 'Headers') : empty;
    case 'FormData': return !direct && (!count || count === 1 && first.nil === 'undefined') ? formData() : empty;
    case 'Request': return !direct ? requestValue(args) : empty;
    case 'url.href': return bound?.urlObject && !count ? urlRead(bound.urlObject,'href') : empty;
    case 'Buffer.from': return first.config && count === 2 ? configs?.decode(first, second, loc) ?? empty
      : { ...combine([first]), symbol: 'buffer' };
    case 'label.normalize': case 'label.trim':
      return count ? empty : normalizedIdentity(bound, name === 'label.trim') ?? combine([bound ?? empty]);
    case 'string.normalized': return bound?.fileText && count ? combine([bound]) :
      { ...combine([bound ?? empty]), responseText: bound?.responseText, fileText: bound?.fileText,
        ...(bound?.identityText ? { identityText:bound.identityText, stringData:true } : {}) };
    case 'buffer.toString':
      if (bound?.config) return configs?.asText(bound, args) ?? empty;
      if (bound?.queryParts && (!count || count === 1 && /^utf-?8$/i.test(text ?? '')))
        return normalizedIdentity(bound, false) ?? combine([bound]);
      return combine([bound ?? empty]);
    case 'URL': return direct ? empty : urlValue(args);
    case 'node-url.urlToHttpOptions': return direct && count === 1 ? httpOptions(first) : empty;
    case 'response.text': case 'response.json': case 'response.arrayBuffer': {
      const body = bound?.fetchBody, data = combine([bound ?? empty]);
      if (body?.consumed) return empty;
      if (body) body.consumed = true;
      return promise(body && name === 'response.text' ? { ...data, responseText: Symbol() } : data);
    }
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
