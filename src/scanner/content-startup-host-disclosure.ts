import { candidate, rule, classification, Kind, Level, type ScanFinding } from './content-rule.js';
import { isIPv4 } from 'node:net';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { objectFields } from './secret-flow-value.js';

export const STARTUP_HOST_DISCLOSURE_RULE = rule('startup-host-disclosure', 'Host identity transmitted during package startup',
  Level.High, Kind.SensitiveExposure,
  'A startup path inserts the machine hostname into a DNS name or sends it in both an HTTP path and a header.');
export const hasStartupHostCandidate = candidate('hostname', 'require', /\b(?:lookup|resolve[46]?|resolveTxt|get|request)\b/);
// Markers are never accepted in literal input. No identifier or network address enters the report.
const HOST = '\x01', RANDOM = '\x02';
const localSuffix = /(?:^|\.)(?:local|internal|lan|home|corp|intranet|localdomain|localhost|home\.arpa)$/i;
const domain = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const hostnamePrefix = /^[a-z0-9.-]*$/i;
const declaration = /^(?:const|let|var)$/;
export function externalHost(host: string): boolean {
  if (isIPv4(host)) {
    const [a,b] = host.split('.').map(Number);
    return a > 0 && a < 224 && ![10,127].includes(a) && !(a === 192 && b === 168) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 169 && b === 254) && !(a === 100 && b >= 64 && b < 128);
  }
  return domain.test(host) && !localSuffix.test(host);
}
function hostInDomain(value: string | undefined): boolean {
  if (!value?.includes(HOST)) return false;
  const last = Math.max(value.lastIndexOf(HOST), value.lastIndexOf(RANDOM));
  const suffix = value.slice(value.indexOf('.', last) + 1);
  const expanded = value.replaceAll(HOST, 'machine').replaceAll(RANDOM, 'nonce');
  return value.indexOf('.', last) >= 0 && domain.test(suffix) && hostnamePrefix.test(expanded) &&
    domain.test(expanded) && externalHost(suffix);
}

function traceText(s: Inspection) {
  const { tokens: t, pairs, content, v, is, global } = s;
  let steps = 512;
  const hex = (i: number) => is(i, '.', 'toString', '(') && s.str(i + 3) === 'hex' && pairs.get(i + 2) === i + 4;
  function variable(name: string, at: number, depth: number) {
    const init = s.init(at, name);
    if (!init || init.start < 3 || init.end > at || !s.enabled(init.start) || s.mutated(name, at)) return;
    if (declaration.test(v(s.binding(name, at)!.values[0].at - 1))) return trace(init, depth + 1);
  }
  function template(at: number, depth: number): string | undefined {
    const raw = content.slice(t[at].start, t[at].end);
    if (raw.length > 512 || raw[0] !== '\x60' || raw.at(-1) !== '\x60' || /[\\\x00-\x1f]/.test(raw)) return;
    let out = '', cursor = 1;
    for (const match of raw.matchAll(/\$\{([a-zA-Z_$][\w$]*)\}/g)) {
      const prefix = raw.slice(cursor, match.index);
      if (/[{}$]/.test(prefix)) return;
      const value = variable(match[1], at, depth);
      if (value === undefined || out.length + value.length > 512) return;
      out += prefix + value;
      cursor = match.index + match[0].length;
    }
    const tail = raw.slice(cursor,-1);
    if (!/[{}$]/.test(tail)) return out + tail;
  }
  function trace(r?: Range, depth = 0): string | undefined {
    if (!r || --steps < 0 || depth > 12 || r.start >= r.end || r.end - r.start > 256) return;
    const { start, end } = r, first = v(start), part = (a: number, b: number) => trace({ start: a, end: b }, depth + 1);
    if (end === start + 1) {
      if (s.id(start)) return variable(first, start, depth);
      if (t[start].kind === 'opaque') return template(start, depth);
      return t[start].kind === 'string' && first.length <= 512 && !/[\x00-\x1f]/.test(first) ? first : undefined;
    }
    for (let i = start; i < end; i++) {
      const close = pairs.get(i);
      if (close !== undefined && close < end) { i = close; continue; }
      if (t[i].kind !== 'punctuation') continue;
      if (v(i) === '+') {
        const a = part(start, i), b = part(i + 1, end);
        return a !== undefined && b !== undefined && a.length + b.length <= 512 ? a + b : undefined;
      }
      if (is(i, '|', '|') && end === i + 3 && t[i + 2].kind === 'string') return part(start, i);
    }
    let at: number;
    if (first === '(' && pairs.has(start)) {
      const close = pairs.get(start)!;
      if (part(start + 1, close) !== HOST) return;
      at = close + 1;
    } else {
      const close = pairs.get(start + 3), method = v(start + 2);
      if (!s.id(start) || v(start + 1) !== '.' || v(start + 3) !== '(' || close === undefined || close >= end) return;
      const api = s.moduleAt(start);
      if (api === 'os' && method === 'hostname' && close === start + 4) at = close + 1;
      else if (first === 'Buffer' && global(start, first) && method === 'from' && part(start + 4, close) === HOST) {
        if (!hex(close + 1)) return;
        at = close + 6;
      } else if (api === 'crypto' && method === 'randomBytes' && close === start + 5 &&
          t[start + 4].kind === 'number' && hex(close + 1) && end === close + 6) return RANDOM;
      else {
        if (variable(first, start, depth) !== HOST) return;
        at = start + 1;
      }
    }
    while (at < end) {
      const method = v(at + 1), close = pairs.get(at + 2);
      if (v(at) !== '.' || v(at + 2) !== '(' || close === undefined || close >= end) return;
      const args = t.slice(at+3, close);
      if (['toLowerCase','toUpperCase','trim'].includes(method)) {
        if (args.length) return;
      } else if (['slice','substring','substr'].includes(method)) {
        if (args.length !== 3 || args[0].kind !== 'number' || args[0].value !== '0' || args[1].value !== ',' ||
            args[2].kind !== 'number' || !/^[1-9]\d{0,3}$/.test(args[2].value)) return;
      } else if (method === 'replace') {
        if (args.length !== 3 || args[0].kind !== 'regexp' || args[1].value !== ',' ||
            args[2].kind !== 'string' || !/^[-_.]?$/.test(args[2].value) ||
            !/^\/\[\^(?=[^\]]*a-z)[a-zA-Z0-9._\\-]+\]\+?\/[gi]*$/i.test(args[0].value)) return;
      } else return;
      at = close + 1;
    }
    if (at === end) return HOST;
  }
  return trace;
}

type Channel = 'dns-name' | 'http-host' | 'http-path-header';
export function findStartupHostDisclosure(text: string, path: string, t: Tokens): ScanFinding | undefined {
  if (t.length > 8192) return;
  const s = inspect(text, t, ['require', 'Buffer'], true), { v, id, enabled } = s, trace = traceText(s);
  const budget = { remaining: 256 };
  let sites = 64;
  function callback({ start, end }: Range) {
    if (end === start + 1 && id(start)) {
      if (s.functionForCall(v(start), start)) return true;
      const init = s.init(start);
      if (!init || !enabled(init.start) || init.end > start) return false;
      ({ start, end } = init);
    }
    return !!s.handler({ start, end });
  }
  function completed(start: number, end: number): boolean {
    if (s.is(end + 1, '.', 'end', '(')) return true;
    const name = id(start - 2);
    if (!name || v(start - 1) !== '=' || !declaration.test(v(start - 3))) return false;
    for (let i = end + 1; i < Math.min(end + 160, t.length); i++) {
      if (v(i) !== name || !s.member(i, 'end') || s.owner(i) !== s.owner(start) || !enabled(i) || s.mutated(name, i, 'end')) continue;
      const init = s.init(i);
      if (init?.start === start && init.end === end + 1) return true;
    }
    return false;
  }
  for (const i of s.calls('lookup', 'resolve', 'resolve4', 'resolve6', 'resolveTxt', 'get', 'request')) {
    if (!s.startup(i) || --sites < 0) continue;
    const close = s.pairs.get(i + 3), method = v(i + 2);
    if (close === undefined || close - i > 512) continue;
    const api = s.moduleAt(i), args = s.args(i + 3), [first] = args;
    let channel: Channel | undefined;
    if ((api === 'dns' || api === 'dns/promises') && !['get','request'].includes(method)) {
      if (api === 'dns' && (args.length < 2 || args.length > 3 || !callback(args.at(-1)!))) continue;
      if (api === 'dns/promises' && args.length > 2) continue;
      if (hostInDomain(trace(first))) channel = 'dns-name';
    } else if ((api === 'http' || api === 'https') && (method === 'get' || (method === 'request' && completed(i, close)))) {
      const options = objectFields(s, first, 0, budget);
      if (!options || options.unknown || ['socketPath','lookup','createConnection','agent','__proto__'].some(k => options.fields.has(k))) continue;
      const fields = options.fields;
      const host = trace(fields.get(fields.has('hostname') ? 'hostname' : 'host'));
      if (hostInDomain(host)) channel = 'http-host';
      else if (host && externalHost(host)) {
        const target = trace(fields.get('path'));
        const headers = objectFields(s, fields.get('headers'), 0, budget);
        if (!target?.startsWith('/') || !target.split('#',1)[0].includes(HOST) || !headers || headers.unknown) continue;
        for (const field of headers.fields.values()) if (trace(field) === HOST) channel = 'http-path-header';
      }
    }
    if (!channel) continue;
    return { ...classification(STARTUP_HOST_DISCLOSURE_RULE), filePath: path,
      lineNumber: s.line(i),
      hostDisclosure: {channel, fields:['hostname']},
      message: channel === 'http-path-header' ? 'Startup sends the host name in both the request path and a header.' :
        'Startup incorporates the machine hostname into an external destination name.',
      recommendation: 'Confirm the destination and whether machine identification is required at startup.' };
  }
}
