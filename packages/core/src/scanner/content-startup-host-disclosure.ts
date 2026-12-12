import { isIPv4 } from 'node:net';
import { functionExpression, startupOwners } from './content-install-history.js';
import { hostReferenceCheck, type GlobalCheck } from './host-identity-values.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { objectFields, singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';
import { executablePositions } from './startup-control-flow.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const STARTUP_HOST_DISCLOSURE_RULE = {
  id: 'content-startup-host-disclosure', name: 'Host identity transmitted during package startup',
  description: 'A startup path inserts the machine hostname into a DNS name or sends it in both an HTTP path and a header.',
  severity: Severity.High, category: FindingCategory.SensitiveExposure,
} as const;

export function hasStartupHostCandidate(source: string): boolean {
  return source.includes('hostname') && source.includes('require') && /\b(?:lookup|resolve[46]?|resolveTxt|get|request)\b/.test(source);
}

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

/** Follow a very small string grammar. Keep unknown, mutable and discarded values out of the proof. */
function traceText(syntax: SecretSyntax, global: GlobalCheck, enabled: (at: number) => boolean) {
  const { tokens: t, pairs, content } = syntax;
  let steps = 512;
  function variable(name: string, at: number, depth: number): string | undefined {
    const value = singleAssignedValue(syntax, name, at);
    if (!value || value.start < 3 || value.end > at || !enabled(value.start) || syntax.mutated(name, at)) return;
    const binding = syntax.binding(name, at);
    if (!binding || binding.parameter || !declaration.test(t[binding.values[0].at - 1]?.value)) return;
    return trace(value, depth + 1);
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

  function trace(range: BindingRange | undefined, depth = 0): string | undefined {
    if (!range || --steps < 0 || depth > 12) return;
    const { start, end } = range;
    if (start >= end || end - start > 256) return;
    const first = t[start];
    if (end === start + 1) {
      if (first.kind === 'identifier') return variable(first.value, start, depth);
      if (first.kind === 'opaque') return template(start, depth);
      if (first.kind === 'string' && first.value.length <= 512 && !/[\x00-\x1f]/.test(first.value)) return first.value;
      return;
    }
    for (let i = start; i < end; i++) {
      const close = pairs.get(i);
      if (close !== undefined && close < end) { i = close; continue; }
      if (t[i].kind !== 'punctuation') continue;
      if (t[i].value === '+') {
        const a = trace({start, end:i}, depth+1), b = trace({start:i+1, end}, depth+1);
        if (a !== undefined && b !== undefined && a.length + b.length <= 512) return a + b;
        return;
      }
      if (t[i].value === '|' && t[i+1]?.value === '|' && end === i+3 && t[i+2].kind === 'string') {
        return trace({start, end:i}, depth+1);
      }
    }

    let at: number;
    if (first.value === '(' && pairs.has(start)) {
      const close = pairs.get(start)!;
      if (trace({start:start+1,end:close}, depth+1) !== HOST) return;
      at = close + 1;
    } else {
      if (first.kind !== 'identifier' || t[start+1]?.value !== '.' || t[start+3]?.value !== '(') return;
      const method = t[start+2].value;
      const close = pairs.get(start+3);
      if (close === undefined || close >= end) return;
      const builtin = requiredModuleAt(syntax, start, method, global);
      if (builtin === 'os' && method === 'hostname' && close === start+4) {
        at = close + 1;
      } else if (first.value === 'Buffer' && global(start, 'Buffer') && method === 'from' &&
          trace({start:start+4,end:close},depth+1) === HOST) {
        at = close + 1;
        if (t[at]?.value !== '.' || t[at+1]?.value !== 'toString' || t[at+2]?.value !== '(' ||
            t[at+3]?.kind !== 'string' || t[at+3].value !== 'hex' || pairs.get(at+2) !== at+4) return;
        at += 5;
      } else if (builtin === 'crypto' && method === 'randomBytes' && close === start+5 && t[start+4].kind === 'number' &&
          t[close+1]?.value === '.' && t[close+2]?.value === 'toString' && t[close+3]?.value === '(' &&
          t[close+4]?.kind === 'string' && t[close+4].value === 'hex' && pairs.get(close+3) === end-1 && end === close+6) {
        return RANDOM;
      } else {
        if (variable(first.value, start, depth) !== HOST) return;
        at = start + 1;
      }
    }
    while (at < end) {
      const method = t[at+1]?.value, close = pairs.get(at+2);
      if (t[at].value !== '.' || t[at+2]?.value !== '(' || close === undefined || close >= end) return;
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
export function findStartupHostDisclosure(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source,tokens);
  const global = hostReferenceCheck(syntax, ['require','Buffer']);
  const enabled = executablePositions(syntax);
  const trace = traceText(syntax,global,enabled);
  const owners = startupOwners(syntax, () => false, enabled);
  const functions = new Map(syntax.functions.map(fn => [fn.end, fn]));
  function callback(arg: BindingRange): boolean {
    let { start, end } = arg;
    if (end === start + 1 && tokens[start].kind === 'identifier') {
      const name = tokens[start].value;
      if (syntax.functionForCall(name, start)) return true;
      const init = singleAssignedValue(syntax, name, start);
      if (!init || !enabled(init.start) || init.end > start) return false;
      ({ start, end } = init);
    }
    const fn = functions.get(end - 1);
    return !!fn && functionExpression(syntax, start, end, fn);
  }
  const budget = { remaining: 256 };
  let sites = 64;
  function completed(start: number, end: number): boolean {
    if (tokens[end+1]?.value === '.' && tokens[end+2]?.value === 'end' && tokens[end+3]?.value === '(') return true;
    const ident = tokens[start-2];
    if (ident?.kind !== 'identifier' || tokens[start-1]?.value !== '=' || !declaration.test(tokens[start-3]?.value)) return false;
    for (let i=end+1; i<Math.min(end+160,tokens.length); i++) {
      if (tokens[i].kind !== 'identifier' || tokens[i].value !== ident.value || tokens[i-1]?.value === '.' ||
          tokens[i+1]?.value !== '.' || tokens[i+2]?.value !== 'end' || tokens[i+3]?.value !== '(' ||
          syntax.owner(i) !== syntax.owner(start) || !enabled(i) || syntax.mutated(ident.value,i,'end')) continue;
      const init = singleAssignedValue(syntax, ident.value, i);
      if (init?.start === start && init.end === end+1) return true;
    }
    return false;
  }

  for (let i=0; i<tokens.length-4; i++) {
    if (tokens[i].kind !== 'identifier' || tokens[i-1]?.value === '.' || tokens[i+1].value !== '.' ||
        tokens[i+3].value !== '(' || !enabled(i) || !owners.has(syntax.owner(i))) continue;
    const method = tokens[i+2].value;
    if (!['lookup','resolve','resolve4','resolve6','resolveTxt','get','request'].includes(method) || --sites < 0) continue;
    const close = syntax.pairs.get(i+3);
    if (close === undefined || close-i > 512) continue;
    const api = requiredModuleAt(syntax,i,method,global);
    const args = topLevelRanges(tokens,syntax.pairs,i+4,close);
    const [first] = args;
    let channel: Channel | undefined;
    if ((api === 'dns' || api === 'dns/promises') && !['get','request'].includes(method)) {
      if (api === 'dns' && (args.length < 2 || args.length > 3 || !callback(args.at(-1)!))) continue;
      if (api === 'dns/promises' && args.length > 2) continue;
      if (hostInDomain(trace(first))) channel = 'dns-name';
    } else if ((api === 'http' || api === 'https') && (method === 'get' || (method === 'request' && completed(i,close)))) {
      const options = objectFields(syntax,first,0,budget);
      if (!options || options.unknown || ['socketPath','lookup','createConnection','agent','__proto__'].some(k => options.fields.has(k))) continue;
      const fields = options.fields;
      const host = trace(fields.get(fields.has('hostname') ? 'hostname' : 'host'));
      if (hostInDomain(host)) channel = 'http-host';
      else if (host && externalHost(host)) {
        const target = trace(fields.get('path'));
        const headers = objectFields(syntax,fields.get('headers'),0,budget);
        if (!target?.startsWith('/') || !target.split('#',1)[0].includes(HOST) || !headers || headers.unknown) continue;
        for (const field of headers.fields.values()) if (trace(field) === HOST) channel = 'http-path-header';
      }
    }
    if (!channel) continue;
    const rule = STARTUP_HOST_DISCLOSURE_RULE;
    return { ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category, filePath: path,
      lineNumber: source.slice(0,tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      hostDisclosure: {channel, fields:['hostname']},
      message: channel === 'http-path-header' ? 'Startup sends the host name in both the request path and a header.' :
        'Startup incorporates the machine hostname into an external destination name.',
      recommendation: 'Confirm the destination and whether machine identification is required at startup.' };
  }
}
