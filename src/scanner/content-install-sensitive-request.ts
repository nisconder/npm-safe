import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { startupOwners } from './startup-control-flow.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { objectFields } from './secret-flow-value.js';

export const INSTALL_SENSITIVE_REQUEST_RULE = rule('install-sensitive-request', 'Install hook sends sensitive system data',
  Level.High, Kind.SensitiveExposure,
  'An npm lifecycle entry passes the environment or multiple system identifiers into a Node HTTP request body.');
export const LOAD_SENSITIVE_REQUEST_RULE = rule('load-sensitive-request', 'Package load sends sensitive system data',
  Level.High, Kind.SensitiveExposure,
  'The root CommonJS entry passes the environment or multiple system identifiers into a Node HTTP request body during load.');
const ENVIRONMENT = 1;
const HOST_FIELDS = new Map([['hostname', 2], ['userInfo', 4], ['homedir', 8], ['networkInterfaces', 16]]);
const ACCOUNT_PROPERTIES = new Set(['username', 'homedir', 'uid', 'gid', 'shell']);
const TEXT_ENCODINGS = /^(?:utf-?8|base64(?:url)?|hex)$/i;
type ValueShape = 'any' | 'text' | 'request-body';
export function hasSensitiveRequestCandidate(source: string): boolean {
  if (!source.includes('request') || !/\b(?:write|end)\b/.test(source)) return false;
  if (source.includes('process') && source.includes('env')) return true;
  return [...HOST_FIELDS.keys()].filter(name => source.includes(name)).length >= 2;
}

const web = (s: Inspection, i: number) => ['http', 'https'].includes(s.moduleAt(i) ?? '');

/** A listener counts only on the response passed to the matching get callback. */
function handlers(s: Inspection) {
  const responses = new Set<number>();
  const result = new Map<number, number | undefined>(), { v, owner } = s;
  let budget = 8192;
  for (const i of s.calls('get', 'on', 'once')) {
    const end = s.pairs.get(i + 3), method = v(i + 2);
    if (!s.enabled(i) || end === undefined || end - i > 2048) continue;
    const fn = s.functionsByEnd.get(end - 1);
    if (!fn || (budget -= end - i) < 0) continue;
    const args = s.args(i + 3), last = args.at(-1)!;
    if (!s.handler(last)) continue;
    if (method === 'get') {
      if (args.length < 2 || args.length > 3 || !fn.parameters[0] || !web(s, i)) continue;
      responses.add(fn.id);
    } else {
      const [{ start, end }] = args, b = s.bound(i);
      if (args.length !== 2 || end !== start + 1 || !['data', 'end', 'error'].includes(s.str(start) ?? '') ||
          b?.parameter?.position !== 0 || !responses.has(b.parameter.functionId) || owner(i) !== b.parameter.functionId ||
          b.values.length || s.mutated(v(i), i, method)) continue;
    }
    result.set(fn.id, owner(i));
  }
  return result;
}

export function findSensitiveRequest(text: string, t: Tokens): number | undefined {
  if (t.length > 8192) return;
  const s = inspect(text, t, ['require', 'process', 'JSON', 'Buffer'], true), { v, is, pairs, global, enabled } = s;
  const request = (i: number) => is(i + 1, '.', 'request', '(') && web(s, i), budget = { remaining: 4096 };
  function body(r?: Range, shape: ValueShape = 'any', depth = 0): number {
    if (--budget.remaining < 0 || !r || depth > 12 || r.end <= r.start || r.end - r.start > 512) return 0;
    const { end } = r, i = r.start + Number(v(r.start) === 'new'), first = v(i), one = end === i + 1;
    if (i >= end || !enabled(i) || i !== r.start && first !== 'Buffer') return 0;
    const next = (part?: Range, mode: ValueShape = 'any') => body(part, mode, depth + 1);
    const fields = (r: Range) => [...objectFields(s, r, 0, budget)?.fields.values() ?? []];
    if (one && t[i].kind === 'opaque' && t[i].end - t[i].start <= 2048) {
      const raw = text.slice(t[i].start, t[i].end);
      if (raw[0] !== '\x60' || raw.at(-1) !== '\x60') return 0;
      let cursor = 1, flags = 0, slots = 0;
      for (const slot of raw.matchAll(/\$\{([a-zA-Z_$][\w$]*)\}/g)) {
        const literal = raw.slice(cursor, slot.index), init = s.init(i, slot[1]);
        if (++slots > 8 || literal.includes('\x24{') || literal.endsWith('\\') || !init ||
            init.end > i || s.mutated(slot[1], i)) return 0;
        flags |= next(init, 'text');
        cursor = slot.index + slot[0].length;
      }
      return raw.slice(cursor).includes('\x24{') ? 0 : flags;
    }
    if ((first === '{' || first === '[') && pairs.get(i) === end - 1) {
      if (shape !== 'any') return 0;
      const parts = first === '{' ? fields({ start: i, end }) : s.args(i);
      return parts.reduce((flags, part) => flags | next(part), 0);
    }
    if (!s.id(i)) return 0;
    if (end === i + 3 && is(i, 'process', '.', 'env') && global(i, 'process')) return shape === 'any' ? ENVIRONMENT : 0;
    if (one && !s.mutated(first, i) && s.bound(i)?.values.length === 1) return next(s.assigned(i), shape);
    const name = v(i + 1) === '.' ? v(i + 2) : undefined, open = i + (name ? 3 : 1), close = pairs.get(open);
    if (v(open) !== '(' || close === undefined || close >= end) return 0;
    const args = s.args(open).filter(a => a.start < a.end), [input, option] = args;
    const host = name && s.moduleAt(i) === 'os' && HOST_FIELDS.get(name);
    if (host && !args.length) {
      const account = name === 'userInfo' && end === close + 3 && v(close + 1) === '.' && ACCOUNT_PROPERTIES.has(v(close + 2));
      return account || end === close + 1 && (shape === 'any' || name === 'hostname' || name === 'homedir') ? host : 0;
    }
    if (first === 'Buffer' && global(i, first) && (!name || name === 'from')) {
      if (option && (option.end !== option.start + 1 || !/^utf-?8$/i.test(s.str(option.start) ?? ''))) return 0;
      if (end === close + 1) return shape === 'text' ? 0 : next(input, 'text');
      if (!is(close + 1, '.', 'toString', '(') || pairs.get(close + 3) !== end - 1) return 0;
      return end === close + 5 || end === close + 6 && TEXT_ENCODINGS.test(s.str(close + 4) ?? '') ? next(input, 'text') : 0;
    }
    if (name !== 'stringify' || end !== close + 1) return 0;
    if (first === 'JSON' && global(i, first) && (!option || option.end === option.start + 1 && v(option.start) === 'null')) return next(input);
    return args.length === 1 && s.moduleAt(i) === 'querystring' ? fields(input).reduce((f, part) => f | next(part, 'text'), 0) : 0;
  }
  let reached: ReturnType<typeof startupOwners> | undefined;
  for (const i of s.calls('write', 'end')) {
    const init = s.assigned(i), close = pairs.get(i + 3);
    if (!init || close === undefined || close - i > 512 || s.bound(i)?.values.length !== 1 || s.mutated(v(i), i, v(i + 2)) ||
        !enabled(i) || !enabled(init.start) || !request(init.start) || pairs.get(init.start + 3) !== init.end - 1) continue;
    const flags = body(s.args(i + 3)[0], 'request-body');
    if (budget.remaining < 0) return;
    if (!(flags & ENVIRONMENT) && !(flags & (flags - 1))) continue;
    if ((reached ??= startupOwners(s, request, enabled, handlers(s))).has(s.owner(i))) return s.line(i, false);
  }
}

export function sensitiveRequestFinding(filePath: string, lineNumber: number, install: boolean): ScanFinding {
  const entry = install ? 'A direct npm install hook' : 'The package root CommonJS entry during load';
  return violation(install ? INSTALL_SENSITIVE_REQUEST_RULE : LOAD_SENSITIVE_REQUEST_RULE,
    entry + ' supplies the environment or multiple host identifiers as an HTTP request body.',
    'Review the data, request destination and reason for automatic transmission.', { filePath, lineNumber });
}
