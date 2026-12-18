import { candidate, rule, classification, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Tokens, type Range } from './source-inspection.js';
import { assembledHostForm, HostField, hostObject, unreadValue } from './host-identity-values.js';
import { externalHost } from './content-startup-host-disclosure.js';

export const STARTUP_HOST_QUERY_RULE = rule('startup-host-query', 'Package startup sends host identity in a URL query',
  Level.High, Kind.SensitiveExposure,
  'A startup entry serializes the hostname and local account or directory into query parameters sent to a fixed HTTP(S) host.');
export const hasHostQueryCandidate = candidate('URLSearchParams', 'hostname', /userInfo|cwd|homedir/, /get|fetch/);
const identifying = (f: number) => (f & HostField.Hostname) && (f & (HostField.Account | HostField.Directory));

function form(s: Inspection, start: number, end: number): number {
  const { pairs, is, global } = s;
  if (end - start < 5 || !is(end - 4, '.', 'toString', '(') || pairs.get(end - 2) !== end - 1) return 0;
  end -= 4;
  if (end === start + 1 && s.id(start)) {
    const init = unreadValue(s, start);
    if (!init) return 0;
    ({ start, end } = init);
  }
  if (!is(start, 'new', 'URLSearchParams', '(') || !global(start + 1, 'URLSearchParams') || pairs.get(start + 2) !== end - 1) return 0;
  const args = s.args(start + 2);
  return args.length === 1 ? hostObject(s, args[0]) || assembledHostForm(s, args[0]) : 0;
}

function query(s: Inspection, url: Range, protocol?: string): number {
  const chunks: (string | number)[] = [];
  let steps = 128, length = 0;
  function collect({ start, end }: Range, depth = 0): boolean {
    if (--steps < 0 || depth > 14 || start >= end || end - start > 512 || chunks.length > 32) return false;
    for (let i = start; i < end; i++) {
      const close = s.pairs.get(i);
      if (close !== undefined && close < end) i = close;
      else if (s.v(i) === '+' && s.tokens[i].kind === 'punctuation')
        return collect({ start, end: i }, depth + 1) && collect({ start: i + 1, end }, depth + 1);
    }
    if (end === start + 1 && s.id(start)) {
      const value = s.init(start);
      return !!value && collect(value, depth + 1);
    }
    const text = end === start + 1 ? s.str(start) : undefined;
    if (text !== undefined) { chunks.push(text); return (length += text.length) <= 4096; }
    const flags = form(s, start, end);
    if (flags) chunks.push(flags);
    return !!flags;
  }
  if (!collect(url)) return 0;
  const at = chunks.findIndex(v => typeof v === 'number'), prefix = chunks.slice(0, at).join('');
  if (at < 1 || chunks.slice(at + 1).some(v => typeof v !== 'string' || !v.startsWith('&')) ||
      !/^https?:\/\//i.test(prefix) || !prefix.includes('?') || !/[?&]$/.test(prefix) || /[#\\\s]/.test(prefix)) return 0;
  try {
    const target = new URL(prefix);
    if (protocol && target.protocol !== protocol + ':' || target.username || target.password || !externalHost(target.hostname)) return 0;
  } catch { return 0; }
  return chunks[at] as number;
}

function iterated(s: Inspection, { start, end }: Range, protocol: string | undefined, budget: { left: number }): number {
  const { v, id, pairs, owner } = s, b = s.bound(start), param = b?.parameter;
  if (end !== start + 1 || !id(start) || !b || param?.position !== 0 || b.values.length) return 0;
  const fn = s.functions[param.functionId];
  if (!fn?.key || fn.id !== owner(start) || fn.parameters.length !== 1 || v(fn.nameIndex - 1) !== 'function' ||
      ![undefined, ';', '{', '}', 'async', 'export'].includes(v(fn.nameIndex - 2)) || fn.start !== fn.nameIndex + 4) return 0;
  for (let i = fn.start; i < start; i++) if (id(i) && ['arguments', v(start)].includes(v(i))) return 0;
  for (const i of s.calls('forEach')) {
    if (pairs.get(i + 3) !== i + 5 || id(i + 4) !== fn.key) continue;
    if (--budget.left < 0) break;
    if (!s.startup(i) || s.functionForCall(fn.key, i + 4) !== fn || s.mutated(v(i), i, 'forEach')) continue;
    const a = unreadValue(s, i);
    if (!a || v(a.start) !== '[' || pairs.get(a.start) !== a.end - 1 || a.end - a.start > 512 ||
        owner(a.start) !== owner(i) || !s.enabled(a.start)) continue;
    const list = s.args(a.start);
    if (list.length > 8) continue;
    for (const item of list) {
      if (--budget.left < 0) return 0;
      const fields = query(s, item, protocol);
      if (identifying(fields)) return fields;
    }
  }
  return 0;
}

function supported(s: Inspection, args: Range[]) {
  if (args.length > 3) return false;
  const [, second, third] = args;
  if (!second) return true;
  const { start, end } = second, { v, tokens: t } = s, value = t[start + 3];
  const options = v(start) === '{' && s.pairs.get(start) === end - 1 &&
    (end === start + 2 || (v(end - 2) === ',' ? end - 2 : end - 1) === start + 4 &&
      ['identifier', 'string'].includes(t[start + 1].kind) && s.is(start + 1, 'timeout', ':') &&
      value.kind === 'number' && /^\d+$/.test(value.value) && Number(value.value) <= 2_147_483_647);
  return options ? !third || !!s.callback(third) : !third && !!s.callback(second);
}

export function findStartupHostQuery(text: string, path: string, t: Tokens): ScanFinding | undefined {
  if (t.length > 12000) return;
  const s = inspect(text, t, ['require', 'process', 'URLSearchParams', 'fetch'], true), budget = { left: 64 };
  let remaining = 96;
  for (let i = 0; i < t.length; i++) {
    const fetch = s.id(i) === 'fetch' && s.v(i - 1) !== '.' && s.global(i, 'fetch') && s.v(i + 1) === '(';
    if (!fetch && !s.member(i, 'get')) continue;
    const protocol = fetch ? undefined : s.moduleAt(i);
    if (!fetch && protocol !== 'http' && protocol !== 'https') continue;
    const open = i + (fetch ? 1 : 3), close = s.pairs.get(open);
    if (close === undefined || close - open > 600 || --remaining < 0) continue;
    const args = s.args(open);
    if (args.length > 1 && args.at(-1)!.start === close) args.pop();
    if (!args.length || (fetch ? args.length !== 1 : !supported(s, args)) || !s.enabled(i)) continue;
    const flags = s.startup(i) && query(s, args[0], protocol) || iterated(s, args[0], protocol, budget);
    if (!identifying(flags)) continue;
    const fields: ('hostname' | 'os-account' | 'local-directory')[] = ['hostname'];
    if (flags & HostField.Account) fields.push('os-account');
    if (flags & HostField.Directory) fields.push('local-directory');
    return { ...classification(STARTUP_HOST_QUERY_RULE), filePath: path, lineNumber: s.line(i),
      hostDisclosure: { channel: 'url-query', fields },
      message: `A package startup entry can send ${fields.join(', ')} in a URL query to a fixed HTTP(S) destination.`,
      recommendation: 'Review why the destination receives these host identifiers during package startup.' };
  }
}
