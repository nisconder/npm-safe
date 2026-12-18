import type { Call, DownloadSyntax as Syntax, Range } from './download-syntax.js';

type Helper = { kind: 'download' | 'extract'; from: number; to: number } | { kind: 'launch'; from: number };
type Param = { parameter: number; kind?: 'stream' | 'entries' | 'entry' };
export interface PathValue { key: string; text?: string }

function silent(s: Syntax, options?: Range) {
  if (!options || s.v(options.start) !== '{' || s.pairs.get(options.start) !== options.end - 1) return false;
  const fields = new Map<string, Range | undefined>();
  for (const r of s.ranges(options.start + 1, options.end - 1)) {
    const i = r.start, key = s.id(i) ?? s.str(i);
    if (s.v(i) === '.') fields.clear();
    else if (key) fields.set(key, s.v(i + 1) === ':' ? { start: i + 2, end: r.end } : r.end === i + 1 ? r : undefined);
  }
  const d = fields.get('detached');
  return !!d && d.end === d.start + 1 && s.v(d.start) === 'true' && s.literal(fields.get('stdio')) === 'ignore';
}

export function effect(s: Syntax, { name, method, args }: Call): Helper | undefined {
  const mod = s.modules.get(name);
  if (mod === 'seven' && ['extractFull', 'extract'].includes(method ?? '')) return { kind: 'extract', from: 0, to: 1 };
  if ((mod === 'spawn' && !method || mod === 'process' && method === 'spawn') && silent(s, args[2]))
    return { kind: 'launch', from: 0 };
}

function parameter(s: Syntax, r: Range | undefined, env: ReadonlyMap<string, Param>, depth = 0): Param | undefined {
  if (!r || r.end <= r.start || r.end - r.start > 256 || depth > 8) return;
  const name = s.id(r.start);
  if (r.end === r.start + 1 && name) return s.ambiguousValues.has(name) ? undefined : env.get(name);
  const call = s.call(r.start);
  if (!call || call.close !== r.end - 1) return;
  const { method, args } = call, mod = s.modules.get(call.name), receiver = env.get(call.name);
  if (receiver?.kind === 'entries' && method === 'find') return { ...receiver, kind: 'entry' };
  if (mod !== 'fs' && mod !== 'path') return;
  const read = (arg: Range) => parameter(s, arg, env, depth + 1), base = read(args[0]);
  if (!base || base.kind) return;
  if (mod === 'fs') {
    if (method === 'createWriteStream') return { ...base, kind: 'stream' };
    if (method === 'readdirSync') return { ...base, kind: 'entries' };
  } else if (method === 'join' && args.slice(1).every(arg => {
    const entry = read(arg), part = s.literal(arg);
    return entry?.kind === 'entry' && entry.parameter === base.parameter || part && !/[\\/]/.test(part) && !['.', '..'].includes(part);
  })) return base;
}

function piped(s: Syntax, r: Range | undefined, env: Map<string, Param>) {
  if (!r) return;
  const i = s.v(r.start) === 'function' ? r.start + 1 : r.start, parens = s.v(i) === '(';
  if (parens ? s.pairs.get(i) !== i + 2 : !s.is(i + 1, '=', '>')) return;
  const name = s.id(parens ? i + 1 : i), next = i + (parens ? 3 : 1);
  const brace = s.is(next, '=', '>') ? next + 2 : next, end = s.pairs.get(brace);
  if (!name || s.v(brace) !== '{' || end === undefined || end >= r.end) return;
  const local = new Map(env), read = (a: Range) => parameter(s, a, local);
  local.delete(name);
  for (const call of s.callsIn({ start: brace + 1, end }, local, read, name)) {
    if (call.name !== name || call.method !== 'pipe') continue;
    const target = read(call.args[0]);
    if (target?.kind === 'stream') return target.parameter;
  }
}

/** Summaries refer to parameter positions, independent of local helper names. */
export function downloadHelpers(s: Syntax) {
  const summaries = new Map<string, Helper>();
  for (const fn of s.functions) {
    const env = new Map<string, Param>(fn.params.map((name, parameter) => [name, { parameter }]));
    const read = (r: Range) => parameter(s, r, env);
    const plain = (r: Range) => { const x = read(r); return x?.kind ? undefined : x?.parameter; };
    for (const call of s.callsIn(fn, env, read)) {
      const web = s.modules.get(call.name) === 'http' && ['get', 'request'].includes(call.method ?? '');
      const kind = web ? 'download' : effect(s, call)?.kind;
      if (!kind) continue;
      const from = plain(call.args[0]);
      if (from === undefined) continue;
      if (kind === 'launch') summaries.set(fn.name, { kind, from });
      else {
        const to = web ? piped(s, call.args[1], env) : plain(call.args[1]);
        if (to !== undefined) summaries.set(fn.name, { kind, from, to });
      }
    }
  }
  return summaries;
}

export function pathValue(s: Syntax, r: Range | undefined, env: ReadonlyMap<string, PathValue>, depth = 0): PathValue | undefined {
  if (!r || r.end <= r.start || r.end - r.start > 256 || depth > 8) return;
  const { start, end } = r, name = s.id(start), text = s.literal(r);
  if (end === start + 1 && name) return s.ambiguousValues.has(name) ? undefined : env.get(name);
  if (text !== undefined) return { key: 'literal:' + text, text };
  const call = s.call(start);
  if (call?.close === end - 1 && s.modules.get(call.name) === 'path' && ['join', 'resolve'].includes(call.method ?? '')) {
    const parts = call.args.map(arg => pathValue(s, arg, env, depth + 1)?.key);
    if (!parts.includes(undefined)) return { key: call.method + ':' + JSON.stringify(parts) };
  }
  if (end === start + 5 && s.is(start, 'process', '.', 'env', '.') && ['TEMP', 'TMP', 'TMPDIR'].includes(s.v(start + 4)))
    return { key: 'environment:' + s.v(start + 4) };
}
