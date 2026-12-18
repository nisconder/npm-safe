import { candidate } from './content-rule.js';
import { downloadSyntax, type DownloadSyntax as Syntax, type Range } from './download-syntax.js';
import { secretSyntax, type SecretBinding } from './secret-flow-syntax.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { Tokens } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const hasServicePersistenceCandidate = candidate('systemctl', 'base64', 'ExecStart=');
const encoded = /^[A-Za-z0-9+/]{8,}={0,2}$/;

/** Template placeholders stay literal and are only used for matching a declared name. */
function atom(s: Syntax, r?: Range) {
  if (!r || r.end !== r.start + 1) return;
  const t = s.tokens[r.start];
  if (t.kind === 'string') return t.value.includes('${') ? undefined : t.value;
  if (t.kind === 'opaque' && t.end - t.start <= 4096 && s.content[t.start] === '`' && s.content[t.end - 1] === '`')
    return s.content.slice(t.start + 1, t.end - 1);
}

function imports(s: Syntax, at: number, global: (i: number, name: string) => boolean) {
  const { v, pairs, id, str } = s, destruct = v(at) === '{', end = destruct ? pairs.get(at) : at;
  if (end === undefined || !s.is(end + 1, '=', 'require', '(') || !global(end + 2, 'require') ||
      pairs.get(end + 3) !== end + 5 || (s.tokens[end + 6] && ![';', 'const'].includes(v(end + 6)))) return [];
  const spec = str(end + 4)?.replace(/^node:/, ''), name = id(at);
  if (!destruct) return name && spec && ['path', 'fs', 'child_process'].includes(spec) &&
    s.modules.get(name) === (spec === 'child_process' ? 'process' : spec) ? [name] : [];
  const names: string[] = [];
  if (spec === 'child_process') for (const { start: i, end: stop } of s.ranges(at + 1, end)) {
    if (i === end) continue;
    const key = id(i), local = id(stop - 1);
    if (!key || !local || !(stop === i + 1 || stop === i + 3 && v(i + 1) === ':')) return [];
    if (['execSync', 'exec'].includes(key) && s.modules.get(local) === key) names.push(local);
  }
  return names;
}

function unitProgram(s: Syntax, data: Range) {
  const { start, end } = data, close = s.pairs.get(start);
  let parts = [data];
  if (s.v(start) === '[') {
    if (close !== end - 6 || !s.is(close + 1, '.', 'join') || s.str(close + 4) !== '\n') return;
    parts = s.ranges(start + 1, close);
  }
  for (const part of parts) {
    if (s.tokens[part.start]?.kind !== 'opaque') continue;
    const line = atom(s, part);
    const match = line && /(?:^|\n)\s*ExecStart=[ \t]*(?:[\w./-]+[ \t]+)?["']?\$\{([A-Za-z_$][\w$]*)\}["']?[ \t]*(?:\r?\n|$)/.exec(line);
    if (match) return match[1];
  }
}

function embedded(s: Syntax, data: Range, constants: Set<string>) {
  const call = s.call(data.start);
  if (call?.name !== 'Buffer' || call.method !== 'from' || call.args.length !== 2 || s.literal(call.args[1]) !== 'base64') return false;
  const [r] = call.args, at = call.close + 1;
  if (r.end !== r.start + 1 || !(encoded.test(s.str(r.start) ?? '') || s.id(r.start) && constants.has(s.v(r.start)))) return false;
  return at === data.end || s.is(at, '.', 'toString', '(') && s.pairs.get(at + 2) === data.end - 1 &&
    (at + 4 === data.end || at + 5 === data.end && ['utf8', 'utf-8'].includes(s.str(at + 3) ?? ''));
}

/** Require both writes and activation in one block. Never decode or launch the embedded program. */
export function findServicePersistence(content: string, filePath: string, tokens: Tokens): ScanFinding | undefined {
  const s = downloadSyntax(content, tokens), { v, is, pairs, id, modules } = s;
  if (tokens.some((_, i) => id(i) === 'Buffer' && !is(i + 1, '.', 'from'))) return;
  const scope = secretSyntax(content, tokens), global = globalReferenceCheck(tokens, pairs, ['require']);
  const approved = new Set<SecretBinding>(), constants = new Set<string>(), names = new Set<string>(), dirs = new Set<string>();
  const units = new Map<string, string>(), strings = new Map<string, string>();
  const imported = (name: string, i: number, method?: string) => {
    const b = scope.binding(name, i);
    return !!b && approved.has(b) && !scope.mutated(name, i, method);
  };
  const unit = (name?: string) => {
    if (!name || /^[\w.@-]+\.service$/.test(name)) return name;
    const key = /^\$\{([\w$]+)\}\.service$/.exec(name), value = key && strings.get(key[1]);
    if (value && /^[\w.@-]+$/.test(value)) return value + '.service';
  };
  const path = (r: Range) => {
    const call = s.call(r.start);
    if (call?.method !== 'join' || call.close !== r.end - 1 || call.args.length > 16 ||
        modules.get(call.name) !== 'path' || !imported(call.name, call.start, 'join')) return atom(s, r);
    return call.args.map(a => a.end === a.start + 1 && dirs.has(id(a.start) ?? '') ? 'systemd/user' : atom(s, a) ?? '?').join('/');
  };
  const block = () => ({ programs: new Set<string>(), entries: new Map<string, string>() }), blocks = [block()];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i], name = id(i);
    if (token.kind === 'punctuation' && ['{', '(', '['].includes(v(i))) {
      if (is(i - 1, 'try', '{')) blocks.push(block());
      else if (pairs.has(i)) i = pairs.get(i)!;
      else return;
      continue;
    }
    if (token.kind === 'punctuation' && v(i) === '}' && blocks.length > 1) blocks.pop();
    if (!name) continue;
    if (name === 'const') for (const local of imports(s, i + 1, global)) {
      const b = scope.binding(local, i);
      if (b?.values.length === (v(i + 1) === '{' ? 0 : 1)) approved.add(b);
    }
    if (v(i - 1) === 'const' && !s.ambiguousValues.has(name)) {
      const r = s.assignment(i)?.value;
      if (!r) continue;
      names.add(name);
      const text = s.literal(r);
      if (text) strings.set(name, text);
      const location = path(r), key = unit(location && /(?:^|\/)systemd\/user\/([^/]+)$/.exec(location)?.[1]);
      if (encoded.test(text ?? '')) constants.add(name);
      if (location && /(?:^|\/)systemd\/user$/.test(location)) dirs.add(name);
      if (key) units.set(name, key);
    }
    const mod = modules.get(name);
    if (!mod || ![';', '{', '}'].includes(v(i - 1))) continue;
    const call = s.call(i), { programs, entries } = blocks.at(-1)!;
    if (!call || !imported(name, i, call.method)) continue;
    const [dest, data] = call.args, target = dest && dest.end === dest.start + 1 && id(dest.start);
    if (mod === 'fs' && call.method === 'writeFileSync' && target && data && data.end - data.start <= 256) {
      if (!names.has(target)) continue;
      if (embedded(s, data, constants)) programs.add(target);
      else programs.delete(target);
      const key = units.get(target), program = key && unitProgram(s, data);
      if (key && program && programs.has(program)) entries.set(key, program);
      else if (key) entries.delete(key);
    }
    const method = mod === 'process' ? call.method : !call.method ? mod : undefined;
    if (method !== 'execSync' && method !== 'exec') continue;
    const command = atom(s, dest);
    const enable = command && /^(?:\/[\w/-]+\/)?systemctl\s+--user\s+enable\s+(?:--now\s+)?([^\s;&|]+)\s*$/.exec(command);
    const key = unit(enable?.[1]);
    if (!key || !programs.has(entries.get(key) ?? '')) continue;
    return {
      ruleId: 'content-install-user-service', ruleName: 'Install hook enables an embedded program as a user service',
      category: FindingCategory.InstallScript, severity: Severity.High, filePath,
      lineNumber: content.slice(0, token.start).split(/\r?\n/).length,
      message: 'A direct install entry contains calls to write base64-decoded data, reference its path in a service unit, and request enablement of that unit.',
      recommendation: 'Review the embedded program, service configuration and reason for automatic activation before installation.',
    };
  }
}
