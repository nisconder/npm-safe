import { requiredModuleAt, type SecretSyntax } from './secret-flow-syntax.js';
import { objectFields, singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { expressionEnd } from './network-flow-expression.js';

export type GlobalCheck = (index: number, name: string) => boolean;
export const enum HostField { Hostname = 1, Account = 2, Directory = 4 }

/** Built-in helpers must be unshadowed and not explicitly replaced in the inspected source. */
export function hostReferenceCheck(syntax: SecretSyntax, names: readonly string[]): GlobalCheck {
  const { tokens, pairs } = syntax;
  const check = globalReferenceCheck(tokens, pairs, names);
  const modified = new Set<string>();
  for (let i = 0; i < tokens.length; i++) {
    const name = tokens[i].value;
    if (tokens[i].kind !== 'identifier' || !names.includes(name) || name === 'module' || name === 'exports' || !check(i, name)) continue;
    if (tokens[i - 1]?.value === '.' && tokens[i - 2]?.value !== 'globalThis') continue;
    let after = i + 1;
    while ((tokens[after]?.value === '.' && tokens[after + 1]?.kind === 'identifier') || (tokens[after]?.value === '[' && pairs.has(after))) {
      after = tokens[after].value === '.' ? after + 2 : pairs.get(after)! + 1;
    }
    if (tokens[i - 1]?.value === 'delete' || (tokens[after]?.value === '=' && !['=', '>'].includes(tokens[after + 1]?.value)) ||
        (tokens[i - 1]?.value === '(' && ['defineProperty','defineProperties','assign','set'].includes(tokens[i - 2]?.value) &&
         ['Object','Reflect'].includes(tokens[i - 4]?.value))) modified.add(name);
  }
  return (index, name) => !modified.has(name) && check(index, name);
}

/** A local value with one assignment and no intervening use that could alter it. */
export function unreadValue(syntax: SecretSyntax, at: number): BindingRange | undefined {
  const name = syntax.tokens[at].value;
  const value = singleAssignedValue(syntax, name, at);
  if (!value) return;
  for (let i = value.end; i < at; i++) {
    if (syntax.tokens[i].kind === 'identifier' && syntax.tokens[i].value === name && syntax.tokens[i - 1]?.value !== '.') return;
  }
  return value;
}

function scalar(syntax: SecretSyntax, range: BindingRange, global: GlobalCheck, depth = 0): number {
  const { start, end } = range;
  const { tokens, pairs } = syntax;
  if (depth > 6 || tokens[start]?.kind !== 'identifier') return 0;
  if (end === start + 1) {
    const value = singleAssignedValue(syntax, tokens[start].value, start);
    return value ? scalar(syntax, value, global, depth + 1) : 0;
  }
  const method = tokens[start + 2]?.value;
  if (tokens[start + 1]?.value !== '.' || tokens[start + 3]?.value !== '(' || pairs.get(start + 3) !== start + 4) return 0;
  if (tokens[start].value === 'process' && global(start, 'process') && method === 'cwd' && end === start + 5) return HostField.Directory;
  if (requiredModuleAt(syntax, start, method, global) !== 'os') return 0;
  if (method === 'hostname' && end === start + 5) return HostField.Hostname;
  if (method === 'homedir' && end === start + 5) return HostField.Directory;
  return method === 'userInfo' && end === start + 7 && tokens[start + 5].value === '.' &&
    ['username', 'uid'].includes(tokens[start + 6].value) ? HostField.Account : 0;
}

/** Only plain, final object fields containing scalar host identifiers establish disclosure. */
export function hostObject(syntax: SecretSyntax, range: BindingRange | undefined, global: GlobalCheck, depth = 0): number {
  if (!range || depth > 6) return 0;
  const { start, end } = range;
  if (end === start + 1 && syntax.tokens[start].kind === 'identifier') {
    return hostObject(syntax, unreadValue(syntax, start), global, depth + 1);
  }
  if (syntax.tokens[start]?.value !== '{' || syntax.pairs.get(start) !== end - 1) return 0;
  const object = objectFields(syntax, range, 0, { remaining: 80 });
  if (!object || object.unknown || object.fields.has('toJSON') || object.fields.has('__proto__')) return 0;
  let fields = 0;
  for (const value of object.fields.values()) {
    if (value) fields |= scalar(syntax, value, global);
  }
  return fields;
}

/** Only a fresh object, consecutive own writes and at most one direct alias
 * are supported here. A read, escape or intervening statement breaks the proof. */
export function assembledHostForm(syntax: SecretSyntax, range: BindingRange, global: GlobalCheck): number {
  const { tokens, pairs, content, owner } = syntax;
  const at = range.start;
  if (range.end !== at + 1 || tokens[at]?.kind !== 'identifier') return 0;
  const initial = singleAssignedValue(syntax, tokens[at].value, at);
  if (!initial || owner(initial.start) !== owner(at)) return 0;
  const alias = initial.end === initial.start + 1 && tokens[initial.start].kind === 'identifier';
  const use = alias ? initial.start : at;
  const name = tokens[use].value;
  const object = alias ? singleAssignedValue(syntax, name, use) : initial;
  if (!object || object.end !== object.start + 2 || tokens[object.start].value !== '{' ||
      pairs.get(object.start) !== object.start + 1 || owner(object.start) !== owner(at) ||
      at - object.start > 512 || tokens[object.end]?.value !== ';') return 0;
  const values = new Map<string, number>();
  let i = object.end + 1;
  while (i < use && tokens[i].kind === 'identifier' && tokens[i].value === name) {
    if (syntax.binding(name, i) !== syntax.binding(name, use) || values.size >= 24) return 0;
    const key = tokens[i + 2];
    if (tokens[i + 1]?.value === '.' && key?.kind === 'identifier') i += 3;
    else if (tokens[i + 1]?.value === '[' && key?.kind === 'string' && pairs.get(i + 1) === i + 3) i += 4;
    else return 0;
    if (['__proto__', 'constructor', 'toJSON'].includes(key.value) || tokens[i]?.value !== '=' ||
        ['=', '>'].includes(tokens[i + 1]?.value)) return 0;
    const start = i + 1;
    const end = expressionEnd(tokens, start, pairs, content);
    if (!end || end <= start || end >= use || ![';', ','].includes(tokens[end]?.value)) return 0;
    for (let j = start; j < end; j++) {
      if (tokens[j].kind === 'identifier' && tokens[j].value === name && tokens[j - 1]?.value !== '.') return 0;
    }
    values.set(key.value, scalar(syntax, { start, end }, global));
    i = end + 1;
  }
  // Only allow the optional alias declaration and the form construction in the gap.
  if (tokens[i - 1]?.value !== ';') return 0;
  const declaration = (p: number) => ['const','let','var'].includes(tokens[p]?.value);
  if (alias) {
    if (i + 3 !== use || !declaration(i) || tokens[i + 1].value !== tokens[at].value || tokens[i + 2].value !== '=' ||
        ![',',';'].includes(tokens[use + 1]?.value)) return 0;
    i = use + 2;
  }
  if (declaration(i)) i++;
  if (tokens[i]?.kind === 'identifier' && tokens[i + 1]?.value === '=') i += 2;
  if (i !== at - 3) return 0;
  let fields = 0;
  for (const field of values.values()) fields |= field;
  return fields;
}

/** Express can serialize a plain object, or a handler can explicitly stringify it with literal padding. */
export function responseHostFields(syntax: SecretSyntax, range: BindingRange, global: GlobalCheck, depth = 0): number {
  const { start, end } = range;
  const { tokens, pairs } = syntax;
  if (depth > 8 || start >= end || end - start > 512) return 0;
  if (tokens[start].kind === 'string' && tokens[start + 1]?.value === '+') {
    return responseHostFields(syntax, { start: start + 2, end }, global, depth + 1);
  }
  if (tokens[end - 1].kind === 'string' && tokens[end - 2]?.value === '+') {
    return responseHostFields(syntax, { start, end: end - 2 }, global, depth + 1);
  }
  if (tokens[start].value === 'JSON' && global(start, 'JSON') && tokens[start + 1]?.value === '.' &&
      tokens[start + 2]?.value === 'stringify' && tokens[start + 3]?.value === '(' && pairs.get(start + 3) === end - 1) {
    const args = topLevelRanges(tokens, pairs, start + 4, end - 1);
    const replacer = args[1], indent = args[2];
    if (args.length > 3 || (replacer && !(replacer.end === replacer.start + 1 && tokens[replacer.start].value === 'null')) ||
        (indent && !(indent.end === indent.start + 1 && ['number', 'string'].includes(tokens[indent.start].kind)))) return 0;
    return hostObject(syntax, args[0], global);
  }
  // Concatenating an object directly only produces its string tag.
  return depth ? 0 : hostObject(syntax, range, global);
}
