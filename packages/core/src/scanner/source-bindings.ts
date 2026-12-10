/** Conservative lexical bindings for the browser globals inspected by content rules. */
import { bindingNames, topLevelRanges } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';

interface Scope { start: number; end: number; parent: number; isFunction: boolean }
interface Interval { start: number; end: number }
// Each tracked global occupies one bit of the per-token mask.
const GLOBAL_NAMES = ['fetch', 'window', 'globalThis', 'XMLHttpRequest', 'Response', 'require'] as const;
type ReferenceCheck = (index: number, name: string) => boolean;
const defaultChecks = new WeakMap<ReadonlyMap<number, number>, {
  readonly tokens: readonly SourceToken[];
  readonly check: ReferenceCheck;
}>();

/** Track up to eight selected names in the per-token scope mask. */
export function globalReferenceCheck(tokens: readonly SourceToken[], pairs: ReadonlyMap<number, number>, globals: readonly string[] = GLOBAL_NAMES): ReferenceCheck {
  if (globals.length > 8) throw new RangeError('Too many names for the lexical scope mask.');
  if (globals === GLOBAL_NAMES) {
    const cached = defaultChecks.get(pairs);
    if (cached?.tokens === tokens) return cached.check;
  }
  const scopes: Scope[] = [{ start: 0, end: tokens.length, parent: -1, isFunction: true }];
  const scopeAt = new Uint32Array(tokens.length);
  const bodyScopes = new Map<number, number>();
  const stack = [0];
  for (let index = 0; index < tokens.length; index++) {
    while (stack.length > 1 && index > scopes[stack[stack.length - 1]].end) stack.pop();
    if (tokens[index].kind === 'punctuation' && tokens[index].value === '{' && pairs.has(index)) {
      scopes.push({ start: index, end: pairs.get(index)!, parent: stack[stack.length - 1], isFunction: false });
      stack.push(scopes.length - 1);
      bodyScopes.set(index, scopes.length - 1);
    }
    scopeAt[index] = stack[stack.length - 1];
  }
  const intervals = new Map<string, Interval[]>(globals.map(name => [name, []]));
  const bind = (names: readonly string[], scope: Interval) => {
    for (const name of names) intervals.get(name)?.push(scope);
  };
  const reverse = new Map([...pairs].map(([open, close]) => [close, open]));
  const expressionEnds = new Uint32Array(tokens.length + 1);
  expressionEnds[tokens.length] = tokens.length;
  for (let index = tokens.length - 1; index >= 0; index--) {
    const delimiter = tokens[index].kind === 'punctuation' && [',', ';', ')', ']', '}'].includes(tokens[index].value);
    const close = pairs.get(index);
    const declaration = tokens[index].kind === 'identifier' && ['const', 'let', 'var'].includes(tokens[index].value) && tokens[index - 1]?.value !== '.';
    const next = (close ?? index) + 1;
    // A completed call followed by a fresh identifier cannot continue that
    // expression (apart from word operators and TypeScript assertions).
    const nextStatement = close !== undefined && tokens[close].value === ')' && tokens[next]?.kind === 'identifier' &&
      !['in', 'instanceof', 'as', 'satisfies'].includes(tokens[next].value);
    expressionEnds[index] = delimiter || declaration ? index : nextStatement ? next : expressionEnds[next];
  }
  const bodyRange = (start: number): Interval => {
    const closing = pairs.get(start);
    if (tokens[start]?.value === '{' && closing !== undefined) {
      const scope = bodyScopes.get(start);
      if (scope !== undefined) scopes[scope].isFunction = true;
      return { start, end: closing };
    }
    return { start, end: (expressionEnds[start] ?? tokens.length) - 1 };
  };
  // Function/catch parameters are confined to their body, including arrow expressions.
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index].kind !== 'identifier') continue;
    if (tokens[index].value === 'function' || tokens[index].value === 'catch') {
      let parameter = index + 1;
      if (tokens[parameter]?.value === '*') parameter++;
      const name = tokens[parameter]?.kind === 'identifier' ? tokens[parameter++] : undefined;
      const close = pairs.get(parameter);
      if (tokens[parameter]?.value !== '(' || close === undefined) continue;
      const body = bodyRange(close + 1);
      for (const range of topLevelRanges(tokens, pairs, parameter + 1, close)) bind(bindingNames(tokens, pairs, range.start, range.end), body);
      if (name) {
        const expression = ['=', ':', '(', ',', 'return'].includes(tokens[index - 1]?.value);
        bind([name.value], expression ? body : scopes[scopeAt[index]]);
      }
    }
  }
  for (let index = 0; index < tokens.length - 2; index++) {
    if (tokens[index + 1].value !== '=' || tokens[index + 2].value !== '>') continue;
    const body = bodyRange(index + 3);
    if (tokens[index].value === ')') {
      const open = reverse.get(index);
      if (open !== undefined) for (const range of topLevelRanges(tokens, pairs, open + 1, index)) bind(bindingNames(tokens, pairs, range.start, range.end), body);
    } else if (tokens[index].kind === 'identifier') bind([tokens[index].value], body);
  }
  // Object/class methods have parameter lists without a function keyword.
  for (let index = 1; index < tokens.length; index++) {
    if (tokens[index].kind !== 'punctuation' || tokens[index].value !== '(') continue;
    const close = pairs.get(index);
    const previous = tokens[index - 1];
    if (close === undefined || tokens[close + 1]?.value !== '{') continue;
    if (!['identifier', 'string'].includes(previous.kind) && previous.value !== ']') continue;
    if (['if', 'while', 'for', 'with', 'switch', 'catch', 'function'].includes(previous.value)) continue;
    const body = bodyRange(close + 1);
    for (const range of topLevelRanges(tokens, pairs, index + 1, close)) bind(bindingNames(tokens, pairs, range.start, range.end), body);
  }
  // Declarations use lexical blocks; var binds the nearest recognized function body.
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (token.kind !== 'identifier') continue;
    let scope = scopeAt[index];
    if (['const', 'let', 'var'].includes(token.value)) {
      if (token.value === 'var') while (!scopes[scope].isFunction && scopes[scope].parent >= 0) scope = scopes[scope].parent;
      let interval: Interval = scopes[scope];
      const loop = tokens[index - 2]?.value === 'for' || (tokens[index - 2]?.value === 'await' && tokens[index - 3]?.value === 'for');
      if (loop && tokens[index - 1]?.value === '(' && token.value !== 'var') {
        const head = pairs.get(index - 1);
        if (head !== undefined) {
          const body = head + 1;
          interval = { start: index, end: tokens[body]?.value === '{' ? pairs.get(body) ?? head : expressionEnds[body] - 1 };
        }
      }
      // Inspect the binding pattern and jump over its initializer. Repeated ASI
      // declarations must not each traverse the remaining file looking for ';'.
      let first = index + 1;
      while (first < tokens.length) {
        const after = (pairs.get(first) ?? first) + 1;
        bind(bindingNames(tokens, pairs, first, after), interval);
        const end = tokens[after]?.value === '=' ? expressionEnds[after + 1] : after;
        if (tokens[end]?.value !== ',') break;
        first = end + 1;
      }
    } else if (token.value === 'class' && tokens[index + 1]?.kind === 'identifier') {
      const name = tokens[index + 1].value;
      if (!intervals.has(name)) continue;
      if (['=', ':', '(', ',', '[', '?', '>', '<', '!', '~', '+', '-', '*', '/', '%', '&', '|', '^',
        'return', 'throw', 'void', 'typeof', 'delete', 'await', 'yield', 'new', 'in', 'instanceof', 'case'].includes(tokens[index - 1]?.value)) {
        // A named class expression binds its name inside its own class only.
        let body = index + 2;
        if (tokens[body]?.value === 'extends') {
          for (let steps = 0; steps < 256 && body < tokens.length && !['{', '}', ';'].includes(tokens[body].value); steps++) {
            body = (pairs.get(body) ?? body) + 1;
          }
        }
        const end = pairs.get(body);
        if (tokens[body]?.value === '{' && end !== undefined) bind([name], { start: index + 1, end });
      } else bind([name], scopes[scope]);
    } else if (token.value === 'import' && !['(', '.'].includes(tokens[index + 1]?.value)) {
      for (let cursor = index + 1; cursor < tokens.length; cursor++) {
        const imported = tokens[cursor];
        if (imported.kind === 'string' || imported.value === ';' || imported.value === 'from') break;
        if (imported.kind === 'identifier' && imported.value !== 'as' && tokens[cursor + 1]?.value !== 'as') bind([imported.value], scopes[scope]);
      }
    }
  }
  const masks = new Uint8Array(tokens.length);
  globals.forEach((name, bit) => {
    if (!intervals.get(name)!.length) return;
    const differences = new Int32Array(tokens.length + 1);
    for (const interval of intervals.get(name)!) {
      differences[interval.start]++;
      differences[Math.min(interval.end + 1, tokens.length)]--;
    }
    let active = 0;
    for (let index = 0; index < tokens.length; index++) {
      active += differences[index];
      if (active > 0) masks[index] |= 1 << bit;
    }
  });
  const check: ReferenceCheck = (index, name) => {
    const bit = globals.indexOf(name);
    return bit < 0 || !(masks[index] & (1 << bit));
  };
  if (globals === GLOBAL_NAMES) defaultChecks.set(pairs, { tokens, check });
  return check;
}
