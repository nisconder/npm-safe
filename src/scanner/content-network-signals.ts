import { topLevelRanges, view, type BindingRange as Range } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { tokenizeSource, type Tokens } from './source-tokens.js';
import { delimiterPairs, expressionEnd, expressions, methods, processModule, type FlowTag } from './network-flow-expression.js';

export interface NetworkExecutionSignal { readonly start: number; readonly end: number; readonly kind: 'remote-response-command' }
export interface ProcessCommandCall {
  readonly firstToken: number; readonly start: number; readonly end: number; readonly method: string;
  readonly args: readonly Range[]; readonly value: (r: Range) => FlowTag | undefined;
  readonly constant: (r: Range) => string | undefined;
}
const controls = ['if', 'while', 'for', 'switch', 'with'];
function frame(fn: boolean, end = Infinity) {
  return { fn, end, tags: new Map<string, FlowTag>(), literals: new Map<string, string | undefined>() };
}

/** Track bound child-process methods and literal arguments without interpreting commands. */
export function findProcessCommand<T>(content: string, tokens: Tokens, inspect: (call: ProcessCommandCall) => T | undefined) {
  if (!tokens.some(t => t.kind === 'string' && processModule.test(t.value)) ||
      !tokens.some(t => ['identifier', 'string'].includes(t.kind) && methods.has(t.value))) return;
  const s = view(tokens, delimiterPairs(tokens)), { v, id, str, is, pairs, names, ranges } = s;
  const reverse = new Map([...pairs].map(([a, b]) => [b, a]));
  const endAt = (start: number) => expressionEnd(tokens, start, pairs, content);
  const write = (i: number) => v(i) === '=' && !['=', '>'].includes(v(i + 1));
  const arrow = (i: number) => is(i - 2, '=', '>');
  const fnBody = (i: number) => {
    const open = reverse.get(i - 1);
    return arrow(i) || v(i - 1) === ')' && open !== undefined && ![...controls, 'catch'].includes(v(open - 1));
  };
  const params = (i: number, concise: boolean) => {
    const last = i - (arrow(i) ? 3 : 1), first = reverse.get(last);
    if (arrow(i) && id(last)) return [v(last)];
    if (v(last) !== ')' || first === undefined || !concise &&
        (last - first > 256 || id(first - 1) && controls.includes(v(first - 1)))) return [];
    return ranges(first + 1, last).flatMap(names);
  };
  const stack: ReturnType<typeof frame>[] = [], arrows = new Map<string, number>();
  let i = 0;
  const set = (scope: typeof stack[number], name: string, tag: FlowTag = 'blocked', literal?: string) => {
    scope.tags.set(name, tag);
    scope.literals.set(name, literal);
  };
  const enter = (at: number, fn: boolean, end = Infinity) => {
    const scope = frame(fn, end);
    stack.push(scope);
    if (at >= 0) for (const name of params(at, end !== Infinity)) {
      set(scope, name);
      // Parameters stay shadowed even when the body assigns them again.
      if (end !== Infinity) arrows.set(name, Math.max(arrows.get(name) ?? 0, end));
    }
    if (!fn || end !== Infinity) return;
    const stop = pairs.get(at) ?? tokens.length;
    for (let j = at + 1; j < stop; j++) {
      if (v(j) === '{' && fnBody(j)) j = pairs.get(j) ?? stop;
      else if (id(j) === 'var') for (const name of names({ start: j + 1, end: endAt(j + 1) ?? j + 2 })) set(scope, name);
    }
  };
  function lookup(name: string, key: 'tags' | 'literals') {
    for (let d = 1; d <= Math.min(stack.length, 32); d++) if (stack.at(-d)![key].has(name)) return stack.at(-d);
  }
  const masked = (name: string) => i < (arrows.get(name) ?? 0);
  const binding = (name: string) => masked(name) ? 'blocked' : lookup(name, 'tags')?.tags.get(name);
  const literal = (name: string) => masked(name) ? undefined : lookup(name, 'literals')?.literals.get(name);
  const { value, constant } = expressions(s, globalReferenceCheck(tokens, pairs), binding, literal);
  // Writes in a function definition cannot change an enclosing binding during this traversal.
  const target = (name: string) => {
    const local = stack.findLast(scope => scope.tags.has(name) || scope.fn)!;
    return local.tags.has(name) ? local : stack.at(-1)!;
  };
  const method = (tags: Map<string, FlowTag>, j: number, alias: string) => {
    const local = id(v(j + 1) === alias ? j + 2 : j);
    if (local && id(j) && methods.has(v(j))) tags.set(local, v(j) as FlowTag);
  };
  enter(-1, true);
  for (; i < tokens.length; i++) {
    while (i >= stack.at(-1)!.end) stack.pop();
    const name = v(i), next = i + 1, prev = v(i - 1);
    if (i >= 3 && arrow(i) && name !== '{') enter(i, true, endAt(i) ?? tokens.length);
    const scope = stack.at(-1)!;
    if (tokens[i].kind === 'punctuation' && name === '{') { enter(i, fnBody(i)); continue; }
    if (tokens[i].kind === 'punctuation' && name === '}') { if (stack.length > 1) stack.pop(); continue; }
    const computed = str(i) !== undefined && prev === '[' && v(next) === ']';
    if (!id(i) && !computed) continue;
    if (name === 'import') {
      let end = next;
      while (end < Math.min(tokens.length, i + 64) && str(end) === undefined && v(end) !== ';') end++;
      if (!processModule.test(str(end) ?? '')) continue;
      if (id(next)) scope.tags.set(v(next), 'module');
      for (let j = next; j < end; j++) {
        if (is(j - 1, '*', 'as') && id(j + 1)) scope.tags.set(v(j + 1), 'module');
        method(scope.tags, j, 'as');
      }
      continue;
    }
    if (name === 'function' && id(next)) set(scope, v(next));
    if (['const', 'let', 'var'].includes(name)) {
      const dest = name === 'var' ? stack.findLast(f => f.fn)! : scope, close = pairs.get(next);
      if (v(next) === '{' && close !== undefined) {
        for (const key of names({ start: next, end: close + 1 })) set(dest, key);
        const end = v(close + 1) === '=' ? endAt(close + 2) : undefined;
        if (end !== undefined && value(close + 2, end) === 'module')
          for (const r of ranges(next + 1, close)) method(dest.tags, r.start, ':');
      } else if (id(next)) set(dest, v(next));
    }
    if (id(i) && binding(name) === 'module') {
      const at = v(next) === '.' ? next + 2 : v(next) === '[' ? (pairs.get(next) ?? next) + 1 : -1;
      if (at >= 0 && write(at)) { set(target(name), name); continue; }
    }
    if (write(next)) {
      if (prev === '.') {
        if (id(i - 2) && binding(v(i - 2)) === 'module') target(v(i - 2)).tags.set(v(i - 2), 'blocked');
        continue;
      }
      if (is(i - 2, '.', '#')) continue;
      const start = i + 2, end = endAt(start), dest = target(name);
      if (end === undefined) set(dest, name);
      else set(dest, name, value(start, end), constant({ start, end }));
    }
    const open = i + (computed ? 2 : 1), close = pairs.get(open);
    if (v(open) !== '(' || close === undefined || close - i > 256) continue;
    let tag = binding(name), start = i;
    if (computed || prev === '.' || prev === '?') {
      if (!computed && prev !== '.' || !methods.has(name)) continue;
      const receiver = i - 2;
      start = v(receiver) === ')' ? (reverse.get(receiver) ?? receiver) - 1 : receiver;
      if (start < 0 || ['.', '?'].includes(v(start - 1)) || value(start, i - 1) !== 'module') continue;
      tag = name as FlowTag;
    }
    if (!tag || !methods.has(tag)) continue;
    const result = inspect({ method: tag, args: ranges(open + 1, close), firstToken: start,
      start: tokens[start].start, end: tokens[close].end, value: r => value(r.start, r.end), constant });
    if (result !== undefined) return result;
  }
}

/** Only direct response text and shell -c argument flow are considered here. */
export function findNetworkExecution(content: string, tokens: Tokens = tokenizeSource(content)): NetworkExecutionSignal | undefined {
  const pairs = delimiterPairs(tokens);
  return findProcessCommand<NetworkExecutionSignal>(content, tokens, ({ method, args: [cmd, list], value, start, end }) => {
    const result = { start, end, kind: 'remote-response-command' as const };
    if (method === 'exec' || method === 'execSync') return value(cmd) === 'body' ? result : undefined;
    const token = tokens[cmd.start];
    if (!list || cmd.end !== cmd.start + 1 || token.kind !== 'string' || !/(?:^|[\\/])(?:sh|bash|zsh|dash)$/.test(token.value)
        || tokens[list.start]?.value !== '[' || pairs.get(list.start) !== list.end - 1) return;
    const [flag, input] = topLevelRanges(tokens, pairs, list.start + 1, list.end - 1);
    if (input && tokens[flag.start]?.kind === 'string' && tokens[flag.start].value === '-c' && value(input) === 'body')
      return result;
  });
}
