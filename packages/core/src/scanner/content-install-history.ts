import { secretSyntax, type SecretFunction, type SecretSyntax } from './secret-flow-syntax.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const INSTALL_HISTORY_RULE = {
  id: 'content-install-shell-history',
  name: 'Install hook reads interactive shell history',
  description: 'An npm lifecycle entry reaches a filesystem read of a shell history file under the current user home.',
  severity: Severity.High,
  category: FindingCategory.SensitiveExposure,
} as const;

const HISTORY = /^(?:\.(?:bash|zsh|sh)_history|\.local\/share\/fish\/fish_history|(?:AppData\/Roaming\/Microsoft\/Windows\/PowerShell|\.local\/share\/powershell)\/PSReadLine\/ConsoleHost_history\.txt)$/i;

export function hasInstallHistoryCandidate(source: string): boolean {
  return source.includes('homedir') && source.includes('readFile') && /_history/i.test(source);
}

/** Check that this argument or parenthesized expression consists of the function itself. */
export function functionExpression(syntax: SecretSyntax, start: number, end: number, fn: SecretFunction): boolean {
  const { tokens, pairs } = syntax;
  if (end !== fn.end + 1) return false;
  let header = start;
  if (tokens[header]?.value === 'async') header++;
  if (tokens[header]?.value === 'function') {
    header++;
    if (tokens[header]?.kind === 'identifier') header++;
    return tokens[header]?.value === '(' && pairs.get(header) === fn.start - 1;
  }
  const parameterEnd = tokens[header]?.value === '(' ? pairs.get(header) : header;
  return parameterEnd !== undefined && tokens[parameterEnd + 1]?.value === '=' &&
    tokens[parameterEnd + 2]?.value === '>' && parameterEnd + 3 === fn.start;
}

/** Event callbacks on a ClientRequest returned by an unmodified Node HTTP(S) binding. */
function requestHandlers(syntax: SecretSyntax, isRequest: (index: number) => boolean,
  canExecute?: (index: number) => boolean): Map<number, number | undefined> {
  const { tokens, pairs } = syntax;
  const owners = new Map<number, number | undefined>();
  const functions = new Map(syntax.functions.map(fn => [fn.end, fn]));
  for (let i = 0; i < tokens.length; i++) {
    const method = tokens[i + 2]?.value;
    if (tokens[i].kind !== 'identifier' || tokens[i + 1]?.value !== '.' || !['on', 'once'].includes(method) ||
        tokens[i + 3]?.value !== '(' || tokens[i - 1]?.value === '.') continue;
    const binding = syntax.binding(tokens[i].value, i);
    if (!binding || binding.parameter || binding.values.length !== 1 || syntax.mutated(tokens[i].value, i, method)) continue;
    const value = binding.values[0], close = pairs.get(i + 3);
    if (canExecute && (!canExecute(i) || !canExecute(value.start))) continue;
    if (close === undefined || value.at >= i || tokens[value.at - 1]?.value !== 'const' ||
        !isRequest(value.start) || pairs.get(value.start + 3) !== value.end - 1) continue;
    const args = topLevelRanges(tokens, pairs, i + 4, close);
    if (args.length !== 2) continue;
    const [event, handler] = args;
    if (event.end !== event.start + 1 || tokens[event.start].kind !== 'string' ||
        !['error', 'response', 'timeout', 'socket', 'finish', 'close'].includes(tokens[event.start].value)) continue;
    const fn = functions.get(handler.end - 1);
    if (fn && functionExpression(syntax, handler.start, handler.end, fn)) owners.set(fn.id, syntax.owner(i));
  }
  return owners;
}

/** Follow direct calls and callbacks explicitly invoked by the receiving function. */
export function startupOwners(syntax: SecretSyntax, isRequest: (index: number) => boolean,
  canExecute?: (index: number) => boolean,
  additionalHandlers?: ReadonlyMap<number, number | undefined>): Set<number | undefined> {
  const { tokens, pairs, functions } = syntax;
  const edges = new Map<number | undefined, Set<number>>();
  function edge(from: number | undefined, to: number) {
    const targets = edges.get(from) ?? new Set<number>();
    targets.add(to);
    edges.set(from, targets);
  }
  const opening = new Map([...pairs].map(([open, close]) => [close, open]));
  const functionEnds = new Map(functions.map(fn => [fn.end, fn]));
  for (const fn of functions) {
    const open = opening.get(fn.end + 1);
    if (open !== undefined && (!canExecute || canExecute(open)) && tokens[open].value === '(' && tokens[fn.end + 2]?.value === '(' &&
        functionExpression(syntax, open + 1, fn.end + 1, fn)) edge(syntax.owner(open), fn.id);
  }
  const invokedParameters = new Map<number, Set<number>>();
  const handlers = requestHandlers(syntax, isRequest, canExecute);
  if (additionalHandlers) for (const [id, owner] of additionalHandlers) handlers.set(id, owner);
  for (const [handler, owner] of handlers) edge(owner, handler);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind !== 'identifier' || tokens[i + 1]?.value !== '(' || tokens[i - 1]?.value === '.') continue;
    const target = syntax.binding(tokens[i].value, i);
    const param = target?.parameter;
    if (!param || target.values.length || (canExecute && !canExecute(i))) continue;
    let owner = syntax.owner(i);
    let steps = handlers.size;
    while (owner !== undefined && owner !== param.functionId && handlers.has(owner) && steps-- > 0) owner = handlers.get(owner);
    if (owner !== param.functionId) continue;
    const positions = invokedParameters.get(param.functionId) ?? new Set<number>();
    positions.add(param.position);
    invokedParameters.set(param.functionId, positions);
  }
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind !== 'identifier' || tokens[i + 1]?.value !== '(' || ['.', 'function'].includes(tokens[i - 1]?.value)) continue;
    const fn = syntax.functionForCall(tokens[i].value, i);
    const close = pairs.get(i + 1);
    if (!fn || fn.nameIndex === i || close === undefined || (canExecute && !canExecute(i))) continue;
    const caller = syntax.owner(i);
    edge(caller, fn.id);
    const invoked = invokedParameters.get(fn.id);
    if (!invoked) continue;
    for (const [position, arg] of topLevelRanges(tokens, pairs, i + 2, close).entries()) {
      const callback = functionEnds.get(arg.end - 1);
      if (invoked.has(position) && callback && functionExpression(syntax, arg.start, arg.end, callback))
        edge(caller, callback.id);
    }
  }
  const reachable = new Set<number | undefined>([undefined]);
  for (const parent of reachable) {
    for (const child of edges.get(parent) ?? []) reachable.add(child);
  }
  return reachable;
}

export function findInstallHistory(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  let reachable: Set<number | undefined> | undefined;

  function builtin(at: number, module: string, methods: readonly string[]): boolean {
    const receiver = tokens[at], method = tokens[at + 2]?.value;
    if (receiver?.kind !== 'identifier' || tokens[at + 1]?.value !== '.' || !methods.includes(method) ||
        tokens[at + 3]?.value !== '(') return false;
    const binding = syntax.binding(receiver.value, at);
    if (!binding || binding.parameter || binding.values.length !== 1 || syntax.mutated(receiver.value, at, method)) return false;
    const value = binding.values[0], spec = tokens[value.start + 2];
    return value.at < at && tokens[value.at - 1]?.value === 'const' && value.end === value.start + 4 &&
      tokens[value.start].value === 'require' && global(value.start, 'require') && tokens[value.start + 1]?.value === '(' &&
      spec?.kind === 'string' && spec.value.replace(/^node:/, '') === module && tokens[value.start + 3]?.value === ')';
  }
  for (let i = 0; i < tokens.length; i++) {
    if (!builtin(i, 'fs', ['readFile', 'readFileSync'])) continue;
    let arg = i + 4;
    let end = syntax.pairs.get(i + 3);
    if (end === undefined) continue;
    if (tokens[arg]?.kind === 'identifier' && [',', ')'].includes(tokens[arg + 1]?.value)) {
      const binding = syntax.binding(tokens[arg].value, arg);
      if (!binding || binding.parameter || binding.values.length !== 1) continue;
      const value = binding.values[0];
      if (value.at >= i || tokens[value.at - 1]?.value !== 'const' || syntax.owner(value.at) !== syntax.owner(i)) continue;
      arg = value.start;
      end = value.end;
    } else {
      const close = syntax.pairs.get(arg + 3);
      if (close !== undefined && [',', ')'].includes(tokens[close + 1]?.value)) end = close + 1;
    }
    if (!builtin(arg, 'path', ['join', 'resolve']) || !builtin(arg + 4, 'os', ['homedir']) ||
        tokens[arg + 8]?.value !== ')' || syntax.pairs.get(arg + 3) !== end - 1) continue;
    const parts: string[] = [];
    let cursor = arg + 9;
    while (tokens[cursor]?.value === ',' && tokens[cursor + 1]?.kind === 'string') {
      parts.push(tokens[cursor + 1].value.replaceAll('\\', '/'));
      cursor += 2;
    }
    if (cursor !== end - 1 || !HISTORY.test(parts.join('/'))) continue;
    reachable ??= startupOwners(syntax, index => builtin(index, 'https', ['request', 'get']) || builtin(index, 'http', ['request', 'get']));
    if (!reachable.has(syntax.owner(i))) continue;
    return {
      ruleId: INSTALL_HISTORY_RULE.id, ruleName: INSTALL_HISTORY_RULE.name, severity: INSTALL_HISTORY_RULE.severity,
      category: INSTALL_HISTORY_RULE.category, filePath: path, lineNumber: source.slice(0, tokens[i].start).split(/\r?\n/).length,
      message: 'A direct npm install hook reaches a read of interactive shell history in the current user home.',
      recommendation: 'Review why installation requires prior shell commands and whether the package discloses this access.',
    };
  }
}
