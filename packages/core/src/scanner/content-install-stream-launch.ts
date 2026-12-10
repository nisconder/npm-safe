import { functionExpression, startupOwners } from './content-install-history.js';
import { findProcessCommand } from './content-network-signals.js';
import { requiredModuleAt, secretSyntax } from './secret-flow-syntax.js';
import { assignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const INSTALL_STREAM_LAUNCH_RULE = {
  id: 'content-install-stream-launch',
  name: 'Install hook launches the file it just downloaded',
  description: 'An installer pipes an HTTP response into a file and starts that file directly from its finish handler.',
  severity: Severity.High, category: FindingCategory.BinaryDownload,
} as const;

export function hasInstallStreamLaunchCandidate(source: string): boolean {
  return ['require', 'get', 'createWriteStream', 'pipe', 'finish'].every(part => source.includes(part)) &&
    /exec|spawn/.test(source);
}

/** Match only a directly observed response, writable stream, finish handler and executable path. */
export function findInstallStreamLaunch(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const { pairs } = syntax;
  const global = globalReferenceCheck(tokens, pairs, ['require', '__dirname']);
  const functions = new Map(syntax.functions.map(fn => [fn.end, fn]));
  const after = (end: number) => tokens[end]?.value === ';' ? end + 1 : end;

  function callback(range: BindingRange) {
    const fn = functions.get(range.end - 1);
    if (fn && tokens[fn.start]?.value === '{' && functionExpression(syntax, range.start, range.end, fn)) return fn;
  }

  function member(at: number) {
    const receiver = tokens[at], method = tokens[at + 2], close = pairs.get(at + 3);
    if (receiver?.kind !== 'identifier' || tokens[at - 1]?.value === '.' || tokens[at + 1]?.value !== '.' ||
        method?.kind !== 'identifier' || tokens[at + 3]?.value !== '(' || close === undefined ||
        close - at > 1024 || syntax.mutated(receiver.value, at, method.value)) return;
    return { name: receiver.value, method: method.value, end: close + 1,
      args: topLevelRanges(tokens, pairs, at + 4, close).filter(arg => arg.start < arg.end) };
  }

  function resolve(range: BindingRange | undefined): BindingRange | undefined {
    for (let depth = 0; range && depth < 8; depth++) {
      if (range.end !== range.start + 1 || tokens[range.start].kind !== 'identifier') return range;
      const { start } = range;
      const name = tokens[start].value;
      if (syntax.binding(name, start)?.values.length !== 1) return;
      range = assignedValue(syntax, name, start);
    }
  }

  // Two independent expressions must denote the same file, including its directory.
  // A bare executable name may resolve through PATH. Shell syntax is deliberately excluded.
  function filePath(arg: BindingRange | undefined, shell = false): string | undefined {
    const value = resolve(arg);
    if (!value || value.end !== value.start + 1) return;
    const token = tokens[value.start];
    if (token.end - token.start > 768) return;
    if (token.kind === 'opaque' && global(value.start, '__dirname')) {
      const raw = source.slice(token.start, token.end);
      const capture = /^\x60\$\{__dirname\}(\/[\w./-]+)\x60$/.exec(raw) ??
        (shell ? /^\x60"\$\{__dirname\}(\/[\w./-]+)"\x60$/.exec(raw) : null);
      if (capture) return 'module:' + capture[1];
    }
    if (token.kind !== 'string') return;
    const valueText = shell ? token.value.replace(/^"([^"]+)"$/, '$1') : token.value;
    if (/^(?:(?:[A-Za-z]:)?\/|\.{1,2}\/|[\w.-]+\/)[\w./-]+$/.test(valueText)) return 'path:' + valueText;
  }

  function writeTarget(range: BindingRange | undefined): string | undefined {
    if (!range) return;
    const open = member(range.start);
    if (open?.end === range.end && open.method === 'createWriteStream' && open.args.length === 1 &&
        requiredModuleAt(syntax, range.start, open.method, global) === 'fs') return filePath(open.args[0]);
  }

  function webGet(at: number): boolean {
    if (tokens[at + 2]?.value !== 'get') return false;
    const module = requiredModuleAt(syntax, at, 'get', global);
    return module === 'https' || module === 'http';
  }

  const expected = new Map<number, { destination: string; finishEnd: number; request: number }>();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i + 2]?.value !== 'get') continue;
    const get = member(i);
    if (!get || get.args.length !== 2 || !webGet(i)) continue;
    const url = resolve(get.args[0]);
    const address = url && tokens[url.start];
    if (!url || url.end !== url.start + 1 || address?.kind !== 'string' ||
        !/^https?:\/\/[^/\s?#]+(?:[/?#]|$)/i.test(address.value) || !URL.canParse(address.value)) continue;
    const endpoint = new URL(address.value);
    if (endpoint.protocol !== requiredModuleAt(syntax, i, 'get', global) + ':' ||
        /^(?:localhost|.*\.localhost|127\.[\d.]+|\[::1\]|0\.0\.0\.0)$/i.test(endpoint.hostname)) continue;
    const response = callback(get.args[1]);
    if (!response || response.parameters.length !== 1) continue;
    let at = response.start + 1;
    // Only local path / write-stream declarations precede the two stream operations.
    while (['var', 'let', 'const'].includes(tokens[at]?.value) && tokens[at + 1]?.kind === 'identifier') {
      const binding = syntax.binding(tokens[at + 1].value, at + 1);
      const init = binding?.values[0];
      if (!init || binding?.values.length !== 1 || init.at !== at + 1 ||
          (!filePath(init) && !writeTarget(init))) break;
      at = after(init.end);
    }
    const firstAt = at, first = member(at);
    if (!first) continue;
    const secondAt = after(first.end), second = member(secondAt);
    if (!second || after(second.end) !== response.end) continue;
    const pipeFirst = first.method === 'pipe';
    const [pipe, listen] = pipeFirst ? [first, second] : [second, first];
    const [pipeAt, listenAt] = pipeFirst ? [firstAt, secondAt] : [secondAt, firstAt];
    const input = syntax.binding(pipe.name, pipeAt);
    if (pipe.method !== 'pipe' || pipe.args.length !== 1 || input?.parameter?.functionId !== response.id ||
        input.values.length || !['on', 'once'].includes(listen.method) || listen.args.length !== 2) continue;
    const streamArg = pipe.args[0], stream = tokens[streamArg.start];
    if (streamArg.end !== streamArg.start + 1 || stream.kind !== 'identifier') continue;
    const output = syntax.binding(listen.name, listenAt);
    if (output?.values.length !== 1 || syntax.binding(stream.value, streamArg.start) !== output) continue;
    const destination = writeTarget(assignedValue(syntax, stream.value, streamArg.start));
    const [event, handler] = listen.args;
    if (!destination || event.end !== event.start + 1 || tokens[event.start].kind !== 'string' ||
        tokens[event.start].value !== 'finish') continue;
    const finish = callback(handler);
    if (!finish) continue;
    let launch = finish.start + 1;
    const close = member(launch);
    if (close?.method === 'close' && !close.args.length && syntax.binding(close.name, launch) === output) launch = after(close.end);
    if (tokens[launch]?.value === 'return') launch++;
    expected.set(launch, { destination, finishEnd: finish.end, request: i });
  }
  if (!expected.size) return;
  const reachable = startupOwners(syntax, webGet);
  return findProcessCommand(source, tokens, ({ firstToken, method, args, end }) => {
    const match = expected.get(firstToken);
    if (!match || !reachable.has(syntax.owner(match.request))) return;
    const last = tokens[match.finishEnd - 1]?.value === ';' ? match.finishEnd - 2 : match.finishEnd - 1;
    if (tokens[last]?.end !== end) return;
    const shell = method === 'exec' || method === 'execSync';
    if (args.length !== 1 && (shell || args.length !== 2 || tokens[args[1].start]?.value !== '[' ||
        pairs.get(args[1].start) !== args[1].end - 1)) return;
    if (filePath(args[0], shell) !== match.destination) return;
    const rule = INSTALL_STREAM_LAUNCH_RULE;
    return { ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
      filePath: path, lineNumber: source.slice(0, tokens[firstToken].start).split(/\r?\n/).length,
      message: 'A direct npm install hook launches the file written by an HTTP response from the same stream’s finish handler.',
      recommendation: 'Review the downloaded file’s origin and integrity before allowing installation.' };
  });
}
