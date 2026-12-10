import { functionExpression, startupOwners } from './content-install-history.js';
import { findProcessCommand, type ProcessCommandCall } from './content-network-signals.js';
import { requiredModuleAt, secretSyntax, type SecretBinding, type SecretFunction, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { executablePositions } from './startup-control-flow.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const STARTUP_STREAM_COMMAND_RULE = {
  id: 'content-startup-stream-command', name: 'Package startup uses a downloaded response as shell code',
  description: 'A package entry collects chunks from a remote HTTP response and passes the resulting text to a shell at end of stream.',
  severity: Severity.High, category: FindingCategory.BinaryDownload,
} as const;

export function hasStreamCommandCandidate(source: string): boolean {
  return ['child_process', 'http', 'get', 'data', 'end', 'require'].every(word => source.includes(word)) &&
    /\b(?:exec(?:Sync|File(?:Sync)?)?|spawn(?:Sync)?)\b/.test(source) && source.includes('+');
}

function memberCall(syntax: SecretSyntax, at: number) {
  const { tokens, pairs } = syntax;
  const receiver = tokens[at], method = tokens[at + 2], close = pairs.get(at + 3);
  if (receiver?.kind !== 'identifier' || ['.', '?'].includes(tokens[at - 1]?.value) ||
      tokens[at + 1]?.value !== '.' || method?.kind !== 'identifier' || tokens[at + 3]?.value !== '(' ||
      close === undefined || close - at > 1024 || syntax.mutated(receiver.value, at, method.value)) return;
  return { name: receiver.value, method: method.value, end: close + 1, args: topLevelRanges(tokens, pairs, at + 4, close) };
}

function bodyRange(syntax: SecretSyntax, fn: SecretFunction): BindingRange {
  const { tokens } = syntax;
  const block = tokens[fn.start].value === '{';
  let start = block ? fn.start + 1 : fn.start;
  let end = block ? fn.end : fn.end + 1;
  if (tokens[start]?.value === 'return') start++;
  if (tokens[end - 1]?.value === ';') end--;
  return { start, end };
}

const SHELL = /^(?:sh|bash|dash|zsh|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const CODE_TEMPLATE = /^\x60(?:(?:\/[\w./-]+\/)?(sh|bash|dash|zsh|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(-c|\/c|-command)\s+)?(["']?)\$\{\s*([A-Za-z_$][\w$]*)\s*\}\3\x60$/i;
function codeOption(program: string, option: string): boolean {
  if (/^cmd(?:\.exe)?$/i.test(program)) return /^\/c$/i.test(option);
  if (/^(?:powershell|pwsh)(?:\.exe)?$/i.test(program)) return /^-(?:command|c)$/i.test(option);
  return option === '-c';
}

/** The accumulated text must occupy the entire command or the interpreter's code argument. */
function consumesBody(syntax: SecretSyntax, call: ProcessCommandCall, buffer: SecretBinding): boolean {
  const { tokens, pairs, content } = syntax;
  function bodyArg(arg: BindingRange, wrapper: boolean): boolean {
    if (arg.end !== arg.start + 1) return false;
    const token = tokens[arg.start];
    if (token.kind === 'identifier') return syntax.binding(token.value, arg.start) === buffer;
    if (token.kind !== 'opaque' || token.end - token.start > 512) return false;
    const match = CODE_TEMPLATE.exec(content.slice(token.start, token.end));
    return !!match && (match[1] ? wrapper && codeOption(match[1], match[2]) : !match[3]) &&
      syntax.binding(match[4], arg.start) === buffer;
  }
  const [command, argv] = call.args;
  if (call.method === 'exec' || call.method === 'execSync') return bodyArg(command, true);
  const program = call.constant(command)?.split(/[\\/]/).at(-1);
  if (!program || !SHELL.test(program) || !argv || tokens[argv.start]?.value !== '[' || pairs.get(argv.start) !== argv.end - 1) return false;
  const args = topLevelRanges(tokens, pairs, argv.start + 1, argv.end - 1);
  return args.length === 2 && codeOption(program, call.constant(args[0]) ?? '') && bodyArg(args[1], false);
}

/** Join two listeners only when they share both the native response and a single local accumulator. */
export function findStreamCommand(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  const functions = new Map(syntax.functions.map(fn => [fn.end, fn]));
  const after = (i: number) => tokens[i]?.value === ';' ? i + 1 : i;
  const handler = (arg: BindingRange) => {
    const fn = functions.get(arg.end - 1);
    if (fn && functionExpression(syntax, arg.start, arg.end, fn)) return fn;
  };
  function listener(at: number, response: SecretFunction, event: string) {
    const call = memberCall(syntax, at);
    if (!call || !['on','once'].includes(call.method) || call.args.length !== 2) return;
    const receiver = syntax.binding(call.name, at);
    const [tag, arm] = call.args;
    if (receiver?.parameter?.functionId !== response.id || receiver.parameter.position !== 0 || receiver.values.length ||
        tag.end !== tag.start + 1 || tokens[tag.start].kind !== 'string' || tokens[tag.start].value !== event) return;
    const fn = handler(arm);
    if (fn) return { fn, next: after(call.end) };
  }

  const targets = new Map<number, { buffer: SecretBinding; end: number; request: number }>();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i + 2]?.value !== 'get') continue;
    const previous = tokens[i - 1];
    if (previous && ![';', '{', '}'].includes(previous.value) &&
        !((previous.kind === 'identifier' || previous.kind === 'string' || [')', ']'].includes(previous.value)) &&
          /[\r\n\u2028\u2029]/.test(source.slice(previous.end, tokens[i].start)))) continue;
    const get = memberCall(syntax, i);
    if (!get || get.args.length !== 2) continue;
    const module = requiredModuleAt(syntax, i, 'get', global);
    if (module !== 'https' && module !== 'http') continue;
    let url: BindingRange | undefined = get.args[0];
    if (url.end === url.start + 1 && tokens[url.start].kind === 'identifier') url = singleAssignedValue(syntax, tokens[url.start].value, url.start);
    if (!url || url.end !== url.start + 1 || tokens[url.start].kind !== 'string' || !URL.canParse(tokens[url.start].value)) continue;
    const endpoint = new URL(tokens[url.start].value);
    if (endpoint.protocol !== module + ':' || /^(?:localhost\.?|.*\.localhost\.?|127\.[\d.]+|\[::1\]|0\.0\.0\.0)$/i.test(endpoint.hostname)) continue;
    const response = handler(get.args[1]);
    if (!response || response.parameters.length !== 1 || tokens[response.start].value !== '{') continue;
    const init = response.start + 1;
    const variable = tokens[init + 1];
    if (!['let','var'].includes(tokens[init].value) || variable?.kind !== 'identifier' || tokens[init + 2]?.value !== '=' ||
        tokens[init + 3]?.kind !== 'string' || tokens[init + 3].value !== '') continue;
    const buffer = syntax.binding(variable.value, init + 1);
    if (!buffer || buffer.scope !== response.scope || buffer.values.length !== 2 || buffer.values[0].at !== init + 1) continue;
    const data = listener(after(init + 4), response, 'data');
    const finish = data && listener(data.next, response, 'end');
    if (!data || !finish || finish.next !== response.end || data.fn.parameters.length !== 1 || finish.fn.parameters.some(Boolean)) continue;
    const append = bodyRange(syntax, data.fn);
    const chunk = tokens[append.end - 1];
    const input = chunk && syntax.binding(chunk.value, append.end - 1);
    if (append.end - append.start !== 4 || tokens[append.start].kind !== 'identifier' || chunk?.kind !== 'identifier' ||
        tokens[append.start + 1].value !== '+' || tokens[append.start + 2].value !== '=' ||
        syntax.binding(tokens[append.start].value, append.start) !== buffer || buffer.values[1].at !== append.start ||
        input?.parameter?.functionId !== data.fn.id || input.parameter.position !== 0 || input.values.length) continue;
    const sink = bodyRange(syntax, finish.fn);
    if (sink.end > sink.start) targets.set(sink.start, { buffer, end: tokens[sink.end - 1].end, request: i });
  }
  if (!targets.size) return;
  const enabled = executablePositions(syntax);
  const reachable = startupOwners(syntax, () => false, enabled);
  return findProcessCommand(source, tokens, call => {
    const match = targets.get(call.firstToken);
    if (!match || call.end !== match.end || !enabled(match.request) || !reachable.has(syntax.owner(match.request)) ||
        !consumesBody(syntax, call, match.buffer)) return;
    const callee = tokens[call.firstToken];
    const binding = syntax.binding(callee.value, call.firstToken);
    if (binding && (binding.values.length > 1 || binding.values.some(write => write.at >= call.firstToken))) return;
    return { ruleId: STARTUP_STREAM_COMMAND_RULE.id, ruleName: STARTUP_STREAM_COMMAND_RULE.name,
      severity: STARTUP_STREAM_COMMAND_RULE.severity, category: STARTUP_STREAM_COMMAND_RULE.category, filePath: path,
      lineNumber: source.slice(0, call.start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      message: 'A package startup entry passes text collected from the same remote HTTP response to a shell as code.',
      recommendation: 'Inspect how the package establishes the provenance and integrity of the response before execution.' };
  });
}
