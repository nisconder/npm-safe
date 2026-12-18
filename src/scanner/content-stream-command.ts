import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { findProcessCommand, type ProcessCommandCall } from './content-network-signals.js';
import type { SecretBinding, SecretFunction } from './secret-flow-syntax.js';
import type { Inspection, Range, Tokens } from './source-inspection.js';
import { streams } from './http-streams.js';

export const STARTUP_STREAM_COMMAND_RULE = rule('startup-stream-command', 'Package startup uses a downloaded response as shell code',
  Level.High, Kind.BinaryDownload,
  'A package entry collects chunks from a remote HTTP response and passes the resulting text to a shell at end of stream.');

export const hasStreamCommandCandidate = candidate('child_process', 'http', 'get', 'data', 'end', 'require', '+',
  /\b(?:exec(?:Sync|File(?:Sync)?)?|spawn(?:Sync)?)\b/);
const SHELL = /^(?:sh|bash|dash|zsh|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)$/i;
const CODE_TEMPLATE = /^\x60(?:(?:\/[\w./-]+\/)?(sh|bash|dash|zsh|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(-c|\/c|-command)\s+)?(["']?)\$\{\s*([A-Za-z_$][\w$]*)\s*\}\3\x60$/i;
function codeOption(program: string, option: string): boolean {
  if (/^cmd(?:\.exe)?$/i.test(program)) return /^\/c$/i.test(option);
  if (/^(?:powershell|pwsh)(?:\.exe)?$/i.test(program)) return /^-(?:command|c)$/i.test(option);
  return option === '-c';
}

function consumesBody(s: Inspection, call: ProcessCommandCall, buffer: SecretBinding) {
  function body(arg: Range, wrapper: boolean) {
    if (arg.end !== arg.start + 1) return false;
    const t = s.tokens[arg.start];
    if (t.kind === 'identifier') return s.bound(arg.start) === buffer;
    if (t.kind !== 'opaque' || t.end - t.start > 512) return false;
    const m = CODE_TEMPLATE.exec(s.content.slice(t.start, t.end));
    return !!m && (m[1] ? wrapper && codeOption(m[1], m[2]) : !m[3]) && s.binding(m[4], arg.start) === buffer;
  }
  const [command, list] = call.args;
  if (['exec', 'execSync'].includes(call.method)) return body(command, true);
  const program = call.constant(command)?.split(/[\\/]/).at(-1);
  if (!program || !SHELL.test(program) || !list || s.v(list.start) !== '[' || s.pairs.get(list.start) !== list.end - 1) return false;
  const args = s.args(list.start);
  return args.length === 2 && codeOption(program, call.constant(args[0]) ?? '') && body(args[1], false);
}

/** Both listeners must share a response and one local accumulator. */
export function findStreamCommand(source: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const s = streams(source, tokens, 'command'), { v, id, after, bound } = s;
  const body = (fn: SecretFunction) => {
    const block = v(fn.start) === '{', a = fn.start + (block ? 1 : 0), b = fn.end + (block ? 0 : 1);
    return { start: v(a) === 'return' ? a + 1 : a, end: v(b - 1) === ';' ? b - 1 : b };
  };
  function listener(i: number, owner: number, event: string) {
    const call = s.memberCall(i);
    if (call?.args.length !== 2 || !['on', 'once'].includes(call.method) || s.one(call.args[0]) !== event ||
        !s.parameter(i, owner)) return;
    const fn = s.handler(call.args[1]);
    if (fn) return { fn, next: after(call.end) };
  }
  const targets = new Map<number, { buffer: SecretBinding; end: number; request: number }>();
  for (const { request, fn, start: i } of s.responses()) {
    if (!['let', 'var'].includes(v(i)) || !id(i + 1) || v(i + 2) !== '=' || s.str(i + 3) !== '') continue;
    const buffer = bound(i + 1);
    if (!buffer || buffer.scope !== fn.scope || buffer.values.length !== 2 || buffer.values[0].at !== i + 1) continue;
    const data = listener(after(i + 4), fn.id, 'data'), finish = data && listener(data.next, fn.id, 'end');
    if (!data || !finish || finish.next !== fn.end || data.fn.parameters.length !== 1 || finish.fn.parameters.some(Boolean)) continue;
    const { start, end } = body(data.fn);
    if (end !== start + 4 || !id(start) || !id(end - 1) || !s.is(start + 1, '+', '=') ||
        bound(start) !== buffer || buffer.values[1].at !== start || !s.parameter(end - 1, data.fn.id)) continue;
    const sink = body(finish.fn);
    if (sink.end > sink.start) targets.set(sink.start, { buffer, end: tokens[sink.end - 1].end, request });
  }
  if (targets.size) return findProcessCommand(source, tokens, call => {
    const i = call.firstToken, match = targets.get(i), b = bound(i);
    if (!match || call.end !== match.end || !s.startup(match.request) || !consumesBody(s, call, match.buffer) ||
        b && (b.values.length > 1 || b.values.some(w => w.at >= i))) return;
    return violation(STARTUP_STREAM_COMMAND_RULE,
      'A package startup entry passes text collected from the same remote HTTP response to a shell as code.',
      'Inspect how the package establishes the provenance and integrity of the response before execution.',
      { filePath: path, lineNumber: s.line(i) });
  });
}
