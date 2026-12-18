import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { findProcessCommand } from './content-network-signals.js';
import { startupOwners } from './startup-control-flow.js';
import type { Range, Tokens } from './source-inspection.js';
import { streams } from './http-streams.js';

export const INSTALL_STREAM_LAUNCH_RULE = rule('install-stream-launch', 'Install hook launches the file it just downloaded',
  Level.High, Kind.BinaryDownload,
  'An installer pipes an HTTP response into a file and starts that file directly from its finish handler.');

export const hasInstallStreamLaunchCandidate = candidate('require', 'get', 'createWriteStream', 'pipe', 'finish', /exec|spawn/);

export function findInstallStreamLaunch(source: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const s = streams(source, tokens, 'file'), { v, id, pairs, global, resolve, after, bound, memberCall } = s;
  // Two independent expressions must denote the same file, including its directory.
  // A bare executable name may resolve through PATH. Shell syntax is deliberately excluded.
  function filePath(arg: Range | undefined, shell = false): string | undefined {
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
  function writeTarget(r?: Range) {
    if (!r) return;
    const call = memberCall(r.start);
    if (call?.end === r.end && call.method === 'createWriteStream' && call.args.length === 1 && s.moduleAt(r.start) === 'fs')
      return filePath(call.args[0]);
  }
  const expected = new Map<number, { destination: string; end: number; request: number }>();
  for (const { request, fn, start } of s.responses()) {
    let at = start;
    while (['var', 'let', 'const'].includes(v(at)) && id(at + 1)) {
      const b = bound(at + 1), init = b?.values[0];
      if (!init || b?.values.length !== 1 || init.at !== at + 1 || (!filePath(init) && !writeTarget(init))) break;
      at = after(init.end);
    }
    const first = memberCall(at), second = first && memberCall(after(first.end));
    if (!first || !second || after(second.end) !== fn.end) continue;
    const [pipe, listen] = first.method === 'pipe' ? [first, second] : [second, first];
    const input = bound(pipe.i), output = bound(listen.i);
    if (pipe.method !== 'pipe' || pipe.args.length !== 1 || input?.parameter?.functionId !== fn.id ||
        input.values.length || !['on', 'once'].includes(listen.method) || listen.args.length !== 2) continue;
    const [stream] = pipe.args, [event, handler] = listen.args;
    if (stream.end !== stream.start + 1 || !id(stream.start) || output?.values.length !== 1 ||
        bound(stream.start) !== output || s.one(event) !== 'finish') continue;
    const destination = writeTarget(s.assigned(stream.start)), finish = s.handler(handler);
    if (!destination || !finish || v(finish.start) !== '{') continue;
    let launch = finish.start + 1;
    const close = memberCall(launch);
    if (close?.method === 'close' && !close.args.length && bound(launch) === output) launch = after(close.end);
    if (v(launch) === 'return') launch++;
    const last = finish.end - (v(finish.end - 1) === ';' ? 2 : 1);
    expected.set(launch, { destination, end: tokens[last]?.end, request });
  }
  if (!expected.size) return;
  const reachable = startupOwners(s, s.webGet);
  return findProcessCommand(source, tokens, ({ firstToken, method, args, end }) => {
    const match = expected.get(firstToken), shell = method === 'exec' || method === 'execSync';
    if (match?.end !== end || !reachable.has(s.owner(match.request))) return;
    if (args.length !== 1 && (shell || args.length !== 2 || v(args[1].start) !== '[' ||
        pairs.get(args[1].start) !== args[1].end - 1)) return;
    if (filePath(args[0], shell) === match.destination) return violation(INSTALL_STREAM_LAUNCH_RULE,
      'A direct npm install hook launches the file written by an HTTP response from the same stream’s finish handler.',
      'Review the downloaded file’s origin and integrity before allowing installation.',
      { filePath: path, lineNumber: s.line(firstToken, false) });
  });
}
