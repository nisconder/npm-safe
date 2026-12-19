import { destination, domainLabel } from './transport.js';
import { externalHost } from '../content-startup-host-disclosure.js';
import { parseCommands, plain, variable, type Command, type Piece, type Word } from './shell-syntax.js';
import type { InputKind, ShellTransfer } from './types.js';

type Kinds = readonly InputKind[];
type Output = { kinds: Kinds; encoding?: ShellTransfer['encoding']; label?: boolean; line?: boolean };
type Variables = ReadonlyMap<string, Output>;
export interface ShellFlow { readonly kinds: Kinds; readonly shell: ShellTransfer }
const empty: Output = { kinds: [] };
const utility = (word: Word) => plain(word)?.replace(/^\/(?:usr\/)?bin\//, '');
function merge(values: (Output | undefined)[]): Output | undefined {
  if (values.length === 1) return values[0];
  if (values.every((v): v is Output => !!v)) return { kinds: [...new Set(values.flatMap(v => v.kinds))] };
}

// Substitution keeps only final pipeline output and strips trailing newlines.
function capture(commands: readonly Command[], vars: Variables): Output | undefined {
  const results: Output[] = [];
  let pipe: Output | undefined;
  for (const cmd of commands) {
    if (cmd.assignment || cmd.redirected || cmd.after === '&&') return;
    const result = stage(cmd.words, vars, pipe);
    if (!result) return;
    pipe = cmd.after === '|' ? result : undefined;
    if (!pipe) results.push(result);
  }
  return { ...merge(results)!, line: false };
}
function expand({ pattern, pieces }: Word, vars: Variables): Output | undefined {
  if (pattern) return;
  const value = merge(pieces.filter(p => typeof p !== 'string')
    .map(p => 'variable' in p ? vars.get(p.variable) : capture(p.capture, vars)));
  return value && pieces.length !== 1 ? { kinds: value.kinds } : value;
}

function stage([tool, ...args]: readonly Word[], vars: Variables, input?: Output): Output | undefined {
  const name = utility(tool), flags = args.map(plain), [first, second, third] = flags;
  const none = !args.length, one = args.length === 1;
  if (input) {
    const { kinds } = input;
    if (name === 'awk' || name === 'grep') return empty;
    if (name === 'xxd' && one && first === '-p') return { kinds, encoding: 'hex', label: true, line: true };
    if (name === 'hexdump' && flags.length === 3 && first === '-v' && second === '-e' &&
        /^(?:1?\s*\/\s*1\s+)?"%0?2?[xX]"$/.test(third ?? '')) return { kinds, encoding: 'hex', label: true };
    if (name === 'base64' && none) return { kinds, encoding: 'base64' };
    return name === 'head' && none ? input : undefined;
  }
  if (name === 'hostname' && none || name === 'uname' && one && first === '-n')
    return { kinds: ['hostname'], label: true, line: true };
  if (name === 'whoami' && none || name === 'id' && one && first === '-un') return { kinds: ['account'], line: true };
  if (name === 'pwd' && none) return { kinds: ['directory'], line: true };
  if ((name === 'env' || name === 'printenv') && none) return { kinds: ['environment'], line: true };
  if (name === 'echo' || name === 'printf') {
    const echo = name === 'echo';
    if (echo ? /^-[neE]+$/.test(first ?? '') : args.length !== 2 || !/^%s(?:\\n)?$/.test(first ?? '')) return;
    const value = merge(args.slice(echo ? 0 : 1).map(arg => expand(arg, vars)));
    return value && { ...value, line: echo || first === '%s\\n' };
  }
  // These helpers contribute independent output and never forward their input.
  if (name && /^(?:date|ip|ifconfig|cat|ls|uname|hostnamectl|curl|wget|lsb_release|sw_vers|who|w|ps)$/.test(name)) return empty;
}

function externalAddress(word: Word, vars: Variables, dns: boolean): Output | undefined {
  if (word.pattern) return;
  const literal = plain(word);
  if (literal !== undefined) {
    if (dns || !/^(?:https?:\/\/)?[a-z0-9.-]+(?::\d{1,5})?(?:\/[^\s\\#{}[\]]*)?$/i.test(literal)) return;
    return destination(literal, !/^https?:\/\//i.test(literal)) === 'external' ? empty : undefined;
  }
  // Dynamic first labels require a complete fixed external suffix.
  const parts = [...word.pieces];
  if (!dns && typeof parts[0] === 'string' && /^https?:\/\/$/i.test(parts[0])) parts.shift();
  if (parts.length !== 2 || typeof parts[0] === 'string' || typeof parts[1] !== 'string') return;
  const suffix = /^[a-z0-9-]{0,62}\.([a-z0-9.-]+\.[a-z]{2,}\.?)(?::\d{1,5})?(?:\/[^\s\\#{}[\]]*)?$/i.exec(parts[1])?.[1];
  if (!suffix || dns && parts[1] !== '.' + suffix || suffix.length > 253 ||
      suffix.replace(/\.$/, '').split('.').some(s => !domainLabel.test(s))) return;
  const base = expand({ pieces: [parts[0]], quoted: word.quoted }, vars);
  if (base?.label && destination(suffix, true) === 'external') return base;
}

function sink([tool, ...args]: readonly Word[], vars: Variables, input?: Output, readLoop = false): ShellFlow | undefined {
  const client = tool && utility(tool);
  if (client !== 'curl' && client !== 'nslookup') return;
  const result = ({ kinds, encoding = 'plain' }: Output): ShellFlow => ({ kinds, shell: { client, encoding, readLoop } });
  if (client === 'nslookup') {
    const query = !input && args.length === 1 && externalAddress(args[0], vars, true);
    return query && query.kinds.length ? result(query) : undefined;
  }
  let address: Output | undefined, body: Output | undefined;
  for (let i = 0; i < args.length; i++) {
    if (args[i].pattern) return;
    const flag = plain(args[i]) ?? '';
    if (/^(?:-[fsSk]+|--silent|--fail|--show-error)$/.test(flag)) continue;
    if (!/^(?:-d|--data(?:-raw|-binary|-urlencode)?)$/.test(flag)) {
      if (address || flag.startsWith('-')) return;
      address = externalAddress(args[i], vars, false);
      if (!address) return;
      continue;
    }
    const arg = args[++i], raw = flag === '--data-raw';
    if (body || !arg) return;
    if (!raw && flag !== '--data-urlencode' && plain(arg) === '@-') body = input;
    else {
      // A filename is not its content or the preceding pipe.
      if (!raw && (arg.pieces.length !== 1 || typeof arg.pieces[0] === 'string')) return;
      body = expand(arg, vars);
      if (arg.unquotedExpansion && !body?.label) return;
    }
    if (!body) return;
  }
  if (address && body?.kinds.length) return result({ ...merge([body,address])!, encoding: body.encoding });
}

// Preserve the legacy pipeline logic. For an address-only proof, require a
// single capture and a direct read of it, with no literal padding or filters.
function profilePipeline(commands: readonly Command[], input: Output) {
  if (commands.length < 3 || commands.length > 4 || !input.kinds.includes('environment') ||
      !input.kinds.includes('hostname') || !input.kinds.includes('account')) return false;
  const [binding, print, encode, head] = commands;
  const value = binding.words[0].pieces[0], arg = print.words.at(-1)!, ref = arg.pieces[0];
  if (!binding.assignment || !ordinaryShellVariable(binding.assignment) || binding.words[0].pieces.length !== 1 ||
      !value || typeof value === 'string' || !('capture' in value) || arg.pieces.length !== 1 ||
      !ref || typeof ref === 'string' || !('variable' in ref) || ref.variable !== binding.assignment) return false;
  if (value.capture.some(c => c.after === '|' || !/^(?:hostname|uname|whoami|id|pwd|env|printenv|curl)$/.test(utility(c.words[0]) ?? '')))
    return false;
  const first = utility(print.words[0]);
  return (first === 'echo' && print.words.length === 2 || first === 'printf' && print.words.length === 3) &&
    utility(encode.words[0]) === 'xxd' && (!head || utility(head.words[0]) === 'head');
}

// An HTTP client can use a line in its request address without a request body.
// Restrict this to hex lines: field splitting cannot create extra arguments.
function lineAddress([tool, ...args]: readonly Word[], name: string, input: Output): ShellFlow | undefined {
  if (!tool || utility(tool) !== 'curl' || !ordinaryShellVariable(name) || !args.length ||
      input.encoding !== 'hex' || !input.label || !args.slice(0,-1).every(w => /^-[fsS]+$/.test(plain(w) ?? ''))) return;
  const url = args.at(-1)!;
  if (url.pieces.length > 3) return;
  const prefix = typeof url.pieces[0] === 'string' ? url.pieces[0] : '';
  const parts = prefix ? url.pieces.slice(1) : url.pieces;
  const [line, suffix = ''] = parts;
  if (!line || typeof line === 'string' || !('variable' in line) || line.variable !== name ||
      typeof suffix !== 'string' || parts.length > 2) return;
  // The expanded value must form a whole first label under a fixed domain,
  // or appear in a path/query beneath a fixed authority. Never a fragment.
  let host: string | undefined;
  if (/^(?:https?:\/\/)?$/i.test(prefix)) {
    if (url.pattern) return;
    host = /^\.([a-z0-9.-]+\.[a-z]{2,})(?:\/[\w./-]*)?$/i.exec(suffix)?.[1];
    // xxd -p emits up to 60 characters per line.
    if (!host || host.length + 61 > 253) return;
  } else {
    // A bare question mark is also a shell pattern. Accept only a single
    // query delimiter after a fixed path, optionally with a literal key.
    const address = /^https?:\/\/([a-z0-9.-]+)(?::([1-9]\d{0,4}))?(\/[\w./-]*)?(\?[\w.=&-]*)?$/i.exec(prefix);
    if (!address || !address[3] && !address[4] || Number(address[2]) > 65535 ||
        url.pattern && (!address[3] || !/^\?(?:[\w.-]+=)?$/.test(address[4] ?? '') || suffix) ||
        !/^[\w./=&-]*$/.test(suffix) || /(?:^|\/)\.\.(?:\/|$)/.test(suffix)) return;
    host = address[1];
  }
  if (!host || !externalHost(host) || destination(host, true) !== 'external') return;
  return { kinds: input.kinds, shell: { client: 'curl', encoding: 'hex', readLoop: true } };
}

function loop(commands: readonly Command[], input: Output, installProfile: boolean): ShellFlow | undefined {
  const [header, start] = commands;
  if (!input.line || !start || header.redirected || header.after !== ';' || header.words.some(w => w.quoted) ||
      plain(header.words[1]) !== 'read' || start.words[0].quoted || plain(start.words[0]) !== 'do') return;
  const names = header.words.slice(2).map(plain);
  if (names[0] === '-r') names.shift();
  if (names.length !== 1 || !names[0] || !variable.test(names[0])) return;
  const separate = start.words.length === 1;
  if (separate && (!start.newline || start.redirected)) return;
  if (commands.length !== (separate ? 4 : 3) || commands.some(c => c.assignment)) return;
  const end = commands.at(-1)!;
  if (end.words.length !== 1 || end.words[0].quoted || plain(end.words[0]) !== 'done' || end.redirected) return;
  const body = separate ? commands[2] : start;
  if (body.after !== ';') return;
  const words = body.words.slice(separate ? 0 : 1);
  if (!input.kinds.length || !words.some(w => w.pieces.some(p =>
    typeof p !== 'string' && 'variable' in p && p.variable === names[0]))) return;
  return sink(words, new Map([[names[0], input]]), undefined, true) ??
    (installProfile ? lineAddress(words, names[0], input) : undefined);
}

type Identity = 'hostname' | 'account';

// A shell may reject assignments to these names or synthesize a different
// value on the next read. Neither proves the captured output was retained.
const specialName = /^(?:_|PATH|PWD|OLDPWD|IFS|ENV|BASH\w*|SHELLOPTS|UID|EUID|PPID|RANDOM|SRANDOM|SHLVL|SECONDS|LINENO|PIPESTATUS|FUNCNAME|DIRSTACK|GROUPS|LD_\w+)$/;
export const ordinaryShellVariable = (name: string) => variable.test(name) && !specialName.test(name);

// The command-list parser also understands JavaScript whitespace. Require
// shell separators for proofs that depend on the exact command boundaries.
export const shellSpacing = (text: string) => !/[^\S \t\n]/.test(text);

function identityCapture(piece: Piece): Identity | undefined {
  if (typeof piece === 'string' || !('capture' in piece) || piece.capture.length !== 1) return;
  const [cmd] = piece.capture;
  if (cmd.assignment || cmd.redirected || cmd.after !== 'end' || cmd.words.some(w => plain(w) === undefined)) return;
  const kind = stage(cmd.words, new Map())?.kinds[0];
  return kind === 'hostname' || kind === 'account' ? kind : undefined;
}

/** Two independently verified substitutions must reach a single DNS argument.
 * Keep this separate from one-label and encoded transfer handling. */
function pairedQuery(commands: readonly Command[]): ShellFlow | undefined {
  const query = commands.at(-1);
  if (!query || commands.length > 3 || query.assignment || query.redirected || query.words.length !== 2 ||
      utility(query.words[0]) !== 'nslookup') return;
  const { pieces, pattern } = query.words[1];
  const [first, join, second, suffix] = pieces;
  if (pattern || pieces.length !== 4 || (join !== '.' && join !== '-') ||
      typeof suffix !== 'string' || !suffix.startsWith('.')) return;
  const host = suffix.slice(1).replace(/\.$/, '').toLowerCase(), labels = host.split('.');
  if (host.length + 4 > 253 || labels.length < 2 || !/^[a-z]{2,63}$/.test(labels.at(-1)!) ||
      !labels.every(label => domainLabel.test(label)) || destination(host, true) !== 'external' ||
      /(?:^|\.)(?:localdomain|internal|lan|home|corp|intranet|home\.arpa)$/.test(host)) return;
  const bindings = new Map<string, Identity>();
  for (const { assignment: name, redirected, after, words } of commands.slice(0, -1)) {
    if (!name || redirected || after === '|' || bindings.has(name) || words.length !== 1 ||
        words[0].pattern || words[0].pieces.length !== 1 || !ordinaryShellVariable(name)) return;
    const kind = identityCapture(words[0].pieces[0]);
    if (!kind) return;
    bindings.set(name, kind);
  }
  function take(piece: Piece) {
    if (typeof piece === 'string') return;
    if ('capture' in piece) return identityCapture(piece);
    const kind = bindings.get(piece.variable);
    bindings.delete(piece.variable);
    return kind;
  }
  const a = take(first), b = take(second);
  if (a && b && a !== b && !bindings.size)
    return { kinds: [a, b], shell: { client: 'nslookup', encoding: 'plain', readLoop: false } };
}

/** Resolve assignments and one transfer without invoking a shell. */
export function shellTransfer(text: string, install = false): ShellFlow | undefined {
  if (text.length > 2048 || !/(?:curl|nslookup)/.test(text)) return;
  const allowPair = text.includes('nslookup') && shellSpacing(text);
  const commands = parseCommands(text);
  if (!commands) return;
  const paired = allowPair && pairedQuery(commands);
  if (paired) return paired;
  const vars = new Map<string, Output>();
  let input: Output | undefined;
  for (const [i, cmd] of commands.entries()) {
    if (cmd.assignment) {
      if (cmd.after === '|' || input || cmd.redirected) return;
      const output = expand(cmd.words[0], vars);
      if (!output) return;
      vars.set(cmd.assignment, output);
    } else if (cmd.after === '|') {
      if (cmd.redirected) return;
      input = stage(cmd.words, vars, input);
      if (!input) return;
    } else if (input && plain(cmd.words[0]) === 'while') {
      const profile = install && shellSpacing(text) && profilePipeline(commands.slice(0,i), input);
      return loop(commands.slice(i), input, profile);
    } else return i === commands.length - 1 ? sink(cmd.words, vars, input) : undefined;
  }
}
