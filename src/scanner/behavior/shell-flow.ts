import { destination, domainLabel } from './transport.js';
import { parseCommands, plain, variable, type Command, type Word } from './shell-syntax.js';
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

function loop(commands: readonly Command[], input: Output): ShellFlow | undefined {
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
  return sink(words, new Map([[names[0], input]]), undefined, true);
}

/** Resolve assignments and one transfer without invoking a shell. */
export function shellTransfer(text: string): ShellFlow | undefined {
  if (text.length > 2048 || !/(?:curl|nslookup)/.test(text)) return;
  const commands = parseCommands(text);
  if (!commands) return;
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
    } else if (input && plain(cmd.words[0]) === 'while') return loop(commands.slice(i), input);
    else return i === commands.length - 1 ? sink(cmd.words, vars, input) : undefined;
  }
}
