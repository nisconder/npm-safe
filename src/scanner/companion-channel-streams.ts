import { boundedSourceLimit } from './source-tokens.js';

interface Row { indent: number; words: string[] }
const modules = new Set(['os', 'sys', 'time', 'threading', 'subprocess', 'socket']);
const name = (s?: string): s is string => !!s && /^[a-zA-Z_]\w{0,63}$/.test(s) &&
  !modules.has(s) && !['int', 'True', 'False', 'None', '__name__'].includes(s);
const same = (a: readonly string[], ...b: string[]) => a.length === b.length && a.every((v, i) => v === b[i]);

// A small explicit Python subset. String contents are never lexed as code.
// Reject tabs, line continuations, multiline strings, expression comments,
// multiple statements per line, aliases and unsupported statements.
function lines(text: string, limit?: number): Row[] | undefined {
  if (text.length > 8192) return;
  let remaining = boundedSourceLimit(limit, 1024);
  const token = / +|#.*|[A-Za-z_]\w*|\d+|==|[.():=,[\]]|'[^'\\]*'|"[^"\\]*"/y;
  const result: Row[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (line.length > 512 || /'''|"""/.test(line)) return;
    const words: string[] = [];
    let indent = 0;
    for (let at = 0; at < line.length;) {
      token.lastIndex = at;
      const word = token.exec(line)?.[0];
      if (!word) return;
      if (word[0] === '#') break;
      if (word[0] === ' ') {
        if (!at) indent = word.length;
      } else {
        if (--remaining < 0) return;
        if (/^['"]/.test(word)) {
          const literal = word.slice(1, -1);
          words.push(literal === '__main__' ? '%main' : literal === '-i' ? '%interactive' :
            /^\/(?:usr\/)?bin\/(?:sh|bash|dash|zsh)$/.test(literal) ? '%shell' : '%other');
        } else words.push(word);
      }
      at += word.length;
    }
    if (words.length) result.push({ words, indent });
    if (result.length > 120) return;
  }
  return result;
}

export type CompanionEvent =
  | { kind: 'open'; receiver: string }
  | { kind: 'connect'; receiver: string; argumentsFromLauncher: boolean }
  | { kind: 'map'; receiver: string; descriptor: number }
  | { kind: 'shell' };

/** One socket, one connect and distinct descriptor destinations. No inferred
 * connection if events refer to unrelated handles or different scopes. */
export function duplexChannel(events: readonly CompanionEvent[]): boolean {
  const [start, connection] = events;
  if (start?.kind !== 'open' || connection?.kind !== 'connect' || connection.receiver !== start.receiver ||
      !connection.argumentsFromLauncher || events.at(-1)?.kind !== 'shell') return false;
  const seen = new Set<number>();
  for (const event of events.slice(2, -1)) {
    if (event.kind !== 'map' || event.receiver !== start.receiver || seen.has(event.descriptor) ||
        ![0, 1, 2].includes(event.descriptor)) return false;
    seen.add(event.descriptor);
  }
  return seen.has(0) && seen.has(1);
}

function event(w: string[], host: string, port: string): CompanionEvent | undefined {
  if (name(w[0]) && w[0] !== host && w[0] !== port && w[1] === '=' &&
      same(w.slice(2), 'socket', '.', 'socket', '(', 'socket', '.', 'AF_INET', ',', 'socket', '.', 'SOCK_STREAM', ')'))
    return { kind: 'open', receiver: w[0] };
  if (name(w[0]) && w[1] === '.' && w[2] === 'connect')
    return { kind: 'connect', receiver: w[0], argumentsFromLauncher: same(w.slice(3), '(', '(', host, ',', port, ')', ')') };
  if (same(w.slice(0, 4), 'os', '.', 'dup2', '(') && name(w[4]) &&
      same(w.slice(5, 10), '.', 'fileno', '(', ')', ',') && w.length === 12 && /^[012]$/.test(w[10]) && w[11] === ')')
    return { kind: 'map', receiver: w[4], descriptor: Number(w[10]) };
  if (same(w.slice(0, 5), 'subprocess', '.', 'call', '(', '[') &&
      same(w.slice(5), '%shell', ',', '%interactive', ']', ')')) return { kind: 'shell' };
}

const definition = (r?: Row) => r && r.indent === 0 && name(r.words[1]) &&
  same(r.words, 'def', r.words[1], '(', ')', ':') ? r.words[1] : undefined;
const sleep = (w: string[]) => /^\d{1,6}$/.test(w[4]) && same(w, 'time', '.', 'sleep', '(', w[4], ')');

export function hasCompanionStreams(text: string, limit?: number): boolean {
  const rows = lines(text, limit);
  if (!rows) return false;
  let i = 0;
  const imported = new Set<string>();
  while (rows[i]?.words[0] === 'import' && !rows[i].indent) {
    const { words } = rows[i++];
    if (words.length !== 2 || !modules.has(words[1]) || imported.has(words[1])) return false;
    imported.add(words[1]);
  }
  if (['os','sys','socket','subprocess'].some(m => !imported.has(m))) return false;
  const target = definition(rows[i++]);
  if (!target || !rows[i]?.indent) return false;
  const outer = rows[i].indent;
  const guarded = same(rows[i].words, 'try', ':');
  if (guarded) i++;
  const depth = rows[i]?.indent;
  if (!depth || (guarded && depth <= outer)) return false;
  const body: string[][] = [];
  while (rows[i]?.indent === depth) body.push(rows[i++].words);
  const [a, b] = body, host = a?.[0], port = b?.[0];
  if (!name(host) || !name(port) || host === port ||
      !same(a.slice(1), '=', 'sys', '.', 'argv', '[', '1', ']') ||
      !same(b.slice(1), '=', 'int', '(', 'sys', '.', 'argv', '[', '2', ']', ')')) return false;
  const events: CompanionEvent[] = [];
  for (const words of body.slice(2)) {
    const e = event(words, host, port);
    if (!e) return false;
    events.push(e);
  }
  if (!duplexChannel(events)) return false;
  if (guarded) {
    const handler = rows[i++], action = rows[i++];
    if (handler?.indent !== outer || !/^except(?: (?:Exception|OSError)(?: as [A-Za-z_]\w*)?)? :$/.test(handler.words.join(' ')) ||
        !(action?.indent > outer) || !same(action.words, 'pass')) return false;
  }

  // Follow only a direct call, or one no-argument wrapper scheduled as the
  // actual target of a started Thread. Definitions alone are not activation.
  let worker = target;
  const wrapper = definition(rows[i]);
  if (wrapper) {
    if (wrapper === target) return false;
    i++;
    const delay = rows[i];
    if (!delay?.indent) return false;
    if (sleep(delay.words) && imported.has('time')) i++;
    if (rows[i]?.indent !== delay.indent || !same(rows[i++].words, target, '(', ')')) return false;
    worker = wrapper;
  }
  const main = rows[i]?.indent === 0 && same(rows[i].words, 'if', '__name__', '==', '%main', ':');
  if (main) i++;
  const level = rows[i]?.indent;
  if (main ? !level : level !== 0) return false;
  const first = rows[i++].words, handle = first[0];
  if (!same(first, worker, '(', ')')) {
    if (!imported.has('threading') || !name(handle) || [target, worker].includes(handle) ||
        !same(first.slice(1), '=', 'threading', '.', 'Thread', '(', 'target', '=', worker, ')')) return false;
    if (rows[i]?.indent === level && same(rows[i].words, handle, '.', 'daemon', '=', 'True')) i++;
    if (rows[i]?.indent !== level || !same(rows[i++].words, handle, '.', 'start', '(', ')')) return false;
  }
  return rows.length === i || rows.length === i + 2 && rows[i].indent === level && imported.has('time') &&
    same(rows[i].words, 'while', 'True', ':') && rows[i+1].indent > level && sleep(rows[i+1].words);
}
