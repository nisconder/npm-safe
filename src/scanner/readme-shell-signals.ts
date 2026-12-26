/** Inspect literal pipelines without executing commands or decoded bytes. */
export interface PositionedShellToken {
  readonly value: string; readonly quoted: boolean; readonly operator: boolean; readonly start: number; readonly end: number;
}
type Words = readonly PositionedShellToken[];
const SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh']);
const INTERPRETERS = new Set(['node', 'python', 'python3', 'perl', 'ruby']);
const commandName = (arg?: PositionedShellToken) => arg?.value.replace(/^.*[\\/]/, '') ?? '';

export function shellTokens(text: string, newlineSeparatesCommands = false, groups = false): PositionedShellToken[] {
  const tokens: PositionedShellToken[] = [];
  const delimiter = groups ? /[\s'"|;&<>()]/ : /[\s'"|;&<>]/;
  let i = 0;
  while (i < text.length && tokens.length < 1024) {
    const start = i, c = text[i++];
    if (c === '#' && (!start || /\s/.test(text[start - 1]))) return tokens;
    const paren = groups && (c === '(' || c === ')');
    const quoted = c === "'" || c === '"', operator = paren || '|;&<>'.includes(c) || c === '\n' && newlineSeparatesCommands;
    let value = '';
    if (quoted) {
      while (i < text.length && text[i] !== c) {
        const ch = text[i++];
        value += ch === '\\' && c === '"' && ['"', '\\'].includes(text[i]) ? text[i++] : ch;
      }
      if (i++ >= text.length) return [];
    } else if (operator) {
      if (!paren && c !== '\n') while (text[i] === c && i - start < 3) i++;
      value = c === '\n' ? ';' : text.slice(start, i);
    } else {
      if (/\s/.test(c)) continue;
      while (i < text.length && !delimiter.test(text[i])) i++;
      value = text.slice(start, i);
    }
    tokens.push({ value, quoted, operator, start, end: i });
  }
  return i < text.length ? [] : tokens;
}

export function* segments(words: Words, delimiters: string[]) {
  let start = 0;
  for (let i = 0; i <= words.length; i++) {
    const t = words[i];
    if (t && !(t.operator && delimiters.includes(t.value))) continue;
    yield { parts: words.slice(start, i), after: t?.value };
    start = i + 1;
  }
}

function base64Literal(value: string): boolean {
  if (value.length < 40 || value.length > 65_536 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
  const unpadded = value.replace(/=+$/, '');
  if (unpadded.length % 4 === 1) return false;
  return Buffer.from(value, 'base64').toString('base64').replace(/=+$/, '') === unpadded;
}

function decoder(segment: Words): boolean {
  const words = segment.map(token => token.value);
  words[0] = commandName(segment[0]);
  const openssl = words[0] === 'openssl' && ['base64', 'enc'].includes(words[1]);
  if (words[0] !== 'base64' && !openssl) return false;
  if (words[0] === 'openssl' && words[1] === 'enc' && !words.includes('-base64') && !words.includes('-a')) return false;
  for (let index = openssl ? 2 : 1; index < segment.length; index++) {
    const token = segment[index];
    if (token.operator && token.value === '<<<' && base64Literal(segment[index + 1]?.value ?? '') && index + 2 === segment.length) break;
    if (token.operator || !/^(?:--decode|--ignore-garbage|-[idDA]+|-base64|-a)$/.test(token.value)) return false;
  }
  return words.some((value) => value === '--decode' || /^-[idD]+$/.test(value));
}

function literalInput(segment: Words): boolean {
  const command = commandName(segment[0]);
  if (command === 'printf' && /^-v/.test(segment[1]?.value ?? '')) return false;
  return !segment.some(token => token.operator) && ['echo', 'printf'].includes(command) &&
    segment.slice(1).some(token => base64Literal(token.value));
}

function interpreter(segment: Words): boolean {
  if (segment.some(token => token.operator)) return false;
  const command = commandName(segment[0]);
  const args = segment.slice(1).map(token => token.value);
  if (SHELLS.has(command)) {
    const stop = args.findIndex((value) => value === '--' || !value.startsWith('-'));
    const options = stop < 0 ? args : args.slice(0, stop);
    if (options.some((value) => /^-[^-]*c/.test(value))) return false;
    return !args.length || options.some((value) => /^-[^-]*s/.test(value)) || args.every((value) => /^-[a-z]+$/i.test(value));
  }
  return INTERPRETERS.has(command) && (!args.length || (args.length === 1 && args[0] === '-'));
}

function decoded(parts: Words[]) {
  if (parts.length === 2) return literalInput(parts[0]) && decoder(parts[1]);
  return parts.length === 1 && decoder(parts[0]) && parts[0].some((t, i) =>
    t.operator && t.value === '<<<' && base64Literal(parts[0][i + 1]?.value ?? ''));
}
const pipeline = (tokens: Words) => Array.from(segments(tokens, ['|']), segment => segment.parts);
function executes(words: Words) {
  if (!words.length) return false;
  const command = commandName(words[0]);
  if (/^(?:powershell|pwsh)(?:\.exe)?$/i.test(command)) return words.some((t, i) =>
    !t.quoted && /^-(?:encodedcommand|enc|e)$/i.test(t.value) && base64Literal(words[i + 1]?.value ?? ''));
  // A decoder has either its own here string or one preceding literal writer.
  const parts = pipeline(words);
  for (let i = 1; i < Math.min(3, parts.length); i++) if (interpreter(parts[i]) && decoded(parts.slice(0, i))) return true;
  const arg = words[SHELLS.has(command) && words[1]?.value === '-c' ? 2 : command === 'eval' ? 1 : -1];
  return arg?.quoted && arg.value.startsWith('$(') && arg.value.endsWith(')') &&
    decoded(pipeline(shellTokens(arg.value.slice(2, -1))));
}
function executesEncodedCommand(command: string) {
  for (const { parts } of segments(shellTokens(command), [';', '&&', '||', '&'])) if (executes(parts)) return true;
  return false;
}

/** Real install commands in fenced code remain eligible; Markdown is not trusted code. */
export function findEncodedShell(readme: string): { line: number; snippet: string } | null {
  if (!/base64|(?:powershell|pwsh)(?:\.exe)?\s[^\n]{0,200}-(?:encodedcommand|enc|e)\b/i.test(readme)) return null;
  const lines = readme.split(/\r\n|[\n\r\u2028\u2029]/);
  let htmlComment = false;
  for (let index = 0; index < lines.length; index++) {
    let line = '', pos = 0;
    while (pos < lines[index].length) {
      const mark = htmlComment ? '-->' : '<!--', at = lines[index].indexOf(mark, pos);
      if (!htmlComment) line += lines[index].slice(pos, at < 0 ? undefined : at);
      if (at < 0) break;
      pos = at + mark.length;
      htmlComment = !htmlComment;
    }
    const start = index;
    // Shell backslash or pipe continuations have a local, bounded association.
    while (/[\\|]\s*$/.test(line) && index + 1 < lines.length && index - start < 7) {
      line = line.replace(/\\\s*$/, '') + ' ' + lines[++index];
    }
    if (line.length > 65_536 || /^\s*(?:```|~~~)/.test(line)) continue;
    const candidates = [line.trim().replace(/^(?:\$|PS>)\s+/, ''), ...Array.from(line.matchAll(/`([^`]+)`/g), (match) => match[1])];
    if (candidates.some(executesEncodedCommand)) return { line: start + 1, snippet: lines.slice(start, index + 1).join('\n').trim().slice(0, 240) };
  }
  return null;
}
